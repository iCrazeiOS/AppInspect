/**
 * Swift 5 runtime metadata extraction.
 *
 * Walks the Swift read-only metadata sections emitted by the compiler:
 *
 *   __swift5_types      nominal type context descriptors (class/struct/enum)
 *   __swift5_types2     additional nominal type descriptors
 *   __swift5_fieldmd    stored property / enum case names and mangled types
 *   __swift5_protos     protocol descriptors
 *   __swift5_proto      protocol conformance descriptors
 *
 * Class descriptors carry a trailing vtable descriptor and method-descriptor
 * table; conformance descriptors carry a witness-table pattern (or zero for
 * lazy conformances). Protocol descriptors carry their requirement list.
 * Method and witness implementations are named through the symbol table when
 * available; class metadata (class object, instance size, field offsets) is
 * recovered through __objc_classlist with a symbol-table fallback.
 *
 * All references between these structures are 32-bit relative pointers based
 * on the referencing field's virtual address, so targets are resolved through
 * the segment table rather than assumed to be file-offset relative.
 *
 * Field type names may be symbolic manglings: inline Swift manglings containing
 * references to context descriptors. A reference is a kind byte followed by a
 * 4-byte relative or pointer-sized absolute offset; relative offsets are based
 * on the offset field itself and may contain NUL bytes. Indirect references are
 * resolved through chained-fixup binds/rebases, then reconstructed into a
 * nominal mangling and demangled. Accessor (0x09), existential-shape (0x0A/0x0B),
 * and demangler-unsupported manglings are left untyped rather than guessed.
 *
 * Collection extractor: malformed entries are skipped best-effort.
 */

import type {
	SwiftConformance,
	SwiftField,
	SwiftMetadata,
	SwiftMethod,
	SwiftMethodKind,
	SwiftProtocol,
	SwiftProtocolRequirement,
	SwiftRequirementKind,
	SwiftType,
	SwiftTypeKind,
	SwiftTypeReferenceKind,
	SwiftWitnessEntry,
	SwiftWitnessTable
} from "../../shared/types";
import type { Steps } from "../util/steps";
import { fileOffsetToVmaddr, vmaddrToFileBackedOffset, vmaddrToFileOffset } from "./address";
import type { ChainedFixupsResult } from "./chained-fixups";
import type { Section64, Segment64 } from "./load-commands";
import { readCString } from "./load-commands";
import { demangleSwiftSymbol } from "./swift-demangle";
import { encodePunycode } from "./swift-punycode";
import { expandSymbolicReferences, SYMBOLIC_REFERENCE } from "./swift-symbolic-mangling";

type BindMap = ChainedFixupsResult["bindMap"];

/** Minimal symbol shape needed to name vtable, witness, and method addresses. */
export interface SwiftSymbol {
	name: string;
	/** Absent when the name is not Swift or cannot be demangled. */
	demangled?: string;
	address: bigint;
}

const CONTEXT_KIND_MODULE = 0;
const CONTEXT_KIND_EXTENSION = 1;
const CONTEXT_KIND_ANONYMOUS = 2;
const CONTEXT_KIND_PROTOCOL = 3;
const CONTEXT_KIND_CLASS = 16;
const CONTEXT_KIND_STRUCT = 17;
const CONTEXT_KIND_ENUM = 18;

const CONTEXT_FLAG_GENERIC = 0x80;

// ContextDescriptorFlags / TypeContextDescriptorFlags bits.
const TYPE_FLAG_HAS_VTABLE = 0x8000; // bit 15 of the kind-specific flags
const TYPE_FLAG_HAS_RESILIENT_SUPERCLASS = 0x2000; // bit 13
const TYPE_FLAG_METADATA_INIT_MASK = 0x3; // bits 0-1
const METADATA_INIT_SINGLETON = 1;
const METADATA_INIT_FOREIGN = 2;

// ABI struct sizes (bytes). Relative pointers are 32-bit even on 64-bit targets.
const CLASS_DESCRIPTOR_SIZE = 0x2c;
const GENERIC_HEADER_SIZE = 0x10;
const GENERIC_PARAM_SIZE = 2;
const GENERIC_REQUIREMENT_SIZE = 12;
const VTABLE_HEADER_SIZE = 8;
const METHOD_DESCRIPTOR_SIZE = 8;
const PROTOCOL_DESCRIPTOR_SIZE = 0x18;
const PROTOCOL_REQUIREMENT_SIZE = 8;
const POINTER_SIZE_32 = 4;
const POINTER_SIZE_64 = 8;

// ConformanceFlags bits.
const CONFORMANCE_FLAG_RETROACTIVE = 0x40;
const CONFORMANCE_FLAG_SYNTHESIZED = 0x80;
const CONFORMANCE_FLAG_RESILIENT_WITNESSES = 0x10000;
const CONFORMANCE_FLAG_GENERIC_WITNESS_TABLE = 0x20000;

// ProtocolRequirementFlags AssociatedTypeMangledNameBit.
const ASSOCIATED_TYPE_MANGLED_NAME_BIT = 1n;

const MAX_NAME_LENGTH = 1024;
const MAX_FIELDS_PER_TYPE = 4096;
const MAX_TOTAL_FIELDS = 200_000;
const MAX_TYPES = 100_000;
const IMPORTED_MODULES = new Set(["__C", "__C_Synthesized"]);
const MAX_PROTOCOLS = 100_000;
const MAX_CONFORMANCES = 200_000;
const MAX_CONTEXT_DEPTH = 8;
const MAX_SYMBOLIC_BLOB_LENGTH = 8192;
const MAX_SYMBOLIC_REFERENCES = 64;
const MAX_REQUIREMENTS = 10_000;
const MAX_VTABLE_SIZE = 4096;
const MAX_WITNESS_ENTRIES = 4096;
const MAX_EXTERNAL_WITNESS_ENTRIES = 32;
const MAX_METHODS_PER_TYPE = 4096;

interface ContextPath {
	module: string;
	path: string[];
}

interface ParsedFields {
	fields: SwiftField[];
	declared: number;
}

function hexAddress(value: bigint): string {
	return `0x${value.toString(16)}`;
}

function isTypeContextKind(kind: number): boolean {
	return kind === CONTEXT_KIND_CLASS || kind === CONTEXT_KIND_STRUCT || kind === CONTEXT_KIND_ENUM;
}

function typeKindFor(kind: number): SwiftTypeKind | null {
	switch (kind) {
		case CONTEXT_KIND_CLASS:
			return "class";
		case CONTEXT_KIND_STRUCT:
			return "struct";
		case CONTEXT_KIND_ENUM:
			return "enum";
		default:
			return null;
	}
}

/** Extract the protocol name from a demangled protocol descriptor symbol. */
function protocolNameFromSymbol(symbol: string): string | null {
	const demangled = demangleSwiftSymbol(symbol);
	if (!demangled) return null;
	const marker = "protocol descriptor for ";
	const index = demangled.indexOf(marker);
	if (index === -1) return null;
	const name = demangled.slice(index + marker.length).trim();
	return name.length > 0 ? name : null;
}

/**
 * `Type : Protocol` from a lazy witness table accessor's name, which reads
 * `… accessor for type Box<Int> and conformance <A where A: P> Box<A> : P in Module`.
 * Generic arguments are dropped, since conformance records name the type without them.
 */
function lazyAccessorConformance(demangled: string): string | null {
	if (!demangled.startsWith("lazy protocol witness table accessor for type ")) return null;
	const marker = " and conformance ";
	const index = demangled.lastIndexOf(marker);
	if (index === -1) return null;
	let conformance = demangled
		.slice(index + marker.length)
		.replace(/ in [^\s()]+$/, "")
		.replaceAll("->", "");
	for (let previous = ""; previous !== conformance; ) {
		previous = conformance;
		conformance = conformance.replace(/<[^<>]*>/g, "");
	}
	// Symbols name Core Foundation types by their C typedef, and type records do not
	return conformance.trim().replace(/^(__C\.\w+)Ref : /, "$1 : ");
}

/** Mangled type names are plain identifier-ish strings in __TEXT.__const. */
function isMangledTypeName(value: string): boolean {
	if (value.length === 0 || value.length > 512) return false;
	for (let i = 0; i < value.length; i++) {
		const code = value.charCodeAt(i);
		const isAlphaNum =
			(code >= 0x30 && code <= 0x39) || (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a);
		if (!isAlphaNum && code !== 0x5f && code !== 0x24) return false;
	}
	return true;
}

class SwiftMetadataReader {
	private readonly view: DataView;
	private readonly segments: Segment64[];
	private readonly le: boolean;
	private readonly is64Bit: boolean;
	private readonly bindMap: BindMap;
	private readonly rebaseMap: Map<number, bigint>;
	/** Receives the current phase and its overall 0–100 progress. */
	private readonly onProgress?: (percent: number) => void;
	private readonly symbols: readonly SwiftSymbol[];
	private readonly symbolByAddress = new Map<bigint, SwiftSymbol>();
	// Private and local types can share a full name with other types
	private readonly typeByDescriptor = new Map<number, SwiftType>();
	private readonly typeByFullName = new Map<string, SwiftType>();
	private readonly protocolByDescriptor = new Map<number, SwiftProtocol>();
	private readonly protocolByFullName = new Map<string, SwiftProtocol>();
	private readonly protocolRequirementsByDescriptor = new Map<number, SwiftProtocolRequirement[]>();
	private readonly demangleCache = new Map<string, string | null>();
	private readonly boundProtocolNames = new Map<string, string | null>();
	private readonly typeBodyCache = new Map<number, string | null>();
	private readonly contextFragmentCache = new Map<number, string>();
	private readonly contextResolving = new Set<number>();
	private readonly methodNameByImpl = new Map<bigint, string>();
	private readonly methodNameByDescriptor = new Map<bigint, string>();
	private readonly classMetadataByDescriptor = new Map<number, { metadataAddress: bigint; metadataOffset: number }>();
	private readonly metadataSymbolByFullName = new Map<string, { address: bigint; full: boolean }>();
	/** By conformance, as `Type : Protocol`. */
	private lazyWitnessAccessors: Map<string, SwiftSymbol> | undefined;
	private fieldBudget = MAX_TOTAL_FIELDS;

	constructor(
		buffer: ArrayBuffer,
		segments: Segment64[],
		littleEndian: boolean,
		is64Bit: boolean,
		bindMap: BindMap,
		rebaseMap: Map<number, bigint>,
		symbols: readonly SwiftSymbol[] = [],
		onProgress?: (percent: number) => void
	) {
		this.view = new DataView(buffer);
		this.segments = segments;
		this.le = littleEndian;
		this.is64Bit = is64Bit;
		this.bindMap = bindMap;
		this.rebaseMap = rebaseMap;
		this.symbols = symbols;
		this.onProgress = onProgress;
	}

	private *indexSymbols(): Steps<void> {
		for (const [i, symbol] of this.symbols.entries()) {
			if ((i & 0xfff) === 0) yield;
			if (symbol.address === 0n) continue;
			const existing = this.symbolByAddress.get(symbol.address);
			if (!existing || (!existing.demangled && symbol.demangled)) {
				this.symbolByAddress.set(symbol.address, symbol);
			}
		}
	}

	private reportProgress(percent: number): void {
		this.onProgress?.(Math.max(0, Math.min(100, percent)));
	}

	*extract(): Steps<SwiftMetadata> {
		const present = this.hasSection(
			"__swift5_types",
			"__swift5_types2",
			"__swift5_protos",
			"__swift5_proto",
			"__swift5_fieldmd"
		);

		this.reportProgress(0);
		yield* this.indexSymbols();
		yield* this.indexMethodDescriptors();
		this.reportProgress(8);
		yield* this.indexClassMetadata();
		this.reportProgress(16);

		const types = present ? yield* this.extractTypes() : [];
		this.reportProgress(55);
		const protocols = yield* this.extractProtocols();
		this.reportProgress(68);
		const { conformances, unresolved } = yield* this.extractConformances();
		this.reportProgress(84);
		yield* this.attachSymbolMethods();
		this.reportProgress(92);
		yield* this.enrichProtocolRequirements(conformances);
		this.reportProgress(98);

		yield;
		types.sort((a, b) => a.fullName.localeCompare(b.fullName));
		protocols.sort((a, b) => a.fullName.localeCompare(b.fullName));
		yield;
		conformances.sort(
			(a, b) => a.typeName.localeCompare(b.typeName) || a.protocolName.localeCompare(b.protocolName)
		);
		for (const type of types) {
			yield;
			type.protocols.sort();
			type.methods?.sort(
				(a, b) =>
					(a.slot ?? Number.MAX_SAFE_INTEGER) - (b.slot ?? Number.MAX_SAFE_INTEGER) ||
					a.name.localeCompare(b.name)
			);
		}
		for (const protocol of protocols) protocol.conformingTypes.sort();
		this.reportProgress(100);

		return {
			types,
			protocols,
			conformances,
			present,
			unresolvedConformances: unresolved
		};
	}

	private u16(offset: number): number {
		return this.view.getUint16(offset, this.le);
	}

	private u32(offset: number): number {
		return this.view.getUint32(offset, this.le);
	}

	private int32(offset: number): number {
		return this.view.getInt32(offset, this.le);
	}

	private readPointer(fileOffset: number): bigint {
		return this.is64Bit
			? this.view.getBigUint64(fileOffset, this.le)
			: BigInt(this.view.getUint32(fileOffset, this.le));
	}

	private pointerSize(): number {
		return this.is64Bit ? POINTER_SIZE_64 : POINTER_SIZE_32;
	}

	/**
	 * Resolve a 32-bit relative pointer stored at `fieldOffset` to a vmaddr.
	 * When `indirectable` is set, bit 0 marks a pointer-to-pointer.
	 */
	private resolveRelativeVmaddr(fieldOffset: number, indirectable = false): bigint | null {
		if (fieldOffset < 0 || fieldOffset + 4 > this.view.byteLength) return null;
		const fieldVm = fileOffsetToVmaddr(fieldOffset, this.segments);
		if (fieldVm === null) return null;

		const relative = this.int32(fieldOffset);
		let targetVm = fieldVm + BigInt(relative);

		if (indirectable && (relative & 1) !== 0) {
			targetVm = fieldVm + BigInt(relative & ~1);
			const pointerOffset = vmaddrToFileOffset(targetVm, this.segments);
			const pointerSize = this.pointerSize();
			if (pointerOffset === null || pointerOffset + pointerSize > this.view.byteLength) {
				return null;
			}

			// In a chained-fixup binary the slot holds an encoded rebase, not a
			// usable pointer. Prefer the rebased target when we have it.
			const rebased = this.rebaseMap.get(pointerOffset);
			if (rebased !== undefined) {
				targetVm = rebased;
			} else {
				const pointer = this.readPointer(pointerOffset);
				if (pointer === 0n) return null;
				targetVm = pointer;
			}
		}

		return targetVm;
	}

	/**
	 * Resolve a 32-bit relative pointer stored at `fieldOffset` to a file offset.
	 */
	private relativeTarget(fieldOffset: number, indirectable = false): number | null {
		const targetVm = this.resolveRelativeVmaddr(fieldOffset, indirectable);
		return targetVm === null ? null : vmaddrToFileOffset(targetVm, this.segments);
	}

	/** Resolve a pointer-sized slot holding a rebase, a bind, or an absolute pointer. */
	private resolvePointer(fileOffset: number): { vmaddr?: bigint; bound?: string } | null {
		const pointerSize = this.pointerSize();
		if (fileOffset < 0 || fileOffset + pointerSize > this.view.byteLength) return null;

		const bound = this.bindMap.get(fileOffset);
		if (bound) return { bound: bound.symbolName };

		const rebased = this.rebaseMap.get(fileOffset);
		if (rebased !== undefined) return { vmaddr: rebased };

		const pointer = this.readPointer(fileOffset);
		return pointer === 0n ? null : { vmaddr: pointer };
	}

	private vmaddrForOffset(offset: number): string | undefined {
		const vmaddr = fileOffsetToVmaddr(offset, this.segments);
		return vmaddr === null ? undefined : hexAddress(vmaddr);
	}

	private symbolAt(vmaddr: bigint): SwiftSymbol | undefined {
		return this.symbolByAddress.get(vmaddr);
	}

	// ── Symbol and metadata indexes ──────────────────────────────────

	/** Map `Tq` method descriptors to their implementation addresses. */
	private *indexMethodDescriptors(): Steps<void> {
		const marker = "method descriptor for ";
		for (const [i, symbol] of this.symbols.entries()) {
			if ((i & 0xfff) === 0) yield;
			if (symbol.address === 0n) continue;
			const demangled = symbol?.demangled;
			if (!demangled?.startsWith(marker)) continue;

			const fileOffset = vmaddrToFileOffset(symbol.address, this.segments);
			if (fileOffset === null || fileOffset + METHOD_DESCRIPTOR_SIZE > this.view.byteLength) {
				continue;
			}

			const name = demangled.slice(marker.length);
			this.methodNameByDescriptor.set(symbol.address, name);

			const implRelative = this.int32(fileOffset + 4);
			if (implRelative === 0) continue;
			const fieldVm = fileOffsetToVmaddr(fileOffset + 4, this.segments);
			if (fieldVm !== null) this.methodNameByImpl.set(fieldVm + BigInt(implRelative), name);
		}
	}

	/** Class metadata field offsets inside the class object, in bytes. */
	private classMetadataOffsets(): {
		instanceSize: number;
		classSize: number;
		description: number;
	} {
		let offset = this.pointerSize() * 5; // Kind, Superclass, CacheData[2], Data
		offset += 4; // Flags
		offset += 4; // InstanceAddressPoint
		const instanceSize = offset;
		offset += 4;
		offset += 4; // InstanceAlignMask + Reserved
		const classSize = offset;
		offset += 4;
		offset += 4; // ClassAddressPoint
		const description = offset;
		return { instanceSize, classSize, description };
	}

	/**
	 * Build the descriptor -> class-metadata map from __objc_classlist, and a
	 * full-name fallback from `type metadata for …` symbols (useful when local
	 * symbols are stripped but the class list is unavailable).
	 */
	private *indexClassMetadata(): Steps<void> {
		const offsets = this.classMetadataOffsets();
		const pointerSize = this.pointerSize();

		for (const section of this.findSections("__objc_classlist")) {
			const base = vmaddrToFileOffset(section.addr, this.segments) ?? section.offset;
			const count = Math.floor(Number(section.size) / pointerSize);
			for (let i = 0; i < count; i++) {
				if ((i & 0xff) === 0) yield;
				const slot = base + i * pointerSize;
				const pointer = this.resolvePointer(slot);
				if (pointer?.vmaddr === undefined) continue;
				const metadataOffset = vmaddrToFileOffset(pointer.vmaddr, this.segments);
				if (
					metadataOffset === null ||
					metadataOffset + offsets.description + pointerSize > this.view.byteLength
				) {
					continue;
				}

				const description = this.resolvePointer(metadataOffset + offsets.description);
				if (description?.vmaddr === undefined) continue;
				const descriptorOffset = vmaddrToFileOffset(description.vmaddr, this.segments);
				if (descriptorOffset === null || this.descriptorKind(descriptorOffset) !== CONTEXT_KIND_CLASS) {
					continue;
				}

				if (!this.classMetadataByDescriptor.has(descriptorOffset)) {
					this.classMetadataByDescriptor.set(descriptorOffset, {
						metadataAddress: pointer.vmaddr,
						metadataOffset
					});
				}
			}
		}

		const typeMarker = "type metadata for ";
		const fullMarker = "full type metadata for ";
		for (const [i, symbol] of this.symbols.entries()) {
			if ((i & 0xfff) === 0) yield;
			if (symbol.address === 0n) continue;
			const demangled = symbol?.demangled;
			if (!demangled) continue;

			let fullName: string;
			let full: boolean;
			if (demangled.startsWith(fullMarker)) {
				fullName = demangled.slice(fullMarker.length);
				full = true;
			} else if (demangled.startsWith(typeMarker)) {
				fullName = demangled.slice(typeMarker.length);
				full = false;
			} else {
				continue;
			}

			if (!fullName || fullName.includes("(")) continue;
			const existing = this.metadataSymbolByFullName.get(fullName);
			if (!existing || (existing.full && !full)) {
				this.metadataSymbolByFullName.set(fullName, { address: symbol.address, full });
			}
		}
	}

	private classMetadataFor(
		descriptorOffset: number,
		fullName: string,
		negativeSizeInWords: number
	): { metadataAddress: bigint; metadataOffset: number } | null {
		const fromClassList = this.classMetadataByDescriptor.get(descriptorOffset);
		if (fromClassList) return fromClassList;

		const symbol = this.metadataSymbolByFullName.get(fullName);
		if (!symbol) return null;
		const metadataAddress = symbol.full
			? symbol.address + BigInt(negativeSizeInWords * this.pointerSize())
			: symbol.address;
		const metadataOffset = vmaddrToFileOffset(metadataAddress, this.segments);
		return metadataOffset === null ? null : { metadataAddress, metadataOffset };
	}

	// ── Method descriptors and vtables ───────────────────────────────

	private methodKindFromDescriptorFlags(flags: number): SwiftMethodKind | undefined {
		switch (flags & 0xf) {
			case 0:
				return "method";
			case 1:
				return "init";
			case 2:
				return "getter";
			case 3:
				return "setter";
			case 4:
				return "modify";
			case 5:
				return "read";
			default:
				return undefined;
		}
	}

	private typeReferenceKindFromFlags(flags: number): SwiftTypeReferenceKind {
		switch ((flags >>> 3) & 0x7) {
			case 1:
				return "indirect";
			case 2:
				return "objc-name";
			case 3:
				return "objc-class";
			default:
				return "direct";
		}
	}

	private requirementKindFromFlags(flags: number): SwiftRequirementKind {
		switch (flags & 0xf) {
			case 0:
				return "base-protocol";
			case 1:
				return "method";
			case 2:
				return "init";
			case 3:
				return "getter";
			case 4:
				return "setter";
			case 5:
				return "read";
			case 6:
				return "modify";
			case 7:
				return "associated-type";
			case 8:
				return "associated-conformance";
			default:
				return "unknown";
		}
	}

	/**
	 * Walk a class descriptor's trailing vtable descriptor and method table.
	 * Generic classes place their generic parameter and requirement descriptors
	 * between the class descriptor and its own trailing objects.
	 */
	private readVTableMethods(descriptorOffset: number, flags: number, generic: boolean): SwiftMethod[] {
		const typeFlags = (flags >>> 16) & 0xffff;
		if ((typeFlags & TYPE_FLAG_HAS_VTABLE) === 0) return [];

		let offset = descriptorOffset + CLASS_DESCRIPTOR_SIZE;
		if (generic) {
			const header = offset;
			offset += GENERIC_HEADER_SIZE;
			const numParams = this.u16(header + 8);
			const numRequirements = this.u16(header + 10);
			offset += numParams * GENERIC_PARAM_SIZE + numRequirements * GENERIC_REQUIREMENT_SIZE;
			offset = (offset + 3) & ~3;
		}
		if ((typeFlags & TYPE_FLAG_HAS_RESILIENT_SUPERCLASS) !== 0) offset += 4;
		const initialization = typeFlags & TYPE_FLAG_METADATA_INIT_MASK;
		if (initialization === METADATA_INIT_FOREIGN) offset += 4;
		else if (initialization === METADATA_INIT_SINGLETON) offset += 12;

		if (offset + VTABLE_HEADER_SIZE > this.view.byteLength) return [];
		const vtableOffset = this.u32(offset);
		const vtableSize = this.u32(offset + 4);
		if (vtableSize === 0 || vtableSize > MAX_VTABLE_SIZE) return [];

		// The vtable occupies the tail of the metadata's positive-size region.
		// This rejects a misaligned trailing-object walk on unusual generics.
		if ((typeFlags & TYPE_FLAG_HAS_RESILIENT_SUPERCLASS) === 0) {
			const positiveSize = this.u32(descriptorOffset + 28);
			if (vtableOffset > positiveSize || vtableOffset + vtableSize > positiveSize) return [];
		}

		const descriptors = offset + VTABLE_HEADER_SIZE;
		if (descriptors + vtableSize * METHOD_DESCRIPTOR_SIZE > this.view.byteLength) return [];

		const methods: SwiftMethod[] = [];
		for (let slot = 0; slot < vtableSize; slot++) {
			const descriptor = descriptors + slot * METHOD_DESCRIPTOR_SIZE;
			const methodFlags = this.u32(descriptor);
			const kind = this.methodKindFromDescriptorFlags(methodFlags);
			if (!kind) continue;

			const implRelative = this.int32(descriptor + 4);
			const fieldVm = fileOffsetToVmaddr(descriptor + 4, this.segments);
			if (implRelative === 0 || fieldVm === null) continue;
			const implVm = fieldVm + BigInt(implRelative);
			if (vmaddrToFileOffset(implVm, this.segments) === null) continue;

			const descriptorVm = fileOffsetToVmaddr(descriptor, this.segments);
			const name =
				(descriptorVm === null ? undefined : this.methodNameByDescriptor.get(descriptorVm)) ??
				this.methodNameByImpl.get(implVm) ??
				this.symbolAt(implVm)?.demangled ??
				`vtable[${slot}]`;

			const method: SwiftMethod = {
				name,
				address: hexAddress(implVm),
				slot,
				kind,
				source: "vtable"
			};
			const symbol = this.symbolAt(implVm);
			if (symbol) method.symbol = symbol.name;
			if ((methodFlags & 0x10) !== 0) method.instance = true;
			if ((methodFlags & 0x20) !== 0) method.dynamic = true;
			if ((methodFlags & 0x40) !== 0 && kind !== "modify" && kind !== "read") {
				method.async = true;
			}
			const discriminator = methodFlags >>> 16;
			if (discriminator !== 0) method.discriminator = discriminator;
			methods.push(method);
		}

		return methods;
	}

	/** Attach runtime metadata facts and field offsets to a class. */
	private applyClassMetadata(type: SwiftType, descriptorOffset: number, flags: number, declaredFields: number): void {
		const typeFlags = (flags >>> 16) & 0xffff;
		if ((typeFlags & TYPE_FLAG_HAS_RESILIENT_SUPERCLASS) !== 0) return;

		const negativeSizeInWords = this.u32(descriptorOffset + 24);
		const metadata = this.classMetadataFor(descriptorOffset, type.fullName, negativeSizeInWords);
		if (!metadata) return;

		const offsets = this.classMetadataOffsets();
		const { metadataOffset } = metadata;
		if (metadataOffset + offsets.classSize + 4 > this.view.byteLength) return;

		type.metadataAddress = hexAddress(metadata.metadataAddress);
		type.instanceSize = this.u32(metadataOffset + offsets.instanceSize);
		type.classSize = this.u32(metadataOffset + offsets.classSize);

		const fieldOffsetVector = this.u32(descriptorOffset + 40);
		if (fieldOffsetVector === 0 || declaredFields === 0 || type.fields.length !== declaredFields) {
			return;
		}

		const pointerSize = this.pointerSize();
		const vectorOffset = metadataOffset + fieldOffsetVector * pointerSize;
		if (vectorOffset + declaredFields * pointerSize > this.view.byteLength) return;
		for (let i = 0; i < declaredFields; i++) {
			const value = this.readPointer(vectorOffset + i * pointerSize);
			const field = type.fields[i];
			if (field && value <= BigInt(Number.MAX_SAFE_INTEGER)) field.offset = Number(value);
		}
	}

	// ── Protocol requirements ────────────────────────────────────────

	private readProtocolRequirements(descriptorOffset: number, count: number): SwiftProtocolRequirement[] {
		if (count <= 0 || count > MAX_REQUIREMENTS) return [];

		const flags = this.u32(descriptorOffset);
		const typeFlags = (flags >>> 16) & 0xffff;
		const specialProtocol = (typeFlags >>> 2) & 0x3f;
		const signatureCount = this.u32(descriptorOffset + 12);
		if (signatureCount > MAX_REQUIREMENTS) return [];
		let offset = descriptorOffset + PROTOCOL_DESCRIPTOR_SIZE;
		if (specialProtocol === 2) offset += 16; // COM interface id
		offset += signatureCount * GENERIC_REQUIREMENT_SIZE;
		if (offset + count * PROTOCOL_REQUIREMENT_SIZE > this.view.byteLength) return [];

		const associatedNames = this.relativeString(descriptorOffset + 20)?.split(" ") ?? [];
		let associatedIndex = 0;
		const requirements: SwiftProtocolRequirement[] = [];

		for (let index = 0; index < count; index++) {
			const requirementOffset = offset + index * PROTOCOL_REQUIREMENT_SIZE;
			const requirementFlags = this.u32(requirementOffset);
			const kind = this.requirementKindFromFlags(requirementFlags);
			const requirement: SwiftProtocolRequirement = { index, kind, flags: requirementFlags };

			if ((requirementFlags & 0x10) !== 0) requirement.instance = true;
			if ((requirementFlags & 0x20) !== 0) requirement.async = true;
			const discriminator = requirementFlags >>> 16;
			if (discriminator !== 0) requirement.discriminator = discriminator;

			if (kind === "associated-type") {
				const name = associatedNames[associatedIndex++];
				if (name) requirement.name = name;
			}

			const defaultRelative = this.int32(requirementOffset + 4);
			const fieldVm = fileOffsetToVmaddr(requirementOffset + 4, this.segments);
			if (defaultRelative !== 0 && fieldVm !== null) {
				const implVm = fieldVm + BigInt(defaultRelative);
				if (vmaddrToFileOffset(implVm, this.segments) !== null) {
					requirement.defaultImplementation = hexAddress(implVm);
					const symbol = this.symbolAt(implVm);
					if (symbol) {
						requirement.symbol = symbol.name;
						const demangled = symbol?.demangled;
						if (demangled) {
							requirement.name = demangled.startsWith("default implementation of ")
								? demangled.slice("default implementation of ".length)
								: demangled;
						}
					}
				}
			}

			requirements.push(requirement);
		}

		return requirements;
	}

	// ── Witness tables ───────────────────────────────────────────────

	private findLazyWitnessAccessor(typeName: string, protocolName: string): SwiftSymbol | undefined {
		if (this.lazyWitnessAccessors === undefined) {
			this.lazyWitnessAccessors = new Map();
			for (const symbol of this.symbols) {
				const demangled = symbol?.demangled;
				const conformance = demangled && lazyAccessorConformance(demangled);
				if (conformance && !this.lazyWitnessAccessors.has(conformance)) {
					this.lazyWitnessAccessors.set(conformance, { ...symbol, demangled });
				}
			}
		}
		return this.lazyWitnessAccessors.get(`${typeName} : ${protocolName}`);
	}

	private readWitnessTable(
		descriptorOffset: number,
		typeName: string,
		protocolName: string,
		protocolDescriptorOffset: number | null,
		flags: number
	): SwiftWitnessTable | undefined {
		const relative = this.int32(descriptorOffset + 8);

		if (relative === 0) {
			const accessor = this.findLazyWitnessAccessor(typeName, protocolName);
			if (accessor) {
				return {
					lazy: true,
					accessor: accessor.name,
					accessorAddress: hexAddress(accessor.address),
					...(accessor.demangled ? { accessorName: accessor.demangled } : {}),
					entries: []
				};
			}

			// Generic/resilient conformances may not emit a table or accessor
			// symbol. Record that the table is runtime-instantiated rather than
			// pretending the conformance has no witness table.
			const runtimeInstantiated =
				(flags & (CONFORMANCE_FLAG_RESILIENT_WITNESSES | CONFORMANCE_FLAG_GENERIC_WITNESS_TABLE)) !== 0;
			return runtimeInstantiated ? { lazy: true, entries: [] } : undefined;
		}

		const tableVm = this.resolveRelativeVmaddr(descriptorOffset + 8);
		if (tableVm === null) return undefined;
		const tableOffset = vmaddrToFileOffset(tableVm, this.segments);
		if (tableOffset === null) return undefined;

		const table: SwiftWitnessTable = {
			address: hexAddress(tableVm),
			lazy: false,
			entries: []
		};
		const tableSymbol = this.symbolAt(tableVm);
		if (tableSymbol) {
			table.symbol = tableSymbol.name;
			const demangled = tableSymbol?.demangled;
			if (demangled) table.name = demangled;
		}

		const requirements =
			protocolDescriptorOffset === null
				? undefined
				: this.protocolRequirementsByDescriptor.get(protocolDescriptorOffset);
		table.entries = this.readWitnessEntries(tableOffset, requirements, protocolDescriptorOffset);
		return table;
	}

	private readWitnessEntries(
		tableOffset: number,
		requirements: SwiftProtocolRequirement[] | undefined,
		protocolDescriptorOffset: number | null
	): SwiftWitnessEntry[] {
		const pointerSize = this.pointerSize();
		let count: number;
		if (requirements) {
			count = requirements.length;
		} else if (protocolDescriptorOffset !== null) {
			count = Math.min(this.u32(protocolDescriptorOffset + 16), MAX_REQUIREMENTS);
		} else {
			// External protocol descriptors are not present in this image. Read a
			// bounded prefix and stop at the first empty or non-pointer slot.
			count = -1;
		}

		const limit = count >= 0 ? Math.min(count, MAX_WITNESS_ENTRIES) : MAX_EXTERNAL_WITNESS_ENTRIES;
		const entries: SwiftWitnessEntry[] = [];

		for (let index = 0; index < limit; index++) {
			const slot = tableOffset + pointerSize * (1 + index);
			if (slot + pointerSize > this.view.byteLength) break;

			const requirement = requirements?.[index];
			const kind = requirement?.kind;
			const bound = this.bindMap.get(slot);
			if (bound && isDeletedMethodStub(bound.symbolName)) {
				const entry: SwiftWitnessEntry = { index, symbol: bound.symbolName, deleted: true };
				if (kind) entry.kind = kind;
				entries.push(entry);
				continue;
			}
			if (bound) {
				const entry: SwiftWitnessEntry = {
					index,
					symbol: bound.symbolName,
					external: true
				};
				const demangled = demangleSwiftSymbol(bound.symbolName);
				if (demangled) entry.name = demangled;
				if (kind) entry.kind = kind;
				entries.push(entry);
				continue;
			}

			const rebased = this.rebaseMap.get(slot);
			const pointer = rebased ?? this.readPointer(slot);
			if (pointer === 0n) {
				if (count < 0) break;
				continue;
			}

			if (kind === "associated-type" && (pointer & ASSOCIATED_TYPE_MANGLED_NAME_BIT) !== 0n) {
				const mangledVm = pointer & ~ASSOCIATED_TYPE_MANGLED_NAME_BIT;
				const mangledOffset = vmaddrToFileOffset(mangledVm, this.segments);
				const body = mangledOffset === null ? null : this.readStringAt(mangledOffset);
				const entry: SwiftWitnessEntry = {
					index,
					address: hexAddress(mangledVm),
					mangledName: true
				};
				if (body) {
					entry.name = this.demangleType(body) ?? body;
				}
				if (kind) entry.kind = kind;
				entries.push(entry);
				continue;
			}

			// Associated-conformance witnesses in a generic pattern are
			// relative pointers, with bit 0 marking the indirection.
			const relative = kind === "associated-conformance" && (pointer & 1n) !== 0n;
			const target = relative ? pointer & ~1n : pointer;
			const symbol = this.symbolAt(target);
			if (count < 0 && !symbol && vmaddrToFileOffset(target, this.segments) === null) {
				break;
			}

			const entry: SwiftWitnessEntry = { index, address: hexAddress(target) };
			if (relative) entry.relative = true;
			if (symbol) entry.symbol = symbol.name;
			if (symbol && isDeletedMethodStub(symbol.name)) entry.deleted = true;
			const demangled = symbol?.demangled;
			if (demangled) entry.name = demangled;
			if (kind) entry.kind = kind;
			entries.push(entry);
		}

		return entries;
	}

	private requirementNameFromWitness(demangled: string | undefined, protocolName: string): string | undefined {
		if (!demangled) return undefined;
		const marker = "protocol witness for ";
		if (!demangled.startsWith(marker)) return undefined;

		const rest = demangled.slice(marker.length);
		const end = rest.indexOf(" in conformance ");
		const qualified = end === -1 ? rest : rest.slice(0, end);
		const prefix = `${protocolName}.`;
		return qualified.startsWith(prefix) ? qualified.slice(prefix.length) : qualified;
	}

	private *enrichProtocolRequirements(conformances: SwiftConformance[]): Steps<void> {
		// A base-protocol slot points at the witness table of the conformance to
		// the base protocol. Stripped images carry no symbol for that table, so
		// name it from the conformance that owns it.
		const conformanceByTable = new Map<string, SwiftConformance>();
		for (const conformance of conformances) {
			const address = conformance.witnessTable?.address;
			if (address) conformanceByTable.set(address, conformance);
		}

		for (let ci = 0; ci < conformances.length; ci++) {
			if ((ci & 0x3f) === 0) {
				this.reportProgress(92 + (ci / conformances.length) * 6);
				yield;
			}
			const conformance = conformances[ci]!;
			const table = conformance.witnessTable;
			if (!table?.entries.length) continue;
			const protocol = this.protocolByFullName.get(conformance.protocolName);
			const requirements = protocol?.requirements;
			if (!requirements?.length) continue;

			for (const entry of table.entries) {
				const requirement = requirements[entry.index];
				if (!requirement) continue;
				if (!entry.kind) entry.kind = requirement.kind;
				if (entry.kind === "base-protocol") {
					const base = entry.address ? conformanceByTable.get(entry.address) : undefined;
					if (!base) continue;
					entry.name ??= `protocol witness table for ${base.typeName} : ${base.protocolName}`;
					requirement.name ??= base.protocolName;
					continue;
				}
				if (requirement.name || entry.kind === "associated-type") continue;
				const name = this.requirementNameFromWitness(entry.name, conformance.protocolName);
				if (name) requirement.name = name;
			}
		}
	}

	// ── Symbol-derived methods ───────────────────────────────────────

	private matchAngle(value: string, start: number): number {
		let depth = 0;
		for (let i = start; i < value.length; i++) {
			if (value[i] === "<") depth++;
			else if (value[i] === ">") {
				depth--;
				if (depth === 0) return i;
			}
		}
		return -1;
	}

	private findTypeOwner(name: string): { type: SwiftType; fullName: string } | null {
		const beforeParen = name.split("(", 1)[0] ?? name;
		const parts = beforeParen.split(".");
		for (let i = parts.length; i > 0; i--) {
			const candidate = parts.slice(0, i).join(".");
			const type = this.typeByFullName.get(candidate);
			if (type) return { type, fullName: candidate };
		}

		const angle = name.indexOf("<");
		if (angle !== -1) {
			const close = this.matchAngle(name, angle);
			if (close !== -1) {
				const candidate = name.slice(0, angle);
				const type = this.typeByFullName.get(candidate);
				if (type) return { type, fullName: candidate };
			}
		}
		return null;
	}

	private isMethodLike(relative: string): boolean {
		if (relative.startsWith("__allocating_init") || relative.startsWith("__ivar_destroyer")) {
			return false;
		}
		if (relative.includes("(closure ") || relative.includes("partial apply")) return false;
		if (relative.includes("with unmangled suffix") || relative.includes(".resume.")) return false;
		if (relative.includes("(")) return true;
		return /\.(?:getter|setter|modify|read)\b/.test(relative) || relative.endsWith(".deinit");
	}

	private methodKindFromName(relative: string): SwiftMethodKind {
		const accessor = /\.(getter|setter|modify|read)\b/.exec(relative);
		if (accessor?.[1]) return accessor[1] as SwiftMethodKind;
		if (/(?:^|\.)init\s*\(/.test(relative)) return "init";
		return "method";
	}

	/** Attach method symbols that are not part of a class vtable. */
	private *attachSymbolMethods(): Steps<void> {
		const excludedPrefixes = [
			"method descriptor for ",
			"protocol witness for ",
			"dispatch thunk of ",
			"partial apply",
			"outlined ",
			"direct field offset for ",
			"reflection metadata",
			"nominal type descriptor",
			"type metadata",
			"full type metadata",
			"value witness table",
			"lazy protocol witness table",
			"base witness table",
			"protocol conformance descriptor",
			"symbolic ",
			"default implementation of "
		];

		for (let si = 0; si < this.symbols.length; si++) {
			if ((si & 0x3f) === 0) {
				this.reportProgress(84 + (si / this.symbols.length) * 8);
				yield;
			}
			const symbol = this.symbols[si]!;
			if (symbol.address === 0n) continue;
			let name = symbol?.demangled;
			if (!name) continue;

			let isStatic = false;
			if (name.startsWith("static ")) {
				isStatic = true;
				name = name.slice("static ".length);
			}
			if (name.startsWith("@objc ")) name = name.slice("@objc ".length);
			if (name.startsWith("(extension in ")) {
				const close = name.indexOf("):");
				if (close !== -1) name = name.slice(close + 2);
			}
			if (excludedPrefixes.some((prefix) => name!.startsWith(prefix))) continue;

			const owner = this.findTypeOwner(name);
			if (!owner) continue;
			const relative = name.slice(owner.fullName.length + 1);
			if (!this.isMethodLike(relative)) continue;

			const type = owner.type;
			const existing = type.methods?.find((method) => method.address === hexAddress(symbol.address));
			if (existing) {
				if (existing.source === "vtable" && /^vtable\[\d+\]$/.test(existing.name)) {
					existing.name = name;
					existing.symbol = symbol.name;
				}
				continue;
			}
			if ((type.methods?.length ?? 0) >= MAX_METHODS_PER_TYPE) continue;

			const method: SwiftMethod = {
				name,
				symbol: symbol.name,
				address: hexAddress(symbol.address),
				kind: this.methodKindFromName(relative),
				source: "symbol"
			};
			if (isStatic) method.static = true;
			if (!type.methods) type.methods = [];
			type.methods.push(method);
		}
	}

	private readStringAt(fileOffset: number): string | null {
		if (fileOffset < 0 || fileOffset >= this.view.byteLength) return null;
		const maxLength = Math.min(MAX_NAME_LENGTH, this.view.byteLength - fileOffset);
		const value = readCString(this.view, fileOffset, maxLength);
		if (value.length === 0) return null;
		for (let i = 0; i < value.length; i++) {
			const code = value.charCodeAt(i);
			if (code < 0x20 || code === 0x7f) return null;
		}
		return value;
	}

	private relativeString(fieldOffset: number, indirectable = false): string | null {
		const target = this.relativeTarget(fieldOffset, indirectable);
		return target === null ? null : this.readStringAt(target);
	}

	private fileOffsetForVmaddr(vmaddr: bigint): number | null {
		const offset = vmaddrToFileBackedOffset(vmaddr, this.segments);
		return offset !== null && offset < this.view.byteLength ? offset : null;
	}

	private typeAtPointer(pointerOffset: number): string | null {
		const body = this.mangledTypeBodyAtPointer(pointerOffset);
		return body === null ? null : this.demangleType(body);
	}

	private mangledTypeBodyAtPointer(pointerOffset: number): string | null {
		if (pointerOffset < 0 || pointerOffset + 4 > this.view.byteLength) return null;
		if (this.int32(pointerOffset) === 0) return null;

		const blobOffset = this.relativeTarget(pointerOffset);
		if (blobOffset === null) return null;

		const cached = this.typeBodyCache.get(blobOffset);
		if (cached !== undefined) return cached;

		const plain = this.readStringAt(blobOffset);
		const body = plain && isMangledTypeName(plain) ? plain : this.parseSymbolicMangling(blobOffset);
		this.typeBodyCache.set(blobOffset, body);
		return body;
	}

	/** Expand a symbolic mangling blob into a plain mangling body. */
	private parseSymbolicMangling(blobOffset: number): string | null {
		if (blobOffset < 0 || blobOffset >= this.view.byteLength) return null;
		const limit = Math.min(this.view.byteLength, blobOffset + MAX_SYMBOLIC_BLOB_LENGTH);
		let mangling = "";
		const fragments: string[] = [];

		for (let offset = blobOffset; offset < limit; ) {
			const byte = this.view.getUint8(offset);
			if (byte === 0) return expandSymbolicReferences(mangling, fragments) || null;
			if (byte === 0xff) {
				offset++;
			} else if (byte < 0x20) {
				const size = 1 + (byte <= 0x17 ? 4 : this.pointerSize());
				if (offset + size > limit || fragments.length === MAX_SYMBOLIC_REFERENCES) return null;
				const fragment = this.resolveSymbolicReference(byte, offset);
				if (fragment === null) return null;
				mangling += SYMBOLIC_REFERENCE;
				fragments.push(fragment);
				offset += size;
			} else {
				if (byte > 0x7e) return null;
				mangling += String.fromCharCode(byte);
				offset++;
			}
		}

		return null;
	}

	private resolveSymbolicReference(kind: number, kindOffset: number): string | null {
		if (kind === 0x01 || kind === 0x18) {
			const target = this.symbolicTarget(kind, kindOffset);
			return target === null ? null : this.contextFragment(target);
		}
		if (kind === 0x02 || kind === 0x19) {
			const slot = this.symbolicTarget(kind, kindOffset);
			return slot === null ? null : this.indirectContextFragment(slot);
		}
		return null;
	}

	private symbolicTarget(kind: number, kindOffset: number): number | null {
		if (kind <= 0x17) {
			const offsetField = kindOffset + 1;
			if (offsetField + 4 > this.view.byteLength) return null;
			const base = fileOffsetToVmaddr(offsetField, this.segments);
			if (base === null) return null;
			return this.fileOffsetForVmaddr(base + BigInt(this.int32(offsetField)));
		}

		const pointerSize = this.pointerSize();
		if (kindOffset + 1 + pointerSize > this.view.byteLength) return null;
		return this.fileOffsetForVmaddr(this.readPointer(kindOffset + 1));
	}

	private indirectContextFragment(slotOffset: number): string | null {
		const bind = this.bindMap.get(slotOffset);
		if (bind) return this.bindSymbolToMangling(bind.symbolName);

		const rebased = this.rebaseMap.get(slotOffset);
		if (rebased !== undefined) {
			const target = this.fileOffsetForVmaddr(rebased);
			return target === null ? null : this.contextFragment(target);
		}

		const pointerSize = this.pointerSize();
		if (slotOffset + pointerSize > this.view.byteLength) return null;
		const pointer = this.readPointer(slotOffset);
		if (pointer === 0n) return null;
		const target = this.fileOffsetForVmaddr(pointer);
		return target === null ? null : this.contextFragment(target);
	}

	private bindSymbolToMangling(symbol: string): string | null {
		let mangled = symbol.startsWith("_") ? symbol.slice(1) : symbol;
		if (mangled.startsWith("$s")) mangled = mangled.slice(2);
		else if (mangled.startsWith("$S")) mangled = mangled.slice(2);
		else return null;

		if (mangled.endsWith("Mn")) {
			const body = mangled.slice(0, -2);
			return body.length > 0 ? body : null;
		}
		if (mangled.endsWith("Mp")) {
			const body = mangled.slice(0, -2);
			return body.length > 0 ? `${body}P` : null;
		}
		if (mangled.endsWith("Ma")) {
			const body = mangled.slice(0, -2);
			return body.length > 0 ? body : null;
		}
		return null;
	}

	private mangleIdentifier(name: string | null): string | null {
		if (name === null || name.length === 0 || name.length > MAX_NAME_LENGTH) return null;
		if (!/[^\w$]/.test(name)) return `${name.length}${name}`;
		const encoded = encodePunycode(name);
		return `00${encoded.length}${/^[\d_]/.test(encoded) ? "_" : ""}${encoded}`;
	}

	/** Build the nominal mangling fragment for a context descriptor. */
	private contextFragment(descriptorOffset: number, depth = 0): string | null {
		if (
			depth > MAX_CONTEXT_DEPTH ||
			descriptorOffset < 0 ||
			descriptorOffset + 12 > this.view.byteLength ||
			this.contextResolving.has(descriptorOffset)
		) {
			return null;
		}

		const cached = this.contextFragmentCache.get(descriptorOffset);
		if (cached !== undefined) return cached;

		this.contextResolving.add(descriptorOffset);
		const kind = this.descriptorKind(descriptorOffset);
		let fragment: string | null = null;

		if (kind === CONTEXT_KIND_MODULE) {
			fragment = this.mangleIdentifier(this.descriptorName(descriptorOffset));
		} else if (kind === CONTEXT_KIND_EXTENSION) {
			fragment = this.mangledTypeBodyAtPointer(descriptorOffset + 8);
		} else if (kind === CONTEXT_KIND_ANONYMOUS) {
			const parentOffset = this.relativeTarget(descriptorOffset + 4, true);
			fragment = parentOffset === null ? null : this.contextFragment(parentOffset, depth + 1);
		} else if (
			kind === CONTEXT_KIND_PROTOCOL ||
			kind === CONTEXT_KIND_CLASS ||
			kind === CONTEXT_KIND_STRUCT ||
			kind === CONTEXT_KIND_ENUM
		) {
			const name = this.mangleIdentifier(this.descriptorName(descriptorOffset));
			const parentOffset = this.relativeTarget(descriptorOffset + 4, true);
			const parent = parentOffset === null ? null : this.contextFragment(parentOffset, depth + 1);
			if (name !== null && parent !== null) {
				const suffix =
					kind === CONTEXT_KIND_PROTOCOL
						? "P"
						: kind === CONTEXT_KIND_CLASS
							? "C"
							: kind === CONTEXT_KIND_STRUCT
								? "V"
								: "O";
				fragment = `${parent}${name}${suffix}`;
			}
		}

		this.contextResolving.delete(descriptorOffset);
		if (fragment !== null) this.contextFragmentCache.set(descriptorOffset, fragment);
		return fragment;
	}

	private descriptorKind(offset: number): number {
		if (offset < 0 || offset + 4 > this.view.byteLength) return -1;
		return this.u32(offset) & 0x1f;
	}

	private descriptorName(offset: number): string | null {
		return this.relativeString(offset + 8);
	}

	private findSections(...names: string[]): Section64[] {
		const wanted = new Set(names);
		const found: Section64[] = [];
		for (const seg of this.segments) {
			for (const sect of seg.sections) {
				if (wanted.has(sect.sectname.trim())) found.push(sect);
			}
		}
		return found;
	}

	private hasSection(...names: string[]): boolean {
		return this.findSections(...names).length > 0;
	}

	private sectionEntries(section: Section64): { base: number; count: number } {
		const base = vmaddrToFileOffset(section.addr, this.segments) ?? section.offset;
		const count = Math.floor(Number(section.size) / 4);
		return { base, count };
	}

	private contextFullName(context: ContextPath): string {
		return [...(context.module ? [context.module] : []), ...context.path].join(".");
	}

	/**
	 * Walk a context descriptor's parent chain. Module descriptors terminate the
	 * chain; extensions and anonymous contexts are transparent.
	 */
	private resolveOwner(descriptorOffset: number, depth = 0, seen = new Set<number>()): ContextPath {
		if (
			depth > MAX_CONTEXT_DEPTH ||
			seen.has(descriptorOffset) ||
			descriptorOffset < 0 ||
			descriptorOffset + 12 > this.view.byteLength
		) {
			return { module: "", path: [] };
		}
		seen.add(descriptorOffset);

		const kind = this.descriptorKind(descriptorOffset);
		if (kind === CONTEXT_KIND_MODULE) {
			return { module: this.descriptorName(descriptorOffset) ?? "", path: [] };
		}

		if (isTypeContextKind(kind)) {
			const name = this.descriptorName(descriptorOffset);
			if (!name) return { module: "", path: [] };
			const parentOffset = this.relativeTarget(descriptorOffset + 4, true);
			const parent = parentOffset === null ? null : this.resolveOwner(parentOffset, depth + 1, seen);
			return {
				module: parent?.module ?? "",
				path: [...(parent?.path ?? []), name]
			};
		}

		if (kind === CONTEXT_KIND_EXTENSION) {
			// An extension's parent is the module it is declared in; offset +8
			// is the mangled name of the extended type, not a context
			// descriptor. Use the mangled name to preserve nesting for types
			// declared inside the extension.
			const parentOffset = this.relativeTarget(descriptorOffset + 4, true);
			const parent =
				parentOffset === null ? { module: "", path: [] } : this.resolveOwner(parentOffset, depth + 1, seen);
			const extended = this.typeAtPointer(descriptorOffset + 8);
			if (!extended) return parent;

			const prefix = parent.module ? `${parent.module}.` : "";
			const relative = extended.startsWith(prefix) ? extended.slice(prefix.length) : extended;
			return { module: parent.module, path: [...parent.path, ...relative.split(".")] };
		}

		if (kind === CONTEXT_KIND_ANONYMOUS) {
			const parentOffset = this.relativeTarget(descriptorOffset + 4, true);
			return parentOffset === null ? { module: "", path: [] } : this.resolveOwner(parentOffset, depth + 1, seen);
		}

		return { module: "", path: [] };
	}

	/** Private and local types sit in an anonymous context, and their symbols do not use the plain full name. */
	private isPrivateOrLocal(descriptorOffset: number): boolean {
		let offset: number | null = descriptorOffset;
		for (let depth = 0; offset !== null && depth <= MAX_CONTEXT_DEPTH; depth++) {
			const kind = this.descriptorKind(offset);
			if (kind === CONTEXT_KIND_ANONYMOUS) return true;
			if (!isTypeContextKind(kind)) return false;
			offset = this.relativeTarget(offset + 4, true);
		}
		return false;
	}

	private typeFullName(descriptorOffset: number): string {
		const context = this.resolveOwner(descriptorOffset);
		return this.contextFullName(context) || (this.descriptorName(descriptorOffset) ?? "");
	}

	private protocolNameAndOwner(descriptorOffset: number): { name: string; fullName: string; module: string } | null {
		const name = this.descriptorName(descriptorOffset);
		if (!name) return null;
		const parentOffset = this.relativeTarget(descriptorOffset + 4, true);
		const owner = parentOffset === null ? { module: "", path: [] } : this.resolveOwner(parentOffset);
		return {
			name,
			fullName: this.contextFullName({ module: owner.module, path: [...owner.path, name] }),
			module: owner.module
		};
	}

	private demangleType(mangled: string): string | null {
		const cached = this.demangleCache.get(mangled);
		if (cached !== undefined) return cached;
		const demangled = demangleSwiftSymbol(`$s${mangled}`);
		this.demangleCache.set(mangled, demangled);
		return demangled;
	}

	/** Name of an external protocol; many types conform to the same few. */
	private boundProtocolName(symbolName: string): string | null {
		let name = this.boundProtocolNames.get(symbolName);
		if (name === undefined) {
			name = protocolNameFromSymbol(symbolName);
			this.boundProtocolNames.set(symbolName, name);
		}
		return name;
	}

	private parseFields(descriptorOffset: number): ParsedFields {
		const fieldDescriptor = this.relativeTarget(descriptorOffset + 16);
		if (fieldDescriptor === null || fieldDescriptor + 16 > this.view.byteLength || this.fieldBudget <= 0) {
			return { fields: [], declared: 0 };
		}

		const recordSize = this.u16(fieldDescriptor + 10);
		const declared = this.u32(fieldDescriptor + 12);
		if (recordSize < 8 || recordSize > 256 || recordSize % 4 !== 0 || declared === 0) {
			return { fields: [], declared: 0 };
		}

		const count = Math.min(declared, MAX_FIELDS_PER_TYPE, this.fieldBudget);
		const fields: SwiftField[] = [];

		for (let i = 0; i < count; i++) {
			const record = fieldDescriptor + 16 + i * recordSize;
			if (record + 12 > this.view.byteLength) break;

			const name = this.relativeString(record + 8);
			if (!name) continue;

			const flags = this.u32(record);
			const type = this.typeAtPointer(record + 4);

			fields.push({
				name,
				...(type ? { type } : {}),
				...(flags & 1 ? { indirect: true } : {})
			});
		}

		this.fieldBudget -= fields.length;
		return { fields, declared };
	}

	private buildType(descriptorOffset: number, kind: SwiftTypeKind): SwiftType | null {
		const name = this.descriptorName(descriptorOffset);
		if (!name) return null;

		const flags = this.u32(descriptorOffset);
		const generic = (flags & CONTEXT_FLAG_GENERIC) !== 0;
		const context = this.resolveOwner(descriptorOffset);
		const fields = this.parseFields(descriptorOffset);
		const type: SwiftType = {
			name,
			fullName: this.contextFullName(context) || name,
			module: context.module,
			kind,
			protocols: [],
			fields: fields.fields,
			generic,
			fieldCount: fields.declared
		};

		const descriptorAddress = this.vmaddrForOffset(descriptorOffset);
		if (descriptorAddress) type.descriptorAddress = descriptorAddress;

		let parentOffset = this.relativeTarget(descriptorOffset + 4, true);
		// A private type has an anonymous context between it and its parent
		if (parentOffset !== null && this.descriptorKind(parentOffset) === CONTEXT_KIND_ANONYMOUS) {
			parentOffset = this.relativeTarget(parentOffset + 4, true);
		}
		if (parentOffset !== null && isTypeContextKind(this.descriptorKind(parentOffset))) {
			const parentAddress = this.vmaddrForOffset(parentOffset);
			if (parentAddress) type.parentAddress = parentAddress;
		}

		if (kind === "class") {
			const superclass = this.typeAtPointer(descriptorOffset + 20);
			if (superclass) type.superclass = superclass;

			const methods = this.readVTableMethods(descriptorOffset, flags, generic);
			if (methods.length > 0) type.methods = methods;
			this.applyClassMetadata(type, descriptorOffset, flags, fields.declared);
		}

		return type;
	}

	private *extractTypes(): Steps<SwiftType[]> {
		const types: SwiftType[] = [];
		const sections = this.findSections("__swift5_types", "__swift5_types2");

		for (let s = 0; s < sections.length; s++) {
			const section = sections[s]!;
			const { base, count } = this.sectionEntries(section);
			for (let i = 0; i < count; i++) {
				if ((i & 0x3f) === 0) {
					this.reportProgress(16 + ((s + i / count) / sections.length) * 39);
					yield;
				}
				if (types.length >= MAX_TYPES) return types;
				const entry = base + i * 4;
				if (entry + 4 > this.view.byteLength) break;

				let descriptorOffset = this.relativeTarget(entry);
				if (descriptorOffset === null || !isTypeContextKind(this.descriptorKind(descriptorOffset))) {
					descriptorOffset = this.relativeTarget(entry, true);
				}
				if (descriptorOffset === null || this.typeByDescriptor.has(descriptorOffset)) continue;

				const kind = typeKindFor(this.descriptorKind(descriptorOffset));
				if (!kind) continue;

				const type = this.buildType(descriptorOffset, kind);
				if (!type) continue;

				const namesake = this.typeByFullName.get(type.fullName);
				// Each module that uses an imported C type emits its own descriptor for it
				if (namesake && IMPORTED_MODULES.has(type.module)) {
					this.typeByDescriptor.set(descriptorOffset, namesake);
					continue;
				}

				this.typeByDescriptor.set(descriptorOffset, type);
				if (!namesake || !this.isPrivateOrLocal(descriptorOffset)) this.typeByFullName.set(type.fullName, type);
				types.push(type);
			}
		}

		return types;
	}

	private *extractProtocols(): Steps<SwiftProtocol[]> {
		const protocols: SwiftProtocol[] = [];
		const sections = this.findSections("__swift5_protos");

		for (let s = 0; s < sections.length; s++) {
			const section = sections[s]!;
			const { base, count } = this.sectionEntries(section);
			for (let i = 0; i < count; i++) {
				if ((i & 0x3f) === 0) {
					this.reportProgress(55 + ((s + i / count) / sections.length) * 13);
					yield;
				}
				if (protocols.length >= MAX_PROTOCOLS) return protocols;
				const entry = base + i * 4;
				if (entry + 4 > this.view.byteLength) break;

				let descriptorOffset = this.relativeTarget(entry);
				if (descriptorOffset === null || this.descriptorKind(descriptorOffset) !== CONTEXT_KIND_PROTOCOL) {
					descriptorOffset = this.relativeTarget(entry, true);
				}
				if (descriptorOffset === null || this.descriptorKind(descriptorOffset) !== CONTEXT_KIND_PROTOCOL) {
					continue;
				}
				if (this.protocolByDescriptor.has(descriptorOffset)) continue;

				const parsed = this.protocolNameAndOwner(descriptorOffset);
				if (!parsed || descriptorOffset + 20 > this.view.byteLength) continue;

				const requirementCount = this.u32(descriptorOffset + 16);
				const protocol: SwiftProtocol = {
					name: parsed.name,
					fullName: parsed.fullName,
					module: parsed.module,
					requirementCount:
						requirementCount > 0 && requirementCount <= MAX_REQUIREMENTS ? requirementCount : 0,
					conformingTypes: []
				};
				const descriptorAddress = this.vmaddrForOffset(descriptorOffset);
				if (descriptorAddress) protocol.descriptorAddress = descriptorAddress;

				const requirements = this.readProtocolRequirements(descriptorOffset, protocol.requirementCount);
				if (requirements.length > 0) protocol.requirements = requirements;
				this.protocolRequirementsByDescriptor.set(descriptorOffset, requirements);

				this.protocolByDescriptor.set(descriptorOffset, protocol);
				if (!this.protocolByFullName.has(protocol.fullName)) {
					this.protocolByFullName.set(protocol.fullName, protocol);
				}
				protocols.push(protocol);
			}
		}

		return protocols;
	}

	private resolveConformanceProtocol(
		descriptorOffset: number
	): { name: string; descriptorOffset: number | null } | null {
		const fieldVm = fileOffsetToVmaddr(descriptorOffset, this.segments);
		if (fieldVm === null) return null;

		const relative = this.int32(descriptorOffset);
		let protocolVm = fieldVm + BigInt(relative & ~1);

		if ((relative & 1) !== 0) {
			const pointerOffset = vmaddrToFileOffset(protocolVm, this.segments);
			const pointerSize = this.pointerSize();
			if (pointerOffset === null || pointerOffset + pointerSize > this.view.byteLength) {
				return null;
			}

			// External protocol descriptors are bound at load time. The chained
			// fixup import table carries the protocol descriptor symbol name.
			const bind = this.bindMap.get(pointerOffset);
			if (bind) {
				const name = this.boundProtocolName(bind.symbolName);
				return name === null ? null : { name, descriptorOffset: null };
			}

			const rebased = this.rebaseMap.get(pointerOffset);
			if (rebased !== undefined) {
				protocolVm = rebased;
			} else {
				const pointer = this.readPointer(pointerOffset);
				if (pointer === 0n) return null;
				protocolVm = pointer;
			}
		}

		const protocolOffset = vmaddrToFileOffset(protocolVm, this.segments);
		if (protocolOffset === null || this.descriptorKind(protocolOffset) !== CONTEXT_KIND_PROTOCOL) {
			return null;
		}

		const parsed = this.protocolNameAndOwner(protocolOffset);
		if (!parsed) return null;
		return { name: parsed.fullName, descriptorOffset: protocolOffset };
	}

	private resolveConformanceType(descriptorOffset: number): { name: string; descriptorOffset: number | null } | null {
		if (descriptorOffset + 16 > this.view.byteLength) return null;
		const flags = this.u32(descriptorOffset + 12);
		const typeReferenceKind = (flags >>> 3) & 0x7;

		if (typeReferenceKind === 0 || typeReferenceKind === 1) {
			const typeOffset = this.relativeTarget(descriptorOffset + 4, true);
			if (typeOffset === null) return null;
			if (!isTypeContextKind(this.descriptorKind(typeOffset))) return null;
			const name = this.typeFullName(typeOffset);
			return name ? { name, descriptorOffset: typeOffset } : null;
		}

		if (typeReferenceKind === 2) {
			const name = this.relativeString(descriptorOffset + 4);
			return name ? { name, descriptorOffset: null } : null;
		}

		// IndirectObjCClass points at a variable holding the ObjC class object,
		// not at a C string. Resolving its name needs ObjC class metadata, so
		// leave the conformance unresolved rather than reading the class object
		// as a string.
		return null;
	}

	private *extractConformances(): Steps<{ conformances: SwiftConformance[]; unresolved: number }> {
		const conformances: SwiftConformance[] = [];
		const seen = new Set<string>();
		let unresolved = 0;
		const sections = this.findSections("__swift5_proto");

		for (let s = 0; s < sections.length; s++) {
			const section = sections[s]!;
			const { base, count } = this.sectionEntries(section);
			for (let i = 0; i < count; i++) {
				if ((i & 0x3f) === 0) {
					this.reportProgress(68 + ((s + i / count) / sections.length) * 16);
					yield;
				}
				if (conformances.length >= MAX_CONFORMANCES) {
					return { conformances, unresolved };
				}
				const entry = base + i * 4;
				if (entry + 4 > this.view.byteLength) break;

				const descriptorOffset = this.relativeTarget(entry);
				if (descriptorOffset === null || descriptorOffset + 16 > this.view.byteLength) {
					continue;
				}

				const protocolInfo = this.resolveConformanceProtocol(descriptorOffset);
				const typeInfo = this.resolveConformanceType(descriptorOffset);
				if (!protocolInfo || !typeInfo) {
					unresolved++;
					continue;
				}

				const typeName = typeInfo.name;
				const type =
					typeInfo.descriptorOffset === null
						? this.typeByFullName.get(typeName)
						: this.typeByDescriptor.get(typeInfo.descriptorOffset);
				const protocol =
					protocolInfo.descriptorOffset === null
						? this.protocolByFullName.get(protocolInfo.name)
						: this.protocolByDescriptor.get(protocolInfo.descriptorOffset);
				const key = `${type?.descriptorAddress ?? typeName}\u0000${protocol?.descriptorAddress ?? protocolInfo.name}`;
				if (seen.has(key)) continue;
				seen.add(key);

				const flags = this.u32(descriptorOffset + 12);
				const conformance: SwiftConformance = {
					typeName,
					protocolName: protocolInfo.name
				};
				if (type?.descriptorAddress) conformance.typeDescriptorAddress = type.descriptorAddress;
				if (protocol?.descriptorAddress) conformance.protocolDescriptorAddress = protocol.descriptorAddress;
				const descriptorAddress = this.vmaddrForOffset(descriptorOffset);
				if (descriptorAddress) conformance.descriptorAddress = descriptorAddress;
				if ((flags & CONFORMANCE_FLAG_RETROACTIVE) !== 0) conformance.retroactive = true;
				if ((flags & CONFORMANCE_FLAG_SYNTHESIZED) !== 0) conformance.synthesized = true;
				const conditionalRequirements = (flags >>> 8) & 0xff;
				if (conditionalRequirements > 0) {
					conformance.conditionalRequirements = conditionalRequirements;
				}
				if ((flags & CONFORMANCE_FLAG_RESILIENT_WITNESSES) !== 0) {
					conformance.resilientWitnesses = true;
				}
				if ((flags & CONFORMANCE_FLAG_GENERIC_WITNESS_TABLE) !== 0) {
					conformance.genericWitnessTable = true;
				}
				const typeReferenceKind = this.typeReferenceKindFromFlags(flags);
				if (typeReferenceKind !== "direct") {
					conformance.typeReferenceKind = typeReferenceKind;
				}

				const witnessTable = this.readWitnessTable(
					descriptorOffset,
					typeName,
					protocolInfo.name,
					protocolInfo.descriptorOffset,
					flags
				);
				if (witnessTable) conformance.witnessTable = witnessTable;
				conformances.push(conformance);

				if (type) type.protocols.push(protocolInfo.name);
				if (protocol) protocol.conformingTypes.push(typeName);
			}
		}

		return { conformances, unresolved };
	}
}

/** True for the runtime stub the optimizer puts in place of a removed witness. */
function isDeletedMethodStub(symbolName: string): boolean {
	return symbolName === "_swift_deletedMethodError" || symbolName === "swift_deletedMethodError";
}

/**
 * Extract Swift nominal types, stored properties, protocols, and conformances.
 *
 * @param buffer       Raw Mach-O file buffer (already sliced to the target arch)
 * @param segments     Parsed segment load commands
 * @param littleEndian Byte order of the binary
 * @param is64Bit      Whether this is a 64-bit Mach-O
 * @param bindMap      Chained-fixup bind map, used to name external protocols
 * @param rebaseMap    Chained-fixup rebase map, used to resolve indirect
 *                     context/type pointers in `__DATA_CONST`
 * @param symbols      Symbol table entries, used to name vtable/witness entries
 *                     and to recover methods for structs and enums
 */
export function* extractSwiftMetadata(
	buffer: ArrayBuffer,
	segments: Segment64[],
	littleEndian: boolean,
	is64Bit: boolean = true,
	bindMap: BindMap = new Map(),
	rebaseMap: Map<number, bigint> = new Map(),
	symbols: readonly SwiftSymbol[] = [],
	onProgress?: (percent: number) => void
): Steps<SwiftMetadata> {
	const reader = new SwiftMetadataReader(
		buffer,
		segments,
		littleEndian,
		is64Bit,
		bindMap,
		rebaseMap,
		symbols,
		onProgress
	);
	return yield* reader.extract();
}
