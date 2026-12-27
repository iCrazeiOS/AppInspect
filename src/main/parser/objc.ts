/**
 * ObjC Class + Method Name Extraction
 *
 * Parses __DATA.__objc_classlist (or __DATA_CONST.__objc_classlist) to
 * extract Objective-C class names and their method selectors from a
 * Mach-O 64-bit binary.
 *
 * All pointer reads check the rebaseMap first (chained fixups may have
 * replaced raw pointer values), then fall back to reading the raw
 * BigUint64 from the buffer. Low 3 bits are stripped from data pointers
 * (Apple stores runtime flags there).
 *
 * Recovers class names, superclasses, methods, instance variables,
 * properties, protocols, and categories (`__objc_catlist`). External class
 * references (superclasses and category targets) are named from the chained
 * fixup bind map's `_OBJC_CLASS_$_` imports when they live in another image.
 */

import { declareVariable } from "../../shared/objc";
import type { Steps } from "../util/steps";
import { vmaddrToFileBackedOffset, vmaddrToFileOffset } from "./address";
import type { Section64, Segment64 } from "./load-commands";
import { readCString } from "./load-commands";
import { swiftClassObjCName } from "./swift-objc-name";

// ── Types ────────────────────────────────────────────────────────────

export interface ObjCMethod {
	selector: string;
	signature: string;
	/** @internal Set for metaclass (class-level) methods during parsing; used by enrichment. */
	_isClassMethod?: boolean;
	/** @internal Implementation address; feeds size attribution, then stripped before results leave the pipeline. */
	_imp?: bigint;
	/**
	 * @internal Raw relative-method-list `name` field. In dyld_shared_cache images this is a
	 * position-independent offset into the cache's global selector pool (same selector → same
	 * value), so it keys selectors we recover from one method list onto identical ones in
	 * another (e.g. class → protocol). Stripped before results leave the pipeline.
	 */
	_nameOffset?: number;
	/** @internal Plain type encoding of a protocol method decoded from its extended types; stripped like `_imp`. */
	_plainTypes?: string;
}

export interface ObjCIvar {
	name: string;
	type: string;
	offset: number;
}

export interface ObjCProperty {
	name: string;
	type: string;
	attributes: string;
	attributeList: string[];
	ivar?: string;
}

export interface ObjCClass {
	name: string;
	superclass?: string;
	/** System framework an external superclass comes from, e.g. `UIKit`. */
	superclassFramework?: string;
	methods: ObjCMethod[];
	protocols?: string[];
	properties?: ObjCProperty[];
	ivars?: ObjCIvar[];
}

export interface ObjCCategory {
	name: string;
	className: string;
	/** System framework an external class comes from, e.g. `UIKit`. */
	classFramework?: string;
	methods: ObjCMethod[];
	properties: ObjCProperty[];
	protocols: string[];
}

export interface ObjCProtocol {
	name: string;
	/** Protocols this protocol inherits from (`@protocol Foo <Bar>`). */
	protocols?: string[];
	/** Properties declared by the protocol. */
	properties?: ObjCProperty[];
	instanceMethods: ObjCMethod[];
	classMethods: ObjCMethod[];
	optionalInstanceMethods: ObjCMethod[];
	optionalClassMethods: ObjCMethod[];
}

export interface ObjCMetadata {
	classes: ObjCClass[];
	categories: ObjCCategory[];
	protocols: string[];
	protocolDetails: ObjCProtocol[];
}

// ── Pointer mask ─────────────────────────────────────────────────────

/** Mask to strip low 3 flag bits from ObjC data pointers. */
const POINTER_MASK = ~0x7n;

/** As POINTER_MASK, for the class data pointers of 32-bit binaries, where Swift classes set the low two bits. */
const POINTER_MASK_32 = ~0x3n;

// ── 32-bit vs 64-bit struct sizes and offsets ────────────────────────

// class_t layout:
// 64-bit: isa(8) + superclass(8) + cache(8) + vtable(8) + data(8) = 40 bytes
// 32-bit: isa(4) + superclass(4) + cache(4) + vtable(4) + data(4) = 20 bytes
const CLASS_T_SIZE_64 = 40;
const CLASS_T_SIZE_32 = 20;
const CLASS_T_DATA_OFFSET_64 = 32; // isa + super + cache + vtable
const CLASS_T_DATA_OFFSET_32 = 16;

// class_ro_t layout (verified against Apple objc4 source and hex analysis):
// 64-bit: flags(4) + instanceStart(4) + instanceSize(4) + reserved(4) + ivarLayout(8) + name(8) + baseMethods(8) ...
// 32-bit: flags(4) + instanceStart(4) + instanceSize(4) + ivarLayout(4) + name(4) + baseMethods(4) ...
// Note: reserved field ONLY exists on 64-bit (#ifdef __LP64__)
const CLASS_RO_NAME_OFFSET_64 = 24; // flags(4) + iStart(4) + iSize(4) + reserved(4) + ivarLayout(8) = 24
const CLASS_RO_NAME_OFFSET_32 = 16; // flags(4) + iStart(4) + iSize(4) + ivarLayout(4) = 16 (no reserved on 32-bit!)
const CLASS_RO_METHODS_OFFSET_64 = 32; // +name(8) = 32
const CLASS_RO_METHODS_OFFSET_32 = 20; // +name(4) = 20
const CLASS_RO_BASEPROTOCOLS_OFFSET_64 = 40; // +baseMethods(8) = 40
const CLASS_RO_BASEPROTOCOLS_OFFSET_32 = 24; // +baseMethods(4) = 24
const CLASS_RO_IVARS_OFFSET_64 = 48; // +baseProtocols(8) = 48
const CLASS_RO_IVARS_OFFSET_32 = 28; // +baseProtocols(4) = 28
// class_ro_t continues: ivars + weakIvarLayout(ptr) + baseProperties(ptr)
const CLASS_RO_BASEPROPERTIES_OFFSET_64 = 64; // +ivars(8) + weakIvarLayout(8) = 64
const CLASS_RO_BASEPROPERTIES_OFFSET_32 = 36; // +ivars(4) + weakIvarLayout(4) = 36

// class_t.superclass pointer offset (field 2).
const CLASS_T_SUPERCLASS_OFFSET_64 = 8;
const CLASS_T_SUPERCLASS_OFFSET_32 = 4;

// ivar_t layout:
// 64-bit: offset_ptr(8) + name(8) + type(8) + alignment(4) + size(4) = 32 bytes
// 32-bit: offset_ptr(4) + name(4) + type(4) + alignment(4) + size(4) = 20 bytes
const IVAR_ENTRY_SIZE_64 = 32;
const IVAR_ENTRY_SIZE_32 = 20;

// property_t layout:
// 64-bit: name_ptr(8) + attributes_ptr(8) = 16 bytes
// 32-bit: name_ptr(4) + attributes_ptr(4) = 8 bytes
const PROPERTY_ENTRY_SIZE_64 = 16;
const PROPERTY_ENTRY_SIZE_32 = 8;

// category_t layout:
// 64-bit: name(8) + cls(8) + instanceMethods(8) + classMethods(8) + protocols(8) + instanceProperties(8) +
//         classProperties(8)
// 32-bit: same fields with 4-byte pointers
const CATEGORY_CLS_OFFSET_64 = 8;
const CATEGORY_CLS_OFFSET_32 = 4;
const CATEGORY_INSTANCE_METHODS_OFFSET_64 = 16;
const CATEGORY_INSTANCE_METHODS_OFFSET_32 = 8;
const CATEGORY_CLASS_METHODS_OFFSET_64 = 24;
const CATEGORY_CLASS_METHODS_OFFSET_32 = 12;
const CATEGORY_PROTOCOLS_OFFSET_64 = 32;
const CATEGORY_PROTOCOLS_OFFSET_32 = 16;
const CATEGORY_INSTANCE_PROPERTIES_OFFSET_64 = 40;
const CATEGORY_INSTANCE_PROPERTIES_OFFSET_32 = 20;
// Present only when the image info flags say so
const CATEGORY_CLASS_PROPERTIES_OFFSET_64 = 48;
const CATEGORY_CLASS_PROPERTIES_OFFSET_32 = 24;
const IMAGE_INFO_CATEGORY_CLASS_PROPERTIES = 1 << 6;

// protocol_t layout:
// 64-bit: isa(8) + mangledName(8) + protocols(8) + instanceMethods(8) + classMethods(8) +
//         optionalInstanceMethods(8) + optionalClassMethods(8) + instanceProperties(8) + size(4) + flags(4) +
//         extendedMethodTypes(8) + demangledName(8) + classProperties(8)
// 32-bit: same fields with 4-byte pointers
const PROTOCOL_NAME_OFFSET_64 = 8;
const PROTOCOL_NAME_OFFSET_32 = 4;
const PROTOCOL_PROTOCOLS_OFFSET_64 = 16;
const PROTOCOL_PROTOCOLS_OFFSET_32 = 8;
const PROTOCOL_INSTANCE_METHODS_OFFSET_64 = 24;
const PROTOCOL_INSTANCE_METHODS_OFFSET_32 = 12;
const PROTOCOL_CLASS_METHODS_OFFSET_64 = 32;
const PROTOCOL_CLASS_METHODS_OFFSET_32 = 16;
const PROTOCOL_OPT_INSTANCE_METHODS_OFFSET_64 = 40;
const PROTOCOL_OPT_INSTANCE_METHODS_OFFSET_32 = 20;
const PROTOCOL_OPT_CLASS_METHODS_OFFSET_64 = 48;
const PROTOCOL_OPT_CLASS_METHODS_OFFSET_32 = 24;
const PROTOCOL_INSTANCE_PROPERTIES_OFFSET_64 = 56;
const PROTOCOL_INSTANCE_PROPERTIES_OFFSET_32 = 28;
// Fields after `flags` exist only when `size` covers them
const PROTOCOL_SIZE_OFFSET_64 = 64;
const PROTOCOL_SIZE_OFFSET_32 = 32;
const PROTOCOL_EXTENDED_TYPES_OFFSET_64 = 72;
const PROTOCOL_EXTENDED_TYPES_OFFSET_32 = 40;
const PROTOCOL_CLASS_PROPERTIES_OFFSET_64 = 88;
const PROTOCOL_CLASS_PROPERTIES_OFFSET_32 = 48;

// Absolute method entry size:
// 64-bit: name_ptr(8) + types_ptr(8) + imp_ptr(8) = 24 bytes
// 32-bit: name_ptr(4) + types_ptr(4) + imp_ptr(4) = 12 bytes
const METHOD_ENTRY_SIZE_64 = 24;
const METHOD_ENTRY_SIZE_32 = 12;

// Pointer sizes
const POINTER_SIZE_64 = 8;
const POINTER_SIZE_32 = 4;

// ── Helpers ──────────────────────────────────────────────────────────

/**
 * For dyld_shared_cache extracted binaries, pointers may have auth/tag bits
 * in the upper bytes and a rebased target that doesn't directly match
 * segment vmaddrs. This function detects the slide base and remembers it for the binary's segments.
 */
const slideBases = new WeakMap<Segment64[], bigint>();

function resolveSharedCachePointer(raw: bigint, segments: Segment64[]): bigint {
	// For arm64e shared cache extracted binaries, pointers have PAC/auth bits
	// in the upper bytes. The actual target offset may be in the lower 36 bits
	// (non-auth) or lower 32 bits (auth, where bits 32-47 hold PAC metadata).
	// Try both masks to handle both cases.
	const targets = [
		raw & 0xfffffffffn, // lower 36 bits (non-auth / general case)
		raw & 0xffffffffn // lower 32 bits (auth pointers with PAC in bits 32-47)
	];

	for (const target of targets) {
		if (target === 0n) continue;

		// Use cached base if already found
		const slideBase = slideBases.get(segments);
		if (slideBase !== undefined) {
			const candidate = target + slideBase;
			if (vmaddrToFileOffset(candidate, segments) !== null) {
				return candidate;
			}
		}

		// Probe common shared cache base addresses
		for (const base of [0x180000000n, 0x200000000n, 0x100000000n, 0x0n]) {
			const c = target + base;
			if (vmaddrToFileOffset(c, segments) !== null) {
				slideBases.set(segments, base);
				return c;
			}
		}
	}

	return raw;
}

/**
 * Resolve a pointer at the given file offset (8 bytes for 64-bit, 4 bytes for 32-bit).
 *
 * If the rebaseMap contains a resolved value for this file offset, use
 * that (chained fixups). Otherwise read the raw pointer from the buffer.
 * For dyld_shared_cache extracted binaries, attempts slide-base
 * correction when the raw pointer doesn't resolve to any segment.
 */
export function resolvePointer(
	view: DataView,
	fileOffset: number,
	rebaseMap: Map<number, bigint>,
	littleEndian: boolean,
	segments?: Segment64[],
	is64Bit: boolean = true
): bigint {
	const resolved = rebaseMap.get(fileOffset);
	if (resolved !== undefined) return resolved;

	const ptrSize = is64Bit ? POINTER_SIZE_64 : POINTER_SIZE_32;
	if (fileOffset + ptrSize > view.byteLength) return 0n;

	const raw = is64Bit
		? view.getBigUint64(fileOffset, littleEndian)
		: BigInt(view.getUint32(fileOffset, littleEndian));

	// If segments provided and raw pointer doesn't resolve, try shared cache fixup
	// (only relevant for 64-bit, 32-bit binaries don't use shared cache)
	if (is64Bit && segments && raw !== 0n && vmaddrToFileOffset(raw & POINTER_MASK, segments) === null) {
		return resolveSharedCachePointer(raw, segments);
	}

	return raw;
}

/**
 * Read a null-terminated C string from a DataView.
 * Delegates to readCString from load-commands with a 4096-byte limit.
 */
function readString(view: DataView, offset: number): string {
	if (offset < 0 || offset >= view.byteLength) return "";
	const maxLen = Math.min(4096, view.byteLength - offset);
	return readCString(view, offset, maxLen);
}

/**
 * Whether a string reads as an ObjC selector rather than bytes a mis-resolved pointer
 * happened to land on. Selectors are ASCII identifiers with optional colons; a shared-cache
 * offset that resolves to the wrong address yields high-byte garbage this rejects.
 */
function isLikelySelector(name: string): boolean {
	// Identifiers with colons, plus a leading dot for compiler selectors like `.cxx_destruct`.
	return name.length > 0 && /^[A-Za-z_.][A-Za-z0-9_:]*$/.test(name);
}

// ── ObjC Type Encoding Decoder ───────────────────────────────────────

const TYPE_MAP: Record<string, string> = {
	v: "void",
	"@": "id",
	"#": "Class",
	":": "SEL",
	c: "char",
	C: "unsigned char",
	s: "short",
	S: "unsigned short",
	i: "int",
	I: "unsigned int",
	l: "long",
	L: "unsigned long",
	q: "long long",
	Q: "unsigned long long",
	f: "float",
	d: "double",
	D: "long double",
	t: "__int128",
	T: "unsigned __int128",
	B: "BOOL",
	"*": "char *",
	"?": "unknown"
};

/** r(const) n(in) N(inout) o(out) O(bycopy) R(byref) V(oneway) A(_Atomic), dropped from decoded types. */
const TYPE_QUALIFIERS = "rnNoORVA";

/** A block whose signature the binary does not record. Still valid as a C type. */
const OPAQUE_BLOCK = "id /* block */";

/**
 * Find the matching closing delimiter for nested bracket-like pairs.
 * Handles {}, (), [] and <> with proper nesting.
 */
function findMatchingClose(enc: string, pos: number, open: string, close: string): number {
	let depth = 1;
	let i = pos + 1;
	while (i < enc.length && depth > 0) {
		if (enc[i] === open) depth++;
		else if (enc[i] === close) depth--;
		i++;
	}
	return depth === 0 ? i - 1 : -1;
}

/** Type of an object pointer from its quoted encoding: `NSView`, `<A><B>` or `NSView<A>`. */
function objectType(quoted: string): string {
	const open = quoted.indexOf("<");
	if (open === -1) return `${quoted} *`;
	const protocols = quoted.slice(open).replaceAll("><", ", ");
	return open === 0 ? `id${protocols}` : `${quoted.slice(0, open)}${protocols} *`;
}

/** Type of a block from the encoding of its signature: `v@?i` → `void (^)(int)`. */
function blockType(signature: string): string {
	const [returnType, , ...args] = parseTypeEncoding(signature); // the second type is the block itself
	return returnType ? declareVariable(returnType, `(^)(${args.join(", ") || "void"})`) : OPAQUE_BLOCK;
}

/** Decode the members of an anonymous struct or union, whose encoding is all that identifies it. */
function decodeMembers(enc: string, start: number, end: number): string {
	let members = "";
	let pos = start;
	for (let i = 0; pos < end; i++) {
		let name = `x${i}`;
		// Ivar encodings record member names: "origin"{CGPoint=...}
		const named = enc[pos] === '"';
		if (named) {
			const close = enc.indexOf('"', pos + 1);
			if (close === -1) break;
			name = enc.slice(pos + 1, close);
			pos = close + 1;
			// Vector types have no encoding, so only the name is left
			if (pos >= end || enc[pos] === '"') {
				members += `/* ${name} */ `;
				continue;
			}
		}
		const { type, next } = decodeType(enc, pos, named);
		members += `${name ? declareVariable(type, name) : type}; `;
		pos = next;
	}
	return `{ ${members}}`;
}

/**
 * Decode a single ObjC type encoding token starting at `pos`.
 * Returns the decoded type string and the new position after the token.
 * `namedMember` marks a struct member followed by the quoted name of the next one.
 */
function decodeType(enc: string, pos: number, namedMember = false): { type: string; next: number } {
	if (pos >= enc.length) return { type: "?", next: pos };

	let ch = enc[pos];

	while (pos < enc.length && TYPE_QUALIFIERS.includes(enc[pos]!)) {
		pos++;
		ch = enc[pos]!;
	}

	if (ch === "^") {
		const inner = decodeType(enc, pos + 1, namedMember);
		// Functions and opaque anonymous structs have no type to point at
		if (inner.type === "unknown" || inner.type === "?") return { type: "void *", next: inner.next };
		// A pointer to a pointer-to-array or to a block goes inside its parentheses
		const isNested = /^[^{<]*\([*^]/.test(inner.type);
		if (isNested) return { type: declareVariable(inner.type, "*"), next: inner.next };
		if (/\[\d+\]$/.test(inner.type)) return { type: declareVariable(inner.type, "(*)"), next: inner.next };
		// `CGPath *` would read as a pointer to an object of class CGPath
		const isNamedStruct = /^\^[rnNoORVA]*\{(?!\?)/.test(enc.slice(pos, inner.next));
		return { type: `${isNamedStruct ? "struct " : ""}${declareVariable(inner.type, "*")}`, next: inner.next };
	}

	if (ch === "j") {
		const inner = decodeType(enc, pos + 1);
		return { type: `_Complex ${inner.type}`, next: inner.next };
	}

	if (ch === "@") {
		// Block: @?, or @?<...> in a protocol's extended types, which record its signature
		if (enc[pos + 1] === "?") {
			const close = enc[pos + 2] === "<" ? findMatchingClose(enc, pos + 2, "<", ">") : -1;
			if (close === -1) return { type: OPAQUE_BLOCK, next: pos + 2 };
			return { type: blockType(enc.slice(pos + 3, close)), next: close + 1 };
		}
		// Check for @"ClassName"
		if (pos + 1 < enc.length && enc[pos + 1] === '"') {
			const end = enc.indexOf('"', pos + 2);
			// In `"a"@"b"i` the quotes after @ name the next member, not a class
			const isClassName = !namedMember || end === enc.length - 1 || '"})'.includes(enc[end + 1]!);
			if (end !== -1 && isClassName) {
				return { type: objectType(enc.slice(pos + 2, end)), next: end + 1 };
			}
		}
		return { type: "id", next: pos + 1 };
	}

	if (ch === "{" || ch === "(") {
		// {Name=members} or (Name=members); a ? name is anonymous and no members means opaque
		const close = findMatchingClose(enc, pos, ch, ch === "{" ? "}" : ")");
		const end = close !== -1 ? close : enc.length;
		const eq = enc.indexOf("=", pos);
		const hasMembers = eq !== -1 && eq < end;
		const name = enc.slice(pos + 1, hasMembers ? eq : end);
		const keyword = ch === "{" ? "struct" : "union";
		let type = name;
		if (name === "?" && hasMembers) type = `${keyword} ${decodeMembers(enc, eq + 1, end)}`;
		else if (name !== "?" && ch === "(") type = `union ${name}`;
		return { type, next: end + 1 };
	}

	if (ch === "[") {
		// Array: [16c]
		const count = /\d*/.exec(enc.slice(pos + 1))![0];
		const close = findMatchingClose(enc, pos, "[", "]");
		const element = pos + 1 + count.length;
		const inner = enc[element] === "]" ? "unknown" : decodeType(enc, element).type;
		return { type: declareVariable(inner, `[${count || 0}]`), next: close !== -1 ? close + 1 : enc.length };
	}

	if (ch === "b") {
		// Bitfield: b3. The declared type is not recorded.
		const width = /\d*/.exec(enc.slice(pos + 1))![0];
		const base = Number(width) > 32 ? "unsigned long long" : "unsigned int";
		return { type: `${base} : ${width || 0}`, next: pos + 1 + width.length };
	}

	const mapped = TYPE_MAP[ch!];
	if (mapped) return { type: mapped, next: pos + 1 };

	return { type: String(ch), next: pos + 1 };
}

/**
 * Skip a stack offset number in the encoding string.
 */
function skipOffset(enc: string, pos: number): number {
	while (pos < enc.length && ((enc[pos]! >= "0" && enc[pos]! <= "9") || enc[pos] === "-")) pos++;
	return pos;
}

/**
 * Parse a full ObjC method type encoding string into [returnType, ...argTypes].
 * The encoding format is: returnType offset argType1 offset argType2 offset ...
 */
function parseTypeEncoding(enc: string): string[] {
	if (!enc) return [];
	const types: string[] = [];
	let pos = 0;
	while (pos < enc.length) {
		const { type, next } = decodeType(enc, pos);
		types.push(type);
		pos = skipOffset(enc, next);
	}
	return types;
}

/**
 * Build a full ObjC method signature string from selector and type encoding.
 * e.g. "-(void)initWithFrame:(CGRect)frame style:(NSInteger)style"
 */
export function buildMethodSignature(selector: string, typeEncoding: string, isInstance = true): string {
	const types = parseTypeEncoding(typeEncoding);
	const prefix = isInstance ? "-" : "+";

	if (types.length === 0) {
		return `${prefix}${selector}`;
	}

	const returnType = types[0];
	// types[1] = self (id), types[2] = _cmd (SEL), types[3..] = actual args
	const argTypes = types.slice(3);

	const parts = selector.split(":");

	if (argTypes.length === 0 || !selector.includes(":")) {
		return `${prefix}(${returnType})${selector}`;
	}

	let sig = `${prefix}(${returnType})`;
	for (let i = 0; i < parts.length; i++) {
		if (parts[i] === "" && i === parts.length - 1) break; // trailing colon
		if (i > 0) sig += " ";
		sig += parts[i];
		if (i < argTypes.length) {
			sig += `:(${argTypes[i]})arg${i}`;
		}
	}

	return sig;
}

/**
 * Readable prototype for a method whose selector could not be recovered (shared-cache
 * images whose selector pool is absent). The selector segments show as `…` so the return
 * and argument types stay useful without inventing a name: `-(id)…:(struct _NSZone *)arg0`.
 */
export function describeUnnamedMethod(typeEncoding: string, isInstance = true): string {
	const prefix = isInstance ? "-" : "+";
	const types = parseTypeEncoding(typeEncoding);
	if (types.length === 0) return `${prefix}(id)…`;
	const returnType = types[0];
	const argTypes = types.slice(3); // drop return, self, _cmd
	if (argTypes.length === 0) return `${prefix}(${returnType})…`;
	const segments = argTypes.map((t, i) => `…:(${t})arg${i}`).join(" ");
	return `${prefix}(${returnType})${segments}`;
}

/**
 * Decode a single ObjC type encoding (as used for ivar and property types)
 * into a readable type string. Returns "" for an empty encoding.
 */
function decodeSingleType(encoding: string): string {
	if (!encoding) return "";
	return decodeType(encoding, 0).type;
}

/**
 * Extract the class name from an ObjC bind symbol like `_OBJC_CLASS_$_NSObject`.
 * Returns null when the symbol is not a class reference.
 */
function classNameFromBindSymbol(symbolName: string): string | null {
	const m = symbolName.match(/_OBJC_CLASS_\$_(.+)$/);
	// A Swift class from another image binds to its type metadata (`$s6Module5ClassCN`)
	return m ? m[1]! : swiftClassObjCName(symbolName);
}

/** Split a property attribute string at its separators, keeping commas in C++ template names (`{pair<int, int>=ii}`). */
function splitPropertyAttributes(attributes: string): string[] {
	const parts: string[] = [];
	let depth = 0;
	let start = 0;
	for (let i = 0; i < attributes.length; i++) {
		const ch = attributes[i]!;
		if ("{([".includes(ch)) depth++;
		else if ("})]".includes(ch)) depth--;
		else if (ch === "," && depth === 0) {
			parts.push(attributes.slice(start, i));
			start = i + 1;
		}
	}
	parts.push(attributes.slice(start));
	return parts;
}

/**
 * Decode an ObjC property attribute string (property_t.attributes).
 *
 * Format is a comma-separated list where the first char of each part is the
 * attribute code: T<type>, R(readonly), C(copy), &(retain/strong), N(nonatomic),
 * G<name>(getter), S<name>(setter), V<name>(backing ivar), W(weak), D(dynamic).
 */
export function decodePropertyAttributes(attributes: string): {
	type: string;
	attributeList: string[];
	ivar?: string;
} {
	const parts = splitPropertyAttributes(attributes);
	let type = "";
	let ivar: string | undefined;
	const list: string[] = [];

	for (const part of parts) {
		if (part.length === 0) continue;
		const code = part[0]!;
		const rest = part.slice(1);
		switch (code) {
			case "T":
				type = decodeSingleType(rest);
				break;
			case "V":
				ivar = rest;
				break;
			case "R":
				list.push("readonly");
				break;
			case "C":
				list.push("copy");
				break;
			case "&":
				list.push("strong");
				break;
			case "N":
				list.push("nonatomic");
				break;
			case "W":
				list.push("weak");
				break;
			case "D":
				list.push("dynamic");
				break;
			case "G":
				if (rest) list.push(`getter=${rest}`);
				break;
			case "S":
				if (rest) list.push(`setter=${rest}`);
				break;
		}
	}

	return { type, attributeList: list, ...(ivar !== undefined && { ivar }) };
}

/**
 * Number of arguments encoded in an ObjC method type string, excluding the implicit
 * return value, `self` and `_cmd`. Used to line up unnamed method-list entries with
 * selectors (whose colon count equals the argument count).
 */
function countArgsFromEncoding(enc: string): number {
	return Math.max(0, parseTypeEncoding(enc).length - 3);
}

/** Assign a selector to an unnamed method, rebuilding its signature from the type encoding. */
function nameMethod(method: ObjCMethod, selector: string, isInstance: boolean): void {
	const encoding = method.signature; // raw type encoding stored while the selector was empty
	method.selector = selector;
	method.signature = encoding
		? buildMethodSignature(selector, encoding, isInstance)
		: `${isInstance ? "-" : "+"}${selector}`;
}

function signExtend(value: number, bits: number): number {
	const sign = 1 << (bits - 1);
	return value & sign ? value - (1 << bits) : value;
}

/**
 * Decode an arm64/arm64e `_objc_msgSend$` stub to the selector reference it loads.
 * The stubs start with `adrp xN, #page` followed by `ldr xN, [xN, #offset]`.
 */
function selrefVmaddrFromStub(
	view: DataView,
	stubOffset: number,
	stubVmaddr: bigint,
	littleEndian: boolean
): bigint | null {
	if (stubOffset + 8 > view.byteLength) return null;

	const adrp = view.getUint32(stubOffset, littleEndian);
	if ((adrp & 0x9f000000) >>> 0 !== 0x90000000) return null;

	const rd = adrp & 0x1f;
	const immlo = (adrp >>> 29) & 3;
	const immhi = (adrp >>> 5) & 0x7ffff;
	const page = (stubVmaddr & ~0xfffn) + BigInt(signExtend((immhi << 2) | immlo, 21)) * 4096n;

	const ldr = view.getUint32(stubOffset + 4, littleEndian);
	if ((ldr & 0xffc00000) >>> 0 !== 0xf9400000) return null;
	if (((ldr >>> 5) & 0x1f) !== rd) return null;

	return page + BigInt((ldr >>> 10) & 0xfff) * 8n;
}

/**
 * Build a map from shared-cache selector-pool offsets to selector names.
 *
 * In dyld_shared_cache-derived images, relative method-list name offsets index a global
 * selector pool that isn't present in the extracted file. The `_objc_msgSend$selector`
 * stubs still reference the same pool through `__objc_selrefs`: each stub loads a selref
 * whose low 36 bits are the pool offset. Pairing those offsets with the stub's selector
 * name lets `enrichMethodsFromSymbols` fill method lists that no symbol or sibling method
 * list names (it derives the per-image pool delta from methods it can already name).
 */
export function buildMsgSendSelectorMap(
	view: DataView,
	sections: Section64[],
	segments: Segment64[],
	symbols: { name: string; address?: bigint }[],
	littleEndian: boolean,
	is64Bit: boolean
): Map<bigint, string> {
	const map = new Map<bigint, string>();
	if (!is64Bit) return map;

	const selrefs = sections.find((s) => s.sectname.trim() === "__objc_selrefs");
	if (!selrefs || selrefs.size === 0n) return map;

	const prefix = "_objc_msgSend$";
	for (const sym of symbols) {
		if (!sym.name.startsWith(prefix) || sym.address === undefined) continue;
		const stubOffset = vmaddrToFileOffset(sym.address, segments);
		if (stubOffset === null) continue;
		const selrefVmaddr = selrefVmaddrFromStub(view, stubOffset, sym.address, littleEndian);
		if (selrefVmaddr === null) continue;
		const selrefOffset = vmaddrToFileOffset(selrefVmaddr, segments);
		if (selrefOffset === null || selrefOffset + 8 > view.byteLength) continue;
		const low = view.getBigUint64(selrefOffset, littleEndian) & 0xfffffffffn;
		if (low === 0n || map.has(low)) continue;
		map.set(low, sym.name.slice(prefix.length));
	}
	return map;
}

/**
 * Enrich methods with selector names recovered from the symbol table.
 *
 * dyld_shared_cache-extracted binaries often have method lists whose relative selector
 * offsets point into the cache's global selector pool, which isn't present in an extracted
 * file — so methods arrive with type encodings but empty selectors. ObjC symbols like
 * `-[Class selector:]` carry the names for class methods; protocols and categories carry
 * no symbols of their own. Recovery runs in four passes:
 *
 *  1. Exact IMP match. Every method entry records its implementation address, which can
 *     be matched against a `-[Class selector:]` symbol's address. This pairs the method
 *     with its selector without any guessing, even when several methods share an argument
 *     count, and the resolved offsets are then carried to protocols and categories.
 *  2. High-precision offset map. The relative `name` offset is a position-independent key
 *     into that selector pool (identical selectors share one value). When a class has
 *     exactly one remaining unnamed method and one symbol of a given argument count the
 *     pairing is forced, so that offset→selector mapping is certain; collected across all
 *     classes, with any offset that resolves two ways dropped. The map then fills matching
 *     methods everywhere — classes, categories and protocols — so a selector a class pins
 *     down is carried to the protocol that declares it.
 *  3. Selector-pool delta. When `selectorPool` is supplied (see `buildMsgSendSelectorMap`),
 *     the per-image delta between a method's relative name offset and the pool offset is
 *     recovered from the exact matches from pass 1. Applying it to the remaining offsets
 *     names protocol methods the classes in this image never implement — e.g. the server
 *     half of an XPC protocol.
 *  4. Per-class argument-count fallback. Remaining unnamed class methods are matched to
 *     their leftover symbols by argument count. These are best-effort guesses, so they
 *     stay within the class and are never propagated to protocols or categories.
 *
 * Mutates `classes`, `categories` and `protocols` in place.
 */
export function* enrichMethodsFromSymbols(
	classes: ObjCClass[],
	symbols: { name: string; address?: bigint }[],
	categories: ObjCCategory[] = [],
	protocols: ObjCProtocol[] = [],
	selectorPool: Map<bigint, string> = new Map()
): Steps<void> {
	const classesNeedingEnrichment = classes.filter(
		(c) => c.methods.length > 0 && c.methods.some((m) => m.selector === "")
	);
	const classesWithNoMethods = classes.filter((c) => c.methods.length === 0);
	const collateralNeedsEnrichment =
		categories.some((c) => c.methods.some((m) => m.selector === "")) ||
		protocols.some((p) =>
			[p.instanceMethods, p.classMethods, p.optionalInstanceMethods, p.optionalClassMethods].some((methods) =>
				methods.some((m) => m.selector === "")
			)
		);

	if (
		(classesNeedingEnrichment.length === 0 && classesWithNoMethods.length === 0 && !collateralNeedsEnrichment) ||
		symbols.length === 0
	) {
		return;
	}

	// Build map: className → methods from ObjC symbols like -[Class method:].
	// `address` (the implementation's vmaddr) is present in the symbol table, not in
	// tests that pass bare names. Category symbols are written `-[Class(Category) sel]`;
	// their base class and category name are split out so external targets resolve.
	type SymbolMethod = { selector: string; prefix: string; className: string };
	const symMethodMap = new Map<string, SymbolMethod[]>();
	const symAddressMap = new Map<string, Map<bigint, SymbolMethod[]>>();
	const symCategoryAddressMap = new Map<string, Map<bigint, SymbolMethod[]>>();

	const pushAddress = (
		map: Map<string, Map<bigint, SymbolMethod[]>>,
		key: string,
		address: bigint,
		entry: SymbolMethod
	): void => {
		let byAddress = map.get(key);
		if (!byAddress) {
			byAddress = new Map();
			map.set(key, byAddress);
		}
		const list = byAddress.get(address);
		if (list) list.push(entry);
		else byAddress.set(address, [entry]);
	};

	const addSymbol = (sym: { name: string; address?: bigint }): void => {
		const m = sym.name.match(/^([+-])\[(\S+)\s+(.+)\]$/);
		if (!m) return;
		const head = m[2]!;
		const categoryMatch = head.match(/^([^()]+)\(([^()]+)\)$/);
		const className = categoryMatch ? categoryMatch[1]! : head;
		const categoryName = categoryMatch ? categoryMatch[2]! : null;
		const entry: SymbolMethod = { selector: m[3]!, prefix: m[1]!, className };
		// Category symbols belong to the base class at runtime, but keeping them out of the
		// class list keeps argument-count fallback from assigning them to class methods.
		if (!categoryName) {
			if (!symMethodMap.has(className)) symMethodMap.set(className, []);
			symMethodMap.get(className)!.push(entry);
		}
		if (sym.address !== undefined) {
			pushAddress(symAddressMap, className, sym.address, entry);
			if (categoryName) pushAddress(symCategoryAddressMap, categoryName, sym.address, entry);
		}
	};
	for (let i = 0; i < symbols.length; i++) {
		if ((i & 0x3ff) === 0) yield;
		addSymbol(symbols[i]!);
	}

	const offsetToSelector = new Map<number, string>();
	const ambiguous = new Set<number>();
	const trustedOffsets = new Set<number>();

	const recordTrustedOffset = (offset: number, selector: string): void => {
		const existing = offsetToSelector.get(offset);
		if (existing === undefined || existing === selector) {
			offsetToSelector.set(offset, selector);
			trustedOffsets.add(offset);
		} else {
			ambiguous.add(offset);
		}
	};

	// ── Pass 1: exact IMP→selector match ──
	// A method entry's implementation address equals the symbol's address, so this is an
	// unambiguous pairing even when several methods in the class share an argument count.
	for (const cls of classesNeedingEnrichment) {
		yield;
		const byAddress = symAddressMap.get(cls.name);
		if (!byAddress) continue;
		for (const m of cls.methods) {
			if (m.selector !== "" || m._imp === undefined) continue;
			const candidates = byAddress.get(m._imp)?.filter((s) => (s.prefix === "+") === !!m._isClassMethod);
			if (!candidates || candidates.length !== 1) continue;
			const selector = candidates[0]!.selector;
			nameMethod(m, selector, !m._isClassMethod);
			if (m._nameOffset !== undefined) recordTrustedOffset(m._nameOffset, selector);
		}
	}

	// Categories whose target class lives outside this image arrive as `?`; the symbol's
	// `Class(Category)` head still gives both the selector and the real base class.
	for (const cat of categories) {
		const byAddress =
			symCategoryAddressMap.get(cat.name) ??
			(cat.className !== "?" ? symAddressMap.get(cat.className) : undefined);
		if (!byAddress) continue;
		for (const m of cat.methods) {
			if (m.selector !== "" || m._imp === undefined) continue;
			const candidates = byAddress
				.get(m._imp)
				?.filter(
					(s) =>
						(s.prefix === "+") === !!m._isClassMethod &&
						(cat.className === "?" || s.className === cat.className)
				);
			if (!candidates || candidates.length !== 1) continue;
			const match = candidates[0]!;
			nameMethod(m, match.selector, !m._isClassMethod);
			if (m._nameOffset !== undefined) recordTrustedOffset(m._nameOffset, match.selector);
			if (cat.className === "?") cat.className = match.className;
		}
	}
	for (const off of ambiguous) offsetToSelector.delete(off);

	// ── Pass 2: high-precision offset→selector map from forced (singleton) matches ──
	for (const cls of classesNeedingEnrichment) {
		yield;
		const symMethods = symMethodMap.get(cls.name);
		if (!symMethods) continue;
		for (const isClassMethod of [false, true]) {
			const symByArgc = new Map<number, string[]>();
			for (const s of symMethods) {
				if ((s.prefix === "+") !== isClassMethod) continue;
				const argc = (s.selector.match(/:/g) || []).length;
				const list = symByArgc.get(argc);
				if (list) list.push(s.selector);
				else symByArgc.set(argc, [s.selector]);
			}
			const methByArgc = new Map<number, ObjCMethod[]>();
			for (const m of cls.methods) {
				if (m.selector !== "" || !!m._isClassMethod !== isClassMethod) continue;
				const argc = countArgsFromEncoding(m.signature);
				const list = methByArgc.get(argc);
				if (list) list.push(m);
				else methByArgc.set(argc, [m]);
			}
			for (const [argc, methods] of methByArgc) {
				const sels = symByArgc.get(argc);
				if (methods.length !== 1 || !sels || sels.length !== 1) continue;
				const offset = methods[0]!._nameOffset;
				if (offset === undefined || trustedOffsets.has(offset)) continue;
				const existing = offsetToSelector.get(offset);
				if (existing === undefined) offsetToSelector.set(offset, sels[0]!);
				else if (existing !== sels[0]) ambiguous.add(offset);
			}
		}
	}
	for (const off of ambiguous) offsetToSelector.delete(off);

	const fillFromOffset = (m: ObjCMethod, isInstance: boolean): void => {
		if (m.selector !== "" || m._nameOffset === undefined) return;
		const selector = offsetToSelector.get(m._nameOffset);
		if (selector !== undefined) nameMethod(m, selector, isInstance);
	};
	if (offsetToSelector.size > 0) {
		for (const cls of classesNeedingEnrichment) for (const m of cls.methods) fillFromOffset(m, !m._isClassMethod);
		for (const cat of categories) for (const m of cat.methods) fillFromOffset(m, !m._isClassMethod);
		for (const p of protocols) {
			for (const m of p.instanceMethods) fillFromOffset(m, true);
			for (const m of p.classMethods) fillFromOffset(m, false);
			for (const m of p.optionalInstanceMethods) fillFromOffset(m, true);
			for (const m of p.optionalClassMethods) fillFromOffset(m, false);
		}
	}

	// ── Pass 3: selector-pool delta ──
	// `selectorPool` maps shared-cache selector-pool offsets to names (from `_objc_msgSend$`
	// stubs). A method's `_nameOffset` differs from its pool offset by a constant for the
	// whole image; derive that delta from pass 1's exact matches, then use it to name methods
	// that no class in this image implements (notably protocol-only selectors).
	const poolLowBySelector = new Map<string, bigint>();
	const duplicatePoolSelectors = new Set<string>();
	for (const [low, selector] of selectorPool) {
		if (poolLowBySelector.has(selector)) duplicatePoolSelectors.add(selector);
		else poolLowBySelector.set(selector, low);
	}
	for (const selector of duplicatePoolSelectors) poolLowBySelector.delete(selector);

	const deltaCounts = new Map<bigint, number>();
	let deltaTotal = 0;
	for (const offset of trustedOffsets) {
		const selector = offsetToSelector.get(offset);
		if (selector === undefined) continue;
		const low = poolLowBySelector.get(selector);
		if (low === undefined) continue;
		const delta = low - BigInt(offset);
		deltaCounts.set(delta, (deltaCounts.get(delta) ?? 0) + 1);
		deltaTotal++;
	}

	let poolDelta: bigint | undefined;
	let deltaVotes = 0;
	for (const [delta, count] of deltaCounts) {
		if (count > deltaVotes) {
			poolDelta = delta;
			deltaVotes = count;
		}
	}

	if (poolDelta !== undefined && deltaVotes * 10 >= deltaTotal * 9) {
		const fillFromPool = (m: ObjCMethod, isInstance: boolean): void => {
			if (m.selector !== "" || m._nameOffset === undefined || m._nameOffset <= 0) return;
			const selector = selectorPool.get(BigInt(m._nameOffset) + poolDelta);
			if (selector === undefined) return;
			// Guard against a bad delta landing on an unrelated selector.
			if (countArgsFromEncoding(m.signature) !== (selector.match(/:/g) || []).length) return;
			nameMethod(m, selector, isInstance);
		};
		for (const cls of classesNeedingEnrichment) for (const m of cls.methods) fillFromPool(m, !m._isClassMethod);
		for (const cat of categories) for (const m of cat.methods) fillFromPool(m, !m._isClassMethod);
		for (const p of protocols) {
			for (const m of p.instanceMethods) fillFromPool(m, true);
			for (const m of p.classMethods) fillFromPool(m, false);
			for (const m of p.optionalInstanceMethods) fillFromPool(m, true);
			for (const m of p.optionalClassMethods) fillFromPool(m, false);
		}
	}

	// ── Pass 4: per-class argument-count fallback for whatever the earlier passes left unnamed ──
	for (const cls of classesNeedingEnrichment) {
		yield;
		const symMethods = symMethodMap.get(cls.name);
		if (!symMethods) {
			cls.methods = cls.methods.filter((m) => m.selector !== "");
			continue;
		}
		// Symbols already placed by the offset pass are off the table.
		const assigned = new Set(cls.methods.filter((m) => m.selector !== "").map((m) => m.selector));
		const symInstanceMethods = symMethods.filter((m) => m.prefix === "-" && !assigned.has(m.selector));
		const symClassMethods = symMethods.filter((m) => m.prefix === "+" && !assigned.has(m.selector));

		const matchMethodGroup = (symGroup: typeof symInstanceMethods, isClassMethod: boolean) => {
			const byArgCount = new Map<number, { method: ObjCMethod; enc: string }[]>();
			for (const method of cls.methods) {
				if (method.selector !== "") continue;
				if (isClassMethod !== !!method._isClassMethod) continue;
				const enc = method.signature; // raw type encoding stored when name was empty
				const argc = countArgsFromEncoding(enc);
				if (!byArgCount.has(argc)) byArgCount.set(argc, []);
				byArgCount.get(argc)!.push({ method, enc });
			}

			const usedSymbols = new Set<number>();
			for (const [argc, entries] of byArgCount) {
				const matchingSyms = symGroup
					.map((s, i) => ({ s, i }))
					.filter(({ s, i }) => !usedSymbols.has(i) && (s.selector.match(/:/g) || []).length === argc);

				const limit = Math.min(entries.length, matchingSyms.length);
				for (let j = 0; j < limit; j++) {
					const { method, enc } = entries[j]!;
					const { s, i } = matchingSyms[j]!;
					method.selector = s.selector;
					method.signature = enc
						? buildMethodSignature(s.selector, enc, s.prefix === "-")
						: `${s.prefix}${s.selector}`;
					usedSymbols.add(i);
				}
			}

			// Assign any remaining unmatched symbols to remaining unnamed methods in this group
			const remainingSyms = symGroup.filter((_, i) => !usedSymbols.has(i));
			const remainingMethods = cls.methods.filter(
				(m) => m.selector === "" && isClassMethod === !!m._isClassMethod
			);
			for (let j = 0; j < Math.min(remainingMethods.length, remainingSyms.length); j++) {
				remainingMethods[j]!.selector = remainingSyms[j]!.selector;
				remainingMethods[j]!.signature = `${remainingSyms[j]!.prefix}${remainingSyms[j]!.selector}`;
			}
		};

		matchMethodGroup(symInstanceMethods, false);
		matchMethodGroup(symClassMethods, true);

		// Add class methods (+) not already matched to a metaclass entry
		for (const cm of symClassMethods) {
			if (!cls.methods.some((m) => m.selector === cm.selector)) {
				cls.methods.push({ selector: cm.selector, signature: `+${cm.selector}` });
			}
		}

		// Remove any remaining unnamed methods
		cls.methods = cls.methods.filter((m) => m.selector !== "");
	}

	// Classes with no methods at all — populate entirely from symbols
	for (const cls of classesWithNoMethods) {
		const symMethods = symMethodMap.get(cls.name);
		if (symMethods) {
			cls.methods = symMethods.map((m) => ({
				selector: m.selector,
				signature: `${m.prefix}${m.selector}`
			}));
		}
	}
}

// ── Type Refinement ──────────────────────────────────────────────────

/** A declaration with full types, and the signature its implementation has in the method list. */
interface TypedDeclaration {
	plain: string;
	full: string;
}

const protocolMethods = (protocol: ObjCProtocol): ObjCMethod[] => [
	...protocol.instanceMethods,
	...protocol.classMethods,
	...protocol.optionalInstanceMethods,
	...protocol.optionalClassMethods
];

const isInstanceMethod = (signature: string): boolean => signature.startsWith("-");

/** Sign and selector of a property's getter, e.g. `-` and `isEnabled`. */
function getterOf({ name, attributeList }: ObjCProperty): { sign: string; selector: string } {
	const selector = attributeList.find((a) => a.startsWith("getter="))?.slice("getter=".length) ?? name;
	return { sign: attributeList.includes("class") ? "+" : "-", selector };
}

/** The accessors a property declares, when its type says more than their method-list entries can. */
function accessorDeclarations(property: ObjCProperty): TypedDeclaration[] {
	const { name, type, attributeList } = property;
	if (!type.endsWith("*") && !type.startsWith("id<")) return [];
	const { sign, selector } = getterOf(property);
	const getter = { plain: `${sign}(id)${selector}`, full: `${sign}(${type})${selector}` };
	// A setter written by hand next to a readonly property can take any type
	if (attributeList.includes("readonly")) return [getter];
	const setter =
		attributeList.find((a) => a.startsWith("setter="))?.slice("setter=".length) ??
		`set${name.charAt(0).toUpperCase()}${name.slice(1)}:`;
	return [getter, { plain: `${sign}(void)${setter}(id)arg0`, full: `${sign}(void)${setter}(${type})arg0` }];
}

/**
 * Replace `id` in method signatures with the types their declarations record. Method lists hold only
 * plain encodings, but a method that implements a protocol requirement or a property accessor has the
 * declared types, whether the declaration comes from its class, a category, a protocol or a superclass.
 * Block properties get their signature from a protocol's accessor in turn.
 *
 * Mutates `classes`, `categories` and `protocols` in place. Run after selectors have been recovered.
 */
export function* refineMethodTypes(
	classes: ObjCClass[],
	categories: ObjCCategory[],
	protocols: ObjCProtocol[]
): Steps<void> {
	const classByName = new Map(classes.map((cls) => [cls.name, cls]));
	const protocolByName = new Map(protocols.map((protocol) => [protocol.name, protocol]));
	const categoriesByClass = new Map<string, ObjCCategory[]>();
	for (const category of categories) {
		const siblings = categoriesByClass.get(category.className);
		if (siblings) siblings.push(category);
		else categoriesByClass.set(category.className, [category]);
	}

	const protocolDeclarations = (names: string[], seen: Set<string>): TypedDeclaration[] =>
		names.flatMap((name) => {
			const protocol = protocolByName.get(name);
			if (!protocol || seen.has(name)) return [];
			seen.add(name);
			return [
				...protocolMethods(protocol).flatMap(({ selector, signature, _plainTypes }) =>
					selector && _plainTypes
						? [
								{
									plain: buildMethodSignature(selector, _plainTypes, isInstanceMethod(signature)),
									full: signature
								}
							]
						: []
				),
				...(protocol.properties ?? []).flatMap(accessorDeclarations),
				...protocolDeclarations(protocol.protocols ?? [], seen)
			];
		});

	/** Full signature by plain one for a class and its categories; the closest declaration wins. */
	const declarationsByClass = new Map<string, Map<string, string>>();
	const declarationsOf = (className: string, owners: (ObjCClass | ObjCCategory)[]): Map<string, string> => {
		const cached = declarationsByClass.get(className);
		if (cached) return cached;
		const declarations = new Map<string, string>();
		// Set before recursing: a malformed superclass chain can loop
		if (className !== "?") declarationsByClass.set(className, declarations);
		const superclass = classByName.get(className)?.superclass;
		const own = [
			...owners.flatMap((owner) => (owner.properties ?? []).flatMap(accessorDeclarations)),
			...protocolDeclarations(
				owners.flatMap((owner) => owner.protocols ?? []),
				new Set()
			)
		];
		for (const { plain, full } of own) if (!declarations.has(plain)) declarations.set(plain, full);
		if (superclass) {
			for (const [plain, full] of declarationsOf(superclass, ownersOf(superclass))) {
				if (!declarations.has(plain)) declarations.set(plain, full);
			}
		}
		return declarations;
	};
	const ownersOf = (className: string): (ObjCClass | ObjCCategory)[] => {
		const cls = classByName.get(className);
		return [...(cls ? [cls] : []), ...(categoriesByClass.get(className) ?? [])];
	};

	const refine = (owner: ObjCClass | ObjCCategory, declarations: Map<string, string>): void => {
		for (const method of owner.methods) method.signature = declarations.get(method.signature) ?? method.signature;
		nameBlockProperties(owner.properties, owner.methods);
	};
	for (const cls of classes) {
		yield;
		refine(cls, declarationsOf(cls.name, ownersOf(cls.name)));
		for (const ivar of cls.ivars ?? []) {
			if (ivar.type !== OPAQUE_BLOCK) continue;
			ivar.type = cls.properties?.find((property) => property.ivar === ivar.name)?.type ?? ivar.type;
		}
	}
	for (const category of categories) {
		yield;
		// "?" stands for any class that could not be named, so such categories share nothing
		const owners = category.className === "?" ? [category] : ownersOf(category.className);
		refine(category, declarationsOf(category.className, owners));
	}
	for (const protocol of protocols) {
		nameBlockProperties(protocol.properties, protocolMethods(protocol));
	}
}

/** Give block properties the signature their getter returns. */
function nameBlockProperties(properties: ObjCProperty[] = [], methods: ObjCMethod[]): void {
	for (const property of properties) {
		if (property.type !== OPAQUE_BLOCK) continue;
		const { sign, selector } = getterOf(property);
		const signature = methods.find((m) => m.selector === selector && m.signature.startsWith(sign))?.signature;
		if (signature) property.type = signature.slice(2, -selector.length - 1);
	}
}

// ── Section Finders ──────────────────────────────────────────────────

/**
 * Find a section by segment + section name pair across all segments.
 * Checks both __DATA and __DATA_CONST for ObjC sections.
 */
function findSection(sections: Section64[], segname: string, sectname: string): Section64 | null {
	for (const sect of sections) {
		if (sect.segname.trim() === segname && sect.sectname.trim() === sectname) {
			return sect;
		}
	}
	return null;
}

function findObjCSection(sections: Section64[], sectname: string): Section64 | null {
	// Check all segments that can contain ObjC metadata, including
	// __AUTH_CONST, __AUTH, __DATA_DIRTY (dyld_shared_cache binaries).
	for (const seg of ["__DATA", "__DATA_CONST", "__AUTH_CONST", "__AUTH", "__DATA_DIRTY"]) {
		const found = findSection(sections, seg, sectname);
		if (found) return found;
	}
	return null;
}

// ── Method List Parsing ──────────────────────────────────────────────

/** Flags in entsizeAndFlags of a list whose entries hold distances rather than pointers. */
const METHOD_LIST_FLAG_RELATIVE = 0x80000000;
/** Only in a dyld_shared_cache: names, or types, are distances from strings that all its images share. */
const METHOD_LIST_FLAG_SHARED_NAMES = 0x40000000;
const METHOD_LIST_FLAG_SHARED_TYPES = 0x20000000;

/**
 * Build a method entry. `extended` is a protocol's fuller encoding of the same types, naming classes
 * and block signatures; the plain one is kept so it can be matched against implementations.
 */
function createMethod(selector: string, types: string, extended: string | undefined, isInstance: boolean): ObjCMethod {
	const isExtended = !!extended && countArgsFromEncoding(extended) === countArgsFromEncoding(types);
	const encoding = isExtended ? extended : types;
	return {
		selector,
		// An unnamed method keeps its encoding until a selector is recovered for it
		signature: selector ? buildMethodSignature(selector, encoding, isInstance) : encoding,
		...(!isInstance && { _isClassMethod: true }),
		...(isExtended && { _plainTypes: types })
	};
}

/**
 * Parse a method_list_t and return an array of ObjCMethod with selector and signature.
 */
function parseMethodList(
	view: DataView,
	methodListFileOffset: number,
	segments: Segment64[],
	rebaseMap: Map<number, bigint>,
	le: boolean,
	methodListVmaddr: bigint,
	isInstance = true,
	is64Bit = true,
	extendedTypes: string[] = []
): ObjCMethod[] {
	if (methodListFileOffset < 0 || methodListFileOffset + 8 > view.byteLength) {
		return [];
	}

	const entsizeAndFlags = view.getUint32(methodListFileOffset, le);
	const count = view.getUint32(methodListFileOffset + 4, le);

	if (count === 0 || count > 100_000) return [];

	const isRelative = (entsizeAndFlags & METHOD_LIST_FLAG_RELATIVE) !== 0;
	const methods: ObjCMethod[] = [];

	const entriesStart = methodListFileOffset + 8;

	const ptrSize = is64Bit ? POINTER_SIZE_64 : POINTER_SIZE_32;

	if (isRelative) {
		// Relative method entries: 12 bytes each (same for 32 and 64-bit)
		// name_offset(int32) + types_offset(int32) + imp_offset(int32)
		const entrySize = 12;
		// Distances are between addresses: in the file, segments can be further apart
		const readStringAt = (vmaddr: bigint): string => {
			const offset = vmaddrToFileOffset(vmaddr, segments);
			return offset === null ? "" : readString(view, offset);
		};
		const hasSharedNames = (entsizeAndFlags & METHOD_LIST_FLAG_SHARED_NAMES) !== 0;
		const hasSharedTypes = (entsizeAndFlags & METHOD_LIST_FLAG_SHARED_TYPES) !== 0;

		for (let i = 0; i < count; i++) {
			const entryOffset = entriesStart + i * entrySize;
			if (entryOffset + entrySize > view.byteLength) break;
			const entryVmaddr = methodListVmaddr + BigInt(8 + i * entrySize);

			// To a reference to the selector, which is not in this file when it is from a shared cache
			const nameRelOffset = view.getInt32(entryOffset, le);
			let name = "";
			const selectorRef = hasSharedNames
				? null
				: vmaddrToFileOffset(entryVmaddr + BigInt(nameRelOffset), segments);
			if (selectorRef !== null && selectorRef + ptrSize <= view.byteLength) {
				name = readStringAt(resolvePointer(view, selectorRef, rebaseMap, le, segments, is64Bit));
			}
			// An older shared cache does not mark such names, which can lead to other bytes by chance
			if (!isLikelySelector(name)) name = "";

			const typesRelOffset = view.getInt32(entryOffset + 4, le);
			const typeEncoding = hasSharedTypes ? "" : readStringAt(entryVmaddr + BigInt(4 + typesRelOffset));

			// Zero for protocol methods
			const impRelOffset = view.getInt32(entryOffset + 8, le);
			const imp = impRelOffset !== 0 ? entryVmaddr + BigInt(8 + impRelOffset) : 0n;

			// Keep entry even with empty name — the orchestrator can fill it
			// from symbol table data for shared cache binaries. Record the raw name
			// offset so identical selectors in other method lists can be back-filled.
			methods.push({
				...createMethod(name, typeEncoding, extendedTypes[i], isInstance),
				...(imp !== 0n && { _imp: imp }),
				...(name.length === 0 && { _nameOffset: nameRelOffset })
			});
		}
	} else {
		// Absolute method entries:
		// 64-bit: name_ptr(8) + types_ptr(8) + imp_ptr(8) = 24 bytes
		// 32-bit: name_ptr(4) + types_ptr(4) + imp_ptr(4) = 12 bytes
		const entrySize = is64Bit ? METHOD_ENTRY_SIZE_64 : METHOD_ENTRY_SIZE_32;

		for (let i = 0; i < count; i++) {
			const entryOffset = entriesStart + i * entrySize;
			if (entryOffset + ptrSize * 2 > view.byteLength) break;

			const nameVmaddr = resolvePointer(view, entryOffset, rebaseMap, le, segments, is64Bit);
			if (nameVmaddr === 0n) continue;

			const nameFileOffset = vmaddrToFileOffset(nameVmaddr, segments);
			if (nameFileOffset === null) continue;

			const name = readString(view, nameFileOffset);
			if (name.length === 0) continue;

			// types pointer at offset ptrSize within the entry
			const typesVmaddr = resolvePointer(view, entryOffset + ptrSize, rebaseMap, le, segments, is64Bit);
			let typeEncoding = "";
			if (typesVmaddr !== 0n) {
				const typesFileOffset = vmaddrToFileOffset(typesVmaddr, segments);
				if (typesFileOffset !== null) {
					typeEncoding = readString(view, typesFileOffset);
				}
			}

			const imp =
				entryOffset + ptrSize * 3 <= view.byteLength
					? resolvePointer(view, entryOffset + ptrSize * 2, rebaseMap, le, segments, is64Bit)
					: 0n;

			methods.push({
				...createMethod(name, typeEncoding, extendedTypes[i], isInstance),
				...(imp !== 0n && { _imp: imp })
			});
		}
	}

	return methods;
}

// ── Ivar + Property List Parsing ─────────────────────────────────────

/**
 * Parse an ivar_list_t at the given file offset into decoded instance variables.
 *
 * ivar_list_t: entsize(4) + count(4) + [ivar_t entries]. Each ivar_t stores a
 * pointer to its runtime offset slot, a name pointer, and a type-encoding pointer.
 */
function parseIvarList(
	view: DataView,
	listFileOffset: number,
	segments: Segment64[],
	rebaseMap: Map<number, bigint>,
	le: boolean,
	is64Bit: boolean
): ObjCIvar[] {
	if (listFileOffset < 0 || listFileOffset + 8 > view.byteLength) return [];

	const count = view.getUint32(listFileOffset + 4, le);
	if (count === 0 || count > 100_000) return [];

	const ptrSize = is64Bit ? POINTER_SIZE_64 : POINTER_SIZE_32;
	const entrySize = is64Bit ? IVAR_ENTRY_SIZE_64 : IVAR_ENTRY_SIZE_32;
	const entriesStart = listFileOffset + 8;
	const ivars: ObjCIvar[] = [];

	for (let i = 0; i < count; i++) {
		const entryOffset = entriesStart + i * entrySize;
		if (entryOffset + entrySize > view.byteLength) break;

		// offset_ptr points to a 4-byte slot holding the ivar's byte offset. Swift
		// classes keep the slot in zerofill storage that the runtime fills in.
		let offset = 0;
		const offsetVmaddr = resolvePointer(view, entryOffset, rebaseMap, le, segments, is64Bit);
		if (offsetVmaddr !== 0n) {
			const offsetFileOffset = vmaddrToFileBackedOffset(offsetVmaddr, segments);
			if (offsetFileOffset !== null && offsetFileOffset + 4 <= view.byteLength) {
				offset = view.getUint32(offsetFileOffset, le);
			}
		}

		const nameVmaddr = resolvePointer(view, entryOffset + ptrSize, rebaseMap, le, segments, is64Bit);
		const nameFileOffset = nameVmaddr !== 0n ? vmaddrToFileOffset(nameVmaddr, segments) : null;
		const name = nameFileOffset !== null ? readString(view, nameFileOffset) : "";
		if (name.length === 0) continue;

		const typeVmaddr = resolvePointer(view, entryOffset + ptrSize * 2, rebaseMap, le, segments, is64Bit);
		const typeFileOffset = typeVmaddr !== 0n ? vmaddrToFileOffset(typeVmaddr, segments) : null;
		const type = typeFileOffset !== null ? decodeSingleType(readString(view, typeFileOffset)) : "";

		ivars.push({ name, type, offset });
	}

	return ivars;
}

/**
 * Parse a property_list_t at the given file offset into decoded properties.
 *
 * property_list_t: entsize(4) + count(4) + [property_t entries]. Each property_t
 * is a name pointer and an attribute-string pointer.
 */
function parsePropertyList(
	view: DataView,
	listFileOffset: number,
	segments: Segment64[],
	rebaseMap: Map<number, bigint>,
	le: boolean,
	is64Bit: boolean
): ObjCProperty[] {
	if (listFileOffset < 0 || listFileOffset + 8 > view.byteLength) return [];

	const count = view.getUint32(listFileOffset + 4, le);
	if (count === 0 || count > 100_000) return [];

	const ptrSize = is64Bit ? POINTER_SIZE_64 : POINTER_SIZE_32;
	const entrySize = is64Bit ? PROPERTY_ENTRY_SIZE_64 : PROPERTY_ENTRY_SIZE_32;
	const entriesStart = listFileOffset + 8;
	const properties: ObjCProperty[] = [];

	for (let i = 0; i < count; i++) {
		const entryOffset = entriesStart + i * entrySize;
		if (entryOffset + entrySize > view.byteLength) break;

		const nameVmaddr = resolvePointer(view, entryOffset, rebaseMap, le, segments, is64Bit);
		const nameFileOffset = nameVmaddr !== 0n ? vmaddrToFileOffset(nameVmaddr, segments) : null;
		const name = nameFileOffset !== null ? readString(view, nameFileOffset) : "";
		if (name.length === 0) continue;

		const attrVmaddr = resolvePointer(view, entryOffset + ptrSize, rebaseMap, le, segments, is64Bit);
		const attrFileOffset = attrVmaddr !== 0n ? vmaddrToFileOffset(attrVmaddr, segments) : null;
		const attributes = attrFileOffset !== null ? readString(view, attrFileOffset) : "";
		const { type, attributeList, ivar } = decodePropertyAttributes(attributes);

		properties.push({
			name,
			type,
			attributes,
			attributeList,
			...(ivar !== undefined && { ivar })
		});
	}

	return properties;
}

/** Resolve a list pointer field to the list's vmaddr and file offset, or null when unset or unmapped. */
function resolveListField(
	view: DataView,
	fieldFileOffset: number,
	segments: Segment64[],
	rebaseMap: Map<number, bigint>,
	le: boolean,
	is64Bit: boolean
): { vmaddr: bigint; fileOffset: number } | null {
	const ptrSize = is64Bit ? POINTER_SIZE_64 : POINTER_SIZE_32;
	if (fieldFileOffset + ptrSize > view.byteLength) return null;
	const vmaddr = resolvePointer(view, fieldFileOffset, rebaseMap, le, segments, is64Bit);
	if (vmaddr === 0n) return null;
	const fileOffset = vmaddrToFileOffset(vmaddr, segments);
	return fileOffset === null ? null : { vmaddr, fileOffset };
}

/** Resolve a method-list pointer field to its parsed methods, or []. */
function parseMethodListField(
	view: DataView,
	fieldFileOffset: number,
	segments: Segment64[],
	rebaseMap: Map<number, bigint>,
	le: boolean,
	is64Bit: boolean,
	isInstance: boolean
): ObjCMethod[] {
	const list = resolveListField(view, fieldFileOffset, segments, rebaseMap, le, is64Bit);
	return list
		? parseMethodList(view, list.fileOffset, segments, rebaseMap, le, list.vmaddr, isInstance, is64Bit)
		: [];
}

/** Resolve an ivar-list pointer field to its parsed ivars, or []. */
function parseIvarListField(
	view: DataView,
	fieldFileOffset: number,
	segments: Segment64[],
	rebaseMap: Map<number, bigint>,
	le: boolean,
	is64Bit: boolean
): ObjCIvar[] {
	const list = resolveListField(view, fieldFileOffset, segments, rebaseMap, le, is64Bit);
	return list ? parseIvarList(view, list.fileOffset, segments, rebaseMap, le, is64Bit) : [];
}

/** Resolve a property-list pointer field to its parsed properties, or []. */
function parsePropertyListField(
	view: DataView,
	fieldFileOffset: number,
	segments: Segment64[],
	rebaseMap: Map<number, bigint>,
	le: boolean,
	is64Bit: boolean
): ObjCProperty[] {
	const list = resolveListField(view, fieldFileOffset, segments, rebaseMap, le, is64Bit);
	return list ? parsePropertyList(view, list.fileOffset, segments, rebaseMap, le, is64Bit) : [];
}

/** As `parsePropertyListField` for a list of class properties, marked with the `class` attribute. */
function parseClassPropertyListField(...args: Parameters<typeof parsePropertyListField>): ObjCProperty[] {
	return parsePropertyListField(...args).map((property) => ({
		...property,
		attributeList: ["class", ...property.attributeList]
	}));
}

/** Resolve a protocol-list pointer field to the names of its protocols, or []. */
function parseProtocolListField(
	view: DataView,
	fieldFileOffset: number,
	segments: Segment64[],
	rebaseMap: Map<number, bigint>,
	le: boolean,
	is64Bit: boolean
): string[] {
	const list = resolveListField(view, fieldFileOffset, segments, rebaseMap, le, is64Bit);
	return list ? parseProtocolListAt(view, list.fileOffset, segments, rebaseMap, le, is64Bit) : [];
}

/**
 * Read the class name reachable from a class_t at the given vmaddr
 * (class_t.data → class_ro_t.name). Returns "" when it cannot be resolved.
 */
function readClassNameAt(
	view: DataView,
	classVmaddr: bigint,
	segments: Segment64[],
	rebaseMap: Map<number, bigint>,
	le: boolean,
	is64Bit: boolean
): string {
	const classFileOffset = vmaddrToFileOffset(classVmaddr, segments);
	if (classFileOffset === null) return "";

	const dataOffset = is64Bit ? CLASS_T_DATA_OFFSET_64 : CLASS_T_DATA_OFFSET_32;
	const roNameOffset = is64Bit ? CLASS_RO_NAME_OFFSET_64 : CLASS_RO_NAME_OFFSET_32;

	let dataVmaddr = resolvePointer(view, classFileOffset + dataOffset, rebaseMap, le, segments, is64Bit);
	dataVmaddr = dataVmaddr & (is64Bit ? POINTER_MASK : POINTER_MASK_32);
	if (dataVmaddr === 0n) return "";

	const roFileOffset = vmaddrToFileOffset(dataVmaddr, segments);
	if (roFileOffset === null) return "";

	const nameVmaddr = resolvePointer(view, roFileOffset + roNameOffset, rebaseMap, le, segments, is64Bit);
	if (nameVmaddr === 0n) return "";
	const nameFileOffset = vmaddrToFileOffset(nameVmaddr, segments);
	if (nameFileOffset === null) return "";
	return readString(view, nameFileOffset);
}

/** What names classes besides their own data. */
interface ClassNames {
	/** For those a binary takes from other libraries. */
	bindMap?: Map<number, { symbolName: string; ordinal?: number }>;
	/** Install names of the linked libraries in load-command order. */
	libraries: string[];
	/** Name of the class at an address by its symbol, for a library whose names stayed behind in a shared cache. */
	findSymbol: (classVmaddr: bigint) => string;
}

function createClassSymbolLookup(symbols: readonly { name: string; address: bigint }[]): ClassNames["findSymbol"] {
	let names: Map<bigint, string> | null = null;
	return (classVmaddr) => {
		if (!names) {
			names = new Map();
			for (const { name, address } of symbols) {
				const className = address === 0n ? null : classNameFromBindSymbol(name);
				if (className) names.set(address, className);
			}
		}
		return names.get(classVmaddr) ?? "";
	};
}

/**
 * Resolve the name of a class referenced by a pointer field (a superclass or a
 * category's target class). In-file classes are followed to class_ro_t.name;
 * external classes are named from the bind map's `_OBJC_CLASS_$_` import.
 */
function resolveClassReference(
	view: DataView,
	fieldFileOffset: number,
	segments: Segment64[],
	rebaseMap: Map<number, bigint>,
	le: boolean,
	is64Bit: boolean,
	{ bindMap, libraries, findSymbol }: ClassNames
): { name: string; framework?: string } {
	const bind = bindMap?.get(fieldFileOffset);
	if (bind) {
		const name = classNameFromBindSymbol(bind.symbolName);
		const library = libraries[(bind.ordinal ?? 0) - 1] ?? "";
		const framework = /^\/System\/(?:iOSSupport\/)?Library\/Frameworks\/(\w+)\.framework\//.exec(library)?.[1];
		if (name) return { name, framework };
	}

	let classVmaddr = resolvePointer(view, fieldFileOffset, rebaseMap, le, segments, is64Bit);
	if (is64Bit) classVmaddr = classVmaddr & POINTER_MASK;
	if (classVmaddr === 0n) return { name: "" };
	return { name: readClassNameAt(view, classVmaddr, segments, rebaseMap, le, is64Bit) || findSymbol(classVmaddr) };
}

// ── Class Parsing ────────────────────────────────────────────────────

/**
 * Parse a single class from its class_t file offset.
 * Returns null if the class cannot be parsed.
 *
 * class_t layout:
 *   64-bit: isa(8) + superclass(8) + cache(8) + vtable(8) + data(8) = 40 bytes
 *   32-bit: isa(4) + superclass(4) + cache(4) + vtable(4) + data(4) = 20 bytes
 *
 * class_ro_t layout:
 *   flags(4) + instanceStart(4) + instanceSize(4/8) + reserved(4) +
 *   ivarLayout(4/8) + name(4/8) + baseMethods(4/8) + ...
 */
function parseClass(
	view: DataView,
	classVmaddr: bigint,
	classFileOffset: number,
	segments: Segment64[],
	rebaseMap: Map<number, bigint>,
	le: boolean,
	is64Bit = true,
	classNames: ClassNames
): ObjCClass | null {
	const classSize = is64Bit ? CLASS_T_SIZE_64 : CLASS_T_SIZE_32;
	const dataOffset = is64Bit ? CLASS_T_DATA_OFFSET_64 : CLASS_T_DATA_OFFSET_32;
	const ptrSize = is64Bit ? POINTER_SIZE_64 : POINTER_SIZE_32;
	const roNameOffset = is64Bit ? CLASS_RO_NAME_OFFSET_64 : CLASS_RO_NAME_OFFSET_32;
	const roMethodsOffset = is64Bit ? CLASS_RO_METHODS_OFFSET_64 : CLASS_RO_METHODS_OFFSET_32;
	const roBaseProtocolsOffset = is64Bit ? CLASS_RO_BASEPROTOCOLS_OFFSET_64 : CLASS_RO_BASEPROTOCOLS_OFFSET_32;
	const roIvarsOffset = is64Bit ? CLASS_RO_IVARS_OFFSET_64 : CLASS_RO_IVARS_OFFSET_32;
	const roBasePropertiesOffset = is64Bit ? CLASS_RO_BASEPROPERTIES_OFFSET_64 : CLASS_RO_BASEPROPERTIES_OFFSET_32;
	const superclassOffset = is64Bit ? CLASS_T_SUPERCLASS_OFFSET_64 : CLASS_T_SUPERCLASS_OFFSET_32;

	// Read class_t.data pointer
	if (classFileOffset + classSize > view.byteLength) return null;

	const dataFieldOffset = classFileOffset + dataOffset;
	let dataVmaddr = resolvePointer(view, dataFieldOffset, rebaseMap, le, segments, is64Bit);
	dataVmaddr = dataVmaddr & (is64Bit ? POINTER_MASK : POINTER_MASK_32);

	if (dataVmaddr === 0n) return null;

	const roFileOffset = vmaddrToFileOffset(dataVmaddr, segments);
	if (roFileOffset === null) return null;

	// class_ro_t: need at least up to baseMethods
	const minRoSize = roMethodsOffset + ptrSize;
	if (roFileOffset + minRoSize > view.byteLength) return null;

	// name pointer within class_ro_t
	const nameFieldOffset = roFileOffset + roNameOffset;
	const nameVmaddr = resolvePointer(view, nameFieldOffset, rebaseMap, le, segments, is64Bit);
	if (nameVmaddr === 0n) return null;

	const nameFileOffset = vmaddrToFileOffset(nameVmaddr, segments);
	const className = nameFileOffset === null ? classNames.findSymbol(classVmaddr) : readString(view, nameFileOffset);
	if (className.length === 0) return null;

	// superclass pointer within class_t (in-file class or external bind)
	const superclass = resolveClassReference(
		view,
		classFileOffset + superclassOffset,
		segments,
		rebaseMap,
		le,
		is64Bit,
		classNames
	);

	const methods = parseMethodListField(view, roFileOffset + roMethodsOffset, segments, rebaseMap, le, is64Bit, true);

	const protocols = parseProtocolListField(
		view,
		roFileOffset + roBaseProtocolsOffset,
		segments,
		rebaseMap,
		le,
		is64Bit
	);

	// ivars within class_ro_t
	const ivars = parseIvarListField(view, roFileOffset + roIvarsOffset, segments, rebaseMap, le, is64Bit);

	// baseProperties within class_ro_t
	const properties = parsePropertyListField(
		view,
		roFileOffset + roBasePropertiesOffset,
		segments,
		rebaseMap,
		le,
		is64Bit
	);

	// Class methods from metaclass (isa pointer at offset 0)
	let isaVmaddr = resolvePointer(view, classFileOffset, rebaseMap, le, segments, is64Bit);
	// Only strip low bits on 64-bit (tagged isa)
	if (is64Bit) {
		isaVmaddr = isaVmaddr & POINTER_MASK;
	}
	if (isaVmaddr !== 0n) {
		const metaclassOff = vmaddrToFileOffset(isaVmaddr, segments);
		if (metaclassOff !== null && metaclassOff + classSize <= view.byteLength) {
			let metaDataVmaddr = resolvePointer(view, metaclassOff + dataOffset, rebaseMap, le, segments, is64Bit);
			metaDataVmaddr = metaDataVmaddr & (is64Bit ? POINTER_MASK : POINTER_MASK_32);
			if (metaDataVmaddr !== 0n) {
				const metaRoOff = vmaddrToFileOffset(metaDataVmaddr, segments);
				if (metaRoOff !== null && metaRoOff + minRoSize <= view.byteLength) {
					methods.push(
						...parseMethodListField(
							view,
							metaRoOff + roMethodsOffset,
							segments,
							rebaseMap,
							le,
							is64Bit,
							false
						)
					);
					properties.push(
						...parseClassPropertyListField(
							view,
							metaRoOff + roBasePropertiesOffset,
							segments,
							rebaseMap,
							le,
							is64Bit
						)
					);
				}
			}
		}
	}

	return {
		name: className,
		...(superclass.name && { superclass: superclass.name }),
		...(superclass.framework && { superclassFramework: superclass.framework }),
		methods,
		...(protocols.length > 0 && { protocols }),
		...(properties.length > 0 && { properties }),
		...(ivars.length > 0 && { ivars })
	};
}

// ── Category Parsing ─────────────────────────────────────────────────

/**
 * Parse `__objc_catlist` into decoded categories.
 *
 * category_t: name(ptr) + cls(ptr) + instanceMethods(ptr) + classMethods(ptr) +
 * protocols(ptr) + instanceProperties(ptr).
 */
function* parseCategories(
	view: DataView,
	sections: Section64[],
	segments: Segment64[],
	rebaseMap: Map<number, bigint>,
	le: boolean,
	is64Bit: boolean,
	classNames: ClassNames
): Steps<ObjCCategory[]> {
	const catlistSection = findObjCSection(sections, "__objc_catlist");
	if (!catlistSection) return [];

	const ptrSize = is64Bit ? POINTER_SIZE_64 : POINTER_SIZE_32;
	const clsOffset = is64Bit ? CATEGORY_CLS_OFFSET_64 : CATEGORY_CLS_OFFSET_32;
	const instMethodsOffset = is64Bit ? CATEGORY_INSTANCE_METHODS_OFFSET_64 : CATEGORY_INSTANCE_METHODS_OFFSET_32;
	const classMethodsOffset = is64Bit ? CATEGORY_CLASS_METHODS_OFFSET_64 : CATEGORY_CLASS_METHODS_OFFSET_32;
	const protocolsOffset = is64Bit ? CATEGORY_PROTOCOLS_OFFSET_64 : CATEGORY_PROTOCOLS_OFFSET_32;
	const instPropertiesOffset = is64Bit
		? CATEGORY_INSTANCE_PROPERTIES_OFFSET_64
		: CATEGORY_INSTANCE_PROPERTIES_OFFSET_32;

	const classPropertiesOffset = is64Bit ? CATEGORY_CLASS_PROPERTIES_OFFSET_64 : CATEGORY_CLASS_PROPERTIES_OFFSET_32;
	// objc_image_info: version(4) + flags(4)
	const imageInfo = findObjCSection(sections, "__objc_imageinfo");
	const imageInfoOffset = imageInfo
		? (vmaddrToFileOffset(imageInfo.addr, segments) ?? imageInfo.offset)
		: view.byteLength;
	const hasClassProperties =
		imageInfoOffset + 8 <= view.byteLength &&
		(view.getUint32(imageInfoOffset + 4, le) & IMAGE_INFO_CATEGORY_CLASS_PROPERTIES) !== 0;

	const sectionOffset = vmaddrToFileOffset(catlistSection.addr, segments) ?? catlistSection.offset;
	const pointerCount = Math.floor(Number(catlistSection.size) / ptrSize);

	const categories: ObjCCategory[] = [];

	for (let i = 0; i < pointerCount; i++) {
		if ((i & 7) === 0) yield;
		const ptrFileOffset = sectionOffset + i * ptrSize;
		if (ptrFileOffset + ptrSize > view.byteLength) break;

		let catVmaddr = resolvePointer(view, ptrFileOffset, rebaseMap, le, segments, is64Bit);
		if (is64Bit) catVmaddr = catVmaddr & POINTER_MASK;
		if (catVmaddr === 0n) continue;

		const catFileOffset = vmaddrToFileOffset(catVmaddr, segments);
		if (catFileOffset === null) continue;
		if (catFileOffset + ptrSize > view.byteLength) continue;

		// name pointer (field 0)
		const nameVmaddr = resolvePointer(view, catFileOffset, rebaseMap, le, segments, is64Bit);
		const nameFileOffset = nameVmaddr !== 0n ? vmaddrToFileOffset(nameVmaddr, segments) : null;
		const name = nameFileOffset !== null ? readString(view, nameFileOffset) : "";
		if (name.length === 0) continue;

		const cls = resolveClassReference(
			view,
			catFileOffset + clsOffset,
			segments,
			rebaseMap,
			le,
			is64Bit,
			classNames
		);

		const methods = [
			...parseMethodListField(view, catFileOffset + instMethodsOffset, segments, rebaseMap, le, is64Bit, true),
			...parseMethodListField(view, catFileOffset + classMethodsOffset, segments, rebaseMap, le, is64Bit, false)
		];

		const properties = parsePropertyListField(
			view,
			catFileOffset + instPropertiesOffset,
			segments,
			rebaseMap,
			le,
			is64Bit
		);
		if (hasClassProperties) {
			properties.push(
				...parseClassPropertyListField(
					view,
					catFileOffset + classPropertiesOffset,
					segments,
					rebaseMap,
					le,
					is64Bit
				)
			);
		}

		const protocols = parseProtocolListField(
			view,
			catFileOffset + protocolsOffset,
			segments,
			rebaseMap,
			le,
			is64Bit
		);

		categories.push({
			name,
			className: cls.name || "?",
			...(cls.framework && { classFramework: cls.framework }),
			methods,
			properties,
			protocols
		});
	}

	return categories;
}

// ── Protocol Parsing ─────────────────────────────────────────────────

/**
 * Parse a protocol_list_t structure at a given file offset.
 * Returns array of protocol names.
 *
 * protocol_list_t layout:
 *   count (pointer-sized for alignment) + [protocol_t* array]
 */
function parseProtocolListAt(
	view: DataView,
	listFileOffset: number,
	segments: Segment64[],
	rebaseMap: Map<number, bigint>,
	le: boolean,
	is64Bit: boolean
): string[] {
	const ptrSize = is64Bit ? POINTER_SIZE_64 : POINTER_SIZE_32;
	const protoNameOffset = is64Bit ? PROTOCOL_NAME_OFFSET_64 : PROTOCOL_NAME_OFFSET_32;

	// Read count (pointer-sized)
	if (listFileOffset + ptrSize > view.byteLength) return [];

	const count = is64Bit ? Number(view.getBigUint64(listFileOffset, le)) : view.getUint32(listFileOffset, le);

	if (count === 0 || count > 10_000) return [];

	const protocols: string[] = [];
	const arrayStart = listFileOffset + ptrSize;

	for (let i = 0; i < count; i++) {
		const ptrOffset = arrayStart + i * ptrSize;
		if (ptrOffset + ptrSize > view.byteLength) break;

		let protoVmaddr = resolvePointer(view, ptrOffset, rebaseMap, le, segments, is64Bit);
		if (is64Bit) {
			protoVmaddr = protoVmaddr & POINTER_MASK;
		}
		if (protoVmaddr === 0n) continue;

		const protoFileOffset = vmaddrToFileOffset(protoVmaddr, segments);
		if (protoFileOffset === null) continue;

		// protocol_t.mangledName
		if (protoFileOffset + protoNameOffset + ptrSize > view.byteLength) continue;

		const nameVmaddr = resolvePointer(view, protoFileOffset + protoNameOffset, rebaseMap, le, segments, is64Bit);
		if (nameVmaddr === 0n) continue;

		const nameFileOffset = vmaddrToFileOffset(nameVmaddr, segments);
		if (nameFileOffset === null) continue;

		const name = readString(view, nameFileOffset);
		if (name.length > 0) protocols.push(name);
	}

	return protocols;
}

/**
 * Parse a single protocol_t structure to extract its full details.
 */
function parseProtocolDetail(
	view: DataView,
	protoFileOffset: number,
	segments: Segment64[],
	rebaseMap: Map<number, bigint>,
	le: boolean,
	is64Bit: boolean
): ObjCProtocol | null {
	const ptrSize = is64Bit ? POINTER_SIZE_64 : POINTER_SIZE_32;
	const nameOffset = is64Bit ? PROTOCOL_NAME_OFFSET_64 : PROTOCOL_NAME_OFFSET_32;
	const protocolsOffset = is64Bit ? PROTOCOL_PROTOCOLS_OFFSET_64 : PROTOCOL_PROTOCOLS_OFFSET_32;
	const instMethodsOffset = is64Bit ? PROTOCOL_INSTANCE_METHODS_OFFSET_64 : PROTOCOL_INSTANCE_METHODS_OFFSET_32;
	const classMethodsOffset = is64Bit ? PROTOCOL_CLASS_METHODS_OFFSET_64 : PROTOCOL_CLASS_METHODS_OFFSET_32;
	const optInstMethodsOffset = is64Bit
		? PROTOCOL_OPT_INSTANCE_METHODS_OFFSET_64
		: PROTOCOL_OPT_INSTANCE_METHODS_OFFSET_32;
	const optClassMethodsOffset = is64Bit ? PROTOCOL_OPT_CLASS_METHODS_OFFSET_64 : PROTOCOL_OPT_CLASS_METHODS_OFFSET_32;
	const propertiesOffset = is64Bit ? PROTOCOL_INSTANCE_PROPERTIES_OFFSET_64 : PROTOCOL_INSTANCE_PROPERTIES_OFFSET_32;

	// Read name
	if (protoFileOffset + nameOffset + ptrSize > view.byteLength) return null;
	const nameVmaddr = resolvePointer(view, protoFileOffset + nameOffset, rebaseMap, le, segments, is64Bit);
	if (nameVmaddr === 0n) return null;
	const nameFileOffset = vmaddrToFileOffset(nameVmaddr, segments);
	if (nameFileOffset === null) return null;
	const name = readString(view, nameFileOffset);
	if (name.length === 0) return null;

	// One array of extended types covers the four method lists, in the order they are read below
	const sizeOffset = protoFileOffset + (is64Bit ? PROTOCOL_SIZE_OFFSET_64 : PROTOCOL_SIZE_OFFSET_32);
	const size = sizeOffset + 4 <= view.byteLength ? view.getUint32(sizeOffset, le) : 0;
	const extendedTypesOffset = is64Bit ? PROTOCOL_EXTENDED_TYPES_OFFSET_64 : PROTOCOL_EXTENDED_TYPES_OFFSET_32;
	const classPropertiesOffset = is64Bit ? PROTOCOL_CLASS_PROPERTIES_OFFSET_64 : PROTOCOL_CLASS_PROPERTIES_OFFSET_32;
	const extendedTypes =
		size >= extendedTypesOffset + ptrSize
			? resolveListField(view, protoFileOffset + extendedTypesOffset, segments, rebaseMap, le, is64Bit)
			: null;
	let extendedIndex = 0;

	const parseMethodsAt = (offset: number, isInstance: boolean): ObjCMethod[] => {
		const list = resolveListField(view, protoFileOffset + offset, segments, rebaseMap, le, is64Bit);
		if (!list || list.fileOffset + 8 > view.byteLength) return [];
		const count = view.getUint32(list.fileOffset + 4, le);
		if (count > 100_000) return [];
		const types: string[] = [];
		for (let i = 0; extendedTypes && i < count; i++) {
			const entry = extendedTypes.fileOffset + extendedIndex++ * ptrSize;
			const string = resolveListField(view, entry, segments, rebaseMap, le, is64Bit);
			types.push(string ? readString(view, string.fileOffset) : "");
		}
		return parseMethodList(view, list.fileOffset, segments, rebaseMap, le, list.vmaddr, isInstance, is64Bit, types);
	};

	return {
		name,
		protocols: parseProtocolListField(view, protoFileOffset + protocolsOffset, segments, rebaseMap, le, is64Bit),
		properties: [
			...parsePropertyListField(view, protoFileOffset + propertiesOffset, segments, rebaseMap, le, is64Bit),
			...(size >= classPropertiesOffset + ptrSize
				? parseClassPropertyListField(
						view,
						protoFileOffset + classPropertiesOffset,
						segments,
						rebaseMap,
						le,
						is64Bit
					)
				: [])
		],
		instanceMethods: parseMethodsAt(instMethodsOffset, true),
		classMethods: parseMethodsAt(classMethodsOffset, false),
		optionalInstanceMethods: parseMethodsAt(optInstMethodsOffset, true),
		optionalClassMethods: parseMethodsAt(optClassMethodsOffset, false)
	};
}

/**
 * Parse __objc_protolist to extract protocol names and details.
 */
function* parseProtocolsWithDetails(
	view: DataView,
	sections: Section64[],
	segments: Segment64[],
	rebaseMap: Map<number, bigint>,
	le: boolean,
	is64Bit: boolean
): Steps<{ names: string[]; details: ObjCProtocol[] }> {
	const protolistSection = findObjCSection(sections, "__objc_protolist");
	if (!protolistSection) return { names: [], details: [] };

	const ptrSize = is64Bit ? POINTER_SIZE_64 : POINTER_SIZE_32;
	const sectionOffset = vmaddrToFileOffset(protolistSection.addr, segments) ?? protolistSection.offset;
	const sectionSize = Number(protolistSection.size);
	const pointerCount = Math.floor(sectionSize / ptrSize);

	const names: string[] = [];
	const details: ObjCProtocol[] = [];

	for (let i = 0; i < pointerCount; i++) {
		if ((i & 7) === 0) yield;
		const ptrFileOffset = sectionOffset + i * ptrSize;
		if (ptrFileOffset + ptrSize > view.byteLength) break;

		let protoVmaddr = resolvePointer(view, ptrFileOffset, rebaseMap, le, segments, is64Bit);
		if (is64Bit) {
			protoVmaddr = protoVmaddr & POINTER_MASK;
		}
		if (protoVmaddr === 0n) continue;

		const protoFileOffset = vmaddrToFileOffset(protoVmaddr, segments);
		if (protoFileOffset === null) continue;

		const proto = parseProtocolDetail(view, protoFileOffset, segments, rebaseMap, le, is64Bit);
		if (proto) {
			names.push(proto.name);
			details.push(proto);
		}
	}

	return { names, details };
}

// ── Main Entry Point ─────────────────────────────────────────────────

/**
 * Extract Objective-C class names, method selectors, and protocol names
 * from a Mach-O binary.
 *
 * @param buffer       The raw Mach-O file buffer
 * @param sections     All Section64 entries from parsed segments
 * @param segments     All Segment64 entries from load commands
 * @param rebaseMap    Chained fixups rebase map (file offset → resolved vmaddr)
 * @param littleEndian Byte order of the binary
 * @param is64Bit      Whether this is a 64-bit Mach-O (affects pointer sizes and struct offsets)
 * @param bindMap      Chained fixup bind map (file offset → import), used to name
 *                     external superclasses and category target classes
 */
export function* extractObjCMetadata(
	buffer: ArrayBuffer,
	sections: Section64[],
	segments: Segment64[],
	rebaseMap: Map<number, bigint>,
	littleEndian: boolean,
	is64Bit: boolean = true,
	bindMap?: ClassNames["bindMap"],
	libraries: string[] = [],
	symbols: readonly { name: string; address: bigint }[] = []
): Steps<ObjCMetadata> {
	const classNames: ClassNames = { bindMap, libraries, findSymbol: createClassSymbolLookup(symbols) };
	const view = new DataView(buffer);
	const le = littleEndian;
	const ptrSize = is64Bit ? POINTER_SIZE_64 : POINTER_SIZE_32;

	const result: ObjCMetadata = {
		classes: [],
		categories: [],
		protocols: [],
		protocolDetails: []
	};

	// Step 1: Find __objc_classlist section
	const classlistSection = findObjCSection(sections, "__objc_classlist");

	if (classlistSection) {
		// Use vmaddr→fileoff mapping instead of section.offset, because
		// dyld_shared_cache extracted binaries have stale section offsets.
		const sectionOffset = vmaddrToFileOffset(classlistSection.addr, segments) ?? classlistSection.offset;
		const sectionSize = Number(classlistSection.size);
		const pointerCount = Math.floor(sectionSize / ptrSize);

		// Step 2: For each pointer in __objc_classlist
		for (let i = 0; i < pointerCount; i++) {
			if ((i & 7) === 0) yield;
			const ptrFileOffset = sectionOffset + i * ptrSize;
			if (ptrFileOffset + ptrSize > view.byteLength) break;

			// Resolve the pointer (may be a chained fixup)
			let classVmaddr = resolvePointer(view, ptrFileOffset, rebaseMap, le, segments, is64Bit);
			// Only strip low 3 flag bits on 64-bit (tagged pointers)
			if (is64Bit) {
				classVmaddr = classVmaddr & POINTER_MASK;
			}

			if (classVmaddr === 0n) continue;

			// Convert vmaddr to file offset
			const classFileOffset = vmaddrToFileOffset(classVmaddr, segments);
			if (classFileOffset === null) continue;

			// Steps 3-5: Parse the class
			const cls = parseClass(view, classVmaddr, classFileOffset, segments, rebaseMap, le, is64Bit, classNames);
			if (cls) {
				result.classes.push(cls);
			}
		}
	}

	// Step 6: Parse categories from __objc_catlist
	result.categories = yield* parseCategories(view, sections, segments, rebaseMap, le, is64Bit, classNames);

	// Step 7: Parse protocols with details
	const protoResult = yield* parseProtocolsWithDetails(view, sections, segments, rebaseMap, le, is64Bit);
	result.protocols = protoResult.names;
	result.protocolDetails = protoResult.details;

	return result;
}
