/**
 * Turns a library in a dyld_shared_cache back into a Mach-O file of its own.
 *
 * Building a cache takes libraries apart. Their segments are spread over it, pointers are packed
 * (see `slide-info.ts`), imports become pointers into other libraries, and names of classes, methods
 * and types move into a pool that all of them share, as do protocols. Method lists get the methods
 * of categories added. This puts back what the parsers need to read the library like any other:
 * plain pointers, bind opcodes for the imports, and a segment with what it uses of the shared pool.
 * Everything keeps the address it has in the cache.
 */

import {
	LC_CODE_SIGNATURE,
	LC_DYLD_CHAINED_FIXUPS,
	LC_DYLD_EXPORTS_TRIE,
	LC_DYLD_INFO,
	LC_DYLD_INFO_ONLY,
	LC_DYSYMTAB,
	LC_FUNCTION_STARTS,
	LC_SEGMENT,
	LC_SEGMENT_64,
	LC_SYMTAB
} from "../parser/load-commands";
import type { CacheImage, DyldCache } from "./cache-file";
import type { ImageIndex, ImageLayout, ImageSection, ImageSegment } from "./image-index";

const PAGE_SIZE = 0x4000;
const LC_DATA_IN_CODE = 0x29;
const LC_SEGMENT_SPLIT_INFO = 0x1e;
const LC_DYLIB_CODE_SIGN_DRS = 0x2b;
const LC_LINKER_OPTIMIZATION_HINT = 0x2e;
const LC_ATOM_INFO = 0x36;
const LC_FUNCTION_VARIANTS = 0x37;
const LC_FUNCTION_VARIANT_FIXUPS = 0x38;

/** Written anew, or about data in __LINKEDIT that is left out. */
const DROPPED_COMMANDS = new Set([
	LC_SEGMENT,
	LC_SEGMENT_64,
	LC_SYMTAB,
	LC_DYSYMTAB,
	LC_DYLD_INFO,
	LC_DYLD_INFO_ONLY,
	LC_DYLD_EXPORTS_TRIE,
	LC_DYLD_CHAINED_FIXUPS,
	LC_FUNCTION_STARTS,
	LC_CODE_SIGNATURE,
	LC_DATA_IN_CODE,
	LC_SEGMENT_SPLIT_INFO,
	LC_DYLIB_CODE_SIGN_DRS,
	LC_LINKER_OPTIMIZATION_HINT,
	LC_ATOM_INFO,
	LC_FUNCTION_VARIANTS,
	LC_FUNCTION_VARIANT_FIXUPS
]);

/** Zero-fill sections, which have no place in the file. */
const ZEROFILL_TYPES = new Set([0x1, 0xc, 0x12]);
const S_CSTRING_LITERALS = 0x2;

/** What the cache replaced the names of local symbols it moved elsewhere with. */
const REDACTED = Buffer.from("<redacted>");

// method_list_t: a relative list, whose names, and types, are offsets from the selector base
const LIST_IS_RELATIVE = 0x80000000;
const NAMES_ARE_DIRECT = 0x40000000;
const TYPES_ARE_DIRECT = 0x20000000;
const LIST_ENTRY_SIZE_MASK = 0xfffc;
const LIST_HEADER_SIZE = 8;
const RELATIVE_METHOD_SIZE = 12;
/** An entry of a list of method lists: 16 bits for the image, 48 for the distance to its list. */
const LIST_LIST_ENTRY_SIZE = 8;
const MAX_LISTS = 10_000;

/** Sections whose pointers may lead to one of the protocols all libraries share. */
const PROTOCOL_USERS = new Set(["__objc_const", "__objc_data", "__objc_protorefs", "__objc_protolist"]);
/** Sections with classes, whose method lists may have become lists of lists. */
const LIST_USERS = new Set(["__objc_const", "__objc_data", "__data"]);

/** Tables libobjc has for all classes in the cache, with hundreds of thousands of pointers to them. */
const SHARED_TABLES = /^__objc_opt_/;

// Bind opcodes
const BIND_SET_ORDINAL_ULEB = 0x20;
const BIND_SET_SPECIAL_ORDINAL = 0x30;
const BIND_SET_SYMBOL = 0x40;
const BIND_SET_TYPE_POINTER = 0x51;
const BIND_SET_SEGMENT_AND_OFFSET = 0x70;
const BIND_DO_BIND = 0x90;
/** Look for the symbol in every library: it is in none that this one links itself. */
const FLAT_LOOKUP = -2 & 0xf;

const align = (value: number, to: number): number => Math.ceil(value / to) * to;

function uleb(value: number): number[] {
	const bytes: number[] = [];
	let rest = value;
	do {
		const byte = rest % 0x80;
		rest = Math.floor(rest / 0x80);
		bytes.push(rest > 0 ? byte | 0x80 : byte);
	} while (rest > 0);
	return bytes;
}

/** Text as names and types are, but for a stray pointer to something else. */
function isText(bytes: Buffer): boolean {
	return bytes.every((byte) => byte >= 0x20 || byte === 0x09 || byte === 0x0a);
}

/** A section of the segment that is added, filled as the need arises. */
class PoolSection {
	readonly parts: Buffer[] = [];
	size = 0;
	/** Set once all sections are complete. */
	address = 0;
	private readonly known = new Map<number, number>();

	constructor(
		readonly name: string,
		readonly flags = 0
	) {}

	/** Add what is at an address in the cache, unless that was done before. Returns where in the section it is. */
	add(source: number, build: () => Buffer): number {
		let offset = this.known.get(source);
		if (offset === undefined) {
			offset = this.size;
			const bytes = build();
			this.parts.push(bytes);
			this.size += bytes.length;
			this.known.set(source, offset);
		}
		return offset;
	}
}

interface RebuiltSegment extends ImageSegment {
	/** Position of its load command among those for segments. */
	index: number;
	bytes: Buffer;
	/** Where its bytes go in the new file. */
	newOffset: number;
}

interface PoolReference {
	section: PoolSection;
	offset: number;
}

interface LinkEditPart {
	offset: number;
	size: number;
}

class ImageRebuilder {
	private readonly layout: ImageLayout;
	private readonly segments: RebuiltSegment[];
	private readonly methodNames = new PoolSection("__objc_methname", S_CSTRING_LITERALS);
	private readonly otherNames = new PoolSection("__objc_classname", S_CSTRING_LITERALS);
	private readonly methodTypes = new PoolSection("__objc_methtype", S_CSTRING_LITERALS);
	private readonly protocols = new PoolSection("__objc_protos");
	private readonly selectorRefs = new PoolSection("__objc_selrefs");
	/** Those with pointers last, as the strings before them can have any length. */
	private readonly pool = [this.methodNames, this.otherNames, this.methodTypes, this.protocols, this.selectorRefs];
	/** Pointers to the pool, by their address. */
	private readonly pointers: { at: number; to: PoolReference }[] = [];
	/** Distances to the pool in relative method lists, by their address. */
	private readonly distances: { at: number; to: PoolReference }[] = [];
	private readonly poolPointers: { in: PoolReference; to: PoolReference }[] = [];
	private readonly binds: { at: number; ordinal: number; name: string }[] = [];
	private readonly ordinals: Map<string, number>;
	private ownProtocols: Map<string, number> | null = null;
	private readonly pointerSize: number;

	constructor(
		private readonly cache: DyldCache,
		private readonly index: ImageIndex,
		private readonly image: CacheImage
	) {
		this.pointerSize = cache.pointerSize;
		this.layout = index.getLayout(image);
		this.segments = this.layout.segments
			.map((segment, i) => ({ ...segment, index: i, bytes: Buffer.alloc(0), newOffset: 0 }))
			// libobjc has the shared pool itself, in segments of over 100 MB
			.filter(({ name }) => name !== "__LINKEDIT" && !name.startsWith("__OBJC_R"));
		for (const segment of this.segments) {
			if (segment.fileSize === 0) continue;
			const bytes = cache.read(segment.address, segment.fileSize);
			if (!bytes) throw new Error(`Its segment ${segment.name} is missing`);
			segment.bytes = Buffer.from(bytes);
		}
		this.ordinals = new Map(this.layout.commands.libraries.map(({ name }, i) => [name, i + 1]));
	}

	build(): Buffer {
		for (const segment of this.segments) {
			if (!this.cache.isWritable(segment.address)) continue;
			this.cache.forEachPointer(segment.address, segment.fileSize, (at, target) => {
				this.setPointer(segment, at, this.resolve(segment, at, target));
			});
		}
		this.rebuildMethodLists();
		return this.write();
	}

	// ── Pointers ──────────────────────────────────────────────────────

	private findSegment(address: number): RebuiltSegment | undefined {
		return this.segments.find((segment) => address >= segment.address && address < segment.address + segment.size);
	}

	private putPointer(bytes: Buffer, offset: number, value: number): void {
		if (this.pointerSize === 8) bytes.writeBigUInt64LE(BigInt(value), offset);
		else bytes.writeUInt32LE(value >>> 0, offset);
	}

	private setPointer(segment: RebuiltSegment, at: number, value: number): void {
		this.putPointer(segment.bytes, at - segment.address, value);
	}

	/**
	 * What to put in the place of a pointer: the address it stands for where that is in this library.
	 * Otherwise zero, to be bound to a symbol or to become a pointer to the pool, or because there is
	 * nothing in this library that it could refer to.
	 */
	private resolve(segment: RebuiltSegment, at: number, target: number): number {
		// Pointers to classes and lists have flags in their low bits
		const address = target - (target % this.pointerSize);
		if (target === 0) return 0;
		const section = segment.sections.find((s) => at >= s.address && at < s.address + s.size)?.name ?? "";
		if (target % 2 === 1 && LIST_USERS.has(section)) {
			const list = this.findOwnMethodList(target - 1);
			if (list !== null) return list;
		}
		const { cache } = this;
		if (this.findSegment(address) || (SHARED_TABLES.test(section) && cache.isWritable(address))) return target;
		if (cache.isWritable(address) && PROTOCOL_USERS.has(section)) {
			const protocol = this.findProtocol(address);
			if (protocol !== null) {
				if (typeof protocol === "number") return protocol;
				this.pointers.push({ at, to: protocol });
				return 0;
			}
		}
		const exported = this.index.findExport(target, this.image);
		if (exported) {
			this.binds.push({
				at,
				ordinal: this.ordinals.get(exported.image.path) ?? FLAT_LOOKUP,
				name: exported.name
			});
			return 0;
		}
		if (cache.isWritable(address)) {
			const className = this.readClassName(address);
			if (className) this.binds.push({ at, ordinal: FLAT_LOOKUP, name: `_OBJC_CLASS_$_${className}` });
			return 0;
		}
		const text = cache.readString(target);
		if (text && isText(text)) {
			const names = section === "__objc_selrefs" ? this.methodNames : this.otherNames;
			this.pointers.push({ at, to: this.addString(names, target, text) });
		}
		return 0;
	}

	private addString(section: PoolSection, source: number, text: Buffer): PoolReference {
		return { section, offset: section.add(source, () => Buffer.concat([text, Buffer.alloc(1)])) };
	}

	/**
	 * The cache adds the methods of categories to those of a class with a list of method lists.
	 * Returns the one that the class came with, or null when this is no such list.
	 */
	private findOwnMethodList(address: number): number | null {
		const header = this.cache.read(address, LIST_HEADER_SIZE);
		if (header?.readUInt32LE(0) !== LIST_LIST_ENTRY_SIZE) return null;
		const count = header.readUInt32LE(4);
		if (count === 0 || count > MAX_LISTS) return null;
		const entries = this.cache.read(address + LIST_HEADER_SIZE, count * LIST_LIST_ENTRY_SIZE);
		if (!entries) return null;
		let own = 0;
		for (let i = 0; i < count; i++) {
			const at = i * LIST_LIST_ENTRY_SIZE;
			const list = address + LIST_HEADER_SIZE + at + Number(entries.readBigInt64LE(at) >> 16n);
			// Those of categories in this library come before that of the class
			if (this.findSegment(list)) own = list;
		}
		return own;
	}

	/** The name of the protocol at an address, or null when there is none. */
	private readProtocolName(address: number): string | null {
		const name = this.cache.readPointer(address + this.pointerSize);
		// A class has its superclass there
		if (name === 0 || this.cache.isWritable(name)) return null;
		const text = this.cache.readString(name);
		return text && text.length > 0 && isText(text) ? text.toString("utf8") : null;
	}

	/** This library's own copy of a shared protocol, or else a stand-in with nothing but its name. */
	private findProtocol(address: number): number | PoolReference | null {
		const name = this.readProtocolName(address);
		if (name === null) return null;
		if (!this.ownProtocols) {
			this.ownProtocols = new Map();
			for (const { sections, fileSize } of this.segments) {
				for (const list of sections.filter((section) => section.name === "__objc_protolist")) {
					for (let at = 0; at < Math.min(list.size, fileSize); at += this.pointerSize) {
						const own = this.cache.readPointer(list.address + at);
						const ownName = this.findSegment(own) ? this.readProtocolName(own) : null;
						if (ownName !== null) this.ownProtocols.set(ownName, own);
					}
				}
			}
		}
		const own = this.ownProtocols.get(name);
		if (own !== undefined) return own;
		const nameAddress = this.cache.readPointer(address + this.pointerSize);
		const standIn: PoolReference = {
			section: this.protocols,
			// protocol_t, with a size of zero for no optional fields
			offset: this.protocols.add(address, () => Buffer.alloc(this.pointerSize * 12))
		};
		this.poolPointers.push({
			in: { section: this.protocols, offset: standIn.offset + this.pointerSize },
			to: this.addString(this.otherNames, nameAddress, Buffer.from(name))
		});
		return standIn;
	}

	/** Follows class_t.data to class_ro_t.name. */
	private readClassName(address: number): string | null {
		const data = this.cache.readPointer(address + this.pointerSize * 4);
		if (data === 0) return null;
		const name = this.cache.readPointer(data - (data % this.pointerSize) + (this.pointerSize === 8 ? 24 : 16));
		const text = name === 0 || this.cache.isWritable(name) ? null : this.cache.readString(name);
		return text && text.length > 0 && isText(text) ? text.toString("utf8") : null;
	}

	// ── Method lists ──────────────────────────────────────────────────

	/** Relative method lists have no pointers, but distances to names that are in the pool now. */
	private rebuildMethodLists(): void {
		for (const segment of this.segments) {
			for (const section of segment.sections) {
				if (section.name === "__objc_methlist") this.rebuildMethodListSection(segment, section);
			}
		}
	}

	private rebuildMethodListSection({ address, bytes }: RebuiltSegment, section: ImageSection): void {
		const end = Math.min(section.address - address + section.size, bytes.length);
		let at = section.address - address;
		while (at + LIST_HEADER_SIZE <= end) {
			const flags = bytes.readUInt32LE(at);
			const count = bytes.readUInt32LE(at + 4);
			const listEnd = at + LIST_HEADER_SIZE + count * RELATIVE_METHOD_SIZE;
			const isList = (flags & LIST_IS_RELATIVE) !== 0 && (flags & LIST_ENTRY_SIZE_MASK) === RELATIVE_METHOD_SIZE;
			if (!isList || listEnd > end) {
				at += 4;
				continue;
			}
			for (let method = at + LIST_HEADER_SIZE; method < listEnd; method += RELATIVE_METHOD_SIZE) {
				this.rebuildMethod(address + method, bytes.readInt32LE(method), bytes.readInt32LE(method + 4), flags);
			}
			// The names are references to selectors again
			bytes.writeUInt32LE((flags & ~(NAMES_ARE_DIRECT | TYPES_ARE_DIRECT)) >>> 0, at);
			at = align(listEnd, 8);
		}
	}

	private rebuildMethod(at: number, nameOffset: number, typesOffset: number, flags: number): void {
		const { selectorBase } = this.cache;
		const isDirect = (flags & NAMES_ARE_DIRECT) !== 0;
		const nameTarget = (selectorBase !== null && isDirect ? selectorBase : at) + nameOffset;
		if (isDirect || !this.findSegment(nameTarget)) {
			const name = isDirect ? nameTarget : this.cache.readPointer(nameTarget);
			const text = this.cache.readString(name);
			if (text && isText(text)) {
				const reference = this.selectorRefs.add(name, () => Buffer.alloc(this.pointerSize));
				this.poolPointers.push({
					in: { section: this.selectorRefs, offset: reference },
					to: this.addString(this.methodNames, name, text)
				});
				this.distances.push({ at, to: { section: this.selectorRefs, offset: reference } });
			}
		}
		const areTypesDirect = (flags & TYPES_ARE_DIRECT) !== 0 && selectorBase !== null;
		const types = (areTypesDirect ? selectorBase : at + 4) + typesOffset;
		if (this.findSegment(types)) return;
		const text = this.cache.readString(types);
		if (text && isText(text))
			this.distances.push({ at: at + 4, to: this.addString(this.methodTypes, types, text) });
	}

	// ── Writing ───────────────────────────────────────────────────────

	/** Gives the pool an address close to the code, clear of the library's own segments, and fills in what refers to it. */
	private placePool(): { address: number; bytes: Buffer } {
		const layOut = (start: number): number => {
			let address = start;
			for (const section of this.pool) {
				section.address = align(address, this.pointerSize);
				address = section.address + section.size;
			}
			return align(address, PAGE_SIZE);
		};
		let address = align(
			this.segments.reduce((end, s) => Math.max(end, s.name === "__TEXT" ? s.address + s.size : 0), 0),
			PAGE_SIZE
		);
		for (;;) {
			const end = layOut(address);
			const obstacle = this.segments.find((s) => s.address < end && s.address + s.size > address);
			if (!obstacle) break;
			address = align(obstacle.address + obstacle.size, PAGE_SIZE);
		}

		const bytes = Buffer.alloc(layOut(address) - address);
		for (const section of this.pool) {
			let offset = section.address - address;
			for (const part of section.parts) offset += part.copy(bytes, offset);
		}
		const addressOf = ({ section, offset }: PoolReference) => section.address + offset;
		for (const pointer of this.poolPointers)
			this.putPointer(bytes, addressOf(pointer.in) - address, addressOf(pointer.to));
		for (const { at, to } of this.pointers) this.setPointer(this.findSegment(at)!, at, addressOf(to));
		for (const { at, to } of this.distances) {
			const segment = this.findSegment(at)!;
			segment.bytes.writeInt32LE(addressOf(to) - at, at - segment.address);
		}
		return { address, bytes };
	}

	private buildBinds(): Buffer {
		const bytes: number[] = [];
		const chunks: Buffer[] = [];
		for (const { at, ordinal, name } of this.binds) {
			const segment = this.findSegment(at)!;
			if (ordinal === FLAT_LOOKUP) bytes.push(BIND_SET_SPECIAL_ORDINAL | FLAT_LOOKUP);
			else bytes.push(BIND_SET_ORDINAL_ULEB, ...uleb(ordinal));
			bytes.push(BIND_SET_SYMBOL, ...Buffer.from(name), 0, BIND_SET_TYPE_POINTER);
			const index = this.segments.indexOf(segment);
			bytes.push(BIND_SET_SEGMENT_AND_OFFSET | index, ...uleb(at - segment.address), BIND_DO_BIND);
			if (bytes.length > 0x10000) chunks.push(Buffer.from(bytes.splice(0)));
		}
		return Buffer.concat([...chunks, Buffer.from(bytes)]);
	}

	/** The symbols left in the cache's shared table for this library, and the local ones it keeps elsewhere. */
	private buildSymbols(): { symbols: Buffer; count: number; strings: Buffer } {
		const { symtabInfo } = this.layout.commands;
		const entries: Buffer[] = [];
		const strings: Buffer[] = [Buffer.alloc(1)];
		let stringsSize = 1;
		const add = (nlist: Buffer, name: Buffer): void => {
			if (name.equals(REDACTED)) return;
			const entry = Buffer.from(nlist);
			entry.writeUInt32LE(name.length === 0 ? 0 : stringsSize, 0);
			entries.push(entry);
			if (name.length === 0) return;
			strings.push(name, strings[0]!);
			stringsSize += name.length + 1;
		};
		const linkEdit = this.layout.segments.find((segment) => segment.name === "__LINKEDIT");
		if (symtabInfo && linkEdit) {
			const { symoff, nsyms, stroff } = symtabInfo;
			const start = linkEdit.address - linkEdit.fileOffset;
			this.cache.forEachSymbol(start + symoff, nsyms, start + stroff, add);
		}
		this.cache.forEachLocalSymbol(this.image, add);
		return { symbols: Buffer.concat(entries), count: entries.length, strings: Buffer.concat(strings) };
	}

	private write(): Buffer {
		const pool = this.placePool();
		const { header, commands } = this.layout;
		const headerSize = this.pointerSize === 8 ? 32 : 28;
		// Room for the commands there were and those that are added
		let offset = align(header.length + 0x400, PAGE_SIZE);
		const headerRoom = offset;
		for (const segment of this.segments) {
			segment.newOffset = offset;
			offset += align(segment.bytes.length, PAGE_SIZE);
		}
		const poolOffset = offset;
		const linkEditOffset = poolOffset + pool.bytes.length;

		const linkEditParts: Buffer[] = [];
		let linkEditSize = 0;
		const addPart = (bytes: Buffer | null): LinkEditPart => {
			if (!bytes || bytes.length === 0) return { offset: 0, size: 0 };
			const part = { offset: linkEditOffset + linkEditSize, size: bytes.length };
			const padded = Buffer.alloc(align(bytes.length, 8));
			bytes.copy(padded);
			linkEditParts.push(padded);
			linkEditSize += padded.length;
			return part;
		};
		const binds = addPart(this.buildBinds());
		const exports = addPart(this.index.readLinkEdit(this.layout, commands.exportTrieInfo));
		const functionStarts = addPart(this.index.readLinkEdit(this.layout, commands.functionStartsInfo));
		const table = this.buildSymbols();
		const symbols = addPart(table.symbols);
		const strings = addPart(table.strings);

		const words = (...values: number[]): Buffer => {
			const bytes = Buffer.alloc(values.length * 4);
			for (const [i, value] of values.entries()) bytes.writeUInt32LE(value >>> 0, i * 4);
			return bytes;
		};
		const original = [...splitCommands(header, headerSize)];
		const segmentCommands = original.filter(({ cmd }) => cmd === LC_SEGMENT || cmd === LC_SEGMENT_64);
		const newCommands: Buffer[] = this.segments.map((s) => this.moveSegment(segmentCommands[s.index]!.bytes, s));
		newCommands.push(this.buildPoolCommand(pool.address, poolOffset, pool.bytes.length));
		const linkEdit = this.layout.segments.findIndex((segment) => segment.name === "__LINKEDIT");
		if (linkEdit !== -1) {
			const command = Buffer.from(segmentCommands[linkEdit]!.bytes);
			this.putSegmentRange(command, align(linkEditSize, PAGE_SIZE), linkEditOffset, linkEditSize);
			newCommands.push(command);
		}
		newCommands.push(
			words(LC_DYLD_INFO_ONLY, 48, 0, 0, binds.offset, binds.size, 0, 0, 0, 0, exports.offset, exports.size),
			words(LC_SYMTAB, 24, symbols.offset, table.count, strings.offset, strings.size)
		);
		if (functionStarts.size > 0) {
			newCommands.push(words(LC_FUNCTION_STARTS, 16, functionStarts.offset, functionStarts.size));
		}
		newCommands.push(...original.filter(({ cmd }) => !DROPPED_COMMANDS.has(cmd)).map(({ bytes }) => bytes));

		const start = Buffer.alloc(headerRoom);
		const commandBytes = Buffer.concat(newCommands);
		header.copy(start, 0, 0, headerSize);
		start.writeUInt32LE(newCommands.length, 16);
		start.writeUInt32LE(commandBytes.length, 20);
		commandBytes.copy(start, headerSize);

		const file: Buffer[] = [start];
		for (const { bytes } of this.segments) {
			file.push(bytes, Buffer.alloc(align(bytes.length, PAGE_SIZE) - bytes.length));
		}
		return Buffer.concat([...file, pool.bytes, ...linkEditParts]);
	}

	/** Sets the size in memory, and the place in the file, of a segment command. */
	private putSegmentRange(command: Buffer, size: number, fileOffset: number, fileSize: number): void {
		const first = this.pointerSize === 8 ? 32 : 28;
		for (const [i, value] of [size, fileOffset, fileSize].entries()) {
			this.putPointer(command, first + i * this.pointerSize, value);
		}
	}

	private get sectionLayout(): { start: number; size: number; offsetField: number; flagsField: number } {
		return this.pointerSize === 8
			? { start: 72, size: 80, offsetField: 48, flagsField: 64 }
			: { start: 56, size: 68, offsetField: 40, flagsField: 56 };
	}

	private moveSegment(original: Buffer, segment: RebuiltSegment): Buffer {
		const command = Buffer.from(original);
		this.putSegmentRange(command, segment.size, segment.newOffset, segment.bytes.length);
		const { start, size, offsetField } = this.sectionLayout;
		for (const [i, section] of segment.sections.entries()) {
			const hasBytes = section.size > 0 && !ZEROFILL_TYPES.has(section.flags & 0xff);
			const offset = hasBytes ? segment.newOffset + section.address - segment.address : 0;
			command.writeUInt32LE(offset, start + i * size + offsetField);
		}
		return command;
	}

	private buildPoolCommand(address: number, fileOffset: number, size: number): Buffer {
		const { pointerSize } = this;
		const layout = this.sectionLayout;
		const command = Buffer.alloc(layout.start + this.pool.length * layout.size);
		command.writeUInt32LE(pointerSize === 8 ? LC_SEGMENT_64 : LC_SEGMENT, 0);
		command.writeUInt32LE(command.length, 4);
		// What the cache calls its pool
		command.write("__OBJC_RO", 8, "latin1");
		this.putPointer(command, 24, address);
		this.putSegmentRange(command, size, fileOffset, size);
		// Readable, and how many sections there are
		const protections = 24 + pointerSize * 4;
		command.writeUInt32LE(1, protections);
		command.writeUInt32LE(1, protections + 4);
		command.writeUInt32LE(this.pool.length, protections + 8);
		for (const [i, section] of this.pool.entries()) {
			const at = layout.start + i * layout.size;
			command.write(section.name, at, "latin1");
			// Where these sections were
			command.write("__TEXT", at + 16, "latin1");
			this.putPointer(command, at + 32, section.address);
			this.putPointer(command, at + 32 + pointerSize, section.size);
			command.writeUInt32LE(
				section.size > 0 ? fileOffset + section.address - address : 0,
				at + layout.offsetField
			);
			command.writeUInt32LE(section.flags, at + layout.flagsField);
		}
		return command;
	}
}

function* splitCommands(header: Buffer, headerSize: number): Generator<{ cmd: number; bytes: Buffer }> {
	let at = headerSize;
	for (let i = header.readUInt32LE(16); i > 0 && at + 8 <= header.length; i--) {
		const size = header.readUInt32LE(at + 4);
		if (size < 8 || at + size > header.length) return;
		yield { cmd: header.readUInt32LE(at), bytes: header.subarray(at, at + size) };
		at += size;
	}
}

/** The file that a library of the cache would be. `index` can be shared by all images of a cache. */
export function rebuildImage(cache: DyldCache, index: ImageIndex, image: CacheImage): Buffer {
	return new ImageRebuilder(cache, index, image).build();
}
