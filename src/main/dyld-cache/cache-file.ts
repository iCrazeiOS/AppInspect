/**
 * Reads a dyld_shared_cache: the file iOS and macOS ship their system libraries in.
 *
 * A cache is one file, or since iOS 15 a main file with sub-caches next to it. Its header grew
 * with each release and says how long it is, so a field exists only when the header reaches it.
 * All of it is addressed the way it is mapped into memory; nothing is read before it is asked
 * for, as a cache can be several gigabytes. Layouts are those of `dyld_cache_format.h`.
 *
 * Addresses are plain numbers: a cache never reaches 2^53.
 */

import * as fs from "node:fs";
import * as path from "node:path";
import { formatCount } from "../../shared/format";
import { parseSlideInfo, type SlideInfo } from "./slide-info";

const MAGIC = "dyld_v1";
const HEADER_READ_SIZE = 0x400;

// Offsets of header fields
const MAPPING_OFFSET = 0x10; // also the length of the header
const MAPPING_COUNT = 0x14;
const OLD_IMAGES_OFFSET = 0x18;
const OLD_IMAGES_COUNT = 0x1c;
const OLD_SLIDE_INFO_OFFSET = 0x38;
const OLD_SLIDE_INFO_SIZE = 0x40;
const LOCAL_SYMBOLS_OFFSET = 0x48;
const UUID_OFFSET = 0x58;
const MAPPING_WITH_SLIDE_OFFSET = 0x138;
const MAPPING_WITH_SLIDE_COUNT = 0x13c;
const SUB_CACHES_OFFSET = 0x188;
const SUB_CACHES_COUNT = 0x18c;
const SYMBOL_FILE_UUID = 0x190;
const IMAGES_OFFSET = 0x1c0;
const IMAGES_COUNT = 0x1c4;
const CACHE_SUB_TYPE = 0x1c8;
const OBJC_OPTS_OFFSET = 0x1d0;

const MAPPING_SIZE = 32;
const MAPPING_WITH_SLIDE_SIZE = 56;
const IMAGE_SIZE = 32;
const SUB_CACHE_SIZE = 56;
/** Before iOS 16 entries had no file name suffix: the files are numbered from 1. */
const OLD_SUB_CACHE_SIZE = 24;
const UUID_SIZE = 16;

/** `relativeMethodSelectorBaseAddressOffset` in the ObjC optimisation header, and in the one libobjc had before. */
const SELECTOR_BASE_OFFSET = 48;
const OLD_SELECTOR_BASE_OFFSET = 40;
const OLD_OBJC_OPT_VERSION = 16;

const PROT_WRITE = 2;

const BLOCK_SIZE = 0x10000;
const MAX_BLOCKS = 1024;
/** Files hold fewer blocks than this. */
const MAX_FILE_BLOCKS = 2 ** 32;
/** Longer than any name worth reading. */
const MAX_STRING = 0x10000;

export interface CacheImage {
	/** Where the library is installed, e.g. `/usr/lib/libobjc.A.dylib`. */
	path: string;
	/** Address of its Mach-O header. */
	address: number;
}

interface Mapping {
	fd: number;
	address: number;
	size: number;
	fileOffset: number;
	isWritable: boolean;
	slideInfoOffset: number;
	slideInfoSize: number;
	/** Undefined until needed. */
	slideInfo?: SlideInfo | null;
}

/** NUL-terminated strings somewhere in a file. */
interface StringTable {
	fd: number;
	offset: number;
	size: number;
}

/** `nlist` is the entry in the symbol table. Neither buffer is to be changed. */
type SymbolCallback = (nlist: Buffer, name: Buffer) => void;

/** Where a cache keeps the local symbols it took out of its images. */
interface LocalSymbols {
	fd: number;
	nlistOffset: number;
	strings: StringTable;
	/** First symbol and count of each image, by its offset in the cache. */
	images: Map<number, { first: number; count: number }>;
	isByAddress: boolean;
}

function readAt(fd: number, offset: number, size: number): Buffer {
	const buffer = Buffer.alloc(size);
	let read = 0;
	while (read < size) {
		const count = fs.readSync(fd, buffer, read, size - read, offset + read);
		if (count === 0) break;
		read += count;
	}
	return read === size ? buffer : buffer.subarray(0, read);
}

function cString(buffer: Buffer, offset = 0): string {
	const end = buffer.indexOf(0, offset);
	return buffer.toString("utf8", offset, end === -1 ? buffer.length : end);
}

const u64 = (buffer: Buffer, offset: number): number => Number(buffer.readBigUInt64LE(offset));

/** Whether a file starts like a dyld_shared_cache or a part of one. */
export function isDyldCacheMagic(head: Buffer): boolean {
	return head.toString("latin1", 0, MAGIC.length) === MAGIC;
}

/**
 * The main file of the cache that `filePath` belongs to: `dyld_shared_cache_arm64e` for
 * `dyld_shared_cache_arm64e.03`. The path itself when there is no such file.
 */
export function findMainCacheFile(filePath: string): string {
	const name = path.basename(filePath);
	const dot = name.indexOf(".");
	if (dot <= 0) return filePath;
	// The main file of a development cache has a suffix of its own
	for (const suffix of name.includes(".development") ? [".development", ""] : [""]) {
		const main = path.join(path.dirname(filePath), name.slice(0, dot) + suffix);
		if (main !== filePath && fs.existsSync(main)) return main;
	}
	return filePath;
}

export class DyldCache {
	/** Every library once, although some have a second path. */
	readonly images: CacheImage[] = [];
	/** Other paths of an image, by path. */
	private readonly aliases = new Map<string, CacheImage>();
	readonly is64Bit: boolean;
	/** Address the cache starts at. */
	readonly baseAddress: number;
	/** The file that has the names of local symbols, when it is not there. */
	readonly missingSymbolsFile: string | null = null;
	/** What relative method lists give the names of methods from; null when they do so by other means. */
	readonly selectorBase: number | null;
	private readonly mappings: Mapping[] = [];
	private readonly openFiles: number[] = [];
	private readonly blocks = new Map<number, Buffer>();
	private readonly localSymbols: LocalSymbols | null = null;

	/** Opens a cache by its main file, with all its sub-caches. Throws when one is missing. Call `close` when done. */
	constructor(readonly filePath: string) {
		try {
			const { fd, header } = this.openPart(filePath);
			const architecture = header.toString("latin1", MAGIC.length, 16).replace(/[\0 ]/g, "");
			this.is64Bit = architecture.includes("64") && architecture !== "arm64_32";
			const has = (offset: number) => header.readUInt32LE(MAPPING_OFFSET) > offset;

			const hasOldTable = header.readUInt32LE(OLD_IMAGES_OFFSET) !== 0 || !has(IMAGES_COUNT);
			this.readImages(
				fd,
				header.readUInt32LE(hasOldTable ? OLD_IMAGES_OFFSET : IMAGES_OFFSET),
				header.readUInt32LE(hasOldTable ? OLD_IMAGES_COUNT : IMAGES_COUNT)
			);
			if (this.images.length === 0)
				throw new Error(`${path.basename(filePath)} is only a part of a dyld_shared_cache`);

			if (has(SUB_CACHES_COUNT)) this.openSubCaches(fd, header, has(CACHE_SUB_TYPE));
			const symbolFileUuid = header.subarray(SYMBOL_FILE_UUID, SYMBOL_FILE_UUID + UUID_SIZE);
			if (has(SYMBOL_FILE_UUID) && symbolFileUuid.some((byte) => byte !== 0)) {
				const symbolsFile = `${this.familyPath()}.symbols`;
				if (fs.existsSync(symbolsFile)) {
					const symbols = this.openPart(symbolsFile, symbolFileUuid, false);
					this.localSymbols = readLocalSymbols(symbols.fd, symbols.header, true);
				} else this.missingSymbolsFile = symbolsFile;
			} else this.localSymbols = readLocalSymbols(fd, header, !hasOldTable);

			this.mappings.sort((a, b) => a.address - b.address);
			this.baseAddress = this.mappings[0]?.address ?? 0;
			this.selectorBase = this.findSelectorBase(header, has(OBJC_OPTS_OFFSET));
		} catch (err) {
			this.close();
			// From reading outside a buffer, or one of an impossible size
			throw err instanceof RangeError ? new Error("The dyld_shared_cache is damaged") : err;
		}
	}

	close(): void {
		for (const fd of this.openFiles.splice(0)) fs.closeSync(fd);
		this.blocks.clear();
	}

	/** The image installed at a path. */
	findImage(installPath: string): CacheImage | undefined {
		return this.images.find((image) => image.path === installPath) ?? this.aliases.get(installPath);
	}

	// ── Opening ───────────────────────────────────────────────────────

	private openPart(filePath: string, uuid?: Buffer, isMapped = true): { fd: number; header: Buffer } {
		const fd = fs.openSync(filePath, "r");
		this.openFiles.push(fd);
		const header = Buffer.alloc(HEADER_READ_SIZE);
		readAt(fd, 0, HEADER_READ_SIZE).copy(header);
		if (!isDyldCacheMagic(header)) throw new Error(`${path.basename(filePath)} is not a dyld_shared_cache`);
		if (uuid && !header.subarray(UUID_OFFSET, UUID_OFFSET + UUID_SIZE).equals(uuid)) {
			throw new Error(`${path.basename(filePath)} belongs to another build of the cache`);
		}
		if (isMapped) this.readMappings(fd, header);
		return { fd, header };
	}

	/** A table of the header, which has to be in the file in full. */
	private readTable(fd: number, offset: number, count: number, entrySize: number): Buffer {
		const size = count * entrySize;
		if (offset + size > fs.fstatSync(fd).size) throw new Error("The dyld_shared_cache is cut short");
		return readAt(fd, offset, size);
	}

	private readMappings(fd: number, header: Buffer): void {
		const headerSize = header.readUInt32LE(MAPPING_OFFSET);
		const count = headerSize > MAPPING_WITH_SLIDE_COUNT ? header.readUInt32LE(MAPPING_WITH_SLIDE_COUNT) : 0;
		if (count > 0) {
			const offset = header.readUInt32LE(MAPPING_WITH_SLIDE_OFFSET);
			const table = this.readTable(fd, offset, count, MAPPING_WITH_SLIDE_SIZE);
			for (let at = 0; at < table.length; at += MAPPING_WITH_SLIDE_SIZE) {
				this.mappings.push({
					fd,
					address: u64(table, at),
					size: u64(table, at + 8),
					fileOffset: u64(table, at + 16),
					slideInfoOffset: u64(table, at + 24),
					slideInfoSize: u64(table, at + 32),
					isWritable: (table.readUInt32LE(at + 48) & PROT_WRITE) !== 0
				});
			}
			return;
		}
		// Before iOS 14 there was one writable mapping, whose slide info the header points at
		const table = this.readTable(fd, headerSize, header.readUInt32LE(MAPPING_COUNT), MAPPING_SIZE);
		for (let at = 0; at < table.length; at += MAPPING_SIZE) {
			const isWritable = (table.readUInt32LE(at + 24) & PROT_WRITE) !== 0;
			this.mappings.push({
				fd,
				address: u64(table, at),
				size: u64(table, at + 8),
				fileOffset: u64(table, at + 16),
				slideInfoOffset: u64(header, OLD_SLIDE_INFO_OFFSET),
				slideInfoSize: isWritable ? u64(header, OLD_SLIDE_INFO_SIZE) : 0,
				isWritable
			});
		}
	}

	private readImages(fd: number, offset: number, count: number): void {
		const table = this.readTable(fd, offset, count, IMAGE_SIZE);
		const pathOffsets: number[] = [];
		for (let at = 0; at < table.length; at += IMAGE_SIZE) pathOffsets.push(table.readUInt32LE(at + 24));
		// The paths are next to each other
		const start = pathOffsets.reduce((a, b) => Math.min(a, b), Number.POSITIVE_INFINITY);
		const end = pathOffsets.reduce((a, b) => Math.max(a, b), 0);
		const paths =
			count > 0 ? readAt(fd, start, Math.min(end - start + 1024, fs.fstatSync(fd).size - start)) : table;
		const byAddress = new Map<number, CacheImage>();
		for (const [i, pathOffset] of pathOffsets.entries()) {
			const image = { path: cString(paths, pathOffset - start), address: u64(table, i * IMAGE_SIZE) };
			const known = byAddress.get(image.address);
			if (known) {
				this.aliases.set(image.path, known);
				continue;
			}
			byAddress.set(image.address, image);
			this.images.push(image);
		}
	}

	/** What the names of the other files start with: that of the main one, but for a development cache. */
	private familyPath(): string {
		return this.filePath.replace(/\.development$/, "");
	}

	private openSubCaches(fd: number, header: Buffer, hasSuffixes: boolean): void {
		const count = header.readUInt32LE(SUB_CACHES_COUNT);
		if (count === 0) return;
		const entrySize = hasSuffixes ? SUB_CACHE_SIZE : OLD_SUB_CACHE_SIZE;
		const table = this.readTable(fd, header.readUInt32LE(SUB_CACHES_OFFSET), count, entrySize);
		const parts = Array.from({ length: count }, (_, i) => {
			const entry = table.subarray(i * entrySize, (i + 1) * entrySize);
			const suffix = hasSuffixes ? cString(entry.subarray(OLD_SUB_CACHE_SIZE)) : `.${i + 1}`;
			if (!/^\.[\w.]+$/.test(suffix))
				throw new Error("The dyld_shared_cache has a sub-cache without a usable name");
			return {
				filePath: (hasSuffixes ? this.familyPath() : this.filePath) + suffix,
				uuid: entry.subarray(0, UUID_SIZE)
			};
		});
		const missing = parts
			.filter((part) => !fs.existsSync(part.filePath))
			.map((part) => path.basename(part.filePath));
		if (missing.length > 0) {
			const names =
				missing.length > 3
					? `${missing.slice(0, 3).join(", ")} and ${missing.length - 3} more`
					: missing.join(", ");
			throw new Error(
				`This dyld_shared_cache is split into ${formatCount(count + 1, "file")}, which have to be in one folder. Missing: ${names}`
			);
		}
		for (const part of parts) this.openPart(part.filePath, part.uuid);
	}

	private findSelectorBase(header: Buffer, hasObjCOpts: boolean): number | null {
		const read = (address: number, offset: number): number | null => {
			const base = Number(this.read(address + offset, 8)?.readBigInt64LE() ?? 0n);
			return base === 0 ? null : base;
		};
		if (hasObjCOpts) {
			const offset = u64(header, OBJC_OPTS_OFFSET);
			const base = offset === 0 ? null : read(this.baseAddress + offset, SELECTOR_BASE_OFFSET);
			if (base !== null) return this.baseAddress + base;
		}
		const libobjc = this.findImage("/usr/lib/libobjc.A.dylib");
		const options = libobjc && this.findSection(libobjc, "__objc_opt_ro");
		if (!options || (this.readUInt32(options.address) ?? 0) < OLD_OBJC_OPT_VERSION) return null;
		const base =
			options.size >= OLD_SELECTOR_BASE_OFFSET + 8 ? read(options.address, OLD_SELECTOR_BASE_OFFSET) : null;
		return base === null ? null : options.address + base;
	}

	/** Finds a section by name in the load commands, which are not worth parsing in full for that. */
	private findSection(image: CacheImage, name: string): { address: number; size: number } | null {
		const commands = this.readImageHeader(image);
		const at = commands.indexOf(`${name}\0`, 0, "latin1");
		if (at === -1) return null;
		return this.is64Bit
			? { address: u64(commands, at + 32), size: u64(commands, at + 40) }
			: { address: commands.readUInt32LE(at + 32), size: commands.readUInt32LE(at + 36) };
	}

	// ── Reading by address ────────────────────────────────────────────

	private findMapping(address: number): Mapping | null {
		let low = 0;
		let high = this.mappings.length - 1;
		while (low <= high) {
			const middle = (low + high) >> 1;
			const mapping = this.mappings[middle]!;
			if (address < mapping.address) high = middle - 1;
			else if (address >= mapping.address + mapping.size) low = middle + 1;
			else return mapping;
		}
		return null;
	}

	isWritable(address: number): boolean {
		return this.findMapping(address)?.isWritable ?? false;
	}

	/** Bytes at an address, which are not to be changed. Null unless all of them are in the cache. */
	read(address: number, size: number): Buffer | null {
		const mapping = this.findMapping(address);
		if (!mapping || address + size > mapping.address + mapping.size) return null;
		const offset = mapping.fileOffset + address - mapping.address;
		const inBlock = offset % BLOCK_SIZE;
		if (inBlock + size > BLOCK_SIZE) {
			const bytes = readAt(mapping.fd, offset, size);
			return bytes.length === size ? bytes : null;
		}
		const key = (offset - inBlock) / BLOCK_SIZE + mapping.fd * MAX_FILE_BLOCKS;
		let block = this.blocks.get(key);
		if (!block) {
			block = readAt(mapping.fd, offset - inBlock, BLOCK_SIZE);
			if (this.blocks.size >= MAX_BLOCKS) this.blocks.clear();
			this.blocks.set(key, block);
		}
		return inBlock + size <= block.length ? block.subarray(inBlock, inBlock + size) : null;
	}

	readUInt32(address: number): number | null {
		return this.read(address, 4)?.readUInt32LE() ?? null;
	}

	/** The NUL-terminated string at an address, without the NUL. */
	readString(address: number): Buffer | null {
		const mapping = this.findMapping(address);
		if (!mapping) return null;
		for (let size = 128; size <= MAX_STRING; size *= 8) {
			const bytes = this.read(address, Math.min(size, mapping.address + mapping.size - address));
			const end = bytes?.indexOf(0) ?? -1;
			if (end !== -1) return bytes!.subarray(0, end);
		}
		return null;
	}

	private slideInfoOf(mapping: Mapping): SlideInfo | null {
		// Null once it turned out that there is none
		if (mapping.slideInfo === undefined) {
			const { fd, slideInfoOffset, slideInfoSize } = mapping;
			mapping.slideInfo = slideInfoSize > 0 ? parseSlideInfo(readAt(fd, slideInfoOffset, slideInfoSize)) : null;
		}
		return mapping.slideInfo;
	}

	private readRaw(bytes: Buffer, offset: number): bigint {
		return this.is64Bit ? bytes.readBigUInt64LE(offset) : BigInt(bytes.readUInt32LE(offset));
	}

	/** The address a pointer in the cache stands for; 0 for none. */
	readPointer(address: number): number {
		const mapping = this.findMapping(address);
		const bytes = mapping && this.read(address, this.pointerSize);
		if (!bytes) return 0;
		const raw = this.readRaw(bytes, 0);
		return this.slideInfoOf(mapping)?.decode(raw) ?? Number(raw);
	}

	get pointerSize(): number {
		return this.is64Bit ? 8 : 4;
	}

	/** Calls back with each pointer in a range of memory and the address it stands for. */
	forEachPointer(address: number, size: number, callback: (at: number, target: number) => void): void {
		const mapping = this.findMapping(address);
		if (!mapping || size === 0) return;
		const { pointerSize } = this;
		const slideInfo = this.slideInfoOf(mapping);
		if (!slideInfo) {
			// Plain addresses: those of the cache itself give the pointers away
			const last = this.mappings[this.mappings.length - 1]!;
			const bytes = this.read(address, size);
			const first = (pointerSize - (address % pointerSize)) % pointerSize;
			for (let at = first; bytes && at + pointerSize <= size; at += pointerSize) {
				const target = Number(this.readRaw(bytes, at));
				if (target >= this.baseAddress && target < last.address + last.size) callback(address + at, target);
			}
			return;
		}

		const { pageSize, pageCount } = slideInfo;
		const firstPage = Math.floor((address - mapping.address) / pageSize);
		const lastPage = Math.min(pageCount - 1, Math.floor((address + size - 1 - mapping.address) / pageSize));
		if (lastPage < firstPage) return;
		// A chain runs from the start of its page, also through what belongs to other images
		const pages = readAt(
			mapping.fd,
			mapping.fileOffset + firstPage * pageSize,
			(lastPage - firstPage + 1) * pageSize
		);
		for (let page = firstPage; page <= lastPage; page++) {
			const pageStart = (page - firstPage) * pageSize;
			const pageEnd = Math.min(pageStart + pageSize, pages.length);
			for (const chainStart of slideInfo.chainStarts(page)) {
				let at = pageStart + chainStart;
				while (at + pointerSize <= pageEnd) {
					const raw = this.readRaw(pages, at);
					const location = mapping.address + firstPage * pageSize + at;
					if (location >= address && location + pointerSize <= address + size) {
						callback(location, slideInfo.decode(raw));
					}
					const step = slideInfo.next(raw);
					if (step === 0) break;
					at += step;
				}
			}
		}
	}

	// ── Images ────────────────────────────────────────────────────────

	/** The Mach-O header of an image with its load commands. */
	readImageHeader({ path: installPath, address }: CacheImage): Buffer {
		const headerSize = this.is64Bit ? 32 : 28;
		const commandsSize = this.readUInt32(address + 20);
		const bytes = commandsSize === null ? null : this.read(address, headerSize + commandsSize);
		if (!bytes) throw new Error(`${installPath} is not where the list of images says`);
		return bytes;
	}

	/** Calls back with the symbol table entry and name of each symbol in tables at these addresses. */
	forEachSymbol(table: number, count: number, strings: number, callback: SymbolCallback): void {
		const entries = this.read(table, count * this.nlistSize);
		const mapping = this.findMapping(strings);
		if (!entries || !mapping) return;
		const available = mapping.address + mapping.size - strings;
		const pool = { fd: mapping.fd, offset: mapping.fileOffset + strings - mapping.address, size: available };
		this.readSymbols(entries, pool, callback);
	}

	/** The same for the local symbols that the cache took out of an image. */
	forEachLocalSymbol(image: CacheImage, callback: SymbolCallback): void {
		const symbols = this.localSymbols;
		const mapping = this.findMapping(image.address);
		if (!symbols || !mapping) return;
		const start = symbols.isByAddress ? this.baseAddress : mapping.address - mapping.fileOffset;
		const range = symbols.images.get(image.address - start);
		if (!range) return;
		const { fd, nlistOffset, strings } = symbols;
		const entries = readAt(fd, nlistOffset + range.first * this.nlistSize, range.count * this.nlistSize);
		this.readSymbols(entries, strings, callback);
	}

	private get nlistSize(): number {
		return this.is64Bit ? 16 : 12;
	}

	private readSymbols(table: Buffer, strings: StringTable, callback: SymbolCallback): void {
		const entries: Buffer[] = [];
		for (let at = 0; at + this.nlistSize <= table.length; at += this.nlistSize) {
			entries.push(table.subarray(at, at + this.nlistSize));
		}
		const names = readNames(
			strings,
			entries.map((entry) => entry.readUInt32LE(0))
		);
		for (const entry of entries) callback(entry, names(entry.readUInt32LE(0)));
	}
}

function readLocalSymbols(fd: number, header: Buffer, isByAddress: boolean): LocalSymbols | null {
	const offset = u64(header, LOCAL_SYMBOLS_OFFSET);
	if (offset === 0) return null;
	const info = readAt(fd, offset, 24);
	if (info.length < 24) return null;
	const field = (index: number) => info.readUInt32LE(index * 4);
	const entrySize = isByAddress ? 16 : 12;
	const entries = readAt(fd, offset + field(4), Math.min(field(5) * entrySize, fs.fstatSync(fd).size));
	const images = new Map<number, { first: number; count: number }>();
	for (let at = 0; at + entrySize <= entries.length; at += entrySize) {
		images.set(isByAddress ? u64(entries, at) : entries.readUInt32LE(at), {
			first: entries.readUInt32LE(at + entrySize - 8),
			count: entries.readUInt32LE(at + entrySize - 4)
		});
	}
	return {
		fd,
		nlistOffset: offset + field(0),
		strings: { fd, offset: offset + field(2), size: field(3) },
		images,
		isByAddress
	};
}

/** Gaps between names up to this size are read along, which is faster than reading twice. */
const MAX_NAME_GAP = 0x4000;
const MAX_NAME = 0x2000;

/**
 * Reads the names at these offsets, which are all over a table of up to a gigabyte. Returns a
 * function that gives the name at one of them.
 */
function readNames(
	{ fd, offset: tableOffset, size }: StringTable,
	offsets: readonly number[]
): (offset: number) => Buffer {
	const sorted = [...offsets].sort((a, b) => a - b);
	const chunks: { start: number; bytes: Buffer }[] = [];
	for (let i = 0; i < sorted.length; ) {
		const start = sorted[i]!;
		let end = start;
		while (i < sorted.length && sorted[i]! - end <= MAX_NAME_GAP) end = sorted[i++]!;
		const length = Math.min(end - start + MAX_NAME, size - start);
		if (length > 0) chunks.push({ start, bytes: readAt(fd, tableOffset + start, length) });
	}
	return (offset) => {
		let low = 0;
		let high = chunks.length - 1;
		while (low < high) {
			const middle = (low + high + 1) >> 1;
			if (chunks[middle]!.start <= offset) low = middle;
			else high = middle - 1;
		}
		const chunk = chunks[low];
		const start = offset - (chunk?.start ?? 0);
		if (!chunk || start < 0 || start >= chunk.bytes.length) return Buffer.alloc(0);
		const end = chunk.bytes.indexOf(0, start);
		return chunk.bytes.subarray(start, end === -1 ? chunk.bytes.length : end);
	};
}
