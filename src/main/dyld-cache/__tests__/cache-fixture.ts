/**
 * Writes small dyld_shared_cache files with two libraries: `Demo`, whose class `Demo` extends `Base`
 * of `libbase.dylib`, adopts two protocols and has one method. Each layout is that of some releases.
 */

import * as fs from "node:fs";
import * as path from "node:path";

export const DEMO = "/System/Library/Frameworks/Demo.framework/Demo";
export const BASE = "/usr/lib/libbase.dylib";
/** Another path of `BASE`. */
export const BASE_ALIAS = "/usr/lib/libbase.1.dylib";

interface Layout {
	arch: string;
	cputype: number;
	is64Bit: boolean;
	start: number;
	headerSize: number;
	slideVersion: 1 | 2 | 3 | 4 | 5;
	/** How the entries for sub-caches look, for a cache in several files. */
	subCaches?: "numbered" | "named";
	/** How method lists refer to names: by pointers, or by distances, from the field itself or from a shared base. */
	methods: "pointers" | "direct" | "from base";
}

export const LAYOUTS = {
	"iOS 9, armv7": {
		...{ arch: "armv7", cputype: 12, is64Bit: false, start: 0x20000000 },
		...{ headerSize: 0x98, slideVersion: 1, methods: "pointers" }
	},
	"iOS 12, arm64": {
		...{ arch: "arm64", cputype: 0x0100000c, is64Bit: true, start: 0x180000000 },
		...{ headerSize: 0x128, slideVersion: 2, methods: "pointers" }
	},
	"watchOS, arm64_32": {
		...{ arch: "arm64_32", cputype: 0x0200000c, is64Bit: false, start: 0x1a000000 },
		...{ headerSize: 0x128, slideVersion: 4, methods: "pointers" }
	},
	"iOS 15, arm64e": {
		...{ arch: "arm64e", cputype: 0x0100000c, is64Bit: true, start: 0x180000000 },
		...{ headerSize: 0x1c8, slideVersion: 3, subCaches: "numbered", methods: "direct" }
	},
	"iOS 27, arm64e": {
		...{ arch: "arm64e", cputype: 0x0100000c, is64Bit: true, start: 0x180000000 },
		...{ headerSize: 0x200, slideVersion: 5, subCaches: "named", methods: "from base" }
	}
} satisfies Record<string, Layout>;

// Where things are in memory, from the start of the cache
const TEXT = { offset: 0, size: 0x20000 };
const DATA = { offset: 0x40000, size: 0x10000 };
const LINK_EDIT = { offset: 0x60000, size: 0x8000 };
const BASE_TEXT = 0x10000;
const DEMO_TEXT = 0x14000;
const SHARED_TEXT = 0x18000;
const OBJC_OPTS = 0x1c000;
const BASE_DATA = 0x40000;
const DEMO_DATA = 0x44000;
const SHARED_DATA = 0x48000;
const IMAGE_SIZE = 0x4000;
const PAGE_SIZE = 0x1000;
/** Method lists in an image's text, after its load commands. */
const METHOD_LIST = 0x1000;

const NAMES_ARE_DIRECT = 0x40000000;
const TYPES_ARE_DIRECT = 0x20000000;

/** Writes to memory by address, and keeps track of pointers, which are packed at the end. */
class Memory {
	private readonly bytes = Buffer.alloc(LINK_EDIT.offset + LINK_EDIT.size);
	readonly pointers = new Map<number, number>();
	private readonly strings = new Map<string, number>();
	private nextString = SHARED_TEXT;

	constructor(readonly layout: Layout) {}

	get pointerSize(): number {
		return this.layout.is64Bit ? 8 : 4;
	}

	slice({ offset, size }: { offset: number; size: number }): Buffer {
		return this.bytes.subarray(offset, offset + size);
	}

	word(at: number, ...values: number[]): void {
		for (const [i, value] of values.entries()) this.bytes.writeUInt32LE(value >>> 0, at + i * 4);
	}

	/** A number as wide as a pointer. */
	wide(at: number, value: number): void {
		if (this.layout.is64Bit) this.bytes.writeBigUInt64LE(BigInt(value), at);
		else this.bytes.writeUInt32LE(value, at);
	}

	/** Pointers one after the other, 0 for none. */
	pointer(at: number, ...targets: number[]): void {
		for (const [i, target] of targets.entries()) {
			if (target !== 0) this.pointers.set(at + i * this.pointerSize, target);
		}
	}

	put(at: number, bytes: Buffer): void {
		bytes.copy(this.bytes, at);
	}

	/** Where a string is in the pool that all libraries share. */
	string(text: string): number {
		let at = this.strings.get(text);
		if (at === undefined) {
			at = this.nextString;
			this.put(at, Buffer.from(`${text}\0`));
			this.nextString += text.length + 1;
			this.strings.set(text, at);
		}
		return at;
	}
}

interface Section {
	name: string;
	at: number;
	size: number;
}

const padded = (text: string, multiple: number) => {
	const bytes = Buffer.from(`${text}\0`);
	return Buffer.concat([bytes, Buffer.alloc((multiple - (bytes.length % multiple)) % multiple)]);
};

function words(...values: number[]): Buffer {
	const bytes = Buffer.alloc(values.length * 4);
	for (const [i, value] of values.entries()) bytes.writeUInt32LE(value >>> 0, i * 4);
	return bytes;
}

const fixed = (text: string) => Buffer.concat([Buffer.from(text), Buffer.alloc(16 - text.length)]);

/** Header and load commands of a library. */
function putImage(
	memory: Memory,
	at: number,
	{ installPath, libraries, data, dataSections, methodListSize, symbols, trie }: ImageOptions
): void {
	const { is64Bit, start, cputype } = memory.layout;
	const wide = (value: number) => {
		const bytes = Buffer.alloc(is64Bit ? 8 : 4);
		if (is64Bit) bytes.writeBigUInt64LE(BigInt(value));
		else bytes.writeUInt32LE(value);
		return bytes;
	};
	const segment = (name: string, address: number, size: number, fileOffset: number, sections: Section[]) => {
		const body = Buffer.concat([
			...[fixed(name), wide(start + address), wide(size), wide(fileOffset), wide(size)],
			words(3, 3, sections.length, 0),
			...sections.map((section) =>
				Buffer.concat([
					...[fixed(section.name), fixed(name), wide(start + section.at), wide(section.size)],
					words(0, 0, 0, 0, 0, 0, 0, ...(is64Bit ? [0] : []))
				])
			)
		]);
		return Buffer.concat([words(is64Bit ? 0x19 : 0x1, body.length + 8), body]);
	};
	const library = (command: number, name: string) => {
		const text = padded(name, 8);
		return Buffer.concat([words(command, 24 + text.length, 24, 0, 0, 0), text]);
	};
	const methodList = { name: "__objc_methlist", at: at + METHOD_LIST, size: methodListSize };
	const commands = [
		segment("__TEXT", at, IMAGE_SIZE, 0, methodListSize > 0 ? [methodList] : []),
		segment("__DATA", data, IMAGE_SIZE, 0, dataSections),
		// All libraries share one, and give offsets in it as those in a file
		segment("__LINKEDIT", LINK_EDIT.offset, LINK_EDIT.size, 0x100, []),
		library(0xd, installPath),
		...libraries.map((name) => library(0xc, name)),
		words(0x2, 24, 0x100 + symbols.at, symbols.count, 0x100 + symbols.strings, 0x400),
		words(0x80000022, 48, 0, 0, 0, 0, 0, 0, 0, 0, 0x100 + trie.at, trie.size)
	];
	const body = Buffer.concat(commands);
	memory.word(at, is64Bit ? 0xfeedfacf : 0xfeedface, cputype, 0, 6, commands.length, body.length, 0x80000000);
	memory.put(at + (is64Bit ? 32 : 28), body);
}

interface ImageOptions {
	installPath: string;
	libraries: string[];
	data: number;
	dataSections: Section[];
	methodListSize: number;
	/** Places in __LINKEDIT. */
	symbols: { at: number; count: number; strings: number };
	trie: { at: number; size: number };
}

/** A class with its read-only part right after it. */
function putClass(
	memory: Memory,
	at: number,
	{ name, superclass = 0, methods = 0, protocols = 0 }: ClassOptions
): void {
	const { pointerSize } = memory;
	const data = at + 0x40;
	memory.pointer(at + pointerSize, superclass);
	memory.pointer(at + pointerSize * 4, data);
	memory.pointer(data + (pointerSize === 8 ? 24 : 16), memory.string(name), methods, protocols);
}

interface ClassOptions {
	name: string;
	superclass?: number;
	methods?: number;
	protocols?: number;
}

/** A list with one method. Returns its size. */
function putMethodList(memory: Memory, at: number, name: string, types: string): number {
	const { methods, start } = memory.layout;
	const [nameAt, typesAt] = [memory.string(name), memory.string(types)];
	if (methods === "pointers") {
		memory.word(at, memory.pointerSize * 3, 1);
		memory.pointer(at + 8, nameAt, typesAt, DEMO_TEXT + 0x2000);
		return 8 + memory.pointerSize * 3;
	}
	const isFromBase = methods === "from base";
	const flags = 0x80000000 + NAMES_ARE_DIRECT + (isFromBase ? TYPES_ARE_DIRECT : 0);
	memory.word(at, flags + 12, 1);
	memory.word(at + 8, nameAt - (isFromBase ? SHARED_TEXT : at + 8), typesAt - (isFromBase ? SHARED_TEXT : at + 12));
	memory.word(at + 16, DEMO_TEXT + 0x2000 - (at + 16));
	// Where the distances in the header start is the pool
	memory.word(OBJC_OPTS, 1);
	if (isFromBase) memory.put(OBJC_OPTS + 48, words(SHARED_TEXT, 0));
	return start > 0 ? 20 : 0;
}

/** Packs the pointers. Returns the slide info that says how. */
function packPointers(memory: Memory): Buffer {
	const { start, slideVersion } = memory.layout;
	const pageCount = DATA.size / PAGE_SIZE;
	const data = memory.slice(DATA);
	const starts: number[] = [];
	const extras: number[] = [];
	for (let page = 0; page < pageCount; page++) {
		const first = DATA.offset + page * PAGE_SIZE;
		const places = [...memory.pointers.keys()]
			.filter((at) => at >= first && at < first + PAGE_SIZE)
			.sort((a, b) => a - b);
		for (const [i, at] of places.entries()) {
			const target = memory.pointers.get(at)!;
			const next = BigInt((places[i + 1] ?? at) - at);
			const offset = at - DATA.offset;
			switch (slideVersion) {
				case 1:
					data.writeUInt32LE(start + target, offset);
					break;
				case 2:
					data.writeBigUInt64LE(BigInt(target) | ((next / 4n) << 40n), offset);
					break;
				case 3: {
					// Every other one signed
					const isSigned = i % 2 === 0;
					const value = isSigned ? (1n << 63n) | BigInt(target) : BigInt(start + target);
					data.writeBigUInt64LE(value | ((next / 8n) << 51n), offset);
					break;
				}
				case 4:
					// Each its own chain, listed in the extras
					data.writeUInt32LE(target, offset);
					break;
				case 5:
					data.writeBigUInt64LE(BigInt(target) | ((next / 8n) << 52n), offset);
			}
		}
		const offsets = places.map((at) => at - first);
		if (slideVersion === 4) {
			starts.push(places.length > 0 ? 0x8000 | extras.length : 0xffff);
			extras.push(...offsets.map((offset, i) => (offset / 4) | (i === offsets.length - 1 ? 0x8000 : 0)));
		} else if (slideVersion === 2) starts.push(places.length > 0 ? offsets[0]! / 4 : 0x4000);
		else starts.push(offsets[0] ?? 0xffff);
	}
	const shorts = (values: number[]) => Buffer.from(new Uint16Array(values).buffer);
	if (slideVersion === 1) return words(1, 0, 0, 0, 0, 0);
	if (slideVersion === 3 || slideVersion === 5) {
		return Buffer.concat([
			words(slideVersion, PAGE_SIZE, pageCount, 0, start % 2 ** 32, start / 2 ** 32),
			shorts(starts)
		]);
	}
	const mask = slideVersion === 2 ? [0, 0x00ffff00] : [0xc0000000, 0];
	const extrasAt = 40 + pageCount * 2;
	const fields = [slideVersion, PAGE_SIZE, 40, pageCount, extrasAt, extras.length, ...mask];
	return Buffer.concat([words(...fields, start % 2 ** 32, start / 2 ** 32), shorts([...starts, ...extras])]);
}

/** The local symbols a cache keeps apart: one of `Demo`. */
function buildLocalSymbols({ is64Bit, start, headerSize }: Layout): Buffer {
	const name = Buffer.from("\0-[Demo run:]\0");
	const value = start + DEMO_TEXT + 0x2000;
	const nlist = words(1, 0x0e | (1 << 8), value % 2 ** 32, ...(is64Bit ? [value / 2 ** 32] : []));
	const entry = headerSize > 0x1c4 ? words(DEMO_TEXT, 0, 0, 1) : words(DEMO_TEXT, 0, 1);
	const at = [24, 24 + nlist.length, 24 + nlist.length + name.length];
	return Buffer.concat([words(at[0]!, 1, at[1]!, name.length, at[2]!, 1), nlist, name, entry]);
}

function fillMemory(memory: Memory): void {
	const { layout, pointerSize } = memory;
	const isRelative = layout.methods !== "pointers";

	// Linked data: an export trie for Base, and a table with one symbol for each library
	const className = "_OBJC_CLASS_$_Base";
	const child = 2 + className.length + 1 + 1;
	// Terminal: size, flags, address as ULEB128 of three bytes, no children
	const address = BASE_DATA + 0x100 - BASE_TEXT;
	const uleb = [(address & 0x7f) | 0x80, ((address >> 7) & 0x7f) | 0x80, address >> 14];
	const trie = Buffer.from([0, 1, ...Buffer.from(`${className}\0`), child, 4, 0, ...uleb, 0]);
	memory.put(LINK_EDIT.offset, trie);
	const nlistSize = layout.is64Bit ? 16 : 12;
	const strings = Buffer.from("\0_demo\0<redacted>\0");
	memory.put(LINK_EDIT.offset + 0x200, strings);
	const value = layout.start + DEMO_TEXT + 0x2100;
	const nlist = (name: number) => words(name, 0x0f | (1 << 8), value, ...(layout.is64Bit ? [value / 2 ** 32] : []));
	memory.put(LINK_EDIT.offset + 0x100, Buffer.concat([nlist(1), nlist(7)]));

	putClass(memory, BASE_DATA + 0x100, { name: "Base" });
	memory.pointer(BASE_DATA, BASE_DATA + 0x100);
	const categoryList = BASE_TEXT + METHOD_LIST;
	const baseListSize = isRelative ? putMethodList(memory, categoryList, "fromCategory", "v16@0:8") : 0;
	putImage(memory, BASE_TEXT, {
		...{ installPath: BASE, libraries: [], data: BASE_DATA, methodListSize: baseListSize },
		dataSections: [{ name: "__objc_classlist", at: BASE_DATA, size: pointerSize }],
		...{ symbols: { at: 0x100, count: 0, strings: 0x200 }, trie: { at: 0, size: trie.length } }
	});

	// Protocols that all libraries share: Demo has a copy of one of them
	const [shared, sharedOwn, own] = [SHARED_DATA, SHARED_DATA + 0x80, DEMO_DATA + 0x300];
	for (const [at, name] of [
		[shared, "Shared"],
		[sharedOwn, "Own"],
		[own, "Own"]
	] as const) {
		memory.pointer(at + pointerSize, memory.string(name));
		memory.word(at + pointerSize * 8, pointerSize * 8 + 8);
	}
	const adopted = DEMO_DATA + 0x200;
	memory.wide(adopted, 2);
	memory.pointer(adopted + pointerSize, shared, sharedOwn);

	const list = isRelative ? DEMO_TEXT + METHOD_LIST : DEMO_DATA + 0x400;
	const listSize = putMethodList(memory, list, "run:", "v24@0:8@16");
	let methods = list;
	if (layout.methods === "from base") {
		// Methods of a category in another library, then the class's own: marked by an odd pointer
		const lists = OBJC_OPTS + 0x100;
		memory.word(lists, 8, 2);
		for (const [i, target] of [categoryList, list].entries()) {
			const at = lists + 8 + i * 8;
			const entry = Buffer.alloc(8);
			entry.writeBigInt64LE(BigInt(target - at) << 16n);
			memory.put(at, entry);
		}
		methods = lists + 1;
	}
	putClass(memory, DEMO_DATA + 0x100, {
		...{ name: "Demo", superclass: BASE_DATA + 0x100, methods, protocols: adopted }
	});
	memory.pointer(DEMO_DATA, DEMO_DATA + 0x100, own);
	putImage(memory, DEMO_TEXT, {
		...{ installPath: DEMO, libraries: [BASE], data: DEMO_DATA, methodListSize: isRelative ? listSize : 0 },
		dataSections: [
			{ name: "__objc_classlist", at: DEMO_DATA, size: pointerSize },
			{ name: "__objc_protolist", at: DEMO_DATA + pointerSize, size: pointerSize },
			{ name: "__objc_data", at: DEMO_DATA + 0x100, size: 0x40 },
			{ name: "__objc_const", at: DEMO_DATA + 0x140, size: 0x400 }
		],
		...{ symbols: { at: 0x100, count: nlistSize > 0 ? 2 : 0, strings: 0x200 }, trie: { at: 0, size: 0 } }
	});
}

interface Mapped {
	range: { offset: number; size: number };
	fileOffset: number;
	protection: number;
	slideInfo?: { at: number; size: number };
}

/** Header of a file of the cache, with the mappings it holds. The UUID is the same byte throughout. */
function putHeader(file: Buffer, { arch, headerSize, start }: Layout, uuid: number, mappings: Mapped[]): void {
	file.write(`dyld_v1${arch.padStart(8)}\0`, 0, "latin1");
	file.writeUInt32LE(headerSize, 0x10);
	file.writeUInt32LE(mappings.length, 0x14);
	file.fill(uuid, 0x58, 0x68);
	const hasSlideTable = headerSize > 0x13c;
	if (hasSlideTable) {
		file.writeUInt32LE(headerSize + 0x100, 0x138);
		file.writeUInt32LE(mappings.length, 0x13c);
	}
	for (const [i, { range, fileOffset, protection, slideInfo }] of mappings.entries()) {
		const place = [start + range.offset, range.size, fileOffset];
		const at = headerSize + i * 32;
		for (const [field, value] of place.entries()) file.writeBigUInt64LE(BigInt(value), at + field * 8);
		file.writeUInt32LE(protection, at + 24);
		if (hasSlideTable) {
			const slideAt = headerSize + 0x100 + i * 56;
			const slide = [slideInfo?.at ?? 0, slideInfo?.size ?? 0];
			for (const [field, value] of [...place, ...slide].entries()) {
				file.writeBigUInt64LE(BigInt(value), slideAt + field * 8);
			}
			file.writeUInt32LE(protection, slideAt + 48);
		} else if (slideInfo) {
			file.writeBigUInt64LE(BigInt(slideInfo.at), 0x38);
			file.writeBigUInt64LE(BigInt(slideInfo.size), 0x40);
		}
	}
}

/** Write a cache to a folder. Returns the path of its main file. */
export function writeCache(folder: string, name: keyof typeof LAYOUTS): string {
	const layout: Layout = LAYOUTS[name];
	const memory = new Memory(layout);
	fillMemory(memory);
	const slideInfo = packPointers(memory);
	const localSymbols = buildLocalSymbols(layout);
	fs.mkdirSync(folder, { recursive: true });
	const mainPath = path.join(folder, `dyld_shared_cache_${layout.arch}`);

	// Table of images, in the text before the first of them
	const main = Buffer.alloc(0x40000);
	memory.slice(TEXT).copy(main);
	const images: [string, number][] = [
		[BASE, BASE_TEXT],
		[DEMO, DEMO_TEXT],
		[BASE_ALIAS, BASE_TEXT]
	];
	let pathAt = 0x2000;
	for (const [i, [installPath, at]] of images.entries()) {
		main.writeBigUInt64LE(BigInt(layout.start + at), 0x1000 + i * 32);
		main.writeUInt32LE(pathAt, 0x1000 + i * 32 + 24);
		pathAt += main.write(`${installPath}\0`, pathAt, "latin1");
	}
	const imagesField = layout.headerSize > 0x1c4 ? 0x1c0 : 0x18;
	main.writeUInt32LE(0x1000, imagesField);
	main.writeUInt32LE(images.length, imagesField + 4);
	if (layout.headerSize > 0x1d0) main.writeBigUInt64LE(BigInt(OBJC_OPTS), 0x1d0);

	const text = { range: TEXT, fileOffset: 0, protection: 5 };
	const rest = (file: Buffer, at: number): Mapped[] => {
		memory.slice(DATA).copy(file, at);
		memory.slice(LINK_EDIT).copy(file, at + DATA.size);
		const slideAt = at + DATA.size + LINK_EDIT.size;
		slideInfo.copy(file, slideAt);
		return [
			{ range: DATA, fileOffset: at, protection: 3, slideInfo: { at: slideAt, size: slideInfo.length } },
			{ range: LINK_EDIT, fileOffset: at + DATA.size, protection: 1 }
		];
	};
	if (!layout.subCaches) {
		putHeader(main, layout, 1, [text, ...rest(main, TEXT.size)]);
		main.writeBigUInt64LE(0x3a000n, 0x48);
		localSymbols.copy(main, 0x3a000);
		fs.writeFileSync(mainPath, main);
		return mainPath;
	}

	const suffix = layout.subCaches === "named" ? ".01" : ".1";
	putHeader(main, layout, 1, [text]);
	main.writeUInt32LE(0x3000, 0x188);
	main.writeUInt32LE(1, 0x18c);
	main.fill(2, 0x3000, 0x3010);
	if (layout.subCaches === "named") main.write(suffix, 0x3018, "latin1");
	main.fill(3, 0x190, 0x1a0);
	fs.writeFileSync(mainPath, main);

	const part = Buffer.alloc(0x24000);
	putHeader(part, layout, 2, rest(part, 0x4000));
	fs.writeFileSync(mainPath + suffix, part);

	const symbols = Buffer.alloc(0x2000);
	putHeader(symbols, layout, 3, []);
	symbols.writeBigUInt64LE(0x1000n, 0x48);
	localSymbols.copy(symbols, 0x1000);
	fs.writeFileSync(`${mainPath}.symbols`, symbols);
	return mainPath;
}
