/**
 * Chained Fixups Resolver (LC_DYLD_CHAINED_FIXUPS)
 *
 * Parses the dyld chained fixups data structure to resolve rebased pointers
 * and bind entries in __DATA segments. Supports DYLD_CHAINED_PTR_ARM64E (1),
 * DYLD_CHAINED_PTR_64 (2), DYLD_CHAINED_PTR_32 (3), DYLD_CHAINED_PTR_64_OFFSET (6),
 * DYLD_CHAINED_PTR_ARM64E_USERLAND (9) and DYLD_CHAINED_PTR_ARM64E_USERLAND24 (12).
 *
 * Reference: <mach-o/fixup-chains.h> in the macOS SDK.
 */

import type { Steps } from "../util/steps";
import type { BindEntry } from "./classic-fixups";
import type { Segment64 } from "./load-commands";
import { readCString } from "./load-commands";

// ── Constants ────────────────────────────────────────────────────────

/** Pointer format: DYLD_CHAINED_PTR_ARM64E (authenticated pointers) */
export const DYLD_CHAINED_PTR_ARM64E = 1;

/** Pointer format: DYLD_CHAINED_PTR_64 (absolute vmaddr targets) */
export const DYLD_CHAINED_PTR_64 = 2;

/** Pointer format: DYLD_CHAINED_PTR_32 (32-bit pointers, absolute vmaddr targets) */
export const DYLD_CHAINED_PTR_32 = 3;

/** Pointer format: DYLD_CHAINED_PTR_64_OFFSET (image-base-relative targets) */
export const DYLD_CHAINED_PTR_64_OFFSET = 6;

/** Pointer format: DYLD_CHAINED_PTR_ARM64E_USERLAND (arm64e with image-base-relative rebases) */
export const DYLD_CHAINED_PTR_ARM64E_USERLAND = 9;

/** Pointer format: DYLD_CHAINED_PTR_ARM64E_USERLAND24 (as USERLAND, with 24-bit bind ordinals) */
export const DYLD_CHAINED_PTR_ARM64E_USERLAND24 = 12;

/** Sentinel: no fixups in this page */
export const DYLD_CHAINED_PTR_START_NONE = 0xffff;

/** Flag: the page has several chains, and the other bits index their starts in page_starts[] */
const DYLD_CHAINED_PTR_START_MULTI = 0x8000;

/** Flag: last chain start of a page that has several */
const DYLD_CHAINED_PTR_START_LAST = 0x8000;

/** Stride for DYLD_CHAINED_PTR_64 and DYLD_CHAINED_PTR_64_OFFSET */
const STRIDE_64 = 4;

/** Stride for DYLD_CHAINED_PTR_32 */
const STRIDE_32 = 4;

/** Stride for the arm64e formats */
const STRIDE_ARM64E = 8;

// ── Types ────────────────────────────────────────────────────────────

export interface ChainedFixupsHeader {
	fixups_version: number;
	starts_offset: number;
	imports_offset: number;
	symbols_offset: number;
	imports_count: number;
	imports_format: number;
	symbols_format: number;
}

export interface ChainedStartsInSegment {
	size: number;
	page_size: number;
	pointer_format: number;
	segment_offset: bigint;
	max_valid_pointer: number;
	page_count: number;
	page_starts: number[];
}

export interface ChainedImport {
	libraryOrdinal: number;
	symbolName: string;
	/** Added to every bind of this import (DYLD_CHAINED_IMPORT_ADDEND / ADDEND64), else 0 */
	addend: bigint;
}

export interface ChainedFixupsResult {
	rebaseMap: Map<number, bigint>;
	bindMap: Map<number, BindEntry>;
}

// ── Parser ───────────────────────────────────────────────────────────

/**
 * Parse the dyld_chained_fixups_header at the given offset.
 */
function parseFixupsHeader(view: DataView, offset: number, le: boolean): ChainedFixupsHeader {
	return {
		fixups_version: view.getUint32(offset, le),
		starts_offset: view.getUint32(offset + 4, le),
		imports_offset: view.getUint32(offset + 8, le),
		symbols_offset: view.getUint32(offset + 12, le),
		imports_count: view.getUint32(offset + 16, le),
		imports_format: view.getUint32(offset + 20, le),
		symbols_format: view.getUint32(offset + 24, le)
	};
}

/**
 * Parse dyld_chained_starts_in_segment at the given offset.
 */
function parseStartsInSegment(view: DataView, offset: number, le: boolean): ChainedStartsInSegment {
	const size = view.getUint32(offset, le);
	const page_size = view.getUint16(offset + 4, le);
	const pointer_format = view.getUint16(offset + 6, le);
	const segment_offset = view.getBigUint64(offset + 8, le);
	const max_valid_pointer = view.getUint32(offset + 16, le);
	const page_count = view.getUint16(offset + 20, le);

	const page_starts: number[] = [];
	for (let i = 0; i < page_count; i++) {
		page_starts.push(view.getUint16(offset + 22 + i * 2, le));
	}

	return {
		size,
		page_size,
		pointer_format,
		segment_offset,
		max_valid_pointer,
		page_count,
		page_starts
	};
}

/**
 * Parse the imports table and resolve symbol names.
 */
function parseImports(
	view: DataView,
	headerOffset: number,
	importsOffset: number,
	symbolsOffset: number,
	importsCount: number,
	importsFormat: number,
	le: boolean
): ChainedImport[] {
	const imports: ChainedImport[] = [];
	const absImportsOffset = headerOffset + importsOffset;
	const absSymbolsOffset = headerOffset + symbolsOffset;
	// DYLD_CHAINED_IMPORT_ADDEND64 (3) entries are 16 bytes; ADDEND (2) entries
	// are 8 bytes; plain IMPORT (1) entries are 4 bytes.
	const entrySize = importsFormat === 3 ? 16 : importsFormat === 2 ? 8 : 4;

	for (let i = 0; i < importsCount; i++) {
		const entryOffset = absImportsOffset + i * entrySize;
		if (entryOffset + entrySize > view.byteLength) break;

		let libraryOrdinal: number;
		let nameOffset: number;
		let addend = 0n;

		if (importsFormat === 3) {
			const raw = view.getBigUint64(entryOffset, le);
			libraryOrdinal = Number(BigInt.asIntN(16, raw)); // bits 0-15
			nameOffset = Number((raw >> 32n) & 0xffffffffn); // bits 32-63
			addend = view.getBigInt64(entryOffset + 8, le);
		} else {
			const raw = view.getUint32(entryOffset, le);
			libraryOrdinal = (raw << 24) >> 24; // bits 0-7, negative for special lookups
			nameOffset = (raw >>> 9) & 0x7fffff; // bits 9-31
			if (importsFormat === 2) addend = BigInt(view.getInt32(entryOffset + 4, le));
		}

		// Read null-terminated symbol name
		const nameStart = absSymbolsOffset + nameOffset;
		const maxLen = view.byteLength - nameStart;
		const symbolName = maxLen > 0 ? readCString(view, nameStart, Math.min(maxLen, 4096)) : "";

		imports.push({ libraryOrdinal, symbolName, addend });
	}

	return imports;
}

/** A bind to import `ordinal`; dyld adds the import's own addend to the pointer's. */
function bindEntry(imports: ChainedImport[], ordinal: number, pointerAddend: bigint): BindEntry {
	const target = imports[ordinal];
	return {
		ordinal: target?.libraryOrdinal ?? 0,
		symbolName: target?.symbolName ?? `<unknown_ordinal_${ordinal}>`,
		addend: (target?.addend ?? 0n) + pointerAddend
	};
}

/**
 * Walk a fixup chain starting at the given file offset.
 * Processes DYLD_CHAINED_PTR_64 and DYLD_CHAINED_PTR_64_OFFSET entries (8 bytes each).
 */
function walkChain(
	view: DataView,
	startOffset: number,
	le: boolean,
	imports: ChainedImport[],
	rebaseMap: Map<number, bigint>,
	bindMap: Map<number, BindEntry>,
	imageBase: bigint,
	isOffset: boolean
): void {
	let currentOffset = startOffset;

	// Safety limit to prevent infinite loops on malformed data
	const maxIterations = 1_000_000;
	let iterations = 0;

	while (iterations < maxIterations) {
		iterations++;

		// Bounds check
		if (currentOffset + 8 > view.byteLength) {
			break;
		}
		// Chains can only meet when page starts are malformed; the rest is already in the maps
		if (rebaseMap.has(currentOffset) || bindMap.has(currentOffset)) break;

		const raw = view.getBigUint64(currentOffset, le);
		const bind = (raw >> 63n) & 1n;

		if (bind === 0n) {
			// Rebase entry (dyld_chained_ptr_64_rebase)
			//   target: bits 0-35  (36 bits)
			//   high8:  bits 36-43 (8 bits)
			//   reserved: bits 44-50 (7 bits)
			//   next:   bits 51-62 (12 bits)
			//   bind:   bit 63
			const target = raw & 0xfffffffffn; // bits 0-35
			const high8 = (raw >> 36n) & 0xffn; // bits 36-43
			const next = Number((raw >> 51n) & 0xfffn); // bits 51-62

			// For DYLD_CHAINED_PTR_64_OFFSET (format 6), target is a runtime offset
			// that needs the image base added to produce a valid vmaddr.
			// For DYLD_CHAINED_PTR_64 (format 2), target is already an absolute vmaddr.
			const combined = target | (high8 << 56n);
			const resolved = isOffset ? combined + imageBase : combined;
			rebaseMap.set(currentOffset, resolved);

			if (next === 0) break;
			currentOffset += next * STRIDE_64;
		} else {
			// Bind entry (dyld_chained_ptr_64_bind)
			//   ordinal: bits 0-23 (24 bits)
			//   addend:  bits 24-31 (8 bits)
			//   reserved: bits 32-50 (19 bits)
			//   next:   bits 51-62 (12 bits)
			//   bind:   bit 63
			const ordinal = Number(raw & 0xffffffn); // bits 0-23
			const addend = (raw >> 24n) & 0xffn; // bits 24-31 (8 bits, unsigned)
			const next = Number((raw >> 51n) & 0xfffn); // bits 51-62

			bindMap.set(currentOffset, bindEntry(imports, ordinal, addend));

			if (next === 0) break;
			currentOffset += next * STRIDE_64;
		}
	}
}

/**
 * Walk a fixup chain for the arm64e formats (1, 9 and 12). Each has authenticated and plain
 * variants of rebase and bind, distinguished by the auth bit (63); stride is 8 bytes.
 * Format 1 stores plain rebase targets as vmaddrs, the userland formats as offsets from the
 * image base; format 12 widens bind ordinals from 16 to 24 bits.
 */
function walkChainArm64e(
	view: DataView,
	startOffset: number,
	le: boolean,
	imports: ChainedImport[],
	rebaseMap: Map<number, bigint>,
	bindMap: Map<number, BindEntry>,
	imageBase: bigint,
	format: number
): void {
	const rebaseBase = format === DYLD_CHAINED_PTR_ARM64E ? 0n : imageBase;
	const ordinalMask = format === DYLD_CHAINED_PTR_ARM64E_USERLAND24 ? 0xffffffn : 0xffffn;
	let currentOffset = startOffset;
	const maxIterations = 1_000_000;
	let iterations = 0;

	while (iterations < maxIterations) {
		iterations++;
		if (currentOffset + 8 > view.byteLength) break;
		if (rebaseMap.has(currentOffset) || bindMap.has(currentOffset)) break;

		const raw = view.getBigUint64(currentOffset, le);
		const bind = (raw >> 62n) & 1n;
		const auth = (raw >> 63n) & 1n;
		const next = Number((raw >> 51n) & 0x7ffn);

		if (bind === 0n && auth === 1n) {
			// Auth rebase: target(32) | diversity(16) | addrDiv(1) | key(2) | next(11) | bind(1) | auth(1)
			// target is always an offset from the image base
			rebaseMap.set(currentOffset, (raw & 0xffffffffn) + imageBase);
		} else if (bind === 0n) {
			// Plain rebase: target(43) | high8(8) | next(11) | bind(1) | auth(1)
			const target = (raw & 0x7ffffffffffn) + rebaseBase;
			rebaseMap.set(currentOffset, target | (((raw >> 43n) & 0xffn) << 56n));
		} else {
			// Auth bind: ordinal(16|24) | zero | diversity(16) | addrDiv(1) | key(2) | next(11) | bind(1) | auth(1)
			// Plain bind: ordinal(16|24) | zero | addend(19) | next(11) | bind(1) | auth(1)
			const ordinal = Number(raw & ordinalMask);
			let addend = 0n;
			if (auth === 0n) {
				const addendRaw = (raw >> 32n) & 0x7ffffn;
				// Sign-extend the 19-bit addend
				addend = (addendRaw & 0x40000n) !== 0n ? addendRaw - 0x80000n : addendRaw;
			}
			bindMap.set(currentOffset, bindEntry(imports, ordinal, addend));
		}
		if (next === 0) break;
		currentOffset += next * STRIDE_ARM64E;
	}
}

/**
 * Walk a DYLD_CHAINED_PTR_32 fixup chain (4 bytes per entry). Chains also thread through
 * plain integers, stored with a bias that puts them above `maxValidPointer`.
 */
function walkChain32(
	view: DataView,
	startOffset: number,
	le: boolean,
	imports: ChainedImport[],
	rebaseMap: Map<number, bigint>,
	bindMap: Map<number, BindEntry>,
	maxValidPointer: number
): void {
	const bias = Math.floor((0x04000000 + maxValidPointer) / 2);
	let currentOffset = startOffset;

	while (currentOffset + 4 <= view.byteLength) {
		if (rebaseMap.has(currentOffset) || bindMap.has(currentOffset)) break;

		const raw = view.getUint32(currentOffset, le);
		if (raw >>> 31 === 1) {
			// Bind: ordinal(20) | addend(6) | next(5) | bind(1)
			bindMap.set(currentOffset, bindEntry(imports, raw & 0xfffff, BigInt((raw >>> 20) & 0x3f)));
		} else {
			// Rebase: target(26) | next(5) | bind(1)
			const target = raw & 0x3ffffff;
			rebaseMap.set(currentOffset, BigInt(target > maxValidPointer ? (target - bias) >>> 0 : target));
		}

		const next = (raw >>> 26) & 0x1f;
		if (next === 0) break;
		currentOffset += next * STRIDE_32;
	}
}

/** Offsets within a page of its chain starts; pages with several list them after page_starts[]. */
function pageChainStarts(
	view: DataView,
	pageStartsOffset: number,
	pageStart: number,
	fixupsEnd: number,
	le: boolean
): number[] {
	if (pageStart === DYLD_CHAINED_PTR_START_NONE) return [];
	if ((pageStart & DYLD_CHAINED_PTR_START_MULTI) === 0) return [pageStart];

	const starts: number[] = [];
	let offset = pageStartsOffset + (pageStart & ~DYLD_CHAINED_PTR_START_MULTI) * 2;
	for (; offset + 2 <= fixupsEnd; offset += 2) {
		const start = view.getUint16(offset, le);
		starts.push(start & ~DYLD_CHAINED_PTR_START_LAST);
		if ((start & DYLD_CHAINED_PTR_START_LAST) !== 0) break;
	}
	return starts;
}

/**
 * Build fixup maps from the LC_DYLD_CHAINED_FIXUPS data.
 *
 * @param buffer               The full Mach-O file buffer
 * @param chainedFixupsOffset  File offset of the chained fixups data (from linkedit_data_command.dataoff)
 * @param chainedFixupsSize    Size of the chained fixups data
 * @param segments             Parsed LC_SEGMENT_64 entries
 * @param littleEndian         Byte order
 * @returns Maps of rebase and bind fixups keyed by file offset
 */
export function* buildFixupMap(
	buffer: ArrayBuffer,
	chainedFixupsOffset: number,
	chainedFixupsSize: number,
	segments: Segment64[],
	littleEndian: boolean
): Steps<ChainedFixupsResult> {
	const emptyResult: ChainedFixupsResult = {
		rebaseMap: new Map(),
		bindMap: new Map()
	};

	// Guard: no fixups data
	if (!chainedFixupsOffset || chainedFixupsSize < 28) {
		return emptyResult;
	}

	// Guard: data extends beyond buffer
	if (chainedFixupsOffset + chainedFixupsSize > buffer.byteLength) {
		return emptyResult;
	}

	const view = new DataView(buffer);
	const le = littleEndian;
	const headerOffset = chainedFixupsOffset;
	const fixupsEnd = chainedFixupsOffset + chainedFixupsSize;

	// 1. Parse the fixups header
	const header = parseFixupsHeader(view, headerOffset, le);

	// Validate version
	if (header.fixups_version !== 0) {
		return emptyResult;
	}

	// 2. Parse imports table
	const imports = parseImports(
		view,
		headerOffset,
		header.imports_offset,
		header.symbols_offset,
		header.imports_count,
		header.imports_format,
		le
	);

	// 3. Parse starts_in_image
	const startsInImageOffset = headerOffset + header.starts_offset;
	if (startsInImageOffset + 4 > fixupsEnd) return emptyResult;
	// Clamp seg_count to the seg_info_offset[] entries that fit in the blob
	const segCount = Math.min(
		view.getUint32(startsInImageOffset, le),
		Math.floor((fixupsEnd - startsInImageOffset - 4) / 4)
	);

	// Read seg_info_offset array
	const segInfoOffsets: number[] = [];
	for (let i = 0; i < segCount; i++) {
		segInfoOffsets.push(view.getUint32(startsInImageOffset + 4 + i * 4, le));
	}

	const rebaseMap = new Map<number, bigint>();
	const bindMap = new Map<number, BindEntry>();

	// Compute image base (preferred load address = __TEXT vmaddr) for offset-based formats
	let imageBase = 0n;
	for (const seg of segments) {
		if (seg.segname.trim() === "__TEXT") {
			imageBase = seg.vmaddr;
			break;
		}
	}

	// 4. For each segment with fixups, walk the chains
	for (let segIdx = 0; segIdx < segCount; segIdx++) {
		const segInfoOff = segInfoOffsets[segIdx]!;
		if (segInfoOff === 0) continue; // No fixups in this segment

		const startsInSegOffset = startsInImageOffset + segInfoOff;

		// Bounds check: fixed fields and page_starts[] must lie within the blob
		if (startsInSegOffset + 22 > fixupsEnd) continue;
		if (startsInSegOffset + 22 + view.getUint16(startsInSegOffset + 20, le) * 2 > fixupsEnd) continue;

		const startsInSeg = parseStartsInSegment(view, startsInSegOffset, le);

		const fmt = startsInSeg.pointer_format;
		const arm64e =
			fmt === DYLD_CHAINED_PTR_ARM64E ||
			fmt === DYLD_CHAINED_PTR_ARM64E_USERLAND ||
			fmt === DYLD_CHAINED_PTR_ARM64E_USERLAND24;
		const is32 = fmt === DYLD_CHAINED_PTR_32;
		if (!arm64e && !is32 && fmt !== DYLD_CHAINED_PTR_64 && fmt !== DYLD_CHAINED_PTR_64_OFFSET) continue;

		for (let pageIdx = 0; pageIdx < startsInSeg.page_count; pageIdx++) {
			if ((pageIdx & 0xf) === 0) yield;
			const pageStart = startsInSeg.page_starts[pageIdx]!;

			// segment_offset is a VM offset from the image base; seg_info_offset[] is indexed in
			// segment load-command order, so take that segment's file offset when we have it
			const segFileOffset = Number(segments[segIdx]?.fileoff ?? startsInSeg.segment_offset);
			const pageOffset = segFileOffset + pageIdx * startsInSeg.page_size;

			if (is32) {
				for (const start of pageChainStarts(view, startsInSegOffset + 22, pageStart, fixupsEnd, le)) {
					const maxPointer = startsInSeg.max_valid_pointer;
					walkChain32(view, pageOffset + start, le, imports, rebaseMap, bindMap, maxPointer);
				}
				continue;
			}

			// Skip pages with no fixups
			if (pageStart === DYLD_CHAINED_PTR_START_NONE) continue;

			if (arm64e) {
				walkChainArm64e(view, pageOffset + pageStart, le, imports, rebaseMap, bindMap, imageBase, fmt);
			} else {
				const isOffset = fmt === DYLD_CHAINED_PTR_64_OFFSET;
				walkChain(view, pageOffset + pageStart, le, imports, rebaseMap, bindMap, imageBase, isOffset);
			}
		}
	}

	return { rebaseMap, bindMap };
}
