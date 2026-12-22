/**
 * String Extraction from Mach-O Sections
 *
 * Extracts strings from multiple well-known section types:
 * - __TEXT.__cstring, __TEXT.__objc_methname, __TEXT.__objc_classname,
 *   __TEXT.__objc_methtype, __TEXT.__swift5_reflstr, __TEXT.__oslogstring
 *   (null-terminated C strings)
 * - __TEXT.__ustring (UTF-16 encoded strings)
 * - __DATA.__cfstring / __DATA_CONST.__cfstring (CFString struct resolution
 *   via chained fixups rebaseMap)
 *
 * Does NOT classify or filter strings by content — that is left to
 * downstream consumers (e.g. security scan).
 */

import { vmaddrToFileOffset } from "./address";
import type { Section64, Segment64 } from "./load-commands";
import { CPU_TYPE_ARM64 } from "./macho";
import { type SmallStringHit, scanSwiftSmallStrings } from "./swift-small-strings";

// ── Types ─────────────────────────────────────────────────────────────

export interface StringEntry {
	/** The decoded string value. */
	value: string;
	/** Section(s) where this string was found (e.g. "__cstring"). */
	sources: string[];
	/** File offset of the first occurrence. */
	offset: number;
}

// ── Null-terminated section names (segname -> sectname) ─────────────

const NULL_TERM_SECTIONS: Array<{ segname: string; sectname: string }> = [
	{ segname: "__TEXT", sectname: "__cstring" },
	{ segname: "__TEXT", sectname: "__objc_methname" },
	{ segname: "__TEXT", sectname: "__objc_classname" },
	{ segname: "__TEXT", sectname: "__objc_methtype" },
	{ segname: "__TEXT", sectname: "__swift5_reflstr" },
	{ segname: "__TEXT", sectname: "__oslogstring" }
];

const CFSTRING_SEGMENTS = ["__DATA", "__DATA_CONST"];

// CFString struct sizes:
// 64-bit: isa(8) + flags(8) + data_ptr(8) + length(8) = 32 bytes
// 32-bit: isa(4) + flags(4) + data_ptr(4) + length(4) = 16 bytes
const CFSTRING_SIZE_64 = 32;
const CFSTRING_SIZE_32 = 16;
const CFSTRING_DATA_OFFSET_64 = 16;
const CFSTRING_DATA_OFFSET_32 = 8;
const CFSTRING_LENGTH_OFFSET_64 = 24;
const CFSTRING_LENGTH_OFFSET_32 = 12;
/** __kCFIsUnicode: the data is UTF-16 (in __ustring) and length counts code units, not bytes. */
const CFSTRING_FLAG_UNICODE = 0x10;

// ── Helpers ──────────────────────────────────────────────────────────

/**
 * Find a section by trimmed segname and sectname across all segments.
 */
function findSections(segments: Segment64[], segname: string, sectname: string): Section64[] {
	const results: Section64[] = [];
	for (const seg of segments) {
		for (const sect of seg.sections) {
			if (sect.segname.trim() === segname && sect.sectname.trim() === sectname) {
				results.push(sect);
			}
		}
	}
	return results;
}

/**
 * Effective file offset of a section. dyld_shared_cache-extracted binaries keep the
 * original cache `offset`, which lands past the end of the extracted file, so map the
 * section's vmaddr through the segments instead and fall back to the stored offset.
 */
function sectionFileOffset(section: Section64, segments: Segment64[]): number {
	return vmaddrToFileOffset(section.addr, segments) ?? section.offset;
}

/**
 * Parse null-terminated C strings from a region of the buffer.
 * Returns strings of length >= minLen.
 */
function parseNullTerminatedStrings(
	bytes: Uint8Array,
	sectionOffset: number,
	sectionSize: number,
	minLen: number
): Array<{ value: string; offset: number }> {
	const results: Array<{ value: string; offset: number }> = [];
	const decoder = new TextDecoder("utf-8", { fatal: false });
	const end = sectionOffset + sectionSize;

	let start = sectionOffset;
	for (let i = sectionOffset; i < end; i++) {
		if (bytes[i] === 0) {
			const len = i - start;
			if (len >= minLen) {
				const slice = bytes.subarray(start, i);
				const value = decoder.decode(slice);
				results.push({ value, offset: start });
			}
			start = i + 1;
		}
	}
	// Handle case where section doesn't end with a null byte
	if (start < end) {
		const len = end - start;
		if (len >= minLen) {
			const slice = bytes.subarray(start, end);
			const value = decoder.decode(slice);
			results.push({ value, offset: start });
		}
	}

	return results;
}

/**
 * Parse UTF-16 strings from __TEXT.__ustring.
 * Reads 2-byte code units (LE) until a 0x0000 terminator.
 */
function parseUTF16Strings(
	view: DataView,
	sectionOffset: number,
	sectionSize: number,
	littleEndian: boolean,
	minLen: number
): Array<{ value: string; offset: number }> {
	const results: Array<{ value: string; offset: number }> = [];
	const decoder = new TextDecoder(littleEndian ? "utf-16le" : "utf-16be");
	const end = sectionOffset + sectionSize - (sectionSize % 2);

	let start = sectionOffset;
	for (let i = sectionOffset; i <= end; i += 2) {
		if (i < end && view.getUint16(i, littleEndian) !== 0) continue;
		if ((i - start) / 2 >= minLen) {
			results.push({ value: decoder.decode(new Uint8Array(view.buffer, start, i - start)), offset: start });
		}
		start = i + 2;
	}

	return results;
}

/**
 * Parse CFString structs from __DATA.__cfstring or __DATA_CONST.__cfstring.
 *
 * Entry sizes:
 *   64-bit: isa (8) + flags (8) + data_ptr (8) + length (8) = 32 bytes
 *   32-bit: isa (4) + flags (4) + data_ptr (4) + length (4) = 16 bytes
 *
 * data_ptr may be a chained fixup pointer — check rebaseMap for its file offset.
 * If the resolved vmaddr is found, convert to file offset and read `length` bytes,
 * or `length` UTF-16 code units when the flags mark the string as Unicode.
 */
function parseCFStrings(
	buffer: ArrayBuffer,
	section: Section64,
	baseOffset: number,
	segments: Segment64[],
	rebaseMap: Map<number, bigint>,
	littleEndian: boolean,
	minLen: number,
	is64Bit: boolean = true
): Array<{ value: string; offset: number }> {
	const results: Array<{ value: string; offset: number }> = [];
	const view = new DataView(buffer);
	const bytes = new Uint8Array(buffer);
	const decoder = new TextDecoder("utf-8", { fatal: false });
	const utf16Decoder = new TextDecoder(littleEndian ? "utf-16le" : "utf-16be");
	const le = littleEndian;

	const sectionEnd = baseOffset + Number(section.size);
	const structSize = is64Bit ? CFSTRING_SIZE_64 : CFSTRING_SIZE_32;
	const dataPtrOffset = is64Bit ? CFSTRING_DATA_OFFSET_64 : CFSTRING_DATA_OFFSET_32;
	const lengthOffset = is64Bit ? CFSTRING_LENGTH_OFFSET_64 : CFSTRING_LENGTH_OFFSET_32;
	const ptrSize = is64Bit ? 8 : 4;

	for (let structOff = baseOffset; structOff + structSize <= sectionEnd; structOff += structSize) {
		const dataPtrFieldOffset = structOff + dataPtrOffset;
		const lengthFieldOffset = structOff + lengthOffset;

		// Read the length field
		if (lengthFieldOffset + ptrSize > buffer.byteLength) break;
		const length = is64Bit
			? Number(view.getBigUint64(lengthFieldOffset, le))
			: view.getUint32(lengthFieldOffset, le);

		if (length < minLen || length > 0x100000) continue; // sanity cap at 1MB

		// flags follows isa
		const flags = is64Bit
			? Number(view.getBigUint64(structOff + ptrSize, le) & 0xffffffffn)
			: view.getUint32(structOff + ptrSize, le);
		const unicode = (flags & CFSTRING_FLAG_UNICODE) !== 0;
		const byteLength = unicode ? length * 2 : length;

		// Try to resolve data_ptr via rebaseMap first
		let fileOffset: number | null = null;

		const rebasedVmaddr = rebaseMap.get(dataPtrFieldOffset);
		if (rebasedVmaddr !== undefined) {
			fileOffset = vmaddrToFileOffset(rebasedVmaddr, segments);
		}

		// Fallback: read the raw pointer value and try to interpret as vmaddr
		if (fileOffset === null && dataPtrFieldOffset + ptrSize <= buffer.byteLength) {
			const rawPtr = is64Bit
				? view.getBigUint64(dataPtrFieldOffset, le)
				: BigInt(view.getUint32(dataPtrFieldOffset, le));
			if (rawPtr > 0n) {
				fileOffset = vmaddrToFileOffset(rawPtr, segments);
			}
		}

		if (fileOffset === null) continue;
		if (fileOffset < 0 || fileOffset + byteLength > buffer.byteLength) continue;

		const slice = bytes.subarray(fileOffset, fileOffset + byteLength);
		const value = (unicode ? utf16Decoder : decoder).decode(slice);

		if (value.length >= minLen) {
			results.push({ value, offset: structOff });
		}
	}

	return results;
}

// ── Main Entry Point ─────────────────────────────────────────────────

export interface ExtractStringsOptions {
	/** CPU type used to pick the code scanner; defaults to ARM64. */
	cputype?: number;
	/** Addresses of functions, which bound the code that inline strings are followed through. */
	functionStarts?: readonly bigint[];
	/** Skip the inline Swift small-string scan; the caller runs and merges it separately. */
	skipSwiftSmallStrings?: boolean;
	/** Precomputed inline Swift small-string hits, normally from the scan cache. */
	swiftSmallStringHits?: readonly SmallStringHit[];
}

/**
 * Extract strings from well-known Mach-O sections.
 *
 * @param buffer       The full Mach-O file buffer
 * @param segments     Parsed LC_SEGMENT_64 entries (sections are read from segments[].sections[])
 * @param rebaseMap    Chained fixups rebase map (file offset -> resolved vmaddr)
 * @param littleEndian Byte order
 * @param is64Bit      Whether this is a 64-bit binary (affects CFString struct size)
 * @param options      Optional CPU type and encrypted-image skip
 * @returns Deduplicated array of StringEntry
 */
export function extractStrings(
	buffer: ArrayBuffer,
	segments: Segment64[],
	rebaseMap: Map<number, bigint>,
	littleEndian: boolean,
	is64Bit: boolean = true,
	options: ExtractStringsOptions = {}
): StringEntry[] {
	const bytes = new Uint8Array(buffer);
	const view = new DataView(buffer);
	const MIN_LEN = 4;

	// Map from string value -> StringEntry (for deduplication)
	const dedup = new Map<string, StringEntry>();

	function addEntries(entries: Array<{ value: string; offset: number }>, source: string): void {
		for (const entry of entries) {
			const existing = dedup.get(entry.value);
			if (existing) {
				if (!existing.sources.includes(source)) {
					existing.sources.push(source);
				}
			} else {
				dedup.set(entry.value, {
					value: entry.value,
					sources: [source],
					offset: entry.offset
				});
			}
		}
	}

	// 1. Null-terminated string sections
	for (const { segname, sectname } of NULL_TERM_SECTIONS) {
		const matched = findSections(segments, segname, sectname);
		for (const sect of matched) {
			const size = Number(sect.size);
			if (size === 0) continue;
			const offset = sectionFileOffset(sect, segments);
			if (offset + size > buffer.byteLength) continue;

			const entries = parseNullTerminatedStrings(bytes, offset, size, MIN_LEN);
			addEntries(entries, sectname);
		}
	}

	// 2. UTF-16 __ustring
	const ustringMatched = findSections(segments, "__TEXT", "__ustring");
	for (const sect of ustringMatched) {
		const size = Number(sect.size);
		if (size === 0) continue;
		const offset = sectionFileOffset(sect, segments);
		if (offset + size > buffer.byteLength) continue;

		const entries = parseUTF16Strings(view, offset, size, littleEndian, MIN_LEN);
		addEntries(entries, "__ustring");
	}

	// 3. CFString sections (__DATA/__DATA_CONST)
	for (const segname of CFSTRING_SEGMENTS) {
		const matched = findSections(segments, segname, "__cfstring");
		for (const sect of matched) {
			const size = Number(sect.size);
			if (size === 0) continue;
			const offset = sectionFileOffset(sect, segments);
			if (offset + size > buffer.byteLength) continue;

			const entries = parseCFStrings(buffer, sect, offset, segments, rebaseMap, littleEndian, MIN_LEN, is64Bit);
			addEntries(entries, "__cfstring");
		}
	}

	// 4. Inline Swift small strings (__const/__data values, code immediates)
	const { cputype = CPU_TYPE_ARM64, functionStarts, skipSwiftSmallStrings = false, swiftSmallStringHits } = options;
	if (!skipSwiftSmallStrings) {
		const hits = swiftSmallStringHits ?? scanSwiftSmallStrings(buffer, segments, cputype, is64Bit, functionStarts);
		for (const hit of hits) {
			addEntries([{ value: hit.value, offset: hit.offset }], hit.source);
		}
	}

	return Array.from(dedup.values());
}
