/**
 * Symbol Table + Export Trie Parser
 *
 * Parses LC_SYMTAB nlist_64 entries and LC_DYLD_EXPORTS_TRIE / LC_DYLD_INFO
 * export trie structures from a Mach-O binary buffer.
 *
 * Does NOT demangle Swift/C++ names or parse dyld bind opcodes.
 */

import type { Steps } from "../util/steps";
import { readCString } from "./load-commands";

// ── Types ─────────────────────────────────────────────────────────────

export interface SymbolEntry {
	name: string;
	address: bigint;
	type: "exported" | "imported" | "local";
	sectionIndex: number;
}

export interface SymtabInfo {
	symoff: number;
	nsyms: number;
	stroff: number;
	strsize: number;
}

// ── Constants ─────────────────────────────────────────────────────────

const NLIST_32_SIZE = 12; // n_strx(4) + n_type(1) + n_sect(1) + n_desc(2) + n_value(4)
const NLIST_64_SIZE = 16; // n_strx(4) + n_type(1) + n_sect(1) + n_desc(2) + n_value(8)
const N_EXT = 0x01;
const N_TYPE_MASK = 0x0e;
const N_STAB_MASK = 0xe0;
/** The marker `strip` leaves behind (`radr://5614542`), a debug symbol in form only. */
const N_OPT = 0x3c;
const EXPORT_SYMBOL_FLAGS_KIND_MASK = 0x03;
const EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE = 0x02;
const EXPORT_SYMBOL_FLAGS_REEXPORT = 0x08;

// ── ULEB128 ───────────────────────────────────────────────────────────

/**
 * Read a ULEB128-encoded unsigned integer from a DataView.
 * Returns the decoded value and number of bytes consumed.
 */
export function readULEB128(dataView: DataView, offset: number): { value: number; bytesRead: number } {
	let value = 0;
	let shift = 0;
	let bytesRead = 0;

	while (offset + bytesRead < dataView.byteLength) {
		const byte = dataView.getUint8(offset + bytesRead);
		bytesRead++;
		// Use multiplication instead of bitwise shift to avoid 32-bit overflow.
		// Bitwise operators in JS truncate to 32-bit signed integers, which
		// corrupts values when shift >= 28.
		value += (byte & 0x7f) * 2 ** shift;
		if ((byte & 0x80) === 0) break;
		shift += 7;
	}

	return { value, bytesRead };
}

// ── Helpers ───────────────────────────────────────────────────────────

/**
 * Read a null-terminated C string from the string table.
 * Returns an empty string if offset is out of bounds.
 */
function readStringFromTable(dataView: DataView, strTableOffset: number, n_strx: number): string {
	const start = strTableOffset + n_strx;
	if (start >= dataView.byteLength) return "";
	return readCString(dataView, start, dataView.byteLength - start);
}

// ── Symbol Table Parser ───────────────────────────────────────────────

/**
 * Parse the LC_SYMTAB symbol table: reads nlist/nlist_64 entries and their
 * associated string table names. Skips STABS debug symbols.
 *
 * @param buffer       The full Mach-O file buffer
 * @param symtabInfo   Offsets / sizes from the LC_SYMTAB load command
 * @param littleEndian Endianness of the binary
 * @param is64Bit      Whether this is a 64-bit Mach-O (nlist_64 vs nlist)
 * @returns            Array of parsed Symbol entries (no STABS)
 */
export function* parseSymbolTable(
	buffer: ArrayBuffer,
	symtabInfo: SymtabInfo | null,
	littleEndian: boolean,
	is64Bit: boolean = true
): Steps<SymbolEntry[]> {
	if (!symtabInfo) return [];

	const { symoff, nsyms, stroff } = symtabInfo;
	if (nsyms === 0) return [];

	const view = new DataView(buffer);
	const le = littleEndian;
	const symbols: SymbolEntry[] = [];
	const entrySize = is64Bit ? NLIST_64_SIZE : NLIST_32_SIZE;

	for (let i = 0; i < nsyms; i++) {
		if ((i & 0x3ff) === 0) yield;
		const entryOffset = symoff + i * entrySize;

		// Bounds check
		if (entryOffset + entrySize > buffer.byteLength) break;

		const n_strx = view.getUint32(entryOffset, le);
		const n_type = view.getUint8(entryOffset + 4);
		const n_sect = view.getUint8(entryOffset + 5);
		// n_desc (+6, int16) is the library ordinal for imported symbols. It is a
		// real nlist field but SymbolEntry does not carry it yet, so it is skipped.
		const n_value = is64Bit ? view.getBigUint64(entryOffset + 8, le) : BigInt(view.getUint32(entryOffset + 8, le));

		// Skip STABS debug symbols
		if ((n_type & N_STAB_MASK) !== 0) continue;

		const name = readStringFromTable(view, stroff, n_strx);

		// Classify symbol
		const isExternal = (n_type & N_EXT) !== 0;
		const typeBits = n_type & N_TYPE_MASK;

		let symType: SymbolEntry["type"];
		if (isExternal && typeBits !== 0) {
			symType = "exported";
		} else if (isExternal && typeBits === 0) {
			symType = "imported";
		} else {
			symType = "local";
		}

		symbols.push({
			name,
			address: n_value,
			type: symType,
			sectionIndex: n_sect
		});
	}

	return symbols;
}

/**
 * Count N_STAB (debug) symbols retained in the symbol table without decoding
 * names. Used to flag builds that were not stripped of debug information.
 *
 * @param buffer     The full Mach-O file buffer
 * @param symtabInfo Offsets / sizes from the LC_SYMTAB load command
 * @param is64Bit    Whether this is a 64-bit Mach-O (nlist_64 vs nlist)
 * @returns          Number of STABS entries
 */
export function countStabsSymbols(buffer: ArrayBuffer, symtabInfo: SymtabInfo | null, is64Bit: boolean = true): number {
	if (!symtabInfo || symtabInfo.nsyms === 0) return 0;

	const view = new DataView(buffer);
	const entrySize = is64Bit ? NLIST_64_SIZE : NLIST_32_SIZE;
	let count = 0;

	for (let i = 0; i < symtabInfo.nsyms; i++) {
		const entryOffset = symtabInfo.symoff + i * entrySize;
		if (entryOffset + entrySize > buffer.byteLength) break;
		const type = view.getUint8(entryOffset + 4);
		if ((type & N_STAB_MASK) !== 0 && type !== N_OPT) count++;
	}

	return count;
}

// ── Export Trie Parser ────────────────────────────────────────────────

/**
 * Parse the export trie (from LC_DYLD_EXPORTS_TRIE or LC_DYLD_INFO).
 * Walks the trie recursively, accumulating edge labels to reconstruct
 * full symbol names.
 *
 * @param buffer       The full Mach-O file buffer
 * @param exportOffset Byte offset of the trie within the buffer
 * @param exportSize   Size of the trie in bytes
 * @returns            Array of exported Symbol entries. Addresses are offsets
 *                     from the image base (the __TEXT vmaddr). Re-exports
 *                     and absolute symbols have no address in this image
 *                     and are skipped.
 */
export function parseExportTrie(buffer: ArrayBuffer, exportOffset: number, exportSize: number): SymbolEntry[] {
	if (exportSize === 0) return [];
	if (exportOffset + exportSize > buffer.byteLength) return [];

	const view = new DataView(buffer);
	const symbols: SymbolEntry[] = [];
	// A malformed trie can point a child back at an ancestor; visit each node once
	const visited = new Set<number>();

	function walkNode(nodeOffset: number, prefix: string): void {
		const absOffset = exportOffset + nodeOffset;
		if (absOffset >= exportOffset + exportSize || visited.has(nodeOffset)) return;
		visited.add(nodeOffset);

		// Read terminal size
		const term = readULEB128(view, absOffset);
		let cursor = absOffset + term.bytesRead;

		if (term.value > 0) {
			// This is a terminal node — read flags and address
			const flags = readULEB128(view, cursor);
			cursor += flags.bytesRead;
			const addr = readULEB128(view, cursor);

			const isReexport = (flags.value & EXPORT_SYMBOL_FLAGS_REEXPORT) !== 0;
			const isAbsolute = (flags.value & EXPORT_SYMBOL_FLAGS_KIND_MASK) === EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE;
			if (!isReexport && !isAbsolute) {
				symbols.push({
					name: Buffer.from(prefix, "latin1").toString("utf8"),
					address: BigInt(addr.value),
					type: "exported",
					sectionIndex: 0
				});
			}
		}

		// Read children
		const childrenStart = absOffset + term.bytesRead + term.value;
		if (childrenStart >= exportOffset + exportSize) return;

		const childCount = view.getUint8(childrenStart);
		let childCursor = childrenStart + 1;

		for (let i = 0; i < childCount; i++) {
			// Read null-terminated edge string. An edge can split a UTF-8 character, so keep raw bytes
			let edge = "";
			while (childCursor < exportOffset + exportSize) {
				const b = view.getUint8(childCursor);
				childCursor++;
				if (b === 0) break;
				edge += String.fromCharCode(b);
			}

			// Read child node offset (ULEB128, relative to trie start)
			const childOff = readULEB128(view, childCursor);
			childCursor += childOff.bytesRead;

			walkNode(childOff.value, prefix + edge);
		}
	}

	walkNode(0, "");
	return symbols;
}
