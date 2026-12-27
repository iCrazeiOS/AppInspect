/**
 * Tests for the chained fixups resolver (LC_DYLD_CHAINED_FIXUPS).
 */

import { describe, expect, it } from "bun:test";
import { runSteps } from "../../util/steps";
import {
	buildFixupMap,
	DYLD_CHAINED_PTR_32,
	DYLD_CHAINED_PTR_64_OFFSET,
	DYLD_CHAINED_PTR_START_NONE
} from "../chained-fixups";
import type { Segment64 } from "../load-commands";

// ── Fixture Helpers ──────────────────────────────────────────────────

/** Write a null-terminated C string into a DataView. */
function writeCString(view: DataView, offset: number, str: string): void {
	for (let i = 0; i < str.length; i++) {
		view.setUint8(offset + i, str.charCodeAt(i));
	}
	view.setUint8(offset + str.length, 0);
}

/**
 * Encode a DYLD_CHAINED_PTR_64_OFFSET rebase entry as a BigInt.
 * Layout: target(36) | high8(8) | reserved(7) | next(12) | bind(1)
 *   bits 0-35 = target, bits 36-43 = high8, bits 51-62 = next, bit 63 = 0
 */
function encodeRebase(target: bigint, high8: bigint, next: number): bigint {
	return (target & 0xfffffffffn) | ((high8 & 0xffn) << 36n) | (BigInt(next & 0xfff) << 51n);
}

/**
 * Encode a DYLD_CHAINED_PTR_64_OFFSET bind entry as a BigInt.
 * Layout: ordinal(24) | addend_sign(1) | addend(18) | reserved(9) | next(12) | bind(1)
 *   bits 0-23 = ordinal, bit 24 = sign, bits 25-42 = addend, bits 51-62 = next, bit 63 = 1
 */
function encodeBind(ordinal: number, addend: bigint, next: number): bigint {
	// Per Apple spec: addend is 8-bit unsigned (bits 24-31)
	return (1n << 63n) | (BigInt(ordinal) & 0xffffffn) | ((addend & 0xffn) << 24n) | (BigInt(next & 0xfff) << 51n);
}

/** A dummy segment for tests. */
function dummySegment(segname: string, fileoff: bigint): Segment64 {
	return {
		cmd: 0x19,
		cmdsize: 72,
		segname,
		vmaddr: fileoff,
		vmsize: 0x4000n,
		fileoff,
		filesize: 0x4000n,
		maxprot: 7,
		initprot: 3,
		nsects: 0,
		flags: 0,
		sections: []
	};
}

/**
 * Build a complete chained fixups data blob in an ArrayBuffer.
 *
 * Layout (all at dataOffset within the returned buffer):
 *   - dyld_chained_fixups_header (28 bytes)
 *   - dyld_chained_starts_in_image (4 + segCount*4 bytes)
 *   - dyld_chained_starts_in_segment (22 + pageCount*2 bytes) for each segment with fixups
 *   - imports table
 *   - symbols table
 *   - page data with fixup chains (placed at segment_offset within the buffer)
 */
interface FixupFixtureOpts {
	/** File offset where the fixups header lives. */
	dataOffset: number;
	/** Segments with fixups. */
	segmentFixups: Array<{
		segmentOffset: number; // file offset of the segment
		vmOffset?: number; // segment_offset field (VM offset from image base); defaults to segmentOffset
		pageSize: number;
		pages: Array<{
			/** Offset within page of the first fixup, or DYLD_CHAINED_PTR_START_NONE */
			startOffset: number;
			/** Chain of raw 8-byte values at the fixup locations (if not NONE) */
			entries?: bigint[];
		}>;
	}>;
	/** Total number of segment slots in starts_in_image (some may be empty). */
	totalSegCount: number;
	/** Which slot index each segmentFixups entry maps to. */
	segSlots: number[];
	/** Imports to encode. */
	imports?: Array<{ lib_ordinal: number; weak: boolean; symbolName: string; addend?: number }>;
	/** DYLD_CHAINED_IMPORT format: 1 = 4 bytes, 2 = 8 bytes, 3 = 16 bytes. */
	importsFormat?: 1 | 2 | 3;
	/** pointer_format of every segment; defaults to DYLD_CHAINED_PTR_64_OFFSET. */
	pointerFormat?: number;
}

function buildFixupFixture(opts: FixupFixtureOpts): ArrayBuffer {
	const {
		dataOffset,
		segmentFixups,
		totalSegCount,
		segSlots,
		imports = [],
		importsFormat = 1,
		pointerFormat = DYLD_CHAINED_PTR_64_OFFSET
	} = opts;
	const arm64e = pointerFormat !== DYLD_CHAINED_PTR_64_OFFSET && pointerFormat !== 2;

	// We'll allocate a large-enough buffer and fill it in.
	const bufSize = 32768;
	const buf = new ArrayBuffer(bufSize);
	const view = new DataView(buf);
	const le = true;

	// ── Layout calculation ──

	// Header at dataOffset (28 bytes)
	const headerSize = 28;

	// starts_in_image right after header
	const startsInImageRelOffset = headerSize; // offset from header start
	const startsInImageAbs = dataOffset + startsInImageRelOffset;
	const startsInImageSize = 4 + totalSegCount * 4;

	// starts_in_segment blocks follow
	let nextStartsInSeg = startsInImageAbs + startsInImageSize;
	const startsInSegAbsOffsets: number[] = []; // absolute offsets for each segmentFixups entry

	for (const sf of segmentFixups) {
		startsInSegAbsOffsets.push(nextStartsInSeg);
		const startsInSegSize = 22 + sf.pages.length * 2;
		nextStartsInSeg += startsInSegSize;
	}

	// Imports table follows
	const importsAbsOffset = nextStartsInSeg;
	const importsRelOffset = importsAbsOffset - dataOffset;
	const importEntrySize = importsFormat === 3 ? 16 : importsFormat === 2 ? 8 : 4;
	const importsTableSize = imports.length * importEntrySize;

	// Symbols table follows imports
	const symbolsAbsOffset = importsAbsOffset + importsTableSize;
	const symbolsRelOffset = symbolsAbsOffset - dataOffset;

	// Build symbols blob
	let symbolsBlobSize = 0;
	const symbolNameOffsets: number[] = [];
	for (const imp of imports) {
		symbolNameOffsets.push(symbolsBlobSize);
		symbolsBlobSize += imp.symbolName.length + 1; // null terminated
	}

	// ── Write header ──
	view.setUint32(dataOffset, 0, le); // fixups_version = 0
	view.setUint32(dataOffset + 4, startsInImageRelOffset, le); // starts_offset
	view.setUint32(dataOffset + 8, importsRelOffset, le); // imports_offset
	view.setUint32(dataOffset + 12, symbolsRelOffset, le); // symbols_offset
	view.setUint32(dataOffset + 16, imports.length, le); // imports_count
	view.setUint32(dataOffset + 20, importsFormat, le); // imports_format
	view.setUint32(dataOffset + 24, 0, le); // symbols_format

	// ── Write starts_in_image ──
	view.setUint32(startsInImageAbs, totalSegCount, le); // seg_count
	// Zero all seg_info_offsets first
	for (let i = 0; i < totalSegCount; i++) {
		view.setUint32(startsInImageAbs + 4 + i * 4, 0, le);
	}
	// Fill in non-zero entries
	for (let i = 0; i < segmentFixups.length; i++) {
		const slot = segSlots[i]!;
		const relOff = startsInSegAbsOffsets[i]! - startsInImageAbs;
		view.setUint32(startsInImageAbs + 4 + slot * 4, relOff, le);
	}

	// ── Write starts_in_segment blocks ──
	for (let i = 0; i < segmentFixups.length; i++) {
		const sf = segmentFixups[i]!;
		const abs = startsInSegAbsOffsets[i]!;
		const startsInSegSize = 22 + sf.pages.length * 2;

		view.setUint32(abs, startsInSegSize, le); // size
		view.setUint16(abs + 4, sf.pageSize, le); // page_size
		view.setUint16(abs + 6, pointerFormat, le); // pointer_format
		view.setBigUint64(abs + 8, BigInt(sf.vmOffset ?? sf.segmentOffset), le); // segment_offset
		view.setUint32(abs + 16, 0, le); // max_valid_pointer
		view.setUint16(abs + 20, sf.pages.length, le); // page_count

		for (let p = 0; p < sf.pages.length; p++) {
			view.setUint16(abs + 22 + p * 2, sf.pages[p]!.startOffset, le);
		}
	}

	// ── Write page data (fixup chains) ──
	for (const sf of segmentFixups) {
		for (let p = 0; p < sf.pages.length; p++) {
			const page = sf.pages[p]!;
			if (page.startOffset === DYLD_CHAINED_PTR_START_NONE || !page.entries) {
				continue;
			}

			// First entry at segment_offset + page_index * page_size + page_start
			let entryOffset = sf.segmentOffset + p * sf.pageSize + page.startOffset;
			for (let e = 0; e < page.entries.length; e++) {
				view.setBigUint64(entryOffset, page.entries[e]!, le);
				// Calculate next delta from the entry itself to advance
				const raw = page.entries[e]!;
				const next = Number((raw >> 51n) & (arm64e ? 0x7ffn : 0xfffn));
				if (next === 0) break;
				entryOffset += next * (arm64e ? 8 : 4);
			}
		}
	}

	// ── Write imports table ──
	for (let i = 0; i < imports.length; i++) {
		const imp = imports[i]!;
		const nameOffset = symbolNameOffsets[i]!;
		const entryOffset = importsAbsOffset + i * importEntrySize;

		if (importsFormat === 3) {
			const raw =
				BigInt(imp.lib_ordinal & 0xffff) |
				(imp.weak ? 1n << 16n : 0n) |
				(BigInt(nameOffset & 0xffffffff) << 32n);
			view.setBigUint64(entryOffset, raw, le);
			view.setBigInt64(entryOffset + 8, BigInt(imp.addend ?? 0), le); // addend
			continue;
		}

		const raw = (imp.lib_ordinal & 0xff) | ((imp.weak ? 1 : 0) << 8) | ((nameOffset & 0x7fffff) << 9);
		view.setUint32(entryOffset, raw, le);
		if (importsFormat === 2) view.setInt32(entryOffset + 4, imp.addend ?? 0, le); // addend
	}

	// ── Write symbols table ──
	for (let i = 0; i < imports.length; i++) {
		writeCString(view, symbolsAbsOffset + symbolNameOffsets[i]!, imports[i]!.symbolName);
	}

	return buf;
}

// ── Tests ────────────────────────────────────────────────────────────

describe("chained-fixups", () => {
	describe("buildFixupMap", () => {
		it("returns empty maps when chainedFixupsOffset is 0", () => {
			const buf = new ArrayBuffer(64);
			const result = runSteps(buildFixupMap(buf, 0, 0, [], true));
			expect(result.rebaseMap.size).toBe(0);
			expect(result.bindMap.size).toBe(0);
		});

		it("returns empty maps when chainedFixupsSize is too small", () => {
			const buf = new ArrayBuffer(256);
			const result = runSteps(buildFixupMap(buf, 0, 10, [], true));
			expect(result.rebaseMap.size).toBe(0);
			expect(result.bindMap.size).toBe(0);
		});

		it("returns empty maps when data extends beyond buffer", () => {
			const buf = new ArrayBuffer(64);
			const result = runSteps(buildFixupMap(buf, 50, 100, [], true));
			expect(result.rebaseMap.size).toBe(0);
			expect(result.bindMap.size).toBe(0);
		});

		it("resolves a single rebase entry correctly", () => {
			const segOffset = 4096;
			const pageSize = 4096;
			const targetValue = 0x123456789n;
			const entry = encodeRebase(targetValue, 0n, 0); // next=0, single entry

			const buf = buildFixupFixture({
				dataOffset: 256,
				segmentFixups: [
					{
						segmentOffset: segOffset,
						pageSize,
						pages: [{ startOffset: 16, entries: [entry] }]
					}
				],
				totalSegCount: 2,
				segSlots: [1]
			});

			const segments = [dummySegment("__TEXT", 0n), dummySegment("__DATA", BigInt(segOffset))];
			const result = runSteps(buildFixupMap(buf, 256, 512, segments, true));

			expect(result.rebaseMap.size).toBe(1);
			const expectedOffset = segOffset + 0 * pageSize + 16;
			expect(result.rebaseMap.has(expectedOffset)).toBe(true);
			expect(result.rebaseMap.get(expectedOffset)).toBe(targetValue);
		});

		it("resolves rebase with high8 bits correctly", () => {
			const segOffset = 4096;
			const pageSize = 4096;
			const target = 0xabcden;
			const high8 = 0x42n;
			const entry = encodeRebase(target, high8, 0);

			const buf = buildFixupFixture({
				dataOffset: 256,
				segmentFixups: [
					{
						segmentOffset: segOffset,
						pageSize,
						pages: [{ startOffset: 0, entries: [entry] }]
					}
				],
				totalSegCount: 1,
				segSlots: [0]
			});

			const segments = [dummySegment("__DATA", BigInt(segOffset))];
			const result = runSteps(buildFixupMap(buf, 256, 512, segments, true));

			expect(result.rebaseMap.size).toBe(1);
			const resolved = result.rebaseMap.get(segOffset)!;
			// resolved = target | (high8 << 56)
			expect(resolved).toBe(target | (high8 << 56n));
		});

		it("walks a chain with multiple rebase entries following next deltas", () => {
			const segOffset = 4096;
			const pageSize = 4096;

			// Chain: entry1 (next=2) -> entry2 (next=3) -> entry3 (next=0)
			// Stride = 4, so:
			//   entry1 at startOffset=8
			//   entry2 at 8 + 2*4 = 16
			//   entry3 at 16 + 3*4 = 28
			const entry1 = encodeRebase(0x1000n, 0n, 2);
			const entry2 = encodeRebase(0x2000n, 0n, 3);
			const entry3 = encodeRebase(0x3000n, 0n, 0);

			const buf = buildFixupFixture({
				dataOffset: 256,
				segmentFixups: [
					{
						segmentOffset: segOffset,
						pageSize,
						pages: [{ startOffset: 8, entries: [entry1, entry2, entry3] }]
					}
				],
				totalSegCount: 1,
				segSlots: [0]
			});

			const segments = [dummySegment("__DATA", BigInt(segOffset))];
			const result = runSteps(buildFixupMap(buf, 256, 512, segments, true));

			expect(result.rebaseMap.size).toBe(3);
			expect(result.rebaseMap.get(segOffset + 8)).toBe(0x1000n);
			expect(result.rebaseMap.get(segOffset + 16)).toBe(0x2000n);
			expect(result.rebaseMap.get(segOffset + 28)).toBe(0x3000n);
		});

		it("records bind entries with ordinal and symbol name", () => {
			const segOffset = 4096;
			const pageSize = 4096;
			const bindEntry = encodeBind(0, 0n, 0);

			const buf = buildFixupFixture({
				dataOffset: 256,
				segmentFixups: [
					{
						segmentOffset: segOffset,
						pageSize,
						pages: [{ startOffset: 0, entries: [bindEntry] }]
					}
				],
				totalSegCount: 1,
				segSlots: [0],
				imports: [{ lib_ordinal: 1, weak: false, symbolName: "_objc_msgSend" }]
			});

			const segments = [dummySegment("__DATA", BigInt(segOffset))];
			const result = runSteps(buildFixupMap(buf, 256, 512, segments, true));

			expect(result.bindMap.size).toBe(1);
			const bind = result.bindMap.get(segOffset)!;
			expect(bind).toBeDefined();
			expect(bind.ordinal).toBe(1);
			expect(bind.symbolName).toBe("_objc_msgSend");
			expect(bind.addend).toBe(0n);
		});

		it("records bind entry with non-zero addend", () => {
			const segOffset = 4096;
			const pageSize = 4096;
			const bindEntry = encodeBind(1, 11n, 0);

			const buf = buildFixupFixture({
				dataOffset: 256,
				segmentFixups: [
					{
						segmentOffset: segOffset,
						pageSize,
						pages: [{ startOffset: 0, entries: [bindEntry] }]
					}
				],
				totalSegCount: 1,
				segSlots: [0],
				imports: [
					{ lib_ordinal: 1, weak: false, symbolName: "_foo" },
					{ lib_ordinal: 2, weak: true, symbolName: "_bar" }
				]
			});

			const segments = [dummySegment("__DATA", BigInt(segOffset))];
			const result = runSteps(buildFixupMap(buf, 256, 512, segments, true));

			const bind = result.bindMap.get(segOffset)!;
			expect(bind.ordinal).toBe(2);
			expect(bind.symbolName).toBe("_bar");
			expect(bind.addend).toBe(11n);
		});

		it("parses 8-byte addend imports (format 2)", () => {
			const segOffset = 4096;
			const pageSize = 4096;
			const bindEntry = encodeBind(1, 0n, 0);

			const buf = buildFixupFixture({
				dataOffset: 256,
				segmentFixups: [
					{
						segmentOffset: segOffset,
						pageSize,
						pages: [{ startOffset: 0, entries: [bindEntry] }]
					}
				],
				totalSegCount: 1,
				segSlots: [0],
				importsFormat: 2,
				imports: [
					{ lib_ordinal: 1, weak: false, symbolName: "_foo" },
					{ lib_ordinal: 2, weak: true, symbolName: "_bar" }
				]
			});

			const segments = [dummySegment("__DATA", BigInt(segOffset))];
			const result = runSteps(buildFixupMap(buf, 256, 512, segments, true));

			const bind = result.bindMap.get(segOffset)!;
			expect(bind.ordinal).toBe(2);
			expect(bind.symbolName).toBe("_bar");
		});

		it("parses 16-byte addend64 imports (format 3)", () => {
			const segOffset = 4096;
			const pageSize = 4096;
			const bindEntry = encodeBind(1, 0n, 0);

			const buf = buildFixupFixture({
				dataOffset: 256,
				segmentFixups: [
					{
						segmentOffset: segOffset,
						pageSize,
						pages: [{ startOffset: 0, entries: [bindEntry] }]
					}
				],
				totalSegCount: 1,
				segSlots: [0],
				importsFormat: 3,
				imports: [
					{ lib_ordinal: 1, weak: false, symbolName: "_foo" },
					{ lib_ordinal: 2, weak: true, symbolName: "_bar" }
				]
			});

			const segments = [dummySegment("__DATA", BigInt(segOffset))];
			const result = runSteps(buildFixupMap(buf, 256, 512, segments, true));

			const bind = result.bindMap.get(segOffset)!;
			expect(bind.ordinal).toBe(2);
			expect(bind.symbolName).toBe("_bar");
		});

		it("adds the import table's addend to every bind of that import", () => {
			const segOffset = 4096;
			const buf = buildFixupFixture({
				dataOffset: 256,
				segmentFixups: [
					{
						segmentOffset: segOffset,
						pageSize: 4096,
						pages: [{ startOffset: 0, entries: [encodeBind(0, 4n, 0)] }]
					}
				],
				totalSegCount: 1,
				segSlots: [0],
				importsFormat: 2,
				imports: [{ lib_ordinal: 1, weak: false, symbolName: "_vtable", addend: 16 }]
			});
			const result = runSteps(buildFixupMap(buf, 256, 512, [dummySegment("__DATA", BigInt(segOffset))], true));
			expect(result.bindMap.get(segOffset)!.addend).toBe(20n);
		});

		describe("arm64e formats", () => {
			const segOffset = 4096;
			const textBase = 0x100000000n;
			// bind(62) / auth(63) flags and the 11-bit next field shared by every arm64e pointer
			const BIND = 1n << 62n;
			const AUTH = 1n << 63n;
			const next = (n: number) => BigInt(n) << 51n;

			function fixupsFor(pointerFormat: number, entries: bigint[], imports: FixupFixtureOpts["imports"] = []) {
				const buf = buildFixupFixture({
					dataOffset: 256,
					segmentFixups: [{ segmentOffset: segOffset, pageSize: 4096, pages: [{ startOffset: 0, entries }] }],
					totalSegCount: 2,
					segSlots: [1],
					pointerFormat,
					importsFormat: 2,
					imports
				});
				const text = { ...dummySegment("__TEXT", 0n), vmaddr: textBase };
				return runSteps(buildFixupMap(buf, 256, 512, [text, dummySegment("__DATA", BigInt(segOffset))], true));
			}

			it("rebases userland formats from the image base and keeps 24-bit bind ordinals", () => {
				const result = fixupsFor(12, [
					0x1234n | (0x80n << 43n) | next(1), // plain rebase: offset 0x1234, high8 0x80
					AUTH | 0x2000n | next(1), // auth rebase: offset 0x2000
					BIND | 0x10001n // bind to ordinal 0x10001, beyond 16 bits
				]);
				expect(result.rebaseMap.get(segOffset)).toBe((textBase + 0x1234n) | (0x80n << 56n));
				expect(result.rebaseMap.get(segOffset + 8)).toBe(textBase + 0x2000n);
				expect(result.bindMap.get(segOffset + 16)!.symbolName).toBe("<unknown_ordinal_65537>");
			});

			it("keeps format 1 plain rebases as vmaddrs and 16-bit bind ordinals", () => {
				const result = fixupsFor(1, [(textBase + 0x1234n) | next(1), BIND | 0x10001n]);
				expect(result.rebaseMap.get(segOffset)).toBe(textBase + 0x1234n);
				expect(result.bindMap.get(segOffset + 8)!.symbolName).toBe("<unknown_ordinal_1>");
			});

			it("reads plain bind addends from bits 32-50 and adds the import's addend", () => {
				const imports = [{ lib_ordinal: 1, weak: false, symbolName: "_vtable", addend: 16 }];
				const minus8 = 0x80000n - 8n; // -8 as a 19-bit two's complement value
				const result = fixupsFor(12, [BIND | (minus8 << 32n) | next(1), AUTH | BIND], imports);
				expect(result.bindMap.get(segOffset)).toEqual({ ordinal: 1, symbolName: "_vtable", addend: 8n });
				// Auth binds have no addend field of their own
				expect(result.bindMap.get(segOffset + 8)!.addend).toBe(16n);
			});
		});

		it("walks 32-bit chains, including pages with several and biased integers", () => {
			const segmentOffset = 0x4000;
			const maxPointer = 0x100000;
			const bias = (0x04000000 + maxPointer) / 2;
			const buf = buildFixupFixture({
				dataOffset: 0x100,
				// The page holds two chains, whose starts follow page_starts[] in entries 1 and 2
				segmentFixups: [
					{
						segmentOffset,
						pageSize: 0x1000,
						pages: [{ startOffset: 0x8001 }, { startOffset: 0x10 }, { startOffset: 0x8200 }]
					}
				],
				totalSegCount: 1,
				segSlots: [0],
				imports: [{ lib_ordinal: 1, weak: false, symbolName: "_imported" }],
				pointerFormat: DYLD_CHAINED_PTR_32
			});
			const view = new DataView(buf);
			const startsInSegment = 0x100 + 28 + 8;
			view.setUint32(startsInSegment + 16, maxPointer, true);
			view.setUint16(startsInSegment + 20, 1, true); // page_count
			view.setUint32(segmentOffset + 0x10, 0x1234 | (2 << 26), true);
			view.setUint32(segmentOffset + 0x18, (0x80000000 | (1 << 26) | (5 << 20)) >>> 0, true);
			view.setUint32(segmentOffset + 0x1c, maxPointer + 8 + bias, true);
			view.setUint32(segmentOffset + 0x200, 0x5678, true);

			const { rebaseMap, bindMap } = runSteps(
				buildFixupMap(buf, 0x100, 0x200, [dummySegment("__DATA", BigInt(segmentOffset))], true)
			);
			expect([...rebaseMap]).toEqual([
				[segmentOffset + 0x10, 0x1234n],
				[segmentOffset + 0x1c, BigInt(maxPointer + 8)],
				[segmentOffset + 0x200, 0x5678n]
			]);
			expect([...bindMap]).toEqual([
				[segmentOffset + 0x18, expect.objectContaining({ symbolName: "_imported", addend: 5n })]
			]);
		});

		it("skips pages with DYLD_CHAINED_PTR_START_NONE", () => {
			const segOffset = 4096;
			const pageSize = 4096;
			const entry = encodeRebase(0xaaaan, 0n, 0);

			const buf = buildFixupFixture({
				dataOffset: 256,
				segmentFixups: [
					{
						segmentOffset: segOffset,
						pageSize,
						pages: [
							{ startOffset: DYLD_CHAINED_PTR_START_NONE }, // page 0: skipped
							{ startOffset: 0, entries: [entry] }, // page 1: has fixup
							{ startOffset: DYLD_CHAINED_PTR_START_NONE } // page 2: skipped
						]
					}
				],
				totalSegCount: 1,
				segSlots: [0]
			});

			const segments = [dummySegment("__DATA", BigInt(segOffset))];
			const result = runSteps(buildFixupMap(buf, 256, 512, segments, true));

			expect(result.rebaseMap.size).toBe(1);
			// Entry is on page 1: segOffset + 1 * pageSize + 0
			const expectedOffset = segOffset + pageSize;
			expect(result.rebaseMap.has(expectedOffset)).toBe(true);
			expect(result.rebaseMap.get(expectedOffset)).toBe(0xaaaan);
		});

		it("skips segments with zero seg_info_offset", () => {
			const segOffset = 4096;
			const pageSize = 4096;
			const entry = encodeRebase(0xbbbbn, 0n, 0);

			// totalSegCount=3, but only slot 2 has fixups
			const buf = buildFixupFixture({
				dataOffset: 256,
				segmentFixups: [
					{
						segmentOffset: segOffset,
						pageSize,
						pages: [{ startOffset: 0, entries: [entry] }]
					}
				],
				totalSegCount: 3,
				segSlots: [2]
			});

			const segments = [
				dummySegment("__TEXT", 0n),
				dummySegment("__LINKEDIT", 0x8000n),
				dummySegment("__DATA", BigInt(segOffset))
			];
			const result = runSteps(buildFixupMap(buf, 256, 512, segments, true));

			expect(result.rebaseMap.size).toBe(1);
			expect(result.rebaseMap.get(segOffset)).toBe(0xbbbbn);
		});

		it("locates pages by the segment's file offset, not its VM offset", () => {
			const segOffset = 4096;
			const entry = encodeRebase(0xccccn, 0n, 0);

			const buf = buildFixupFixture({
				dataOffset: 256,
				segmentFixups: [
					{
						segmentOffset: segOffset,
						vmOffset: 0x8000,
						pageSize: 4096,
						pages: [{ startOffset: 8, entries: [entry] }]
					}
				],
				totalSegCount: 2,
				segSlots: [1]
			});

			const segments = [dummySegment("__TEXT", 0n), dummySegment("__DATA", BigInt(segOffset))];
			segments[1]!.vmaddr = 0x8000n;
			const result = runSteps(buildFixupMap(buf, 256, 512, segments, true));

			expect([...result.rebaseMap.keys()]).toEqual([segOffset + 8]);
		});

		it("handles mixed rebase and bind entries in a chain", () => {
			const segOffset = 4096;
			const pageSize = 4096;

			// Chain: rebase (next=2) -> bind (next=2) -> rebase (next=0)
			const entry1 = encodeRebase(0x5000n, 0n, 2);
			const entry2 = encodeBind(0, 0n, 2);
			const entry3 = encodeRebase(0x6000n, 0n, 0);

			const buf = buildFixupFixture({
				dataOffset: 256,
				segmentFixups: [
					{
						segmentOffset: segOffset,
						pageSize,
						pages: [{ startOffset: 0, entries: [entry1, entry2, entry3] }]
					}
				],
				totalSegCount: 1,
				segSlots: [0],
				imports: [{ lib_ordinal: 1, weak: false, symbolName: "_malloc" }]
			});

			const segments = [dummySegment("__DATA", BigInt(segOffset))];
			const result = runSteps(buildFixupMap(buf, 256, 512, segments, true));

			// 2 rebases + 1 bind
			expect(result.rebaseMap.size).toBe(2);
			expect(result.bindMap.size).toBe(1);

			expect(result.rebaseMap.get(segOffset + 0)).toBe(0x5000n);
			expect(result.rebaseMap.get(segOffset + 16)).toBe(0x6000n);
			expect(result.bindMap.get(segOffset + 8)!.symbolName).toBe("_malloc");
		});

		it("skips malformed starts entries without dropping valid segments", () => {
			const segOffset = 4096;
			const entry = encodeRebase(0xddddn, 0n, 0);
			const buf = buildFixupFixture({
				dataOffset: 256,
				segmentFixups: [
					{ segmentOffset: segOffset, pageSize: 4096, pages: [{ startOffset: 0, entries: [entry] }] }
				],
				totalSegCount: 2,
				segSlots: [0]
			});
			const view = new DataView(buf);
			const startsInImage = 256 + 28;

			// Slot 1 points at a starts_in_segment whose page_starts[] run off the end of the buffer
			const bogusStarts = buf.byteLength - 22;
			view.setUint32(startsInImage + 8, bogusStarts - startsInImage, true);
			view.setUint16(bogusStarts + 20, 0xffff, true); // page_count

			const segments = [dummySegment("__DATA", BigInt(segOffset)), dummySegment("__DATA_CONST", 0x8000n)];
			expect(runSteps(buildFixupMap(buf, 256, 512, segments, true)).rebaseMap.get(segOffset)).toBe(0xddddn);

			// A seg_count far larger than the blob holds is clamped rather than read past the buffer
			view.setUint32(startsInImage, 0xffffffff, true);
			expect(runSteps(buildFixupMap(buf, 256, 512, segments, true)).rebaseMap.get(segOffset)).toBe(0xddddn);
		});

		it("walks a chain once when many page starts lead into it", () => {
			const dataOffset = 0x4000;
			const segmentSize = 0x80000;
			const buf = new ArrayBuffer(dataOffset + segmentSize);
			const pages = Array.from({ length: 5000 }, () => ({ startOffset: 0 }));
			const segmentFixups = [{ segmentOffset: dataOffset, pageSize: 0, pages }];
			const starts = buildFixupFixture({ dataOffset: 256, segmentFixups, totalSegCount: 1, segSlots: [0] });
			new Uint8Array(buf).set(new Uint8Array(starts, 0, dataOffset));
			const view = new DataView(buf);
			for (let o = dataOffset; o < buf.byteLength; o += 8) view.setBigUint64(o, encodeRebase(1n, 0n, 2), true);

			const segment = dummySegment("__TEXT", BigInt(dataOffset));
			const { rebaseMap } = runSteps(buildFixupMap(buf, 256, dataOffset - 256, [segment], true));
			expect(rebaseMap.size).toBe(segmentSize / 8);
		});

		it("returns empty maps gracefully for malformed data (bad version)", () => {
			const buf = new ArrayBuffer(512);
			const view = new DataView(buf);

			// Write a header with version != 0
			view.setUint32(0, 99, true); // fixups_version = 99

			const result = runSteps(buildFixupMap(buf, 0, 256, [], true));
			expect(result.rebaseMap.size).toBe(0);
			expect(result.bindMap.size).toBe(0);
		});
	});
});
