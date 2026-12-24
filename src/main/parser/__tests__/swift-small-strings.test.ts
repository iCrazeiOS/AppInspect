/**
 * Tests for Swift inline small-string extraction (swift-small-strings.ts).
 */

import { describe, expect, it } from "bun:test";
import type { Section64, Segment64 } from "../load-commands";
import { CPU_TYPE_ARM64, CPU_TYPE_ARM64_32, CPU_TYPE_X86_64 } from "../macho";
import { extractStrings } from "../strings";
import {
	decodeSmallString32,
	decodeSmallString64,
	SMALL_STRING_CODE_SOURCE,
	SMALL_STRING_SOURCE,
	scanSwiftSmallStrings,
	scanSwiftSmallStringsAsync
} from "../swift-small-strings";

// ── Fixture Helpers ──────────────────────────────────────────────────

const BASE = 0x100000000n;

function makeSection(segname: string, sectname: string, offset: number, size: number): Section64 {
	return {
		sectname,
		segname,
		addr: BASE + BigInt(offset),
		size: BigInt(size),
		offset,
		align: 0,
		reloff: 0,
		nreloc: 0,
		flags: 0,
		reserved1: 0,
		reserved2: 0,
		reserved3: 0
	};
}

function makeSegment(
	segname: string,
	vmaddr: bigint,
	vmsize: bigint,
	fileoff: bigint,
	filesize: bigint,
	sections: Section64[] = []
): Segment64 {
	return {
		cmd: 0x19,
		cmdsize: 72 + sections.length * 80,
		segname,
		vmaddr,
		vmsize,
		fileoff,
		filesize,
		maxprot: 7,
		initprot: 5,
		nsects: sections.length,
		flags: 0,
		sections
	};
}

function textSegment(bufSize: number, sections: Section64[]): Segment64 {
	return makeSegment("__TEXT", BASE, BigInt(bufSize), 0n, BigInt(bufSize), sections);
}

function encodeSmallString(value: string): Uint8Array {
	const encoded = new TextEncoder().encode(value);
	const bytes = new Uint8Array(16);
	bytes.set(encoded);
	const ascii = encoded.every((b) => b < 0x80);
	bytes[15] = (ascii ? 0xe0 : 0xa0) | encoded.length;
	return bytes;
}

function wordFromBytes(bytes: Uint8Array): bigint {
	let value = 0n;
	for (let i = 0; i < 8; i++) {
		value |= BigInt(bytes[i] ?? 0) << BigInt(i * 8);
	}
	return value;
}

function wordsFor(value: string): [bigint, bigint] {
	const bytes = encodeSmallString(value);
	return [wordFromBytes(bytes.subarray(0, 8)), wordFromBytes(bytes.subarray(8, 16))];
}

function movz(rd: number, imm: number, shift = 0, sf = 1): number {
	return ((sf & 1) << 31) | 0x52800000 | ((shift / 16) << 21) | ((imm & 0xffff) << 5) | rd;
}

function movk(rd: number, imm: number, shift = 0, sf = 1): number {
	return ((sf & 1) << 31) | 0x72800000 | ((shift / 16) << 21) | ((imm & 0xffff) << 5) | rd;
}

function movn(rd: number, imm: number, shift = 0, sf = 1): number {
	return ((sf & 1) << 31) | 0x12800000 | ((shift / 16) << 21) | ((imm & 0xffff) << 5) | rd;
}

function materialize(rd: number, value: bigint): number[] {
	const insns: number[] = [];
	for (let lane = 0; lane < 4; lane++) {
		const imm = Number((value >> BigInt(lane * 16)) & 0xffffn);
		insns.push(lane === 0 ? movz(rd, imm, lane * 16) : movk(rd, imm, lane * 16));
	}
	return insns;
}

function buildArm64Fixture(
	insns: number[],
	extraBytes = 0
): { buf: ArrayBuffer; segments: Segment64[]; textOffset: number } {
	const textOffset = 64;
	const textSize = insns.length * 4;
	const bufSize = textOffset + textSize + extraBytes + 64;
	const buf = new ArrayBuffer(bufSize);
	const view = new DataView(buf);
	for (let i = 0; i < insns.length; i++) {
		view.setUint32(textOffset + i * 4, insns[i]! >>> 0, true);
	}
	const text = makeSection("__TEXT", "__text", textOffset, textSize);
	const segments = [textSegment(bufSize, [text])];
	return { buf, segments, textOffset };
}

function buildX86Fixture(write: (view: DataView, bytes: Uint8Array, offset: number) => number): {
	buf: ArrayBuffer;
	segments: Segment64[];
	textOffset: number;
	size: number;
} {
	const textOffset = 64;
	const bufSize = 512;
	const buf = new ArrayBuffer(bufSize);
	const view = new DataView(buf);
	const bytes = new Uint8Array(buf);
	const size = write(view, bytes, textOffset);
	const text = makeSection("__TEXT", "__text", textOffset, size);
	const segments = [textSegment(bufSize, [text])];
	return { buf, segments, textOffset, size };
}

function pushMovabs(view: DataView, bytes: Uint8Array, offset: number, reg: number, value: bigint) {
	bytes[offset] = 0x48;
	bytes[offset + 1] = 0xb8 + reg;
	view.setBigUint64(offset + 2, value, true);
	return offset + 10;
}

function pushMov32(view: DataView, bytes: Uint8Array, offset: number, reg: number, value: number) {
	bytes[offset] = 0xb8 + reg;
	view.setUint32(offset + 1, value, true);
	return offset + 5;
}

// ── Decoder ──────────────────────────────────────────────────────────

describe("decodeSmallString64", () => {
	it("decodes the verified values", () => {
		expect(decodeSmallString64(encodeSmallString("abcd"), 0)).toBe("abcd");
		expect(decodeSmallString64(encodeSmallString("syntheticName"), 0)).toBe("syntheticName");
	});

	it("decodes 1-byte and 15-byte values", () => {
		expect(decodeSmallString64(encodeSmallString(","), 0)).toBe(",");
		expect(decodeSmallString64(encodeSmallString("abcdefghijklmno"), 0)).toBe("abcdefghijklmno");
	});

	it("decodes non-ASCII values with the 0xA_ tag", () => {
		expect(decodeSmallString64(encodeSmallString("éàü"), 0)).toBe("éàü");
		expect(decodeSmallString64(encodeSmallString("ñø"), 0)).toBe("ñø");
	});

	it("rejects invalid values", () => {
		const noTag = new Uint8Array(16);
		noTag.set(new TextEncoder().encode("hello"));
		expect(decodeSmallString64(noTag, 0)).toBeNull();

		const empty = encodeSmallString("");
		expect(decodeSmallString64(empty, 0)).toBeNull();

		const tooLong = new Uint8Array(16);
		tooLong.set(new TextEncoder().encode("abcdefghijklmnop"));
		tooLong[15] = 0xf0;
		expect(decodeSmallString64(tooLong, 0)).toBeNull();

		const badPadding = encodeSmallString("abcd");
		badPadding[4] = 1;
		expect(decodeSmallString64(badPadding, 0)).toBeNull();

		const invalidUtf8 = new Uint8Array(16);
		invalidUtf8[0] = 0xff;
		invalidUtf8[15] = 0xe1;
		expect(decodeSmallString64(invalidUtf8, 0)).toBeNull();

		const embeddedNul = new Uint8Array(16);
		embeddedNul[0] = 0;
		embeddedNul[15] = 0xe1;
		expect(decodeSmallString64(embeddedNul, 0)).toBeNull();

		const bomOnly = new Uint8Array(16);
		bomOnly.set([0xef, 0xbb, 0xbf]);
		bomOnly[15] = 0xe3;
		expect(decodeSmallString64(bomOnly, 0)).toBeNull();

		expect(decodeSmallString64(new Uint8Array(15), 0)).toBeNull();
	});
});

// ── Constant sections ────────────────────────────────────────────────

describe("scanSwiftSmallStrings constant sections", () => {
	it("scans __TEXT.__const", () => {
		const bufSize = 512;
		const buf = new ArrayBuffer(bufSize);
		new Uint8Array(buf).set(encodeSmallString("synthValue"), 64);
		const sect = makeSection("__TEXT", "__const", 64, 64);
		const segments = [textSegment(bufSize, [sect])];

		const hits = scanSwiftSmallStrings(buf, segments, CPU_TYPE_ARM64, true);
		expect(hits).toHaveLength(1);
		expect(hits[0]!.value).toBe("synthValue");
		expect(hits[0]!.offset).toBe(64);
		expect(hits[0]!.source).toBe(SMALL_STRING_SOURCE);
	});

	it("scans __DATA_CONST.__const and __DATA.__data but not string sections", () => {
		const bufSize = 1024;
		const buf = new ArrayBuffer(bufSize);
		const bytes = new Uint8Array(buf);
		bytes.set(encodeSmallString("dataValue"), 64);
		bytes.set(encodeSmallString("anotherItem"), 128);
		bytes.set(encodeSmallString("skipThis"), 192);
		bytes.set(encodeSmallString("skipThat"), 256);

		const dataConst = makeSection("__DATA_CONST", "__const", 64, 64);
		const data = makeSection("__DATA", "__data", 128, 64);
		const cstring = makeSection("__TEXT", "__cstring", 192, 64);
		const reflstr = makeSection("__TEXT", "__swift5_reflstr", 256, 64);
		const segments = [
			textSegment(bufSize, [cstring, reflstr]),
			makeSegment("__DATA_CONST", BASE + 64n, 64n, 64n, 64n, [dataConst]),
			makeSegment("__DATA", BASE + 128n, 64n, 128n, 64n, [data])
		];

		const values = scanSwiftSmallStrings(buf, segments, CPU_TYPE_ARM64, true).map((h) => h.value);
		expect(values).toContain("dataValue");
		expect(values).toContain("anotherItem");
		expect(values).not.toContain("skipThis");
		expect(values).not.toContain("skipThat");
	});

	it("resolves a stale section offset through the segment vmaddr", () => {
		const bufSize = 512;
		const buf = new ArrayBuffer(bufSize);
		new Uint8Array(buf).set(encodeSmallString("constVal"), 64);
		const sect: Section64 = {
			...makeSection("__TEXT", "__const", 64, 64),
			offset: bufSize + 5_000_000
		};
		const segments = [textSegment(bufSize, [sect])];

		const values = scanSwiftSmallStrings(buf, segments, CPU_TYPE_ARM64, true).map((h) => h.value);
		expect(values).toContain("constVal");
	});

	it("returns nothing for 32-bit slices", () => {
		const bufSize = 512;
		const buf = new ArrayBuffer(bufSize);
		new Uint8Array(buf).set(encodeSmallString("nope"), 64);
		const sect = makeSection("__TEXT", "__const", 64, 64);
		const segments = [textSegment(bufSize, [sect])];

		expect(scanSwiftSmallStrings(buf, segments, CPU_TYPE_ARM64, false)).toHaveLength(0);
	});
});

// ── ARM64 code ───────────────────────────────────────────────────────

const RET = 0xd65f03c0;

describe("scanSwiftSmallStrings ARM64", () => {
	it("decodes a 4-byte value assembled from w-register moves", () => {
		const insns = [movz(0, 0x6261, 0, 0), movk(0, 0x6463, 16, 0), movz(1, 0xe400, 48, 1), RET];
		const { buf, segments, textOffset } = buildArm64Fixture(insns);

		const hits = scanSwiftSmallStrings(buf, segments, CPU_TYPE_ARM64, true);
		expect(hits).toHaveLength(1);
		expect(hits[0]!.value).toBe("abcd");
		expect(hits[0]!.offset).toBe(textOffset);
		expect(hits[0]!.source).toBe(SMALL_STRING_CODE_SOURCE);
	});

	it("decodes a 13-byte value assembled from MOVZ/MOVK chains", () => {
		const [low, high] = wordsFor("syntheticName");
		const insns = [...materialize(0, low), ...materialize(1, high), RET];
		const { buf, segments } = buildArm64Fixture(insns);

		const hits = scanSwiftSmallStrings(buf, segments, CPU_TYPE_ARM64, true);
		expect(hits).toHaveLength(1);
		expect(hits[0]!.value).toBe("syntheticName");
	});

	it("does not pair across a BL", () => {
		const [low, high] = wordsFor("syntheticName");
		const insns = [...materialize(0, low), 0x94000000, ...materialize(1, high), RET];
		const { buf, segments } = buildArm64Fixture(insns);

		expect(scanSwiftSmallStrings(buf, segments, CPU_TYPE_ARM64, true)).toHaveLength(0);
	});

	it("rejects pairs with nonzero padding or bad UTF-8", () => {
		const padded = encodeSmallString("abcd");
		padded[5] = 1;
		const badLow = wordFromBytes(padded.subarray(0, 8));
		const badHigh = wordFromBytes(padded.subarray(8, 16));

		const paddedFixture = buildArm64Fixture([...materialize(0, badLow), ...materialize(1, badHigh), RET]);
		expect(scanSwiftSmallStrings(paddedFixture.buf, paddedFixture.segments, CPU_TYPE_ARM64, true)).toHaveLength(0);

		const invalid = new Uint8Array(16);
		invalid[0] = 0xff;
		invalid[15] = 0xe1;
		const badUtf8Fixture = buildArm64Fixture([
			...materialize(0, wordFromBytes(invalid.subarray(0, 8))),
			...materialize(1, wordFromBytes(invalid.subarray(8, 16))),
			RET
		]);
		expect(scanSwiftSmallStrings(badUtf8Fixture.buf, badUtf8Fixture.segments, CPU_TYPE_ARM64, true)).toHaveLength(
			0
		);
	});

	it("does not emit a lone tag half", () => {
		const [, high] = wordsFor("abcd");
		const { buf, segments } = buildArm64Fixture([...materialize(1, high), RET]);

		expect(scanSwiftSmallStrings(buf, segments, CPU_TYPE_ARM64, true)).toHaveLength(0);
	});

	it("decodes a non-ASCII sequence", () => {
		const [low, high] = wordsFor("éàü");
		const { buf, segments } = buildArm64Fixture([...materialize(0, low), ...materialize(1, high), RET]);

		const hits = scanSwiftSmallStrings(buf, segments, CPU_TYPE_ARM64, true);
		expect(hits).toHaveLength(1);
		expect(hits[0]!.value).toBe("éàü");
	});

	it("accepts a tag half materialised first", () => {
		const [low, high] = wordsFor("abcd");
		const { buf, segments } = buildArm64Fixture([...materialize(1, high), ...materialize(0, low), RET]);

		const hits = scanSwiftSmallStrings(buf, segments, CPU_TYPE_ARM64, true);
		expect(hits).toHaveLength(1);
		expect(hits[0]!.value).toBe("abcd");
	});

	it("understand MOVN (sanity check for opcode decoding)", () => {
		// A MOVN with all-zero immediate yields all ones; it must not decode as text.
		const { buf, segments } = buildArm64Fixture([movn(0, 0), movn(1, 0), RET]);
		expect(scanSwiftSmallStrings(buf, segments, CPU_TYPE_ARM64, true)).toHaveLength(0);
	});
});

describe("scanSwiftSmallStrings pairing", () => {
	const csel = (rd: number, rn: number, rm: number): number => 0x9a800000 | (rm << 16) | (rn << 5) | rd;
	const stp = (rt: number, rt2: number, base: number, offset: number): number =>
		0xa9000000 | ((offset / 8) << 15) | (rt2 << 10) | (base << 5) | rt;
	const mov = (rd: number, rm: number): number => 0xaa0003e0 | (rm << 16) | rd;
	const BL = 0x94000400;

	function values(insns: number[]): string[] {
		const { buf, segments } = buildArm64Fixture(insns);
		return scanSwiftSmallStrings(buf, segments, CPU_TYPE_ARM64, true).map((h) => h.value);
	}

	const [firstLow, firstHigh] = wordsFor("firstvalue");
	const [otherLow, otherHigh] = wordsFor("othertext12");

	it("ignores adjacent words the code does not use together", () => {
		expect(values([...materialize(8, firstLow), ...materialize(9, otherHigh), RET])).toEqual([]);
	});

	it("keeps the words of two selected values apart", () => {
		const insns = [
			...[...materialize(8, firstLow), ...materialize(9, otherLow), csel(0, 8, 9)],
			...[...materialize(8, firstHigh), ...materialize(9, otherHigh), csel(1, 8, 9)],
			RET
		];
		expect(values(insns)).toEqual(["firstvalue", "othertext12"]);
	});

	it("does not take a comparison for the same one after a call changed its register", () => {
		const cmp = 0xf100001f; // CMP X0, #0
		const insns = [
			...[...materialize(8, firstLow), ...materialize(9, otherLow), cmp, csel(20, 8, 9), BL],
			...[...materialize(8, firstHigh), ...materialize(9, otherHigh), cmp, csel(1, 8, 9)],
			...[mov(0, 20), BL]
		];
		expect(values(insns)).toEqual([]);
		expect(values(insns.filter((insn) => insn !== BL).concat(BL))).toEqual(["firstvalue", "othertext12"]);
	});

	it("pairs words stored side by side", () => {
		const insns = [
			...[firstLow, otherLow, otherHigh, firstHigh].flatMap((word, i) => materialize(8 + i, word)),
			...[stp(8, 11, 19, 16), stp(9, 10, 19, 32), RET]
		];
		expect(values(insns)).toEqual(["firstvalue", "othertext12"]);
	});

	it("reuses a tag that was already stored, but not one with text in it", () => {
		const [shortLow, shortHigh] = wordsFor("short");
		const [nextLow] = wordsFor("again");
		const reuse = (low: bigint, high: bigint, next: bigint): number[] => [
			...[...materialize(8, low), ...materialize(1, high), stp(8, 1, 19, 16)],
			...[...materialize(0, next), BL]
		];
		expect(values(reuse(shortLow, shortHigh, nextLow))).toEqual(["short", "again"]);
		expect(values(reuse(firstLow, firstHigh, otherLow))).toEqual(["firstvalue"]);
	});

	it("follows a jump to code that adds the tag", () => {
		const [low, high] = wordsFor("ok");
		const [otherShort] = wordsFor("no");
		const insns = [
			...[...materialize(0, low), 0x14000000 | (1 + materialize(0, otherShort).length)],
			...[...materialize(0, otherShort), ...materialize(1, high), BL, RET]
		];
		expect(values(insns).sort()).toEqual(["no", "ok"]);
	});

	it("stays fast when many unrelated selections are combined", () => {
		const selectAndMerge = Array.from({ length: 48 }, (_, i) => [
			...[movz(8, i + 1, 0, 1), movz(9, i + 2, 0, 1)],
			0xf100029f | (i << 10), // CMP X20, #i
			csel(8, 8, 9),
			0xaa080000 // ORR X0, X0, X8
		]);
		const insns = [movz(0, 1, 0, 1), ...selectAndMerge.flat(), RET];
		insns.push(...materialize(0, firstLow), ...materialize(1, firstHigh), RET);
		expect(values(insns)).toEqual(["firstvalue"]);
	});

	it("pairs words stored through copies of a pointer", () => {
		const str = (rt: number, base: number, offset: number): number =>
			0xf9000000 | ((offset / 8) << 10) | (base << 5) | rt;
		const insns = [
			...[...materialize(8, firstLow), ...materialize(9, firstHigh), mov(20, 19)],
			...[str(8, 19, 16), str(9, 20, 24), RET]
		];
		expect(values(insns)).toEqual(["firstvalue"]);
	});

	it("follows words kept across a call and moved into arguments", () => {
		const insns = [
			...[...materialize(20, firstLow), ...materialize(21, firstHigh), BL],
			...[mov(0, 20), mov(1, 21), BL]
		];
		expect(values(insns)).toEqual(["firstvalue"]);
	});

	it("keeps memory written after a branch out of the path that takes it", () => {
		const str = (rt: number, offset: number): number => 0xf9000000 | ((offset / 8) << 10) | (19 << 5) | rt;
		const notTaken = [...materialize(9, otherLow), str(9, 16), RET];
		const insns = [
			...[...materialize(8, firstLow), str(8, 16)],
			...[0xb4000000 | ((1 + notTaken.length) << 5) | 3, ...notTaken], // CBZ X3, past notTaken
			...[...materialize(10, firstHigh), str(10, 24), RET]
		];
		expect(values(insns)).toEqual(["firstvalue"]);
	});

	it("pairs words with the code after a branch, not the code after the jump", () => {
		const jump = 0x14000000 | (1 + 8);
		const insns = [
			...[...materialize(0, firstLow), ...materialize(1, firstHigh), jump],
			...[...materialize(0, otherLow), ...materialize(1, otherHigh)],
			RET
		];
		expect(values(insns)).toEqual(["firstvalue", "othertext12"]);
	});
});

// ── x86_64 code ──────────────────────────────────────────────────────

describe("scanSwiftSmallStrings x86_64", () => {
	const RDX = 2;
	const RETQ = 0xc3;

	it("pairs two movabs instructions", () => {
		const [low, high] = wordsFor("abcd");
		const { buf, segments, textOffset } = buildX86Fixture((view, bytes, offset) => {
			offset = pushMovabs(view, bytes, offset, 0, low);
			offset = pushMovabs(view, bytes, offset, RDX, high);
			bytes[offset] = RETQ;
			return offset + 1;
		});

		const hits = scanSwiftSmallStrings(buf, segments, CPU_TYPE_X86_64, true);
		expect(hits).toHaveLength(1);
		expect(hits[0]!.value).toBe("abcd");
		expect(hits[0]!.offset).toBe(textOffset);
		expect(hits[0]!.source).toBe(SMALL_STRING_CODE_SOURCE);
	});

	it("pairs a mov imm32 with a movabs", () => {
		const [low, high] = wordsFor("abcd");
		const { buf, segments } = buildX86Fixture((view, bytes, offset) => {
			offset = pushMov32(view, bytes, offset, 0, Number(low & 0xffffffffn));
			offset = pushMovabs(view, bytes, offset, RDX, high);
			bytes[offset] = RETQ;
			return offset + 1;
		});

		const hits = scanSwiftSmallStrings(buf, segments, CPU_TYPE_X86_64, true);
		expect(hits).toHaveLength(1);
		expect(hits[0]!.value).toBe("abcd");
	});

	it("does not pair across control flow", () => {
		const [low, high] = wordsFor("abcd");
		const { buf, segments } = buildX86Fixture((view, bytes, offset) => {
			offset = pushMovabs(view, bytes, offset, 0, low);
			bytes[offset++] = RETQ;
			offset = pushMovabs(view, bytes, offset, RDX, high);
			bytes[offset] = RETQ;
			return offset + 1;
		});

		expect(scanSwiftSmallStrings(buf, segments, CPU_TYPE_X86_64, true)).toHaveLength(0);
	});

	/** Strings found in the instructions `bytes`, which may contain 8-byte values. */
	function valuesOf(...code: (number[] | bigint)[]): string[] {
		const { buf, segments } = buildX86Fixture((view, bytes, offset) => {
			for (const part of code) {
				if (typeof part === "bigint") view.setBigUint64(offset, part, true);
				else bytes.set(part, offset);
				offset += typeof part === "bigint" ? 8 : part.length;
			}
			return offset;
		});
		return scanSwiftSmallStrings(buf, segments, CPU_TYPE_X86_64, true).map((h) => h.value);
	}

	it("follows a condition moved into the tag", () => {
		// Only one bit tells the tag of a two-byte ASCII string from that of a non-ASCII one
		const [asciiLow] = wordsFor("no");
		const [otherLow] = wordsFor("é");
		const found = valuesOf(
			...[[0x48, 0xb9], asciiLow, [0x48, 0xb8], otherLow], // movabs rcx, rax
			...[
				[0x40, 0xf6, 0xc7, 1],
				[0x48, 0x0f, 0x45, 0xc1]
			], // test dil, 1; cmovne rax, rcx
			[0x48, 0xc1, 0xe7, 0x3e], // shl rdi, 62
			...[[0x48, 0xba], 0xa2n << 56n, [0x48, 0x09, 0xfa]], // movabs rdx; or rdx, rdi
			[RETQ]
		);
		expect(found.sort()).toEqual(["no", "é"]);
	});

	it("tells apart small functions less than four bytes apart", () => {
		const [low, high] = wordsFor("firstvalue");
		const { buf, segments } = buildX86Fixture((view, bytes, offset) => {
			// 1-byte INT3, then TEST AL, AL; RET as a function a call can be followed into
			const jumpOver = offset;
			offset += 2;
			while (offset % 4 !== 0) bytes[offset++] = 0x90;
			const trap = offset;
			bytes.set([0xcc, 0x84, 0xc0, RETQ], trap);
			offset += 4;
			bytes.set([0xeb, offset - (jumpOver + 2)], jumpOver);
			const call = (target: number): void => {
				bytes[offset] = 0xe8;
				view.setInt32(offset + 1, target - (offset + 5), true);
				offset += 5;
			};
			call(trap);
			offset = pushMovabs(view, bytes, offset, 0, low);
			call(trap + 1);
			offset = pushMovabs(view, bytes, offset, RDX, high);
			bytes[offset] = RETQ;
			return offset + 1;
		});
		const hits = scanSwiftSmallStrings(buf, segments, CPU_TYPE_X86_64, true);
		expect(hits.map((h) => h.value)).toEqual(["firstvalue"]);
	});

	it("keeps the words of two selected values apart", () => {
		const { buf, segments } = buildX86Fixture((view, bytes, offset) => {
			const [low, high] = wordsFor("firstvalue");
			const [otherLow, otherHigh] = wordsFor("othertext12");
			for (const [register, word, other] of [[0, low, otherLow] as const, [RDX, high, otherHigh] as const]) {
				offset = pushMovabs(view, bytes, offset, 1, word);
				offset = pushMovabs(view, bytes, offset, register, other);
				bytes.set([0x48, 0x0f, 0x45, 0xc1 | (register << 3)], offset); // cmovne register, rcx
				offset += 4;
			}
			bytes[offset] = RETQ;
			return offset + 1;
		});
		const hits = scanSwiftSmallStrings(buf, segments, CPU_TYPE_X86_64, true);
		expect(hits.map((h) => h.value).sort()).toEqual(["firstvalue", "othertext12"]);
	});
});

// ── arm64_32 ─────────────────────────────────────────────────────────

describe("scanSwiftSmallStrings arm64_32", () => {
	/** The 12-byte value: eight code units, a zero byte, the tag, then two more code units. */
	function encode32(value: string): Uint8Array {
		const encoded = new TextEncoder().encode(value);
		const bytes = new Uint8Array(12);
		bytes.set(encoded.subarray(0, 8));
		bytes[9] = (encoded.every((b) => b < 0x80) ? 0xe0 : 0xa0) | encoded.length;
		bytes.set(encoded.subarray(8), 10);
		return bytes;
	}

	function words32(value: string): [number, number, number] {
		const view = new DataView(encode32(value).buffer);
		return [view.getUint32(0, true), view.getUint32(4, true), view.getUint32(8, true)];
	}

	const mov = (rd: number, value: number): number[] => [
		movz(rd, value & 0xffff, 0, 0),
		movk(rd, value >>> 16, 16, 0)
	];
	const csel = (rd: number, rn: number, rm: number): number => 0x1a800000 | (rm << 16) | (rn << 5) | rd;

	function values(insns: number[], literal?: Uint8Array): string[] {
		const { buf, segments, textOffset } = buildArm64Fixture(insns, 64);
		if (literal) new Uint8Array(buf).set(literal, textOffset + insns.length * 4);
		return scanSwiftSmallStrings(buf, segments, CPU_TYPE_ARM64_32, false).map((h) => h.value);
	}

	it("decodes 1 to 10 code units and rejects invalid values", () => {
		for (const value of ["a", "four", "eightchr", "tencharstr", "é€"]) {
			expect(decodeSmallString32(encode32(value), 0)).toBe(value);
		}
		const invalid: [number, number][] = [
			[8, 1], // not an immortal string
			[9, 0xeb], // count above 10
			[9, 0xe3], // count shorter than the text
			[9, 0x04] // not a small string
		];
		for (const [index, byte] of invalid) {
			const bytes = encode32("four");
			bytes[index] = byte;
			expect(decodeSmallString32(bytes, 0), String(byte)).toBeNull();
		}
	});

	it("scans constant data at 4-byte steps", () => {
		const buf = new ArrayBuffer(256);
		new Uint8Array(buf).set(encode32("first"), 68);
		new Uint8Array(buf).set(encode32("tencharstr"), 80);
		const segments = [textSegment(256, [makeSection("__DATA", "__const", 64, 64)])];
		const hits = scanSwiftSmallStrings(buf, segments, CPU_TYPE_ARM64_32, false);
		expect(hits.map((h) => [h.value, h.offset])).toEqual([
			["first", 68],
			["tencharstr", 80]
		]);
	});

	it("decodes words built in any order", () => {
		const [first, second, tag] = words32("fullwords");
		expect(values([...mov(2, tag), ...mov(0, first), ...mov(1, second), RET])).toEqual(["fullwords"]);
		expect(values([...mov(1, second), ...mov(2, tag), ...mov(0, first), RET])).toEqual(["fullwords"]);
	});

	it("reads both values a CSEL picks from, without mixing their words", () => {
		const [a, b, c] = words32("false");
		const [x, y, z] = words32("true");
		const insns = [
			...[...mov(8, a), ...mov(9, x), csel(0, 9, 8)],
			...[...mov(8, b), ...mov(9, y), csel(1, 9, 8)],
			...[...mov(8, c), ...mov(9, z), csel(2, 9, 8)],
			RET
		];
		expect(values(insns)).toEqual(["true", "false"]);
	});

	it("knows a register equal to the number it was compared with", () => {
		const [a, b, c] = words32("equalzero");
		const [x, y, z] = words32("not0");
		expect(y).toBe(0);
		const insns = [
			...[...mov(8, x), ...mov(9, a), ...mov(10, b), ...mov(11, z), ...mov(12, c)],
			0x7100001f, // CMP W0, #0
			...[csel(1, 0, 10), csel(2, 11, 12), csel(0, 8, 9)],
			RET
		];
		expect(values(insns).sort()).toEqual(["equalzero", "not0"]);
	});

	it("completes literal-pool loads with a separately stored tag", () => {
		const [, , tag] = words32("eightchrs");
		const strD0 = 0xfd000260; // STR D0, [X19]
		const strTag = 0xb9000a69; // STR W9, [X19, #8]
		for (const order of ["before", "after"]) {
			const load = [0x90000008, 0, strD0]; // ADRP X8, this page; LDR D0, [X8, #literal]
			const insns = order === "before" ? [...mov(9, tag), ...load] : [...load, ...mov(9, tag)];
			insns.push(strTag, RET);
			if (insns.length % 2 === 1) insns.push(RET);
			insns[insns.indexOf(0)] = 0xfd400000 | (((64 + insns.length * 4) / 8) << 10) | (8 << 5);
			expect(values(insns, encode32("eightchrs").subarray(0, 8)), order).toEqual(["eightchrs"]);
		}
	});

	it("reads a tag stored in pieces", () => {
		const [first, second] = words32("tencharstr");
		const insns = [
			...[...mov(8, first), ...mov(9, second), ...mov(10, 0xea), ...mov(11, 0x7274)],
			0x29002668, // STP W8, W9, [X19]
			0x3900227f, // STRB WZR, [X19, #8]
			0x3900266a, // STRB W10, [X19, #9]
			0x7900166b, // STRH W11, [X19, #10]
			RET
		];
		expect(values(insns)).toEqual(["tencharstr"]);
	});
});

// ── Function starts and prefilter ───────────────────────────────────

describe("scanSwiftSmallStrings with function starts", () => {
	function withSwiftSection(segments: Segment64[], offset: number, size: number): void {
		segments[0]!.sections.push(makeSection("__TEXT", "__swift5_typeref", offset, size));
	}

	it("skips code scanning when there are no Swift sections", () => {
		const [low, high] = wordsFor("abcd");
		const insns = [...materialize(0, low), ...materialize(1, high), RET];
		const { buf, segments, textOffset } = buildArm64Fixture(insns);

		expect(scanSwiftSmallStrings(buf, segments, CPU_TYPE_ARM64, true, [BASE + BigInt(textOffset)])).toHaveLength(0);
	});

	it("keeps an inline caller whose callee builds a tag", () => {
		const [low, high] = wordsFor("abcd");
		const callee = [...materialize(0, low), ...materialize(1, high), 0x14000000];
		const insns = [0x94000002, RET, ...callee];
		const { buf, segments, textOffset } = buildArm64Fixture(insns);
		withSwiftSection(segments, textOffset + insns.length * 4, 4);
		const starts = [BASE + BigInt(textOffset), BASE + BigInt(textOffset + 8)];

		const hits = scanSwiftSmallStrings(buf, segments, CPU_TYPE_ARM64, true, starts);
		expect(hits).toHaveLength(1);
		expect(hits[0]!.value).toBe("abcd");
		expect(hits[0]!.offset).toBe(textOffset + 8);
		expect(hits[0]!.source).toBe(SMALL_STRING_CODE_SOURCE);
	});
});

// ── Async scan ───────────────────────────────────────────────────────

describe("scanSwiftSmallStringsAsync", () => {
	it("matches the sync scan for constant sections and code", async () => {
		const constBuf = new ArrayBuffer(512);
		new Uint8Array(constBuf).set(encodeSmallString("synthValue"), 64);
		const constSegs = [textSegment(512, [makeSection("__TEXT", "__const", 64, 64)])];
		expect(await scanSwiftSmallStringsAsync(constBuf, constSegs, CPU_TYPE_ARM64, true)).toEqual(
			scanSwiftSmallStrings(constBuf, constSegs, CPU_TYPE_ARM64, true)
		);

		const [low, high] = wordsFor("syntheticName");
		const { buf, segments, textOffset } = buildArm64Fixture([...materialize(0, low), ...materialize(1, high), RET]);
		expect(await scanSwiftSmallStringsAsync(buf, segments, CPU_TYPE_ARM64, true)).toEqual(
			scanSwiftSmallStrings(buf, segments, CPU_TYPE_ARM64, true)
		);

		segments[0]!.sections.push(makeSection("__TEXT", "__swift5_typeref", textOffset + 16, 4));
		const starts = [BASE + BigInt(textOffset)];
		expect(await scanSwiftSmallStringsAsync(buf, segments, CPU_TYPE_ARM64, true, starts)).toEqual(
			scanSwiftSmallStrings(buf, segments, CPU_TYPE_ARM64, true, starts)
		);
	});

	it("yields while scanning long code and stops when asked", async () => {
		const { buf, segments } = buildArm64Fixture(Array(5000).fill(RET));
		let stopCalls = 0;
		const hits = await scanSwiftSmallStringsAsync(buf, segments, CPU_TYPE_ARM64, true, [], {
			budgetMs: 0,
			shouldStop: () => ++stopCalls > 2
		});
		expect(hits).toBeNull();
		expect(stopCalls).toBe(3);
	});

	it("stops before scanning when already cancelled", async () => {
		const buf = new ArrayBuffer(512);
		const segments = [textSegment(512, [makeSection("__TEXT", "__const", 64, 64)])];
		expect(
			await scanSwiftSmallStringsAsync(buf, segments, CPU_TYPE_ARM64, true, [], { shouldStop: () => true })
		).toBeNull();
	});

	it("reports progress and deltas that add up to the hits found", async () => {
		const constBuf = new ArrayBuffer(512);
		new Uint8Array(constBuf).set(encodeSmallString("progressValue"), 64);
		const constSegs = [textSegment(512, [makeSection("__TEXT", "__const", 64, 64)])];
		const updates: { percent: number; hits: string[] }[] = [];
		const hits = await scanSwiftSmallStringsAsync(constBuf, constSegs, CPU_TYPE_ARM64, true, [], {
			budgetMs: 0,
			onProgress: (percent, found) => updates.push({ percent, hits: found.map((hit) => hit.value) })
		});
		expect(hits).not.toBeNull();
		expect(updates.length).toBeGreaterThan(0);
		expect(updates.at(-1)!.percent).toBe(100);
		expect(updates.flatMap((update) => update.hits)).toEqual(hits!.map((hit) => hit.value));
	});
});

// ── Integration with extractStrings ──────────────────────────────────

describe("extractStrings with Swift small strings", () => {
	it("adds small strings without disturbing C strings", () => {
		const bufSize = 1024;
		const buf = new ArrayBuffer(bufSize);
		const bytes = new Uint8Array(buf);
		const encoder = new TextEncoder();
		encoder.encodeInto("cstringValue", bytes.subarray(64));
		bytes[64 + "cstringValue".length] = 0;
		bytes.set(encodeSmallString("inlineValue"), 128);

		const cstring = makeSection("__TEXT", "__cstring", 64, 32);
		const constSection = makeSection("__TEXT", "__const", 128, 32);
		const segments = [textSegment(bufSize, [cstring, constSection])];

		const entries = extractStrings(buf, segments, new Map(), true);
		const byValue = new Map(entries.map((e) => [e.value, e]));

		expect(byValue.get("cstringValue")?.sources).toEqual(["__cstring"]);
		expect(byValue.get("inlineValue")?.sources).toEqual([SMALL_STRING_SOURCE]);
	});

	it("deduplicates a value found in __cstring and __const", () => {
		const bufSize = 1024;
		const buf = new ArrayBuffer(bufSize);
		const bytes = new Uint8Array(buf);
		const encoder = new TextEncoder();
		encoder.encodeInto("sharedValue", bytes.subarray(64));
		bytes[64 + "sharedValue".length] = 0;
		bytes.set(encodeSmallString("sharedValue"), 128);

		const cstring = makeSection("__TEXT", "__cstring", 64, 32);
		const constSection = makeSection("__TEXT", "__const", 128, 32);
		const segments = [textSegment(bufSize, [cstring, constSection])];

		const entries = extractStrings(buf, segments, new Map(), true);
		const matches = entries.filter((e) => e.value === "sharedValue");

		expect(matches).toHaveLength(1);
		expect(matches[0]!.offset).toBe(64);
		expect(matches[0]!.sources).toContain("__cstring");
		expect(matches[0]!.sources).toContain(SMALL_STRING_SOURCE);
	});

	it("skips small strings for 32-bit files", () => {
		const bufSize = 512;
		const buf = new ArrayBuffer(bufSize);
		new Uint8Array(buf).set(encodeSmallString("hidden"), 64);
		const constSection = makeSection("__TEXT", "__const", 64, 32);
		const segments = [textSegment(bufSize, [constSection])];

		const result = extractStrings(buf, segments, new Map(), true, false, {
			cputype: CPU_TYPE_ARM64
		});
		expect(result.map((e) => e.value)).not.toContain("hidden");
	});
});
