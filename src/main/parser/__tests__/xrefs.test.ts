import { describe, expect, it } from "bun:test";
import { CPU_TYPE_ARM, CPU_TYPE_ARM64_32 } from "../../../shared/arch";
import { runSteps } from "../../util/steps";
import type { Section64, Segment64 } from "../load-commands";
import { buildStringXrefMap, parseFunctionStarts } from "../xrefs";

/** A __TEXT segment at file offset 0 holding __text, then __cstring. */
function textSegment(base: number, textSize: number, stringsSize: number): Segment64 {
	const section = (sectname: string, offset: number, size: number): Section64 => ({
		sectname,
		segname: "__TEXT",
		addr: BigInt(base + offset),
		size: BigInt(size),
		offset,
		align: 0,
		reloff: 0,
		nreloc: 0,
		flags: 0,
		reserved1: 0,
		reserved2: 0,
		reserved3: 0
	});
	const size = BigInt(textSize + stringsSize);
	return {
		cmd: 1,
		cmdsize: 0,
		segname: "__TEXT",
		vmaddr: BigInt(base),
		vmsize: size,
		fileoff: 0n,
		filesize: size,
		maxprot: 5,
		initprot: 5,
		nsects: 2,
		flags: 0,
		sections: [section("__text", 0, textSize), section("__cstring", textSize, stringsSize)]
	};
}

describe("parseFunctionStarts", () => {
	it("accumulates ULEB128 deltas from the text base until the zero terminator", () => {
		// deltas: 0x10, 0x200 (two-byte ULEB), then terminator; trailing byte must be ignored
		const bytes = new Uint8Array([0xff, 0x10, 0x80, 0x04, 0x00, 0x08]);
		expect(parseFunctionStarts(bytes.buffer, 1, 5, 0x100000000n)).toEqual([0x100000010n, 0x100000210n]);
	});
});

describe("buildStringXrefMap", () => {
	it("follows arm64 code to the nearest aligned pointer of a string table", () => {
		const BASE = 0x100000000;
		const TEXT_SIZE = 0x40;
		const STRINGS_SIZE = 0x400;
		const buffer = new ArrayBuffer(TEXT_SIZE + STRINGS_SIZE);
		const view = new DataView(buffer);
		view.setUint32(0, 0x90000000, true); // adrp x0, #0
		view.setUint32(4, 0x91080000, true); // add x0, x0, #0x200
		view.setUint32(8, 0x90000001, true); // adrp x1, #0
		view.setUint32(12, 0x910c0021, true); // add x1, x1, #0x300

		const text = textSegment(BASE, TEXT_SIZE, STRINGS_SIZE);
		text.sections[1]!.size = 0x100n; // the tables follow the strings
		const pointers = new Map([
			[0x218, BigInt(BASE + 0x60)],
			[0x204, BigInt(BASE + 0x50)], // not a whole number of pointers from the table
			[0x210, BigInt(BASE + 0x70)],
			[0x400, BigInt(BASE + 0x80)] // 256 bytes past the second table
		]);
		const symbols = [{ name: "_f", address: BigInt(BASE), type: "local" as const, sectionIndex: 1 }];
		const xrefs = runSteps(buildStringXrefMap(buffer, [text], [BigInt(BASE)], symbols, true, pointers));
		expect([...xrefs]).toEqual([[0x70, ["_f"]]]);
	});

	it("resolves position-independent string loads in Thumb code", () => {
		const BASE = 0x1000;
		const TEXT_SIZE = 0x40;
		const STRINGS_SIZE = 0x3000;
		const buffer = new ArrayBuffer(TEXT_SIZE + STRINGS_SIZE);
		const view = new DataView(buffer);
		const code = [
			...[0xf241, 0x0050, 0xf2c0, 0x0000, 0x4478], // movw r0, #0x1050; movt r0, #0; add r0, pc
			...[0xf241, 0x0880, 0xf2c0, 0x0800], // movw r8, #0x1080; movt r8, #0
			...[0xf240, 0x0924, 0xf2c0, 0x0900, 0x44f9] // movw r9, #0x24; movt r9, #0; add r9, pc
		];
		code.forEach((halfword, i) => {
			view.setUint16(i * 2, halfword, true);
		});

		const text = textSegment(BASE, TEXT_SIZE, STRINGS_SIZE);
		const symbols = [
			{ name: "_relative", address: 0x1000n, type: "local" as const, sectionIndex: 1 },
			{ name: "_absolute", address: 0x100an, type: "local" as const, sectionIndex: 1 },
			{ name: "_highRegister", address: 0x1012n, type: "local" as const, sectionIndex: 1 }
		];

		// The low bit of each start marks Thumb code
		const starts = [0x1001n, 0x100bn, 0x1013n];
		const xrefs = runSteps(
			buildStringXrefMap(buffer, [text], starts, symbols, true, new Map(), CPU_TYPE_ARM, false)
		);
		// 0x1050 lies in __cstring, but is an offset from the ADD at 0x1008
		expect([...xrefs]).toEqual([
			[0x105c, ["_relative"]],
			[0x42, ["_highRegister"]],
			[0x80, ["_absolute"]]
		]);
	});

	it("follows 32-bit pointer loads on arm64_32", () => {
		const buffer = new ArrayBuffer(0x100);
		const view = new DataView(buffer);
		view.setUint32(0, 0x90000008, true); // adrp x8, 0x1000
		view.setUint32(4, 0xb9402100, true); // ldr w0, [x8, #0x20]

		const text = textSegment(0x1000, 0x40, 0x40);
		const symbols = [{ name: "_loads", address: 0x1000n, type: "local" as const, sectionIndex: 1 }];
		const rebases = new Map([[0x20, 0x1050n]]);
		const xrefs = runSteps(
			buildStringXrefMap(buffer, [text], [0x1000n], symbols, true, rebases, CPU_TYPE_ARM64_32, false)
		);
		expect([...xrefs]).toEqual([[0x50, ["_loads"]]]);
	});
});
