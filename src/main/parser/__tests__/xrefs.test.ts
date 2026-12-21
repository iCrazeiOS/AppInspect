import { describe, expect, it } from "bun:test";
import { CPU_TYPE_ARM } from "../../../shared/arch";
import type { Section64, Segment64 } from "../load-commands";
import { buildStringXrefMap, parseFunctionStarts } from "../xrefs";

describe("parseFunctionStarts", () => {
	it("accumulates ULEB128 deltas from the text base until the zero terminator", () => {
		// deltas: 0x10, 0x200 (two-byte ULEB), then terminator; trailing byte must be ignored
		const bytes = new Uint8Array([0xff, 0x10, 0x80, 0x04, 0x00, 0x08]);
		expect(parseFunctionStarts(bytes.buffer, 1, 5, 0x100000000n)).toEqual([0x100000010n, 0x100000210n]);
	});
});

describe("buildStringXrefMap", () => {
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

		const section = (sectname: string, offset: number, size: number): Section64 => ({
			sectname,
			segname: "__TEXT",
			addr: BigInt(BASE + offset),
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
		const text: Segment64 = {
			cmd: 1,
			cmdsize: 0,
			segname: "__TEXT",
			vmaddr: BigInt(BASE),
			vmsize: BigInt(buffer.byteLength),
			fileoff: 0n,
			filesize: BigInt(buffer.byteLength),
			maxprot: 5,
			initprot: 5,
			nsects: 2,
			flags: 0,
			sections: [section("__text", 0, TEXT_SIZE), section("__cstring", TEXT_SIZE, STRINGS_SIZE)]
		};
		const symbols = [
			{ name: "_relative", address: 0x1000n, type: "local" as const, sectionIndex: 1 },
			{ name: "_absolute", address: 0x100an, type: "local" as const, sectionIndex: 1 },
			{ name: "_highRegister", address: 0x1012n, type: "local" as const, sectionIndex: 1 }
		];

		// The low bit of each start marks Thumb code
		const starts = [0x1001n, 0x100bn, 0x1013n];
		const xrefs = buildStringXrefMap(buffer, [text], starts, symbols, true, new Map(), CPU_TYPE_ARM, false);
		// 0x1050 lies in __cstring, but is an offset from the ADD at 0x1008
		expect([...xrefs]).toEqual([
			[0x105c, ["_relative"]],
			[0x42, ["_highRegister"]],
			[0x80, ["_absolute"]]
		]);
	});
});
