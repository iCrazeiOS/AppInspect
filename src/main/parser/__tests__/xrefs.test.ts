import { describe, expect, it } from "bun:test";
import { parseFunctionStarts } from "../xrefs";

describe("parseFunctionStarts", () => {
	it("accumulates ULEB128 deltas from the text base until the zero terminator", () => {
		// deltas: 0x10, 0x200 (two-byte ULEB), then terminator; trailing byte must be ignored
		const bytes = new Uint8Array([0xff, 0x10, 0x80, 0x04, 0x00, 0x08]);
		expect(parseFunctionStarts(bytes.buffer, 1, 5, 0x100000000n)).toEqual([0x100000010n, 0x100000210n]);
	});
});
