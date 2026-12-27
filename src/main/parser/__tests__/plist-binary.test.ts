import { describe, expect, it } from "bun:test";
import { parseBinaryPlist } from "../plist-binary";
import { BINARY_INFO_PLIST } from "./plist-fixtures";

/** A binary plist made of encoded objects, the first of which is the root. References take one byte. */
function makePlist(...objects: number[][]): Buffer {
	const header = Buffer.from("bplist00");
	let offset = header.length;
	const offsets = objects.map((object) => {
		const at = offset;
		offset += object.length;
		return [at >> 8, at & 0xff];
	});
	const trailer = Buffer.alloc(32);
	trailer[6] = 2;
	trailer[7] = 1;
	trailer.writeBigUInt64BE(BigInt(objects.length), 8);
	trailer.writeBigUInt64BE(BigInt(offset), 24);
	return Buffer.concat([header, Buffer.from([...objects, ...offsets].flat()), trailer]);
}

const text = (value: string): number[] => [0x50 | value.length, ...Buffer.from(value)];

describe("parseBinaryPlist", () => {
	it("reads a plist written by another tool", () => {
		expect(parseBinaryPlist(BINARY_INFO_PLIST)).toEqual({
			name: "AppInspect",
			enabled: true,
			count: 3,
			items: ["a", "b"]
		});
	});

	it.each([
		["null", [0x00], null],
		["false", [0x08], false],
		["a 4-byte integer, which has no sign", [0x12, 0xff, 0xff, 0xff, 0xff], 0xffffffff],
		["a negative integer", [0x13, ...Array(7).fill(0xff), 0xfe], -2],
		["an integer too large for a number", [0x13, 0x7f, ...Array(7).fill(0xff)], 2n ** 63n - 1n],
		["a 16-byte integer", [0x14, ...Array(8).fill(0), ...Array(8).fill(0xff)], 2n ** 64n - 1n],
		["a float", [0x22, 0x3f, 0xc0, 0, 0], 1.5],
		["a double", [0x23, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0], 1.5],
		["a date", [0x33, 0, 0, 0, 0, 0, 0, 0, 0], new Date("2001-01-01T00:00:00Z")],
		["data", [0x42, 1, 2], Buffer.from([1, 2])],
		["UTF-16 text", [0x62, 0x00, 0xe9, 0x4e, 0x2d], "é中"],
		["a length of its own", [0x5f, 0x10, 0x10, ...Buffer.from("sixteen letters!")], "sixteen letters!"],
		["a UID", [0x81, 0x01, 0x00], { UID: 256 }]
	])("reads %s", (_, object, expected) => {
		expect(parseBinaryPlist(makePlist(object))).toEqual(expected);
	});

	it("reads one object from several places", () => {
		expect(parseBinaryPlist(makePlist([0xa3, 1, 1, 1], text("a")))).toEqual(["a", "a", "a"]);
	});

	it("keeps __proto__ as an ordinary key", () => {
		const plist = makePlist([0xd1, 1, 2], text("__proto__"), [0xd1, 3, 4], text("x"), [0x09]);
		const data = parseBinaryPlist(plist) as { x?: unknown };
		expect(Object.keys(data)).toEqual(["__proto__"]);
		expect(data.x).toBeUndefined();
	});

	it.each([
		["a file without a trailer", Buffer.from("bplist00")],
		[
			"a trailer that does not fit the file",
			Buffer.concat([makePlist([0x08]).subarray(0, -8), Buffer.alloc(8, 0xff)])
		],
		["an unknown object", makePlist([0x70])],
		["text that goes past the end", makePlist([0x5f, 0x12, 0x7f, 0xff, 0xff, 0xff])],
		["a reference to no object", makePlist([0xa1, 9])],
		["an array that contains itself", makePlist([0xa1, 0])],
		[
			"arrays that multiply",
			makePlist(...Array.from({ length: 40 }, (_, i) => [0xa8, ...Array(8).fill(i + 1)]), [0xa0])
		]
	])("rejects %s", (_, plist) => {
		expect(() => parseBinaryPlist(plist)).toThrow("Binary plist");
	});
});
