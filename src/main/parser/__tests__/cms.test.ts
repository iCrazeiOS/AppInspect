import { describe, expect, it } from "bun:test";
import { parseSignerName } from "../cms";
import { buildCms, LEAF_NAME } from "./cms-fixtures";

describe("parseSignerName", () => {
	it("names the certificate that signed rather than its authority, in either order", () => {
		expect(parseSignerName(buildCms(["authority", "leaf"]))).toBe(LEAF_NAME);
		expect(parseSignerName(buildCms(["leaf", "authority"]))).toBe(LEAF_NAME);
	});

	it("reads the indefinite lengths that Apple's tools write", () => {
		expect(parseSignerName(buildCms(["authority", "leaf"], true))).toBe(LEAF_NAME);
	});

	it("names a certificate that signed itself", () => {
		expect(parseSignerName(buildCms(["authority"]))).toBe("Example Root CA");
	});

	it("returns null for signatures without certificates or that are cut short", () => {
		expect(parseSignerName(buildCms([]))).toBeNull();
		for (const isIndefinite of [false, true]) {
			const whole = buildCms(["authority", "leaf"], isIndefinite);
			for (let length = 0; length < whole.length; length += 7) {
				expect(parseSignerName(whole.subarray(0, length))).toBeNull();
			}
		}
	});

	it("gives up on elements nested without end", () => {
		expect(parseSignerName(new Uint8Array(100_000).map((_, i) => (i % 2 ? 0x80 : 0x30)))).toBeNull();
	});
});
