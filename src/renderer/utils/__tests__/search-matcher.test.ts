import { describe, expect, it } from "bun:test";
import { compileSearchMatcher } from "../search-matcher";

describe("compileSearchMatcher", () => {
	it("matches case-insensitively by default", () => {
		const test = compileSearchMatcher("MAIN", false, false);
		expect(test?.("main.js")).toBe(true);
		expect(test?.("renderer.js")).toBe(false);
	});

	it("respects case sensitivity in substring mode", () => {
		const test = compileSearchMatcher("MAIN", false, true);
		expect(test?.("main.js")).toBe(false);
		expect(test?.("MAIN.js")).toBe(true);
	});

	it("supports safe regex mode with case-insensitive matching", () => {
		const test = compileSearchMatcher("\\.(js|json)$", true, false);
		expect(test?.("MAIN.JS")).toBe(true);
		expect(test?.("main.css")).toBe(false);
	});

	it("returns null for an invalid or unsafe pattern", () => {
		expect(compileSearchMatcher("(", true, false)).toBeNull();
		expect(compileSearchMatcher("(a+)+$", true, false)).toBeNull();
	});
});
