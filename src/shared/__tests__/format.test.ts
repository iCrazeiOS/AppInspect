import { describe, expect, it } from "bun:test";
import { formatCount, formatSize, plural } from "../format";

describe("plural", () => {
	it("returns the singular noun for one", () => {
		expect(plural(1, "module")).toBe("module");
		expect(plural(1, "entry", "entries")).toBe("entry");
	});

	it("returns the plural noun for zero and many", () => {
		expect(plural(0, "module")).toBe("modules");
		expect(plural(2, "entry", "entries")).toBe("entries");
	});
});

describe("formatCount", () => {
	it("formats one item with the singular noun", () => {
		expect(formatCount(1, "file")).toBe("1 file");
	});

	it("formats many items with the plural noun", () => {
		expect(formatCount(2, "file")).toBe("2 files");
		expect(formatCount(3, "library", "libraries")).toBe("3 libraries");
	});
});

describe("formatSize", () => {
	it("moves to the next unit when rounding reaches 1024", () => {
		expect(formatSize(1048575)).toBe("1.0 MB");
		expect(formatSize(2 ** 30 - 1)).toBe("1.0 GB");
		expect(formatSize(1024 * 1023.94)).toBe("1023.9 KB");
	});
});
