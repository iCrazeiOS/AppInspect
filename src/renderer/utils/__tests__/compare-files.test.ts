import { describe, expect, it } from "bun:test";
import { type CompareFile, pairWith } from "../compare-files";

const folder = (path: string, names: string[], viewed = names[0]!): CompareFile => ({
	path,
	binaries: names.map((name) => ({ name, path: `${path}/${name}`, size: 1 })),
	viewed: `${path}/${viewed}`
});

const builds = folder("/builds", ["tool", "v1/a.dylib", "v2/a.dylib", "z.dylib"]);
const other = folder("/other", ["a.dylib", "b.dylib"], "b.dylib");
const files: CompareFile[] = [builds, other, { path: "/App.ipa", binaries: [] }];

describe("pairWith", () => {
	it("compares a binary of a folder with one of the same name", () => {
		expect(pairWith(files, "/builds/v1/a.dylib", "/builds")).toBe("/builds/v2/a.dylib");
		expect(pairWith(files, "/builds/v2/a.dylib", "/other")).toBe("/other/a.dylib");
	});

	it("falls back to the binary being viewed, or the next one when that is what was chosen", () => {
		expect(pairWith(files, "/builds/z.dylib", "/builds")).toBe("/builds/tool");
		expect(pairWith(files, "/builds/z.dylib", "/other")).toBe("/other/b.dylib");
		expect(pairWith(files, "/builds/tool", "/builds")).toBe("/builds/v1/a.dylib");
		const lastViewed = folder("/last", ["a", "b"], "b");
		expect(pairWith([lastViewed], "/last/b", "/last")).toBe("/last/a");
	});

	it("does not compare a whole folder with a binary of one", () => {
		expect(pairWith(files, "/other", "/builds/tool")).toBe("/builds");
		expect(pairWith(files, "/builds", "/builds/tool")).toBeNull();
	});

	it("leaves any other choice alone", () => {
		expect(pairWith(files, "/builds/tool", "/builds/z.dylib")).toBe("/builds/z.dylib");
		expect(pairWith(files, "/builds/tool", "/App.ipa")).toBe("/App.ipa");
		expect(pairWith(files, "/App.ipa", "/builds")).toBe("/builds");
		expect(pairWith(files, "/App.ipa", "/builds/tool")).toBe("/builds/tool");
		expect(pairWith(files, "/builds/tool", null)).toBeNull();
	});
});
