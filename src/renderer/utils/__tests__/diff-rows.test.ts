import { describe, expect, it } from "bun:test";
import {
	type BinaryDiff,
	countItems,
	DIFF_CHANGES,
	type DiffItem,
	type DiffSection,
	emptyCounts,
	sumCounts,
	type VersionDiff
} from "../../../shared/diff";
import type { SectionName } from "../../../shared/ipc-types";
import {
	buildDiffView,
	type DiffExpansion,
	type DiffFilter,
	distinctNames,
	groupDiff,
	isSameThroughout
} from "../diff-rows";

const section = (name: SectionName, items: DiffItem[], skipped?: string): DiffSection => ({
	section: name,
	counts: countItems(items),
	items,
	...(skipped === undefined ? {} : { skipped })
});

function binary(name: string, sections: DiffSection[], rest: Partial<BinaryDiff> = {}): BinaryDiff {
	const side = { index: 0, name, path: name, type: "main" as const, size: 1, architectures: ["arm64"] };
	return {
		name,
		status: "compared",
		old: side,
		new: side,
		isIdentical: false,
		notes: [],
		counts: sumCounts(sections.map((s) => s.counts)),
		sections,
		...rest
	};
}

function versions(container: DiffSection[], binaries: BinaryDiff[]): VersionDiff {
	const side = { filePath: "/a", appName: "A", sourceType: "ipa" as const };
	return {
		old: side,
		new: side,
		sections: [],
		hasDifferences: true,
		counts: emptyCounts(),
		container,
		binaries
	};
}

const string = (name: string, change: DiffItem["change"] = "added"): DiffItem => ({ change, kind: "string", name });
const type: DiffItem = {
	change: "changed",
	kind: "class",
	name: "Player",
	members: [
		{ change: "added", kind: "ivar", name: "volume" },
		{ change: "removed", kind: "ivar", name: "level" }
	]
};
const alike: DiffItem = {
	change: "unpaired",
	kind: "struct",
	name: "no members",
	count: 2,
	oldNames: ["Old1", "Old2"],
	newNames: ["New1", "New2"]
};

function view(diff: VersionDiff, filter: Partial<DiffFilter> = {}, expansion: Partial<DiffExpansion> = {}) {
	return buildDiffView(
		groupDiff(diff),
		{ changes: new Set(DIFF_CHANGES), group: null, section: null, matches: null, ...filter },
		{ headings: new Map(), items: new Set(), ...expansion }
	);
}

const labels = ({ rows }: ReturnType<typeof view>) =>
	rows.map((row) => {
		const label =
			row.type === "group"
				? row.group.title
				: row.type === "part"
					? row.part.title
					: row.type === "item"
						? row.item.name
						: row.type === "note"
							? row.note.text
							: row.text;
		return `${"  ".repeat(row.depth)}${label}`;
	});

describe("buildDiffView", () => {
	it("finds an entry by its members, and then shows only those", () => {
		const diff = versions([], [binary("App", [section("objc", [type]), section("strings", [string("other")])])]);
		const found = view(diff, { matches: (value) => value.includes("vol") });
		expect(labels(found)).toEqual(["App", "  Objective-C", "    Player", "      volume"]);
		expect(found.shown).toBe(1);
		expect(labels(view(diff, { matches: (value) => value === "Player" }))).not.toContain("      volume");
	});

	it("counts look-alikes for as many as they stand for, and finds them by any name", () => {
		const diff = versions([], [binary("App", [section("swift", [alike, string("x")])])]);
		const found = view(diff, { matches: (value) => value === "Old2" }, { items: new Set([alike]) });
		expect(found.shown).toBe(2);
		expect(labels(found).slice(2)).toEqual([
			"    no members",
			...["Old1", "Old2", "New1", "New2"].map((name) => `      ${name}`)
		]);
	});

	it("keeps counting changes that are filtered out, so they can be told from those that are not there", () => {
		const diff = versions(
			[section("files", [string("f", "removed")])],
			[binary("App", [section("strings", [string("s"), string("t", "removed")])])]
		);
		const found = view(diff, { changes: new Set(["added"]) });
		expect(labels(found)).toEqual(["App", "  Strings", "    s"]);
		expect([found.shown, found.counts.added, found.counts.removed]).toEqual([1, 1, 2]);
	});

	it("starts long lists closed, but opens them for a search unless they were closed by hand", () => {
		const items = Array.from({ length: 500 }, (_, i) => string(`s${i}`));
		const diff = versions([], [binary("App", [section("strings", items)])]);
		expect(labels(view(diff))).toEqual(["App", "  Strings"]);
		const matches = (value: string) => value.startsWith("s1");
		const [, heading] = view(diff, { matches }).rows;
		expect(view(diff, { matches }).rows).toHaveLength(113);
		const headings = new Map([[heading?.type === "part" ? heading.key : "", false]]);
		expect(view(diff, { matches }, { headings }).rows).toHaveLength(2);
	});

	it("says what was not compared, unless a filter is looking for something else", () => {
		const diff = versions(
			[],
			[
				binary("App", [section("strings", [], "It is encrypted"), section("libraries", [string("lib")])], {
					notes: ["The old version is encrypted."]
				})
			]
		);
		expect(labels(view(diff))).toEqual([
			"App",
			"  The old version is encrypted.",
			"  Strings",
			"  Libraries",
			"    lib"
		]);
		expect(labels(view(diff, { section: "strings" }))).toContain("  Strings");
		expect(labels(view(diff, { matches: (value) => value === "lib" }))).not.toContain("  Strings");
	});

	it("says which files could not be read, even when nothing else is there to list", () => {
		const files = { ...section("files", []), notes: ["1 file could not be read"] };
		const diff = { ...versions([files], [binary("Same", [], { isIdentical: true })]), hasDifferences: false };
		expect(isSameThroughout(diff)).toBe(false);
		expect(labels(view(diff))).toEqual([
			"Package",
			"  Files",
			"    1 file could not be read",
			"1 identical binary"
		]);
		expect(isSameThroughout({ ...diff, container: [section("files", [])] })).toBe(true);
	});

	it("puts binaries of one version and identical ones after those compared", () => {
		const diff = versions(
			[],
			[
				binary("App", [section("strings", [])]),
				binary("Gone", [], { status: "removed", new: null }),
				binary("Same", [], { isIdentical: true })
			]
		);
		const shown = view(diff);
		expect(labels(shown)).toEqual([
			"App",
			expect.stringContaining("The bytes differ"),
			"Binaries only in one version",
			"  Binaries",
			"    Gone",
			"1 identical binary"
		]);
		expect(shown.counts.removed).toBe(1);
	});
});

describe("distinctNames", () => {
	it("adds as many folders as it takes to tell files apart", () => {
		const names = distinctNames([
			"/x/old/lib/a.dylib",
			"/x/new/lib/a.dylib",
			"/x/b.ipa",
			"C:\\new\\b2.ipa",
			"/a.dylib"
		]);
		expect([...names.values()]).toEqual(["old/lib/a.dylib", "new/lib/a.dylib", "b.ipa", "b2.ipa", "a.dylib"]);
	});
});
