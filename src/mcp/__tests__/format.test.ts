import { describe, expect, it } from "bun:test";
import { getSectionData } from "../../main/analysis/section-data";
import { type BinaryDiff, countItems, type DiffItem, sumCounts, type VersionDiff } from "../../shared/diff";
import type { SectionName } from "../../shared/ipc-types";
import type { AnalysisResult, LibraryGraphData } from "../../shared/types";
import {
	addStringUsers,
	buildDiffOverview,
	buildDiffSection,
	buildHexSearchResult,
	buildLibraryGraphResult,
	buildPaginatedResult,
	DIFF_PACKAGE,
	nonNegativeInt,
	ok,
	parseHexPattern
} from "../format";

describe("ok", () => {
	it("serialises safe BigInts as numbers and unsafe ones as strings", () => {
		const text = ok({ a: 5n, b: 2n ** 70n }).content[0]!.text;
		expect(JSON.parse(text)).toEqual({ a: 5, b: (2n ** 70n).toString() });
	});
});

describe("nonNegativeInt", () => {
	it("rejects negative and fractional offsets", () => {
		expect(nonNegativeInt.safeParse(-10).success).toBe(false);
		expect(nonNegativeInt.safeParse(1.5).success).toBe(false);
		expect(nonNegativeInt.safeParse(Number.POSITIVE_INFINITY).success).toBe(false);
		expect(nonNegativeInt.safeParse(0).success).toBe(true);
	});
});

describe("addStringUsers", () => {
	it("names the functions, and says how many there are beyond those listed", () => {
		const functions = Array.from({ length: 25 }, (_, i) => ({ name: `f${i}` }));
		const byOffset = new Map([
			[16, [3]],
			[32, functions.map((_, i) => i)]
		]);
		const binary = [16, 32, 48].map((offset) => ({ value: `${offset}`, sectionSource: "__cstring", offset }));
		const { binary: described } = addStringUsers({ total: 3, binary }, { functions, byOffset }) as {
			binary: { usedBy: string[]; usedByTotal?: number }[];
		};
		expect(described.map(({ usedBy, usedByTotal }) => [usedBy.length, usedByTotal])).toEqual([
			[1, undefined],
			[20, 25],
			[0, undefined]
		]);
		expect(described[0]!.usedBy).toEqual(["f3"]);
	});
});

describe("buildPaginatedResult", () => {
	const symbols = [{ name: "alpha" }, { name: "Beta" }, { name: "alphabet" }];

	it("filters case-insensitively and paginates", () => {
		const r = buildPaginatedResult(symbols, "symbols", "ALPHA", 1, 1) as {
			total: number;
			returned: number;
			data: { name: string }[];
		};
		expect(r.total).toBe(2);
		expect(r.returned).toBe(1);
		expect(r.data[0]?.name).toBe("alphabet");
	});

	it("includes protocol details in the objc section", () => {
		const protocol = {
			name: "PBItemCollectionDataTransferDelegate",
			instanceMethods: [
				{
					selector: "itemCollection:item:representationFinishedDataTransfer:",
					signature: "-(void)itemCollection:(id)arg0 item:(id)arg1"
				}
			],
			classMethods: [],
			optionalInstanceMethods: [],
			optionalClassMethods: []
		};
		const cached = {
			objc: {
				classes: [{ name: "Foo", methods: [] }],
				categories: [],
				protocols: [protocol.name],
				protocolDetails: [protocol]
			}
		} as unknown as AnalysisResult;

		const section = getSectionData(cached, "objc");
		expect(section.protocolDetails[0]?.name).toBe(protocol.name);

		const page = buildPaginatedResult(section, "objc") as {
			protocolDetails: { instanceMethods: { selector: string }[] }[];
		};
		expect(page.protocolDetails[0]?.instanceMethods[0]?.selector).toBe(
			"itemCollection:item:representationFinishedDataTransfer:"
		);
	});
});

describe("buildPaginatedResult symbols", () => {
	it("matches the filter against demangled names as well as raw names", () => {
		const symbols = [
			{ name: "_$s4Demo5ModelV4saveyyF", demangled: "Demo.Model.save() -> ()" },
			{ name: "_OBJC_CLASS_$_Saver" },
			{ name: "_unrelated" }
		];
		const page = buildPaginatedResult(symbols, "symbols", "model.save") as { data: { name: string }[] };
		expect(page.data.map((s) => s.name)).toEqual(["_$s4Demo5ModelV4saveyyF"]);
		const raw = buildPaginatedResult(symbols, "symbols", "saver") as { data: { name: string }[] };
		expect(raw.data.map((s) => s.name)).toEqual(["_OBJC_CLASS_$_Saver"]);
	});
});

describe("buildPaginatedResult secondary lists", () => {
	const objc = {
		classes: [{ name: "UIThing", methods: [] }],
		categories: [
			{ name: "Extras", className: "UIThing", methods: [], properties: [], protocols: [] },
			{ name: "Other", className: "NSObject", methods: [], properties: [], protocols: [] }
		],
		protocols: ["A", "B", "ThingDelegate"],
		protocolDetails: ["A", "B", "ThingDelegate"].map((name) => ({ name }))
	};

	it("pages every list and keeps going past the end of the main one", () => {
		const page = buildPaginatedResult(objc, "objc", undefined, 2, 2);
		expect(page).toMatchObject({
			total: 1,
			returned: 0,
			totals: { classes: 1, categories: 2, protocols: 3, protocolDetails: 3 },
			classes: [],
			categories: [],
			protocols: ["ThingDelegate"],
			protocolDetails: [{ name: "ThingDelegate" }]
		});
	});

	it("filters every list", () => {
		const page = buildPaginatedResult(objc, "objc", "thing");
		expect(page.totals).toEqual({ classes: 1, categories: 1, protocols: 1, protocolDetails: 1 });
		const strings = {
			binary: [{ value: "hello" }],
			localisation: [
				{ key: "greeting", value: "Hello" },
				{ key: "bye", value: "Bye" }
			]
		};
		expect(buildPaginatedResult(strings, "strings", "hello").totals).toEqual({ binary: 1, localisation: 1 });
	});
});

describe("parseHexPattern", () => {
	it("parses spaced hex", () => {
		expect(parseHexPattern("de ad")).toEqual([0xde, 0xad]);
	});
	it("parses unspaced hex", () => {
		expect(parseHexPattern("deadbeef")).toEqual([0xde, 0xad, 0xbe, 0xef]);
	});
	it("parses text: patterns as UTF-8", () => {
		expect(parseHexPattern("text:Hi")).toEqual([0x48, 0x69]);
	});
	it("rejects an odd digit count", () => {
		expect(() => parseHexPattern("abc")).toThrow("odd");
	});
	it("rejects non-hex text without the prefix", () => {
		expect(() => parseHexPattern("hello")).toThrow("non-hex");
	});
	it("rejects empty patterns", () => {
		expect(() => parseHexPattern("")).toThrow("empty");
		expect(() => parseHexPattern("text:")).toThrow("empty");
	});
	it("rejects patterns over 256 bytes", () => {
		expect(() => parseHexPattern("00".repeat(257))).toThrow("256");
		expect(parseHexPattern("00".repeat(256))).toHaveLength(256);
	});
});

describe("buildHexSearchResult", () => {
	it("reports truncation when the match cap is hit", () => {
		const bin = { index: 0, name: "App" };
		expect(buildHexSearchResult(bin, 0, 10, [0xde], [1, 2], 2).truncated).toBe(true);
		const r = buildHexSearchResult(bin, 0, 10, [0xde, 0xad], [1], 2);
		expect(r).toMatchObject({ pattern: "dead", matchCount: 1, truncated: false });
	});
});

describe("buildLibraryGraphResult", () => {
	const graph: LibraryGraphData = {
		nodes: [
			{ id: "app", label: "App", type: "binary", binaryType: "main" },
			{ id: "fw", label: "Fw", type: "binary", binaryType: "framework" },
			{
				id: "/usr/lib/libSystem.B.dylib",
				label: "libSystem",
				type: "library",
				category: "system"
			},
			{ id: "Fw.framework/Fw", label: "Fw", type: "library", category: "framework" }
		],
		edges: [
			{ source: "app", target: "/usr/lib/libSystem.B.dylib", weak: false },
			{ source: "app", target: "fw", weak: false },
			{ source: "fw", target: "Fw.framework/Fw", weak: true }
		]
	};

	it("returns everything without a category", () => {
		const r = buildLibraryGraphResult(graph);
		expect(r).toMatchObject({ nodeCount: 4, edgeCount: 3 });
	});

	it("keeps matching nodes, touching edges and their endpoints", () => {
		const r = buildLibraryGraphResult(graph, "system");
		expect(r.edges).toEqual([{ source: "app", target: "/usr/lib/libSystem.B.dylib", weak: false }]);
		expect(r.nodes.map((n) => n.id).sort()).toEqual(["/usr/lib/libSystem.B.dylib", "app"]);
	});

	it("returns an empty graph when nothing matches", () => {
		const r = buildLibraryGraphResult(graph, "swift");
		expect(r).toEqual({ nodeCount: 0, edgeCount: 0, nodes: [], edges: [] });
	});

	it("handles an empty graph", () => {
		expect(buildLibraryGraphResult({ nodes: [], edges: [] }, "system").nodes).toEqual([]);
	});
});

describe("buildPaginatedResult swift filtering", () => {
	it("matches a type by one of its method names", () => {
		const swift = {
			types: [
				{
					name: "Person",
					fullName: "M.Person",
					module: "M",
					kind: "class",
					protocols: [],
					fields: [],
					generic: false,
					fieldCount: 0,
					methods: [
						{
							name: "M.Person.greet() -> Swift.String",
							address: "0x1000",
							source: "symbol"
						}
					]
				},
				{
					name: "Counter",
					fullName: "M.Counter",
					module: "M",
					kind: "struct",
					protocols: [],
					fields: [],
					generic: false,
					fieldCount: 0
				}
			],
			protocols: [],
			conformances: [],
			present: true,
			unresolvedConformances: 0
		};

		const result = buildPaginatedResult(swift, "swift", "greet") as {
			total: number;
			types: { fullName: string }[];
		};
		expect(result.total).toBe(1);
		expect(result.types[0]?.fullName).toBe("M.Person");
	});
});

describe("buildPaginatedResult names", () => {
	const objc = {
		classes: [{ name: "Foo" }, { name: "FooBar" }],
		categories: [
			{ name: "Extras", className: "Foo" },
			{ name: "Foo", className: "NSString" }
		],
		protocols: ["Foo", "FooDelegate"],
		protocolDetails: [{ name: "Foo" }, { name: "FooDelegate" }]
	};
	const swift = {
		types: [{ fullName: "M.Foo", methods: [{ name: "M.Foo.load()" }] }, { fullName: "M.FooBar" }],
		protocols: [{ fullName: "M.Loader" }],
		conformances: [],
		unresolvedConformances: 0,
		present: true
	};

	it("lists names in place of entries", () => {
		const page = buildPaginatedResult(objc, "objc", undefined, 1, 1, { namesOnly: true });
		expect(page).toMatchObject({
			total: 2,
			returned: 1,
			classes: ["FooBar"],
			categories: ["NSString (Foo)"],
			protocols: ["FooDelegate"]
		});
		expect(page).not.toHaveProperty("protocolDetails");
		expect(buildPaginatedResult(swift, "swift", "load", 0, 10, { namesOnly: true })).toMatchObject({
			types: ["M.Foo"],
			protocols: ["M.Loader"]
		});
	});

	it("selects entries by exact name", () => {
		expect(buildPaginatedResult(objc, "objc", undefined, 0, 10, { names: ["Foo"] })).toMatchObject({
			classes: [{ name: "Foo" }],
			categories: [{ name: "Extras", className: "Foo" }],
			protocols: ["Foo"],
			protocolDetails: [{ name: "Foo" }]
		});
		expect(buildPaginatedResult(swift, "swift", undefined, 0, 10, { names: ["M.Foo"] })).toMatchObject({
			types: [{ fullName: "M.Foo" }],
			protocols: []
		});
	});
});

describe("version diff", () => {
	const section = (name: SectionName, items: DiffItem[], skipped?: string) => ({
		section: name,
		counts: countItems(items),
		items,
		...(skipped && { skipped })
	});
	const binary = (path: string, status: BinaryDiff["status"], sections: BinaryDiff["sections"] = []): BinaryDiff => {
		const info = { index: 0, name: path.split("/").pop()!, path, type: "framework" as const, size: 1 };
		const side = { ...info, architectures: ["arm64"] };
		return {
			name: info.name,
			status,
			old: status === "added" ? null : side,
			new: status === "removed" ? null : side,
			isIdentical: status === "compared" && sections.length === 0,
			notes: [],
			counts: sumCounts(sections.map((s) => s.counts)),
			sections
		};
	};
	const strings = (...names: string[]): DiffItem[] =>
		names.map((name) => ({ change: "added", kind: "string", name }));
	const container = [section("strings", strings("title")), section("files", strings("a.png", "b.png"))];
	const binaries = [
		binary("App", "compared", [
			section("strings", strings("one", "two")),
			section("swift", [
				{
					change: "renamed",
					kind: "class",
					name: "App.xYz",
					oldName: "App.aBc",
					members: [{ change: "removed", kind: "field", name: "sessionToken" }]
				},
				{ change: "unpaired", kind: "struct", name: "2 fields", count: 3, oldNames: ["Q1"], newNames: ["Q2"] }
			])
		]),
		binary("Frameworks/Locked", "compared", [section("strings", [], "Both versions are encrypted")]),
		binary("Frameworks/Same", "compared"),
		binary("Frameworks/New", "added"),
		binary("A/Twin", "compared"),
		binary("B/Twin", "compared")
	];
	const side = { filePath: "/a", appName: "App", sourceType: "ipa" as const };
	const diff: VersionDiff = {
		old: side,
		new: side,
		sections: [],
		hasDifferences: true,
		counts: sumCounts([...container, ...binaries].map((part) => part.counts)),
		container,
		binaries
	};
	const names = (result: ReturnType<typeof buildDiffSection>) =>
		result.groups.map((group) => [group.binary, ...group.items.map((item) => item.name)]);

	it("keeps package and binary counts apart in the overview, and only counts what is unchanged", () => {
		const overview = buildDiffOverview(diff);
		expect(overview.package?.sections).toEqual({ strings: { added: 1 }, files: { added: 2 } });
		expect(overview.binaries?.data.map((b) => b.binary)).toEqual(["App", "Frameworks/Locked", "Frameworks/New"]);
		expect(overview.binaries?.data[0]?.sections).toEqual({
			strings: { added: 2 },
			swift: { renamed: 1, unpaired: 3 }
		});
		expect(overview.binaries?.unchanged).toBe(3);
	});

	it("tells of files that could not be read and binaries whose bytes differ all the same", () => {
		const files = { ...section("files", []), notes: ["1 file could not be read"] };
		const rebuilt = { ...binary("App", "compared", [section("strings", [])]), isIdentical: false };
		const limited = { ...diff, container: [files], binaries: [rebuilt, binary("Same", "compared")] };
		const overview = buildDiffOverview(limited);
		expect(overview.package?.notes).toEqual({ files: ["1 file could not be read"] });
		expect(overview.binaries).toMatchObject({ unchanged: 1, data: [{ binary: "App" }] });
		expect(overview.binaries!.data[0]!.remark).toContain("The bytes differ");
		expect(buildDiffSection(limited, "files").notCompared![0]!.reason).toBe("1 file could not be read");
	});

	it("pages through the package and the binaries as one list", () => {
		const first = buildDiffSection(diff, "strings", { limit: 2 });
		expect(names(first)).toEqual([
			[DIFF_PACKAGE, "title"],
			["App", "one"]
		]);
		expect([first.total, first.nextOffset]).toEqual([3, 2]);
		const second = buildDiffSection(diff, "strings", { limit: 2, offset: 2 });
		expect(names(second)).toEqual([["App", "two"]]);
		expect(second.nextOffset).toBeUndefined();
		expect(second.notCompared?.map((n) => [n.reason, ...n.binaries])).toEqual([
			["Both versions are encrypted", "Frameworks/Locked"],
			["Only in the new version", "Frameworks/New"]
		]);
	});

	it("filters by old, candidate and member names", () => {
		for (const [filter, expected] of [
			["ABC", "App.xYz"],
			["sessiontoken", "App.xYz"],
			["q1", "2 fields"]
		] as const) {
			expect(names(buildDiffSection(diff, "swift", { filter }))).toEqual([["App", expected]]);
		}
		expect(buildDiffSection(diff, "swift", { change: "unpaired" }).counts).toEqual({ unpaired: 3 });
	});

	it("ends a page early rather than return more than fits, but always moves on", () => {
		const items = strings("x".repeat(30_000), "y".repeat(30_000), "z".repeat(90_000));
		const large = { ...diff, container: [], binaries: [binary("App", "compared", [section("strings", items)])] };
		const seen: number[] = [];
		for (let offset: number | undefined = 0; offset !== undefined; ) {
			const page = buildDiffSection(large, "strings", { offset });
			seen.push(page.returned);
			offset = page.nextOffset;
		}
		expect(seen).toEqual([1, 1, 1]);
	});

	it("selects by path or unambiguous name, and rejects what the section can't describe", () => {
		expect(names(buildDiffSection(diff, "strings", { binary: DIFF_PACKAGE }))).toEqual([[DIFF_PACKAGE, "title"]]);
		expect(buildDiffSection(diff, "strings", { binary: "Same" }).total).toBe(0);
		expect(() => buildDiffSection(diff, "strings", { binary: "Twin" })).toThrow("A/Twin, B/Twin");
		expect(() => buildDiffSection(diff, "files", { binary: "App" })).toThrow("describes the package");
		expect(() => buildDiffSection(diff, "swift", { binary: DIFF_PACKAGE })).toThrow("describes binaries");
	});
});
