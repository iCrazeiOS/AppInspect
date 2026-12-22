import { describe, expect, it } from "bun:test";
import type { AnalysisResult, LibraryGraphData } from "../../shared/types";
import {
	buildHexSearchResult,
	buildLibraryGraphResult,
	buildPaginatedResult,
	getSectionData,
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

describe("getSectionData entitlements", () => {
	it("returns parsed entries alongside the raw XML blob", () => {
		const cached = {
			entitlements: [
				{ key: "get-task-allow", value: true },
				{ key: "__proto__", value: { polluted: true } }
			],
			entitlementsRaw: '<?xml version="1.0"?><plist><dict/></plist>'
		} as unknown as AnalysisResult;

		const section = getSectionData(cached, "entitlements") as {
			entries: Record<string, unknown>;
			raw: string | null;
		};

		expect(section.raw).toBe('<?xml version="1.0"?><plist><dict/></plist>');
		expect(section.entries["get-task-allow"]).toBe(true);
		expect(Object.getPrototypeOf(section.entries)).toBeNull();
		expect(({} as Record<string, unknown>).polluted).toBeUndefined();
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

		const section = getSectionData(cached, "objc") as {
			protocolDetails: { name: string }[];
		};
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
