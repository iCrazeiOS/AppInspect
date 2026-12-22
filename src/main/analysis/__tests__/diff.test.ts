import { describe, expect, it } from "bun:test";
import type { DiffItem, DiffSection } from "../../../shared/diff";
import { SECTION_NAMES, type SectionName } from "../../../shared/ipc-types";
import type { AnalysisResult, ObjCClass, SwiftType } from "../../../shared/types";
import type { BinaryAnalysisResult } from "../binary-pipeline";
import { binaryOverviewFields, buildAnalysisResult } from "../binary-pipeline";
import { diffBinarySnapshots, diffInfoPlist, snapshotBinary } from "../diff";
import { EMPTY_SIZE_BREAKDOWN } from "../size-breakdown";

function result(parts: Partial<BinaryAnalysisResult> = {}): AnalysisResult {
	const binary: BinaryAnalysisResult = {
		header: {
			magic: 0xfeedfacf,
			cputype: 0x0100000c,
			cpusubtype: 0,
			filetype: 2,
			ncmds: 0,
			sizeofcmds: 0,
			flags: 0,
			reserved: 0
		},
		fatArchs: [],
		loadCommands: [],
		libraries: [],
		buildVersion: null,
		encryptionInfo: null,
		strings: [],
		symbols: [],
		classes: [],
		categories: [],
		protocols: [],
		protocolDetails: [],
		swift: { types: [], protocols: [], conformances: [], present: false, unresolvedConformances: 0 },
		entitlements: [],
		entitlementsRaw: null,
		uuid: null,
		teamId: null,
		security: {
			findings: [],
			hardening: { pie: true, arc: true, stackCanaries: true, encrypted: false, stripped: true }
		},
		hooks: { frameworks: [], targetBundles: [], hookedClasses: [], hookSymbols: [] },
		size: EMPTY_SIZE_BREAKDOWN,
		errors: [],
		fatSliceOffset: 0,
		fatSliceSize: undefined,
		...parts
	};
	return buildAnalysisResult(binary, {
		sourceType: "macho",
		filePath: "/tmp/a",
		ipa: { bundlePath: "/tmp", appName: "a", binaries: [] },
		...binaryOverviewFields(binary)
	});
}

function diff(old: AnalysisResult, next: AnalysisResult): Map<SectionName, DiffSection> {
	const snapshot = (value: AnalysisResult) => snapshotBinary(value, SECTION_NAMES, ["arm64"]);
	const sections = [...diffBinarySnapshots(snapshot(old), snapshot(next), SECTION_NAMES)];
	return new Map(sections.map((section) => [section.section, section]));
}

/** Items of every section that has any, in short. */
function changes(old: AnalysisResult, next: AnalysisResult): Record<string, string[]> {
	const show = (item: DiffItem): string => {
		const members = item.members ? ` {${item.members.map(show).join("; ")}}` : "";
		const count = item.count ? ` x${item.count}` : "";
		return `${item.change} ${item.kind} ${item.oldName ? `${item.oldName} > ` : ""}${item.name}${count}${members}`;
	};
	return Object.fromEntries(
		[...diff(old, next)]
			.filter(([, { items }]) => items.length > 0)
			.map(([name, { items }]) => [name, items.map(show)])
	);
}

const string = (value: string, offset = 0) => ({ value, sectionSource: "__cstring", offset });
const symbol = (name: string, address = 0n) => ({ name, type: "local" as const, address, sectionIndex: 1 });

function swiftType(fullName: string, fields: [string, string][], parts: Partial<SwiftType> = {}): SwiftType {
	return {
		name: fullName.split(".").pop()!,
		fullName,
		module: fullName.split(".")[0]!,
		kind: "struct",
		protocols: [],
		fields: fields.map(([name, type], i) => ({ name, type, offset: i * 8 })),
		fieldCount: fields.length,
		generic: false,
		...parts
	};
}

const swift = (...types: SwiftType[]) => ({
	types,
	protocols: [],
	conformances: [],
	present: true,
	unresolvedConformances: 0
});

const objcClass = (name: string, ...selectors: string[]): ObjCClass => ({
	name,
	methods: selectors.map((selector) => ({ selector, signature: `-(void)${selector}` }))
});

describe("diffBinarySnapshots", () => {
	it("ignores order, addresses and offsets", () => {
		const finding = { severity: "info" as const, category: "c", message: "m", evidence: "e" };
		const old = result({
			strings: [string("a", 1), string("b", 2)],
			symbols: [symbol("_a", 1n), symbol("_b", 2n)],
			classes: [objcClass("A", "x", "y"), objcClass("B")],
			security: { ...result().security, findings: [{ ...finding, location: "offset=0x1", functionName: "f" }] },
			swift: swift(
				swiftType("M.T", [["a", "Swift.Int"]], {
					descriptorAddress: "0x1",
					methods: [{ name: "vtable[4]", address: "0x10", slot: 4, kind: "method", source: "vtable" }]
				})
			)
		});
		const next = result({
			strings: [string("b", 7), string("a", 9)],
			symbols: [symbol("_b", 8n), symbol("_a", 9n)],
			classes: [objcClass("B"), objcClass("A", "y", "x")],
			security: { ...result().security, findings: [{ ...finding, location: "offset=0x2" }, finding] },
			swift: swift(
				swiftType("M.T", [["a", "Swift.Int"]], {
					descriptorAddress: "0x2",
					methods: [{ name: "vtable[9]", address: "0x20", slot: 9, kind: "method", source: "vtable" }]
				})
			)
		});
		expect(changes(old, next)).toEqual({});
	});

	it("counts repeated entries instead of merging them", () => {
		const old = result({ symbols: [symbol("_x"), symbol("_x"), symbol("_x")], classes: [objcClass("Twin", "a")] });
		const next = result({ symbols: [symbol("_x")], classes: [objcClass("Twin", "a"), objcClass("Twin", "b")] });
		expect(changes(old, next)).toEqual({ symbols: ["removed local _x x2"], objc: ["added class Twin"] });
	});

	it("matches types that share a name by content before calling one changed", () => {
		const twin = (...fields: [string, string][]) => swiftType("M.Twin", fields);
		const old = result({ swift: swift(twin(["a", "Swift.Int"]), twin(["b", "Swift.String"])) });
		const next = result({
			swift: swift(twin(["b", "Swift.String"], ["c", "Swift.Bool"]), twin(["a", "Swift.Int"]))
		});
		expect(changes(old, next)).toEqual({ swift: ["changed struct M.Twin {added property c}"] });
	});

	it("reports a renamed type once, with only its real changes, and nothing for what mentions it", () => {
		const build = (type: string, field: string, extra: [string, string][]) =>
			result({
				swift: swift(
					swiftType(`M.${type}`, [
						[field, "Foundation.URL"],
						["heading", "Swift.String"],
						["limit", "Swift.Int"],
						["style", "Swift.Bool"],
						...extra
					]),
					swiftType("M.User", [["model", `Swift.Array<M.${type}>`]])
				),
				strings: [string(type), string(field), string(`T@"${type}",R,N`)],
				symbols: [symbol(`_OBJC_CLASS_$_${type}`), { ...symbol(`$s1M_${type}`), demangled: `M.${type}.init()` }]
			});
		expect(changes(build("Qzx", "title", []), build("Wvu", "title", [["count", "Swift.Int"]]))).toEqual({
			swift: ["renamed struct M.Qzx > M.Wvu {added property count}"]
		});
		expect(changes(build("Qzx", "q1", []), build("Wvu", "w1", []))).toEqual({
			swift: ["renamed struct M.Qzx > M.Wvu {renamed property q1 > w1}"]
		});
	});

	it("groups look-alikes and counts only the surplus as added or removed", () => {
		const point = (name: string) =>
			swiftType(name, [
				["x", "Swift.Double"],
				["y", "Swift.Double"]
			]);
		const old = result({ swift: swift(point("M.A"), point("M.B"), point("M.C")) });
		const next = result({ swift: swift(point("M.D"), point("M.E")) });
		const section = diff(old, next).get("swift")!;
		expect(section.counts).toEqual({ added: 0, removed: 1, changed: 0, renamed: 0, unpaired: 2 });
		expect(section.items.map((item) => [item.change, item.oldNames, item.newNames])).toEqual([
			["removed", ["M.A", "M.B", "M.C"], ["M.D", "M.E"]],
			["unpaired", ["M.A", "M.B", "M.C"], ["M.D", "M.E"]]
		]);
	});

	it("still reports a member whose type was swapped for another one", () => {
		const build = (type: string, field: [string, string]) =>
			result({ swift: swift(swiftType("M.Owner", [["handler", type]]), swiftType(type, [field, field, field])) });
		const items = changes(build("M.Old", ["path", "Foundation.URL"]), build("M.New", ["count", "Swift.Int"]));
		expect(items.swift).toEqual([
			"added struct M.New",
			"removed struct M.Old",
			"changed struct M.Owner {changed property handler}"
		]);
	});

	it("reports a value as changed only when each side has the one", () => {
		const library = (name: string, currentVersion: string) => ({
			name,
			currentVersion,
			compatVersion: "1.0.0",
			weak: false
		});
		const finding = (evidence: string) => ({
			severity: "info" as const,
			category: "leak",
			message: "Key",
			evidence
		});
		const security = (...evidence: string[]) => ({ ...result().security, findings: evidence.map(finding) });
		const old = result({ libraries: [library("A", "1.0.0")], security: security("k1", "k2") });
		const next = result({ libraries: [library("A", "2.0.0")], security: security("k1", "k3") });
		expect(changes(old, next)).toEqual({
			libraries: ["changed library A"],
			security: ["added leak Key", "removed leak Key"]
		});
	});

	it("does not take the gaps of an encrypted version for removals", () => {
		const encryptionInfo = { cryptoff: 0, cryptsize: 1, cryptid: 1 };
		const security = {
			...result().security,
			findings: [{ severity: "info" as const, category: "c", message: "m", evidence: "e" }]
		};
		const old = result({ strings: [string("a")], classes: [objcClass("A")], symbols: [symbol("_a")], security });
		const next = result({ encryptionInfo, symbols: [symbol("_b")] });
		const sections = diff(old, next);
		const skipped = [...sections.values()].filter((section) => section.skipped).map((section) => section.section);
		expect(skipped).toEqual(["objc", "swift", "strings", "hooks", "security", "size"]);
		expect(skipped.flatMap((name) => sections.get(name)!.items)).toEqual([]);
		// The symbol table is not encrypted
		expect(changes(old, next)).toEqual({ symbols: ["added local _b", "removed local _a"] });
	});

	it("compares hardening checks that do not apply", () => {
		const hardening = (pie: boolean | null) =>
			result({
				security: { findings: [], hardening: { ...result().security.hardening, pie: pie as boolean } }
			});
		const [item] = diff(hardening(null), hardening(false)).get("overview")!.items;
		expect(item).toMatchObject({ change: "changed", name: "pie", before: "not applicable", after: false });
	});
});

describe("diffInfoPlist", () => {
	it("reports the deepest key that differs and ignores the order of arrays", () => {
		const items = diffInfoPlist(
			{ Modes: ["audio", "fetch"], Types: [{ Name: "x", Schemes: ["a"] }], Same: { b: 1, a: 2 } },
			{ Modes: ["location", "fetch", "audio"], Types: [{ Name: "x", Schemes: ["b"] }], Same: { a: 2, b: 1 } }
		);
		expect(items).toEqual([
			{ change: "added", kind: "key", name: "Modes[]", after: "location" },
			{ change: "changed", kind: "key", name: "Types[].Schemes[]", before: "a", after: "b" }
		]);
	});
});
