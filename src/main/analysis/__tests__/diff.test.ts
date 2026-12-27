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
		signing: null,
		uuid: null,
		teamId: null,
		security: {
			findings: [],
			hardening: { pie: true, arc: true, stackCanaries: true, encrypted: false, stripped: true }
		},
		hooks: { frameworks: [], targetBundles: [], hookedClasses: [], hookSymbols: [] },
		size: EMPTY_SIZE_BREAKDOWN,
		errors: [],
		stringXrefs: null,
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

/** Types an obfuscator renamed, enough for it to show. */
const crowd = (build: string) =>
	Array.from({ length: 10 }, (_, i) =>
		swiftType(
			`M.${build}Crowd${i}`,
			Array.from({ length: i + 2 }, (_, f): [string, string] => [`${build}${i}_${f}`, "Swift.Int"])
		)
	);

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
					...crowd(type),
					swiftType(`M.${type}`, [
						[field, "Foundation.URL"],
						["heading", "Swift.String"],
						["limit", "Swift.Int"],
						["style", "Swift.Bool"],
						...extra
					]),
					swiftType("M.User", [["model", `Swift.Array<M.${type}>`]])
				),
				strings: [
					string(type),
					string(field),
					{ ...string(`@"${type}"16@0:8`), sectionSource: "__objc_methtype" }
				],
				symbols: [
					symbol(`_OBJC_CLASS_$_${type}`),
					symbol(`__OBJC_CLASS_RO_$_${type}`),
					symbol(`___${20 + type.length}-[${type} load]_block_invoke`),
					{ ...symbol(`$s1M_${type}`), demangled: `M.${type}.init()` }
				]
			});
		const others = (all: Record<string, string[]>) => ({
			...all,
			swift: all.swift!.filter((item) => !item.includes("Crowd"))
		});
		expect(others(changes(build("Qzx", "title", []), build("Wvuts", "title", [["count", "Swift.Int"]])))).toEqual({
			swift: ["renamed struct M.Qzx > M.Wvuts {added property count}"]
		});
		expect(others(changes(build("Qzx", "q1", []), build("Wvuts", "w1", [])))).toEqual({
			swift: ["renamed struct M.Qzx > M.Wvuts {renamed property q1 > w1}"]
		});
	});

	it("groups look-alikes and counts only the surplus as added or removed", () => {
		const point = (name: string) =>
			swiftType(name, [
				["x", "Swift.Double"],
				["y", "Swift.Double"]
			]);
		const old = result({ swift: swift(...crowd("a"), point("M.A"), point("M.B"), point("M.C")) });
		const next = result({ swift: swift(...crowd("b"), point("M.D"), point("M.E")) });
		const section = diff(old, next).get("swift")!;
		expect(section.counts).toEqual({ added: 0, removed: 1, changed: 0, renamed: 10, unpaired: 2 });
		const items = section.items.filter((item) => item.change !== "renamed");
		expect(items.map((item) => [item.change, item.oldNames, item.newNames])).toEqual([
			["removed", ["M.A", "M.B", "M.C"], ["M.D", "M.E"]],
			["unpaired", ["M.A", "M.B", "M.C"], ["M.D", "M.E"]]
		]);
	});

	it("never explains a change of text by a rename of something with a word of it as its name", () => {
		const finding = (evidence: string) => ({
			severity: "critical" as const,
			category: "leak",
			message: "Key",
			evidence
		});
		const build = (word: string) =>
			result({
				swift: swift(...crowd(word), swiftType("M.Env", [[word, "Swift.Bool"]])),
				strings: [string(`https://${word}.example.com`), string(`${word} mode`)],
				symbols: [
					symbol(`_${word}`),
					{ ...symbol(`$s1M3run${word}`), demangled: `M.run(${word}: Swift.Bool) -> ()` }
				],
				hooks: { frameworks: [], targetBundles: [word], hookedClasses: [], hookSymbols: [] },
				security: { ...result().security, findings: [finding(`password = "${word}"`)] }
			});
		const sections = diff(build("staging"), build("production"));
		// The member itself is recognised as renamed
		expect(sections.get("swift")!.items.find((item) => item.name === "M.Env")!.members![0]!.change).toBe("renamed");
		const counts = (name: SectionName) => sections.get(name)!.counts;
		expect(counts("strings")).toMatchObject({ added: 2, removed: 2 });
		expect(counts("symbols")).toMatchObject({ added: 2, removed: 2 });
		expect(counts("hooks")).toMatchObject({ added: 1, removed: 1 });
		expect(counts("security")).toMatchObject({ changed: 1 });
	});

	it("shows every random edit of strings, findings and plist values, renames or not", () => {
		let state = 5;
		const random = (n: number) => {
			state = (Math.imul(state, 1103515245) + 12345) & 0x7fffffff;
			return (state >> 8) % n;
		};
		const words = ["staging", "token", "avatar", "crowd", "V_x", "setValue", "_id", "Qzx", "#1", "?"];
		const text = () =>
			Array.from({ length: 1 + random(4) }, () => words[random(words.length)]).join(
				[" ", "/", ".", ""][random(4)]
			);
		for (let round = 0; round < 200; round++) {
			const strings = [...new Set(Array.from({ length: 8 }, text))];
			const edited = strings.map((value) => (random(3) === 0 ? text() : value));
			const plist = (values: string[]) => ({
				list: values,
				nested: Object.fromEntries(values.map((v, i) => [`k${i}`, [{ v }]]))
			});
			const build = (name: string, values: string[]) =>
				result({
					swift: swift(...crowd(name), swiftType("M.Env", [[words[random(3)]!, "Swift.Bool"]])),
					strings: [...new Set(values)].map((value) => string(value)),
					security: {
						...result().security,
						findings: values.map((evidence) => ({
							severity: "info" as const,
							category: "c",
							message: "m",
							evidence
						}))
					}
				});
			const sections = diff(build("staging", strings), build("token", edited));
			const gone = [...new Set(strings)].filter((value) => !edited.includes(value)).sort();
			const come = [...new Set(edited)].filter((value) => !strings.includes(value)).sort();
			const items = (name: SectionName) => sections.get(name)!.items;
			// A name in both roles may be explained by the rename the swift section reports
			const isName = (value: string) => ["staging", "token", "avatar"].includes(value);
			const listed = (change: string) =>
				[
					...new Set(
						items("strings")
							.filter((item) => item.change === change)
							.map((item) => item.name)
					)
				].sort();
			expect(listed("removed").filter((v) => !isName(v))).toEqual(gone.filter((v) => !isName(v)));
			expect(listed("added").filter((v) => !isName(v))).toEqual(come.filter((v) => !isName(v)));
			const evidence = (key: "before" | "after") =>
				items("security")
					.flatMap((item) => (item[key] ? [(item[key] as { evidence: string }).evidence] : []))
					.sort();
			expect(evidence("before")).toEqual(gone);
			expect(evidence("after")).toEqual(come);

			const plistItems = diffInfoPlist(plist(strings), plist(edited));
			const changed = strings.flatMap((value, i) => (value === edited[i] ? [] : [`nested.k${i}[].v`]));
			expect(
				plistItems
					.map((item) => item.name)
					.filter((name) => name.startsWith("nested"))
					.sort()
			).toEqual(changed.sort());
			expect(plistItems.some((item) => item.name === "list[]")).toBe(
				[...strings].sort().join("\n") !== [...edited].sort().join("\n")
			);
		}
	});

	it("compares a string by its text, whatever it is used for", () => {
		const build = (...fields: [string, string][]) =>
			result({ strings: [string("timeout")], swift: swift(swiftType("M.C", fields)) });
		expect(changes(build(["a", "Swift.Int"]), build(["a", "Swift.Int"], ["timeout", "Swift.Int"]))).toEqual({
			swift: ["changed struct M.C {added property timeout}"]
		});
	});

	it("reports a property that replaced another in an ordinary update as removed and added", () => {
		const build = (field: string) => result({ swift: swift(swiftType("M.C", [[field, "Swift.String"]])) });
		expect(changes(build("password"), build("avatarURL"))).toEqual({
			swift: ["changed struct M.C {added property avatarURL; removed property password}"]
		});
	});

	it("loses no differences between very many types of one name", () => {
		const build = (side: string) =>
			result({ classes: Array.from({ length: 120 }, (_, i) => objcClass("Dup", `shared${i}`, `${side}${i}`)) });
		const section = diff(build("a"), build("b")).get("objc")!;
		const selectors = section.items.flatMap((item) => item.members!.map((member) => member.name));
		for (let i = 0; i < 120; i++) expect(selectors).toContain(`-b${i}`);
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

	it("still tells deeply nested values apart", () => {
		const nest = (leaf: unknown) => {
			let value = leaf;
			for (let i = 0; i < 50_000; i++) value = i % 2 ? [value] : { k: value };
			return { deep: value, shallow: 1 } as Parameters<typeof diffInfoPlist>[0];
		};
		expect(diffInfoPlist(nest({ a: 1, b: 2 }), nest({ b: 2, a: 1 }))).toEqual([]);
		expect(diffInfoPlist(nest("one"), { ...nest("two"), shallow: 2 })).toHaveLength(2);
	});
});
