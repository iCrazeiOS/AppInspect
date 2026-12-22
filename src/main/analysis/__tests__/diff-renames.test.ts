import { describe, expect, it } from "bun:test";
import { matchRenamedTypes, runtimeNamePath, type TypeShape } from "../diff-renames";

const property = (name: string, type: string) => ({ kind: "property", name, type, isOrdered: true });
const conforms = (name: string) => ({ kind: "protocol", name });
const struct = (name: string, ...members: TypeShape["members"]): TypeShape => ({ kind: "struct", name, members });

/** Deterministic, so a failure can be reproduced. */
function randomiser(seed: number): () => number {
	let state = seed;
	return () => {
		state = (Math.imul(state, 1103515245) + 12345) & 0x7fffffff;
		return state / 0x7fffffff;
	};
}

const names = (pairs: { old: TypeShape; new: TypeShape }[]) => pairs.map((p) => `${p.old.name} > ${p.new.name}`).sort();

/** An app whose types refer to each other, some of them alike and some of them empty. */
function buildApp(random: () => number): TypeShape[] {
	const pick = <T>(items: readonly T[]) => items[Math.floor(random() * items.length)]!;
	const system = ["Swift.Int", "Swift.String", "Swift.Bool", "Foundation.Date", "Foundation.URL", "UIKit.UIView"];
	const all = Array.from({ length: 120 }, (_, i) => `App.Type${i}`);
	return all.map((name, i) => {
		const fields = Array.from({ length: Math.floor(random() * 6) }, (_, f) =>
			property(`member${i}_${f}`, random() < 0.4 ? pick(all) : pick(system))
		);
		return struct(name, ...(random() < 0.4 ? [conforms(pick(["Swift.Hashable", "Swift.Error"]))] : []), ...fields);
	});
}

/** The same app from an obfuscator: every type and member renamed, and types in another order. */
function obfuscate(types: TypeShape[], random: () => number): { types: TypeShape[]; original: Map<string, string> } {
	const aliases = new Map<string, string>();
	const alias = (name: string) => {
		if (!/^(?:Type|member)\d/.test(name)) return name;
		if (!aliases.has(name)) aliases.set(name, `x${Math.floor(random() * 1e9).toString(36)}_${aliases.size}`);
		return aliases.get(name)!;
	};
	const rename = (text: string) => text.replace(/\w+/g, alias);
	const original = new Map<string, string>();
	const renamed = types.map((type) => {
		const name = rename(type.name);
		original.set(name, type.name);
		return {
			...type,
			name,
			members: type.members.map((m) => ({ ...m, name: rename(m.name), type: m.type && rename(m.type) }))
		};
	});
	return { types: renamed.sort(() => random() - 0.5), original };
}

describe("matchRenamedTypes", () => {
	it("pairs only types that really correspond when every name is gone", () => {
		let paired = 0;
		for (let seed = 1; seed <= 10; seed++) {
			const random = randomiser(seed);
			const app = buildApp(random);
			const { types, original } = obfuscate(app, random);
			const { pairs } = matchRenamedTypes(app, types);
			expect(
				pairs.filter((pair) => original.get(pair.new.name) !== pair.old.name).map((p) => p.old.name)
			).toEqual([]);
			paired += pairs.length;
		}
		// Far more than have a shape of their own: the rest follow from what they refer to
		expect(paired).toBeGreaterThan(600);
	});

	it("tells look-alikes apart once the types that use them are identified", () => {
		const app = (a: string, b: string, user: string) => [
			struct(a, property("id", "Swift.Int")),
			struct(b, property("id", "Swift.Int")),
			struct(user, property("first", a), property("second", b), property("title", "Swift.String"))
		];
		const { pairs, groups } = matchRenamedTypes(app("M.A", "M.B", "M.User"), app("M.q", "M.p", "M.z").reverse());
		expect(names(pairs)).toEqual(["M.A > M.q", "M.B > M.p", "M.User > M.z"]);
		expect(groups).toEqual([]);
	});

	it("uses a type that kept its name to identify the ones it mentions", () => {
		const app = (secret: string) => [
			struct("M.Known", property("settings", secret)),
			struct(secret, property("a", "Swift.Int"), property("b", "Swift.Int"))
		];
		expect(names(matchRenamedTypes(app("M.Old"), app("M.New")).pairs)).toEqual(["M.Old > M.New"]);
	});

	it("never picks among types of the same shape", () => {
		const shape = [property("x", "Swift.Double"), property("y", "Swift.Double")];
		const old = [struct("M.A", ...shape), struct("M.B", ...shape)];
		const next = [struct("M.C", ...shape), struct("M.D", ...shape)];
		const even = matchRenamedTypes(old, next);
		expect(even.pairs).toEqual([]);
		expect(even.groups).toEqual([{ old, new: next }]);

		const uneven = matchRenamedTypes(old, next.slice(0, 1));
		expect(uneven.pairs).toEqual([]);
		expect(uneven.uneven).toEqual([{ old, new: [next[0]!] }]);
	});

	it("takes a lone pair of near-empty types as added and removed", () => {
		for (const members of [[], [property("value", "Swift.Int")].map((m) => ({ ...m, name: "" }))]) {
			const matches = matchRenamedTypes([struct("M.Old", ...members)], [struct("M.New", ...members)]);
			expect(matches.pairs).toEqual([]);
			expect(matches.groups).toEqual([]);
			expect([matches.removed[0]!.name, matches.added[0]!.name]).toEqual(["M.Old", "M.New"]);
		}
	});

	it("follows a renamed type that also changed, but not one that merely shares a name inside", () => {
		const members = ["alpha", "beta", "gamma", "delta"].map((name) => property(name, "Swift.Int"));
		const grown = struct("M.New", ...members, property("epsilon", "Swift.Bool"));
		expect(names(matchRenamedTypes([struct("M.Old", ...members)], [grown]).pairs)).toEqual(["M.Old > M.New"]);

		const unrelated = struct("M.Other", members[0]!, property("one", "Swift.Bool"), property("two", "Swift.Bool"));
		expect(matchRenamedTypes([struct("M.Old", ...members)], [unrelated]).pairs).toEqual([]);
	});

	it("carries nested types and Objective-C classes along with the Swift type they belong to", () => {
		const app = (name: string): TypeShape[] => [
			struct(
				`App.${name}`,
				property("a", "Swift.Int"),
				property("b", "Swift.String"),
				property("c", "Swift.Bool")
			),
			struct(`App.${name}.State`),
			{
				kind: "objc class",
				name: `_TtC3App${name.length}${name}`,
				swiftPath: `App.${name}`,
				members: [{ kind: "superclass", name: "NSObject" }]
			}
		];
		const { pairs } = matchRenamedTypes(
			[...app("Before"), struct("App.State")],
			[...app("Afterwards"), struct("App.State")]
		);
		expect(names(pairs)).toEqual([
			"App.Before > App.Afterwards",
			"App.Before.State > App.Afterwards.State",
			"_TtC3App6Before > _TtC3App10Afterwards"
		]);
	});

	it("recognises identified names inside mangled names, setters and type encodings", () => {
		const app = (type: string, field: string) => [
			struct(`App.${type}`, property(field, "Swift.Int"), property("size", "Swift.String"))
		];
		const { identifyOld, identifyNew } = matchRenamedTypes(app("Old", "count"), app("Newer", "total"));
		for (const [before, after] of [
			["_TtC3App3Old", "_TtC3App5Newer"],
			["setCount:", "setTotal:"],
			['T@"Old",R,N,V_count', 'T@"Newer",R,N,V_total'],
			["_OBJC_CLASS_$_Old", "_OBJC_CLASS_$_Newer"],
			["App.Old.init() -> App.Old", "App.Newer.init() -> App.Newer"]
		] as const) {
			expect(identifyOld(before)).toBe(identifyNew(after));
		}
		expect(identifyOld("Older account")).toBe("Older account");
	});
});

describe("runtimeNamePath", () => {
	it("reads the Swift path of a mangled class name", () => {
		expect(runtimeNamePath("_TtCV3App5Outer5Inner")).toBe("App.Outer.Inner");
		expect(runtimeNamePath("_TtC3AppP33_0123456789ABCDEF0123456789ABCDEF6Hidden")).toBe("App.Hidden");
		expect(runtimeNamePath("_TtP3App8Delegate_")).toBe("App.Delegate");
		expect(runtimeNamePath("C4Player")).toBeUndefined();
		expect(runtimeNamePath("NSObject")).toBeUndefined();
	});
});
