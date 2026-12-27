import { describe, expect, it } from "bun:test";
import { bigintReplacer, joinJson, jsonChunks, splitJson } from "../json";

function manyKinds(): Record<string, unknown> {
	const items = Array.from({ length: 4500 }, (_, i) => ({
		name: `line\n${i}`,
		address: BigInt(i),
		tags: [i, []]
	}));
	return {
		items,
		someAddresses: Array.from({ length: 4500 }, (_, i) => (i === 3000 ? { address: 2n ** 53n } : { i, f() {} })),
		mixed: [undefined, null, ...items.slice(0, 2500)],
		'quoted "key"\n': 2n ** 64n,
		missing: undefined,
		empty: {},
		onlyMissing: { a: undefined },
		list: [],
		date: new Date(0),
		nested: { a: { b: { c: { d: { e: [{ f: "\u2028\ud800" }] } } } } },
		2: "integer keys come first"
	};
}

describe("jsonChunks", () => {
	it("writes the same text as JSON.stringify", () => {
		const value = manyKinds();
		for (const isPretty of [true, false]) {
			expect([...jsonChunks(value, isPretty)].join("")).toBe(
				JSON.stringify(value, bigintReplacer, isPretty ? 2 : 0)
			);
		}
	});
});

describe("splitJson", () => {
	const copy = (value: unknown) => JSON.parse(JSON.stringify(value, bigintReplacer));

	it("gives the same value as JSON once joined", () => {
		const value = manyKinds();
		const texts = [...splitJson(value)];
		expect(texts.length).toBeGreaterThan(5);
		expect(joinJson<unknown>(texts)).toEqual(copy(value));
		expect(JSON.stringify(joinJson(texts))).toBe(JSON.stringify(copy(value)));
	});

	it("splits a value that is an array itself", () => {
		const items = Array.from({ length: 4500 }, (_, i) => ({ i }));
		const texts = [...splitJson(items)];
		expect(texts.length).toBeGreaterThan(1);
		expect(joinJson<unknown>(texts)).toEqual(items);
	});
});
