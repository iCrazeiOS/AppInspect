import { describe, expect, it } from "bun:test";
import { bigintReplacer, jsonChunks } from "../json";

describe("jsonChunks", () => {
	it("writes the same text as JSON.stringify", () => {
		const items = Array.from({ length: 4500 }, (_, i) => ({
			name: `line\n${i}`,
			address: BigInt(i),
			tags: [i, []]
		}));
		const value = {
			items,
			someAddresses: Array.from({ length: 4500 }, (_, i) =>
				i === 3000 ? { address: 2n ** 53n } : { i, f() {} }
			),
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
		for (const isPretty of [true, false]) {
			expect([...jsonChunks(value, isPretty)].join("")).toBe(
				JSON.stringify(value, bigintReplacer, isPretty ? 2 : 0)
			);
		}
	});
});
