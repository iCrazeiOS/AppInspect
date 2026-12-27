import { describe, expect, it } from "bun:test";
import type { CrossBinarySearchResult, StringsSectionData, SymbolsSectionData } from "../../../shared/ipc-types";
import { sectionsAnswered, writeSearchResults, writeSection } from "../json-text";

/** Large enough to take several turns of the event loop. */
const COUNT = 300_000;

function stringsSection(): StringsSectionData {
	const binary = Array.from({ length: COUNT }, (_, i) => ({ value: `s${i}`, sectionSource: "__cstring", offset: i }));
	return { section: "strings", data: { binary, localisation: [] } };
}

describe("writeSection", () => {
	it("writes addresses as numbers", async () => {
		const symbol = { name: "_main", type: "exported", address: 0x100004000n, sectionIndex: 1 } as const;
		const section: SymbolsSectionData = { section: "symbols", data: [symbol] };
		expect(JSON.parse(await writeSection(section))).toEqual({
			section: "symbols",
			data: [{ ...symbol, address: 0x100004000 }]
		});
	});

	it("loses no strings when others are added meanwhile", async () => {
		const section = stringsSection();
		const { binary } = section.data;
		let isWritten = false;
		const text = writeSection(section).finally(() => {
			isWritten = true;
		});
		let turns = 0;
		while (!isWritten) {
			binary.push({ value: `late${turns++}`, sectionSource: "__text", offset: 0 });
			await new Promise((resolve) => setImmediate(resolve));
		}
		expect(turns).toBeGreaterThan(1);
		const written = (JSON.parse(await text) as StringsSectionData).data.binary;
		expect(written.length).toBeGreaterThanOrEqual(COUNT);
		expect(written).toEqual(binary.slice(0, written.length));
	});
});

describe("sectionsAnswered", () => {
	it("waits for every section that is being written, also after one failed", async () => {
		const order: string[] = [];
		const large = writeSection(stringsSection()).then(() => order.push("large"));
		const circular: Record<string, unknown> = {};
		circular.self = circular;
		const failing = writeSection({ section: "infoPlist", data: circular } as never).catch(() =>
			order.push("failed")
		);
		await sectionsAnswered();
		order.push("answered");
		await Promise.all([large, failing]);
		expect(order).toEqual(["failed", "large", "answered"]);
	});
});

describe("writeSearchResults", () => {
	it("splits many results over several texts", async () => {
		const results: CrossBinarySearchResult[] = Array.from({ length: 1200 }, (_, i) => ({
			binaryIndex: 0,
			binaryName: "App",
			binaryType: "main",
			match: `match ${i}`
		}));
		const texts = await writeSearchResults(results);
		expect(texts.length).toBeGreaterThan(1);
		expect(texts.flatMap((text) => JSON.parse(text))).toEqual(results);
	});
});
