import { afterEach, describe, expect, it } from "bun:test";
import type { CrossBinarySearchResult } from "../../../shared/ipc-types";
import { CrossBinarySearch } from "../cross-binary-search";

const SEARCH_DEBOUNCE_MS = 400;
const match: CrossBinarySearchResult = { binaryIndex: 1, binaryName: "Foo", binaryType: "framework", match: "Bar" };

afterEach(() => {
	Reflect.deleteProperty(globalThis, "window");
});

function stubSearch(search: () => Promise<CrossBinarySearchResult[]>): void {
	Object.assign(globalThis, { window: { api: { searchAllBinaries: search } } });
}

describe("turning a search of every binary off", () => {
	it("stops a queued search from running", async () => {
		let searches = 0;
		stubSearch(async () => {
			searches++;
			return [match];
		});
		const cross = new CrossBinarySearch("s", "symbols", 2, () => {});
		cross.search("Bar", false, false);
		cross.setActive(false);
		await Bun.sleep(SEARCH_DEBOUNCE_MS + 50);
		expect(searches).toBe(0);
	});

	it("discards the results of a search already in flight", async () => {
		let resolve!: (results: CrossBinarySearchResult[]) => void;
		const started = new Promise<void>((onStart) => {
			stubSearch(() => {
				onStart();
				return new Promise((r) => {
					resolve = r;
				});
			});
		});
		let updates = 0;
		const cross = new CrossBinarySearch("s", "symbols", 2, () => updates++);
		cross.search("Bar", false, false);
		await started;
		const before = updates;
		cross.setActive(false);
		resolve([match]);
		await Bun.sleep(0);
		expect(updates).toBe(before);
		expect(cross.results).toEqual([]);
	});
});
