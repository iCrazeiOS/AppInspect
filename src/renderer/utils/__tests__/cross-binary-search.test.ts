import { afterEach, describe, expect, it } from "bun:test";
import type { CrossBinarySearchResult } from "../../../shared/ipc-types";
import { cancelCrossBinarySearch, createCrossBinaryState, doCrossBinarySearch } from "../cross-binary-search";

const SEARCH_DEBOUNCE_MS = 400;
const match: CrossBinarySearchResult = { binaryIndex: 1, binaryName: "Foo", binaryType: "framework", match: "Bar" };

afterEach(() => {
	Reflect.deleteProperty(globalThis, "window");
});

function stubSearch(search: () => Promise<CrossBinarySearchResult[]>): void {
	Object.assign(globalThis, { window: { api: { searchAllBinaries: search } } });
}

describe("cancelCrossBinarySearch", () => {
	it("stops a queued search from running", async () => {
		let searches = 0;
		stubSearch(async () => {
			searches++;
			return [match];
		});
		const state = createCrossBinaryState();
		doCrossBinarySearch("s", "Bar", "symbols", state, () => {});
		cancelCrossBinarySearch(state);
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
		const state = createCrossBinaryState();
		let updates = 0;
		doCrossBinarySearch("s", "Bar", "symbols", state, () => updates++);
		await started;
		const before = updates;
		cancelCrossBinarySearch(state);
		resolve([match]);
		await Bun.sleep(0);
		expect(updates).toBe(before);
		expect(state.results).toEqual([]);
		expect(state.loading).toBe(false);
	});
});
