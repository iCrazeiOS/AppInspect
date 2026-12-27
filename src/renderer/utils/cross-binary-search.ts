/** Search of a section in every binary of the open file, turned on with the "All" button of a search bar. */

import type { CrossBinarySearchResult, SearchableSection } from "../../shared/ipc-types";
import { joinJson } from "../../shared/json";
import { buildHint, buildLoading } from "../components/elements";
import { buildSearchToggle, type SearchBar } from "../components/search-bar";
import { el } from "./dom";
import { formatCount } from "./format";

const DEBOUNCE_MS = 400;

const SECTION_NOUNS: Record<SearchableSection, string> = {
	strings: "strings",
	symbols: "symbols",
	libraries: "libraries",
	objc: "Objective-C classes",
	swift: "Swift types"
};

/** What a search looks through, when that is more than what is listed. */
const SEARCH_NOUNS: Partial<Record<SearchableSection, string>> = { objc: "Objective-C classes and methods" };

export class CrossBinarySearch {
	results: CrossBinarySearchResult[] = [];
	private _isActive = false;
	private isLoading = false;
	/**
	 * Set once listing everything has come back empty, proving no binary in this
	 * file holds any entries for the section. Stays true for the session's binaries.
	 */
	private isExhausted = false;
	private debounce: ReturnType<typeof setTimeout> | null = null;
	/** Number of the latest search. Results of any other are out of date. */
	private run = 0;
	private toggle: HTMLButtonElement | null = null;

	constructor(
		private readonly sessionId: string,
		private readonly section: SearchableSection,
		private readonly binaryCount: number,
		/** Called when the results or the loading state change. */
		private readonly onUpdate: () => void
	) {}

	get isActive(): boolean {
		return this._isActive;
	}

	/** Turn the search on or off, without calling `onToggle`. Turning it off drops any search still running. */
	setActive(isActive: boolean): void {
		this._isActive = isActive;
		this.toggle?.classList.toggle("sb-toggle--active", isActive);
		if (isActive) return;
		this.cancel();
		this.results = [];
	}

	/** Add the "All" button to a search bar, when there is more than one binary. */
	addToggle(searchBar: SearchBar, onToggle: () => void): void {
		if (this.binaryCount <= 1) return;
		this.toggle = buildSearchToggle("All", "Search across all binaries and frameworks", () => {
			this.setActive(!this._isActive);
			onToggle();
		});
		this.toggle.classList.toggle("sb-toggle--active", this._isActive);
		searchBar.addToggle(this.toggle);
	}

	search(term: string, isRegex: boolean, caseSensitive: boolean): void {
		this.start(term, isRegex, caseSensitive, false);
	}

	/** List every entry in every binary. */
	listAll(): void {
		this.start(".", true, false, true);
	}

	private cancel(): void {
		if (this.debounce) clearTimeout(this.debounce);
		this.run++;
		this.isLoading = false;
	}

	private start(term: string, isRegex: boolean, caseSensitive: boolean, isListingAll: boolean): void {
		this.cancel();
		const run = this.run;
		if (!term) {
			this.results = [];
			this.onUpdate();
			return;
		}

		this.isLoading = true;
		this.debounce = setTimeout(async () => {
			this.onUpdate();
			let results: CrossBinarySearchResult[] = [];
			try {
				const texts = await window.api.searchAllBinaries(
					this.sessionId,
					term,
					this.section,
					isRegex,
					caseSensitive
				);
				if (texts) results = joinJson(texts);
			} catch (err) {
				console.error("[AppInspect] Search of all binaries failed:", err);
			}
			if (this.run !== run) return;
			this.results = results;
			this.isLoading = false;
			if (isListingAll && results.length === 0) this.isExhausted = true;
			this.onUpdate();
		}, DEBOUNCE_MS);
	}

	/** What to show in place of the results while there are none, or null. */
	buildPlaceholder(term: string): HTMLElement | null {
		if (this.isLoading) return buildLoading("Indexing binaries\u2026");
		if (this.results.length > 0) return null;
		const noun = SECTION_NOUNS[this.section];
		const searched = SEARCH_NOUNS[this.section] ?? noun;
		if (term) return buildHint(`No matching ${searched} in any binary.`);
		if (this.isExhausted) {
			return buildHint(`No ${noun} in any of the ${formatCount(this.binaryCount, "binary", "binaries")}.`);
		}
		const hint = buildHint(`Search for ${searched} in all binaries.`);
		const link = el("button", "link", `Show all ${noun}`);
		link.type = "button";
		link.addEventListener("click", () => this.listAll());
		hint.append(el("br"), link);
		return hint;
	}
}
