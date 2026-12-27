/** A search bar over a table, with optional filters between them. Can search every binary of the open file. */

import type { CrossBinarySearchResult } from "../../shared/ipc-types";
import { getSearchState, registerSearchBar, saveSearchState } from "../search-state";
import { CrossBinarySearch } from "../utils/cross-binary-search";
import { el } from "../utils/dom";
import { plural } from "../utils/format";
import { compileSearchMatcher } from "../utils/search-matcher";
import { type Column, DataTable, type TableRow, type TableView } from "./data-table";
import { buildHint } from "./elements";
import { SearchBar } from "./search-bar";

interface SearchTableOptions {
	sessionId: string;
	section: "strings" | "symbols" | "libraries";
	binaryCount: number;
	/** Singular and plural of what a row is. */
	nouns: [string, string];
	view: SearchTableView;
	/** Results of searching every binary. */
	crossView: {
		columns: Column[];
		toRow: (result: CrossBinarySearchResult) => TableRow;
	};
	filters?: HTMLElement;
	/** Whether a row passes the filters. */
	isShown?: (row: TableRow) => boolean;
	/** Searching every binary was turned on or off. */
	onScopeChange?: (isAllBinaries: boolean) => void;
}

interface SearchTableView extends TableView {
	/** Keys of the values that the search looks in. */
	searchKeys: string[];
	/** What a row is, when not what the others of the table are. */
	nouns?: [string, string];
}

export class SearchTable {
	readonly element = el("div", "fill");
	readonly searchBar: SearchBar;
	private readonly table = new DataTable();
	private readonly cross: CrossBinarySearch;
	private view: SearchTableView;
	private matches: ((value: string) => boolean) | null = null;

	constructor(private readonly options: SearchTableOptions) {
		const { sessionId, section, binaryCount, crossView, filters, onScopeChange } = options;
		this.view = options.view;

		this.cross = new CrossBinarySearch(sessionId, section, binaryCount, () => {
			this.table.setView({
				columns: crossView.columns,
				storageKey: `cols:${section}:xbin`,
				rows: this.cross.results.map(crossView.toRow)
			});
			this.applyFilters();
		});

		this.searchBar = new SearchBar((term, isRegex, caseSensitive) => {
			if (this.cross.isActive) {
				this.cross.search(term, isRegex, caseSensitive);
				return;
			}
			this.matches = compileSearchMatcher(term, isRegex, caseSensitive);
			saveSearchState(sessionId, section, term, isRegex, caseSensitive);
			this.applyFilters();
		});
		this.searchBar.onEscape = () => this.table.focus();
		registerSearchBar(sessionId, section, this.searchBar);
		this.cross.addToggle(this.searchBar, () => {
			onScopeChange?.(this.cross.isActive);
			this.searchBar.refresh();
			// Swap the rows even when there is no new search, as when the regex is invalid
			if (!this.cross.isActive) this.setView(this.view);
		});

		this.searchBar.mount(this.element);
		if (filters) this.element.appendChild(filters);
		this.element.appendChild(this.table.element);

		this.table.setView(this.view);
		const saved = getSearchState(sessionId, section);
		if (saved?.term || saved?.caseSensitive) {
			this.searchBar.setValue(saved.term, saved.isRegex, saved.caseSensitive);
		} else {
			this.applyFilters();
		}
	}

	/** Show other rows and columns. */
	setView(view: SearchTableView): void {
		this.view = view;
		if (this.cross.isActive) return;
		this.table.setView(view);
		this.applyFilters();
	}

	/** Filter again, after the filters or the rows themselves have changed. */
	applyFilters(toTop = true): void {
		const { isShown } = this.options;
		const isLocal = !this.cross.isActive;
		const nouns = (isLocal && this.view.nouns) || this.options.nouns;
		const matches = this.matches;
		const { searchKeys } = this.view;
		this.table.setFilter((row) => {
			if (isShown && !isShown(row)) return false;
			return !isLocal || !matches || searchKeys.some((key) => matches(String(row[key] ?? "")));
		}, toTop);

		const { filteredCount, totalCount } = this.table;
		this.searchBar.updateCount(filteredCount, totalCount, plural(totalCount, ...nouns));

		let placeholder = isLocal ? null : this.cross.buildPlaceholder(this.searchBar.getValue());
		if (!placeholder && filteredCount === 0) {
			placeholder = buildHint(
				totalCount === 0 ? `No ${nouns[1]} in this binary.` : "Nothing matches the current filters."
			);
		}
		this.table.setPlaceholder(placeholder);
	}

	/** Draw the rows again, after what is in them has changed in a way no filter looks at. */
	render(): void {
		this.table.render();
	}

	/** Clear the search, or replace it, keeping the case sensitivity. */
	setSearch(term: string): void {
		this.searchBar.setValue(term, false);
	}

	jumpTo(match: (row: TableRow) => boolean): boolean {
		return this.table.jumpTo(match);
	}
}
