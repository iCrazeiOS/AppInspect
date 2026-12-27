/**
 * The searchable list of types on the left of the Objective-C and Swift tabs.
 * Can list the types of every binary in the open file, and switches to the
 * binary of the one that is opened.
 */

import type { CrossBinarySearchResult } from "../../shared/ipc-types";
import { getSearchState, registerSearchBar, saveSearchState } from "../search-state";
import { CrossBinarySearch } from "../utils/cross-binary-search";
import { el } from "../utils/dom";
import { binaryLabel, plural } from "../utils/format";
import { compileSearchMatcher } from "../utils/search-matcher";
import { copyItems, showContextMenu } from "./context-menu";
import { buildHint } from "./elements";
import { SearchBar } from "./search-bar";
import { VirtualList } from "./virtual-list";

/** Height of a result from another binary, which also names the binary. */
const RESULT_ROW_HEIGHT = 44;

type Matcher = (value: string) => boolean;
type Section = "objc" | "swift";

interface TypeListOptions<T> {
	sessionId: string;
	section: Section;
	binaryCount: number;
	/** Singular and plural of what an item is. */
	nouns: [string, string];
	items: readonly T[];
	nameOf: (item: T) => string;
	renderRow: (item: T) => HTMLElement;
	/** Whether an item passes the filters, and the search when there is one. */
	isShown: (item: T, matches: Matcher | null) => boolean;
	/** The item that a result of searching every binary stands for. */
	findResult: (result: CrossBinarySearchResult) => T | undefined;
	/** Open a result that stands for part of an item, such as one of its methods. Returns whether it did. */
	openPart?: (result: CrossBinarySearchResult) => boolean;
	/** `isOpened` is false when the selection only moved there with the arrow keys. */
	onSelect: (item: T, isOpened: boolean) => void;
	filters?: HTMLElement;
	resetFilters?: () => void;
	/** Searching every binary was turned on or off. */
	onScopeChange?: (isAllBinaries: boolean) => void;
	/**
	 * Set when this binary has no types, to list those of the others from the
	 * start. Called when searching every binary is turned off again.
	 */
	onLeaveOtherBinaries?: () => void;
	/** Scroll sideways to long names instead of cutting them short. */
	isWide?: boolean;
}

/** Result to select once its binary has been switched to. */
let pending: { section: Section; result: CrossBinarySearchResult } | null = null;

export class TypeList<T> {
	private readonly searchBar: SearchBar;
	private readonly list: VirtualList<T | CrossBinarySearchResult>;
	private readonly cross: CrossBinarySearch;
	private matches: Matcher | null = null;
	private shown: T[] = [];
	private selected: T | null = null;

	constructor(
		container: HTMLElement,
		private readonly options: TypeListOptions<T>
	) {
		const { sessionId, section, binaryCount, filters, isWide, onLeaveOtherBinaries, onScopeChange } = options;

		this.list = new VirtualList<T | CrossBinarySearchResult>({
			role: "listbox",
			isWide,
			renderRow: (row) => this.renderRow(row),
			onActivate: (row) => {
				if (this.cross.isActive) this.openResult(row as CrossBinarySearchResult);
				else this.select(row as T, true);
			},
			onMove: (row) => {
				if (!this.cross.isActive) this.select(row as T, false);
			}
		});

		this.cross = new CrossBinarySearch(sessionId, section, binaryCount, () => this.refresh());
		if (onLeaveOtherBinaries) this.cross.setActive(true);

		this.searchBar = new SearchBar((term, isRegex, caseSensitive) => {
			if (this.cross.isActive) {
				this.cross.search(term, isRegex, caseSensitive);
				return;
			}
			this.matches = compileSearchMatcher(term, isRegex, caseSensitive);
			saveSearchState(sessionId, section, term, isRegex, caseSensitive);
			this.refresh();
		});
		this.searchBar.onEscape = () => this.list.focus();
		registerSearchBar(sessionId, section, this.searchBar);
		this.cross.addToggle(this.searchBar, () => {
			if (!this.cross.isActive && onLeaveOtherBinaries) {
				onLeaveOtherBinaries();
				return;
			}
			onScopeChange?.(this.cross.isActive);
			this.searchBar.refresh();
			// Swap the rows even when there is no new search, as when the regex is invalid
			this.refresh();
		});

		this.searchBar.mount(container);
		if (filters) container.appendChild(filters);
		container.appendChild(this.list.element);
	}

	/** Show the list. Call once a selection can be handled, as there may be one waiting. */
	start(): void {
		const { sessionId, section, findResult, openPart, onLeaveOtherBinaries, onScopeChange } = this.options;
		onScopeChange?.(this.cross.isActive);
		const saved = getSearchState(sessionId, section);
		if (saved?.term || saved?.caseSensitive) {
			this.searchBar.setValue(saved.term, saved.isRegex, saved.caseSensitive);
		} else {
			this.refresh();
		}
		if (onLeaveOtherBinaries && !saved?.term) this.cross.listAll();

		const result = pending?.section === section ? pending.result : null;
		pending = null;
		if (result && openPart?.(result)) return;
		const item = result ? findResult(result) : undefined;
		if (item !== undefined) {
			this.reveal(item);
			// Again after the tab's stored scroll has been restored
			requestAnimationFrame(() => this.highlight(item));
		}
	}

	/** Filter again, after the filters or the search have changed. */
	refresh(): void {
		const { items, isShown, nouns } = this.options;
		if (this.cross.isActive) {
			const { results } = this.cross;
			this.list.setRows(results, true, RESULT_ROW_HEIGHT);
			this.list.setPlaceholder(this.cross.buildPlaceholder(this.searchBar.getValue()));
			const resultNouns: [string, string] = this.options.openPart ? ["match", "matches"] : nouns;
			this.searchBar.updateCount(results.length, results.length, plural(results.length, ...resultNouns));
			return;
		}
		this.shown = items.filter((item) => isShown(item, this.matches));
		this.list.setRows(this.shown, true);
		this.list.setPlaceholder(
			this.shown.length > 0
				? null
				: buildHint(
						items.length === 0 ? `No ${nouns[1]} in this binary.` : "Nothing matches the current filters."
					)
		);
		this.searchBar.updateCount(this.shown.length, items.length, plural(items.length, ...nouns));
		if (this.selected !== null) this.list.select(this.shown.indexOf(this.selected), false);
	}

	/** Draw the rows again, after how they look has changed. */
	render(): void {
		this.list.render();
	}

	/** Mark an item as the selected one and scroll to it, or with null none. */
	highlight(item: T | null): void {
		this.selected = item;
		if (!this.cross.isActive) this.list.select(item === null ? -1 : this.shown.indexOf(item));
	}

	/** Select an item reached from elsewhere, clearing the filters and the search if they hide it. */
	reveal(item: T): void {
		if (this.cross.isActive || !this.shown.includes(item)) this.listAll();
		this.select(item, true);
	}

	/** List this binary's items again when those of every binary are shown. */
	leaveOtherBinaries(): void {
		if (this.cross.isActive) this.listAll();
	}

	private listAll(): void {
		this.cross.setActive(false);
		this.options.resetFilters?.();
		this.options.onScopeChange?.(false);
		this.searchBar.setValue("", false);
	}

	private select(item: T, isOpened: boolean): void {
		this.highlight(item);
		this.options.onSelect(item, isOpened);
	}

	/** Open a result of searching every binary, switching binary when it is in another one. */
	private openResult(result: CrossBinarySearchResult): void {
		const dropdown = document.querySelector<HTMLSelectElement>("#binary-dropdown")!;
		if (dropdown.value === String(result.binaryIndex)) {
			if (this.options.openPart?.(result)) return;
			const item = this.options.findResult(result);
			if (item !== undefined) this.reveal(item);
			return;
		}
		pending = { section: this.options.section, result };
		dropdown.value = String(result.binaryIndex);
		dropdown.dispatchEvent(new Event("change", { bubbles: true }));
	}

	private renderRow(row: T | CrossBinarySearchResult): HTMLElement {
		let element: HTMLElement;
		let name: string;
		if (this.cross.isActive) {
			const { match, binaryName, binaryType } = row as CrossBinarySearchResult;
			name = match;
			element = el("div", "type-row type-row--result mono");
			element.title = `${match} in ${binaryName}`;
			element.append(el("div", undefined, match), el("div", "note", binaryLabel(binaryName, binaryType)));
		} else {
			name = this.options.nameOf(row as T);
			element = this.options.renderRow(row as T);
			element.classList.add("type-row", "mono");
			element.title = name;
		}
		element.addEventListener("contextmenu", (event) =>
			showContextMenu(event, copyItems([/^[-+]\[/.test(name) ? "method" : `${this.options.nouns[0]} name`, name]))
		);
		return element;
	}
}
