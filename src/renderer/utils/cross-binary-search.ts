/**
 * Shared cross-binary search helpers for the "All" toggle in
 * objc, strings, symbols, and libraries tabs.
 */

import type { CrossBinarySearchResult, SearchableSection } from "../../shared/ipc-types";
import { EmptyState, type SearchBar } from "../components";
import { formatCount } from "./format";

export interface CrossBinaryState {
	active: boolean;
	results: CrossBinarySearchResult[];
	loading: boolean;
	debounce: ReturnType<typeof setTimeout> | null;
	/**
	 * Set once a "list everything" sweep (see {@link showAllAcrossBinaries}) has
	 * come back empty, proving no binary in this file holds any entries for the
	 * section. A monotonic fact for the session's binary set: callers use it to
	 * show a terminal "none anywhere" message instead of re-offering the sweep.
	 */
	exhausted: boolean;
	/** @internal generation counter to discard stale results */
	_gen: number;
}

export function createCrossBinaryState(): CrossBinaryState {
	return {
		active: false,
		results: [],
		loading: false,
		debounce: null,
		exhausted: false,
		_gen: 0
	};
}

/** Add the "All" toggle button inside a SearchBar (only when there are multiple binaries). */
export function addAllBinariesToggle(
	searchBar: SearchBar,
	binaryCount: number,
	state: CrossBinaryState,
	onToggle: (active: boolean) => void
): void {
	if (binaryCount <= 1) return;

	const btn = document.createElement("button");
	btn.textContent = "All";
	btn.title = "Search across all binaries and frameworks";
	btn.classList.toggle("sb-extra-toggle--active", state.active);
	btn.addEventListener("click", () => {
		state.active = !state.active;
		if (!state.active) cancelCrossBinarySearch(state);
		btn.classList.toggle("sb-extra-toggle--active", state.active);
		onToggle(state.active);
	});
	searchBar.addToggle(btn);
}

/** Drop any queued or in-flight search so its results never reach the caller. */
export function cancelCrossBinarySearch(state: CrossBinaryState): void {
	if (state.debounce) clearTimeout(state.debounce);
	state._gen++;
	state.loading = false;
}

/** Leave cross-binary mode other than via the toggle, e.g. after opening a result from this binary. */
export function exitCrossBinaryMode(state: CrossBinaryState, searchPanel: HTMLElement): void {
	state.active = false;
	cancelCrossBinarySearch(state);
	searchPanel.querySelector(".sb-extra-toggle--active")?.classList.remove("sb-extra-toggle--active");
}

/**
 * Perform a debounced cross-binary search via IPC.
 * Calls `onResults` when done (only if not cancelled by a newer search).
 */
export function doCrossBinarySearch(
	sessionId: string,
	term: string,
	section: SearchableSection,
	state: CrossBinaryState,
	onResults: () => void,
	isRegex?: boolean,
	caseSensitive?: boolean,
	/** This is the wildcard "list everything" sweep, not a user query. */
	listAll = false
): void {
	if (state.debounce) clearTimeout(state.debounce);

	// Track search generation to discard stale results
	const gen = ++state._gen;
	if (!term) {
		state.results = [];
		state.loading = false;
		onResults();
		return;
	}

	state.debounce = setTimeout(async () => {
		state.loading = true;
		onResults();
		let results: CrossBinarySearchResult[];
		try {
			results = await window.api.searchAllBinaries(sessionId, term, section, isRegex, caseSensitive);
		} catch {
			results = [];
		}
		// Only apply if this is still the latest search
		if (state._gen !== gen) return;
		state.results = results;
		state.loading = false;
		// An exhaustive sweep that finds nothing proves the section is empty in
		// every binary — a permanent fact for this session, so only ever set it.
		if (listAll && state.results.length === 0) state.exhausted = true;
		onResults();
	}, 400);
}

/**
 * Build a "Show all <label>" link that triggers a wildcard cross-binary search.
 * Used by both the custom Classes renderer and the DataTable-based hint overlay.
 */
export function buildShowAllLink(
	sessionId: string,
	label: string,
	section: SearchableSection,
	state: CrossBinaryState,
	onResults: () => void
): HTMLAnchorElement {
	const link = document.createElement("a");
	link.className = "cls-cross-show-all";
	link.textContent = `Show all ${label}`;
	link.href = "#";
	link.addEventListener("click", (e) => {
		e.preventDefault();
		showAllAcrossBinaries(sessionId, section, state, onResults);
	});
	return link;
}

/** Format a binary type as a badge label. */
export function binaryTypeBadge(type: string): string {
	switch (type) {
		case "main":
			return "Main";
		case "app":
			return "App";
		case "framework":
			return "Framework";
		case "object":
			return "Object";
		default:
			return "Extension";
	}
}

/**
 * Create or update a "show all" hint element for cross-binary mode.
 * Shows a prompt with a "Show all <section>" link when xbin is active,
 * no search term is entered, and there are no results.
 * Returns the hint container element.
 */
export function createCrossBinaryHint(parent: HTMLElement): HTMLDivElement {
	parent.style.position = "relative";
	const hint = document.createElement("div");
	hint.className = "xbin-show-all-hint";
	hint.style.display = "none";
	parent.appendChild(hint);
	return hint;
}

/**
 * Update visibility/content of a cross-binary "show all" hint.
 * @param hint - The hint element from createCrossBinaryHint
 * @param state - Cross-binary state
 * @param searchValue - Current search bar value
 * @param section - The section to search, also used as the display label
 * @param onResults - Callback when results arrive from "Show all"
 */
export function updateCrossBinaryHint(
	sessionId: string,
	hint: HTMLDivElement,
	state: CrossBinaryState,
	searchValue: string,
	section: SearchableSection,
	onResults: () => void
): void {
	if (state.active && !searchValue && state.results.length === 0 && !state.loading) {
		hint.innerHTML = "";
		if (state.exhausted) {
			// Already swept every binary and found nothing — don't re-offer the sweep.
			const text = document.createElement("span");
			text.textContent = `No ${section} in any binary.`;
			hint.appendChild(text);
		} else {
			const singular = section.endsWith("ies") ? `${section.slice(0, -3)}y` : section.slice(0, -1);
			const text = document.createElement("span");
			text.textContent = `Type a ${singular} name to search across all binaries.`;
			hint.appendChild(text);
			hint.appendChild(buildShowAllLink(sessionId, section, section, state, onResults));
		}
		hint.style.display = "flex";
	} else {
		hint.style.display = "none";
	}
}

/**
 * Empty state for a tab whose active binary has nothing to list. When the
 * container holds other binaries it offers to browse all of them instead of
 * leaving a dead end; `onBrowseAll` re-renders the tab in all-binaries mode.
 */
export function mountEmptyBinaryState(
	container: HTMLElement,
	options: {
		icon: string;
		message: string;
		binaryCount: number;
		/** What gets listed, e.g. "classes" → "Browse classes in all 3 binaries" */
		label: string;
		onBrowseAll: () => void;
	}
): void {
	const { icon, message, binaryCount, label, onBrowseAll } = options;
	const others = binaryCount > 1;
	new EmptyState({
		icon,
		message: others ? `${message} Other binaries in this file may define some.` : message,
		...(others && {
			actionLabel: `Browse ${label} in all ${formatCount(binaryCount, "binary", "binaries")}`,
			onAction: onBrowseAll
		})
	}).mount(container);
}

/** List every entry across binaries, as the "Show all" link does. */
export function showAllAcrossBinaries(
	sessionId: string,
	section: SearchableSection,
	state: CrossBinaryState,
	onResults: () => void
): void {
	doCrossBinarySearch(sessionId, ".", section, state, onResults, true, false, true);
}
