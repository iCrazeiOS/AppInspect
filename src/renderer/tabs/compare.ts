/**
 * Compare tab renderer — what changed between the active file and another version of it.
 */

import {
	countItems,
	DIFF_CHANGES,
	type DiffChange,
	type DiffCounts,
	type DiffItem,
	type VersionDiff
} from "../../shared/diff";
import {
	describeValue,
	isFullSignature,
	listNames,
	PLAIN_KINDS,
	printable,
	SECTION_TITLES,
	shorten
} from "../../shared/diff-format";
import type { SectionName } from "../../shared/ipc-types";
import { Dropdown, EmptyState, SearchBar, VirtualList } from "../components";
import { showToast } from "../components/toast";
import { getActiveFileTab, getFileTab, getOpenFileTabs } from "../file-tabs";
import { getSearchState, registerSearchBar, saveSearchState } from "../search-state";
import { copyText } from "../utils/clipboard";
import {
	buildDiffView,
	countsLabel,
	type DiffGroup,
	type DiffRow,
	distinctNames,
	groupDiff,
	headingKeys,
	isSameThroughout
} from "../utils/diff-rows";
import { el } from "../utils/dom";
import { formatSize, plural } from "../utils/format";
import { compileSearchMatcher } from "../utils/search-matcher";

const ROW_HEIGHT = 28;
/** Characters of a name or value put in a row, more than fit in any window. */
const MAX_ROW_TEXT = 400;
const MAX_TOOLTIP_TEXT = 2000;

const CHANGE_MARKS: Record<DiffChange, string> = {
	added: "+",
	removed: "\u2212",
	changed: "~",
	renamed: "\u2192",
	unpaired: "?"
};

const CHANGE_FILTERS: Record<DiffChange, { label: string; hint: string }> = {
	added: { label: "Added", hint: "Only in the new version" },
	removed: { label: "Removed", hint: "Only in the old version" },
	changed: { label: "Changed", hint: "In both versions, with a different value or contents" },
	renamed: { label: "Likely renamed", hint: "The same but for its name, as when code is obfuscated again" },
	unpaired: {
		label: "Renamed, can't be paired",
		hint: "Renamed, but too alike to tell which became which"
	}
};

type Outcome = { status: "running" } | { status: "done"; diff: VersionDiff } | { status: "failed"; message: string };

interface CompareState {
	sessionId: string;
	otherPath: string | null;
	isOtherNewer: boolean;
	/** Number of the latest comparison. Results of any other are out of date. */
	run: number;
	outcome: Outcome | null;
	changes: Set<DiffChange>;
	group: string | null;
	section: SectionName | null;
	headings: Map<string, boolean>;
	/** The same during a search, which starts with everything it found open. */
	searchHeadings: Map<string, boolean>;
	openItems: Set<DiffItem>;
	/** Where the tab is mounted, on screen or parked. */
	sides: HTMLElement;
	body: HTMLElement;
}

const states = new Map<string, CompareState>();
const dropdowns = new WeakMap<HTMLSelectElement, Dropdown>();

// ── Choosing and running ──

function resetFilters(state: CompareState): void {
	state.changes = new Set(DIFF_CHANGES);
	state.group = null;
	state.section = null;
	state.headings.clear();
	state.searchHeadings.clear();
	saveSearchState(state.sessionId, "compare", "", false);
}

async function run(state: CompareState): Promise<void> {
	const { sessionId, otherPath, isOtherNewer } = state;
	const number = ++state.run;
	state.openItems.clear();
	// The scroll position kept for the tab belongs to the previous result
	getFileTab(sessionId)?.scrollOffsets.delete("compare");
	state.outcome = otherPath === null ? null : { status: "running" };
	draw(state);
	if (otherPath === null) return;

	let outcome: Outcome;
	try {
		const response = await window.api.compareFiles(sessionId, otherPath, isOtherNewer);
		if (!response) return;
		outcome =
			"diff" in response
				? { status: "done", diff: response.diff }
				: { status: "failed", message: response.error };
	} catch (err) {
		outcome = { status: "failed", message: err instanceof Error ? err.message : String(err) };
	}
	// The tab was closed, or the choice of files changed meanwhile
	if (states.get(sessionId) !== state || state.run !== number) return;
	state.outcome = outcome;
	draw(state);
	const active = getActiveFileTab();
	if (outcome.status === "failed" && active?.sessionId === sessionId && active.currentSectionTab !== "compare") {
		showToast(`Comparison failed: ${outcome.message}`, "error");
	}
}

function choose(state: CompareState, path: string | null): void {
	state.otherPath = path;
	resetFilters(state);
	if (path === null) void window.api.closeComparison(state.sessionId);
	void run(state);
}

async function browse(state: CompareState, mode: "file" | "folder"): Promise<void> {
	try {
		const path = await (mode === "file" ? window.api.openFilePicker() : window.api.openFolderPicker());
		if (!path || states.get(state.sessionId) !== state) return;
		// Read the file again when it was already chosen: it may have been rebuilt
		await window.api.closeComparison(state.sessionId);
		choose(state, path);
	} catch (err) {
		showToast(`File picker error: ${err instanceof Error ? err.message : String(err)}`, "error");
	}
}

function swap(state: CompareState): void {
	state.isOtherNewer = !state.isOtherNewer;
	void run(state);
}

// ── The two versions ──

/** Controls that keep the keyboard focus when the sides are drawn again. */
const SIDE_CONTROLS = [".cmp-swap", ".cmp-file-dropdown .dropdown-trigger", ".cmp-browse-file", ".cmp-browse-folder"];

function button(className: string, label: string, onClick: () => void): HTMLButtonElement {
	const element = el("button", className, label);
	element.type = "button";
	element.addEventListener("click", onClick);
	return element;
}

/** Files to choose from, and names that tell them and the active file apart. */
function listChoices({ sessionId, otherPath }: CompareState): { names: Map<string, string>; openPaths: string[] } {
	const openPaths = getOpenFileTabs()
		.filter((tab) => tab.sessionId !== sessionId && tab.appState === "content")
		.map((tab) => tab.sessionId);
	return { names: distinctNames([sessionId, ...openPaths, ...(otherPath === null ? [] : [otherPath])]), openPaths };
}

/** Main binary size for a choice, from its open tab or the finished comparison. */
function choiceSize(state: CompareState, path: string): number | undefined {
	const openSize = getFileTab(path)?.analysisResult?.overview.ipa?.binaries?.[0]?.size;
	if (openSize !== undefined) return openSize;
	if (path === state.otherPath && state.outcome?.status === "done") {
		const main = state.outcome.diff.binaries[0];
		return (state.isOtherNewer ? main?.new : main?.old)?.size;
	}
	return undefined;
}

/** Bring names and choices up to date, keeping the elements: the picker may be in use. */
function updateNames(state: CompareState, sides: HTMLElement): void {
	const { sessionId, otherPath } = state;
	const { names, openPaths } = listChoices(state);
	sides.querySelector(".cmp-side-name")!.textContent = printable(names.get(sessionId)!);

	const fileChoice = (path: string) => {
		const size = choiceSize(state, path);
		return {
			value: path,
			label: printable(names.get(path)!),
			...(size === undefined ? {} : { meta: formatSize(size) })
		};
	};
	const choices: { value: string; label: string; meta?: string }[] = [
		{
			value: "",
			label:
				otherPath !== null
					? "No file"
					: openPaths.length > 0
						? "Choose an open file\u2026"
						: "No other files open"
		},
		...openPaths.map(fileChoice)
	];
	if (otherPath !== null && !openPaths.includes(otherPath)) {
		choices.push(fileChoice(otherPath));
	}
	const select = sides.querySelector<HTMLSelectElement>(".cmp-file-dropdown select")!;
	const current = Array.from(select.options);
	const isSame =
		current.length === choices.length &&
		choices.every(
			({ value, label, meta }, i) =>
				current[i]!.value === value &&
				current[i]!.textContent === label &&
				(current[i]!.dataset.meta ?? "") === (meta ?? "")
		);
	if (isSame) return;
	select.replaceChildren(
		...choices.map(({ value, label, meta }) => {
			const option = el("option", undefined, label);
			option.value = value;
			if (meta) option.dataset.meta = meta;
			return option;
		})
	);
	select.value = otherPath ?? "";
	const dropdown = dropdowns.get(select)!;
	dropdown.disabled = choices.length === 1;
	dropdown.refresh();
}

function drawSides(state: CompareState): void {
	const { sessionId, otherPath, isOtherNewer, outcome } = state;

	const buildSide = (isNew: boolean): HTMLElement => {
		const isOther = isNew === isOtherNewer;
		const path = isOther ? otherPath : sessionId;
		const side = el("div", "cmp-side");
		const top = el("div", "cmp-side-top");
		top.appendChild(el("span", "cmp-side-label", isNew ? "New" : "Old"));
		const described = outcome?.status === "done" ? outcome.diff[isNew ? "new" : "old"] : null;
		// Without a version the name is only that of the file
		if (described?.version !== undefined) {
			const about = `${described.appName} ${described.version}`;
			const aboutEl = el("span", "cmp-side-about", shorten(about, MAX_ROW_TEXT));
			aboutEl.title = aboutEl.textContent!;
			top.appendChild(aboutEl);
		}
		side.appendChild(top);
		if (isOther) {
			const fileChoice = el("div", "cmp-file-dropdown");
			const select = el("select");
			select.hidden = true;
			select.setAttribute("aria-label", "File to compare with");
			select.addEventListener("change", () => choose(state, select.value || null));
			fileChoice.appendChild(select);
			dropdowns.set(select, new Dropdown(select));
			const row = el("div", "cmp-side-choice");
			row.append(
				fileChoice,
				button("cmp-btn cmp-browse-file", "Browse\u2026", () => void browse(state, "file")),
				button("cmp-btn cmp-browse-folder", "Folder\u2026", () => void browse(state, "folder"))
			);
			side.appendChild(row);
		} else {
			side.appendChild(el("div", "cmp-side-name"));
		}
		const pathEl = el("div", "cmp-side-path", path === null ? "Another version of this file" : printable(path));
		if (path !== null) pathEl.title = pathEl.textContent!;
		side.appendChild(pathEl);
		if (described?.hasChangedSinceOpened) {
			side.appendChild(
				el(
					"div",
					"cmp-side-stale",
					"Changed since it was opened. Compared as it is now; its other tabs show it as it was."
				)
			);
		}
		return side;
	};

	const swapBtn = button("cmp-btn cmp-swap", "\u21C4", () => swap(state));
	swapBtn.title = "Swap old and new";
	swapBtn.setAttribute("aria-label", "Swap old and new");
	const focused = SIDE_CONTROLS.find((control) => state.sides.querySelector(control)?.matches(":focus"));
	const previousSelect = state.sides.querySelector<HTMLSelectElement>(".cmp-file-dropdown select");
	if (previousSelect) dropdowns.get(previousSelect)?.close();
	state.sides.replaceChildren(buildSide(false), swapBtn, buildSide(true));
	updateNames(state, state.sides);
	if (focused) state.sides.querySelector<HTMLElement>(focused)?.focus();
}

// ── Rows ──

function buildCounts(counts: DiffCounts): HTMLElement {
	const root = el("span", "cmp-counts");
	root.title = countsLabel(counts);
	for (const change of DIFF_CHANGES) {
		if (counts[change] === 0) continue;
		root.appendChild(
			el("span", `cmp-count cmp-${change}`, `${CHANGE_MARKS[change]}${counts[change].toLocaleString()}`)
		);
	}
	return root;
}

function buildMark(change: DiffChange): HTMLElement {
	const mark = el("span", `cmp-mark cmp-${change}`, CHANGE_MARKS[change]);
	mark.title = CHANGE_FILTERS[change].label;
	return mark;
}

/** The parts of an entry's row as plain text, each cut to `length`. */
function describeItem(item: DiffItem, section: SectionName | null, length: number) {
	const { change, name, oldName, oldNames, newNames, count = 1, source } = item;
	const kind = PLAIN_KINDS.has(item.kind) ? "" : printable(item.kind);
	if (oldNames && newNames) {
		const isPaired = change !== "unpaired";
		const among = change === "added" ? newNames : oldNames;
		return {
			kind,
			name: isPaired
				? `${count.toLocaleString()} of ${among.length.toLocaleString()} alike (${printable(name)})`
				: `${count === 1 ? "1 candidate" : `${count.toLocaleString()} alike`} (${printable(name)})`,
			value: isPaired ? listNames(among) : `${listNames(oldNames)} \u2192 ${listNames(newNames)}`
		};
	}
	const value = describeValue(section ?? "overview", item, length);
	if (isFullSignature(item, value)) return { kind, name: value, value: count > 1 ? `\u00D7${count}` : "" };
	const members = item.members ? countsLabel(countItems(item.members)) : "";
	return {
		kind,
		name: name === "" ? "(unnamed)" : shorten(name, length),
		...(oldName === undefined ? {} : { oldName: shorten(oldName, length) }),
		value: [
			count > 1 ? `\u00D7${count.toLocaleString()}` : "",
			value || members,
			source === undefined ? "" : `in ${shorten(source, length)}`
		]
			.filter(Boolean)
			.join("  ")
	};
}

function buildCaret(isOpen: boolean | undefined): HTMLElement {
	return el("span", "cmp-caret", isOpen === undefined ? "" : isOpen ? "\u25BE" : "\u25B8");
}

function setTitle(element: HTMLElement): void {
	element.title = element.textContent!.slice(0, MAX_TOOLTIP_TEXT);
}

function renderRow(row: DiffRow): HTMLElement {
	const root = el("div", `cmp-row cmp-row--${row.type} cmp-row--depth-${row.depth}`);
	root.setAttribute("role", "treeitem");
	root.setAttribute("aria-level", String(row.depth + 1));
	if ("isOpen" in row && row.isOpen !== undefined) root.setAttribute("aria-expanded", String(row.isOpen));

	switch (row.type) {
		case "group": {
			root.append(buildCaret(row.isOpen), el("span", "cmp-title", printable(row.group.title)));
			for (const detail of row.group.details) root.appendChild(el("span", "cmp-detail", printable(detail)));
			if (row.group.place !== undefined) {
				root.appendChild(el("span", "cmp-detail cmp-place", printable(row.group.place)));
			}
			root.appendChild(buildCounts(row.counts));
			break;
		}
		case "part": {
			root.append(buildCaret(row.isOpen), el("span", "cmp-title", row.part.title));
			if (row.part.skipped !== undefined) {
				root.appendChild(el("span", "cmp-text cmp-skipped", `Not compared. ${row.part.skipped}`));
			}
			root.appendChild(buildCounts(row.counts));
			break;
		}
		case "note":
			root.append(
				el(
					"span",
					row.note.isWarning ? "cmp-mark cmp-changed" : "cmp-mark cmp-note-mark",
					row.note.isWarning ? "\u26A0" : "\u00B7"
				),
				el("span", row.note.isWarning ? "cmp-text cmp-text--warning" : "cmp-text", row.note.text)
			);
			break;
		case "item": {
			const { kind, name, oldName, value } = describeItem(row.item, row.section, MAX_ROW_TEXT);
			root.append(buildCaret(row.isOpen), buildMark(row.item.change));
			if (kind) root.appendChild(el("span", "cmp-kind", kind));
			const nameEl = el("span", "cmp-name");
			if (oldName !== undefined) {
				nameEl.append(el("span", "cmp-old-name", oldName), " \u2192 ");
			}
			nameEl.append(name);
			root.appendChild(nameEl);
			if (value) root.appendChild(el("span", "cmp-value", value));
			break;
		}
		case "detail":
			root.append(buildCaret(undefined), row.change ? buildMark(row.change) : el("span", "cmp-mark"));
			if (row.label) root.appendChild(el("span", "cmp-kind", row.label));
			root.appendChild(el("span", "cmp-name", row.text.slice(0, MAX_ROW_TEXT)));
			break;
	}
	for (const text of Array.from(root.children)) {
		if (text.matches(".cmp-name, .cmp-value, .cmp-text, .cmp-place")) setTitle(text as HTMLElement);
	}
	return root;
}

function copyRow(row: DiffRow, target: HTMLElement): void {
	if (row.type === "note") copyText(row.note.text);
	else if (row.type === "detail") copyText(row.text);
	else if (row.type === "item") {
		const isValue = target.closest(".cmp-value") !== null && !row.item.oldNames;
		const value = describeValue(row.section ?? "overview", row.item, Number.POSITIVE_INFINITY);
		copyText(isValue && value ? value : row.item.name);
	}
}

// ── Results ──

function buildSelect<T extends string>(
	label: string,
	all: string,
	options: { value: T; label: string; meta?: string }[],
	selected: T | null,
	onChange: (value: T | null) => void
): HTMLElement {
	const root = el("div", "cmp-filter-dropdown");
	const select = el("select");
	select.hidden = true;
	select.setAttribute("aria-label", label);
	for (const { value, label, meta } of [{ value: "", label: all }, ...options]) {
		const option = el("option", undefined, label);
		option.value = value;
		if (meta) option.dataset.meta = meta;
		select.appendChild(option);
	}
	select.value = selected ?? "";
	select.addEventListener("change", () => onChange((select.value || null) as T | null));
	root.appendChild(select);
	new Dropdown(select);
	return root;
}

function drawDiff(state: CompareState, diff: VersionDiff): void {
	const { sessionId, body } = state;
	const groups = groupDiff(diff);
	const sections = [
		...new Set(groups.flatMap((group) => group.parts.flatMap((part) => (part.section ? [part.section] : []))))
	];
	const filterable = groups.filter((group) => group.parts.length > 0);
	// A filter can name what only the comparison before a swap had
	if (!filterable.some((group) => group.key === state.group)) state.group = null;
	if (state.section && !sections.includes(state.section)) state.section = null;

	let matches: ((value: string) => boolean) | null = null;
	let isReady = false;
	const headings = () => (matches ? state.searchHeadings : state.headings);

	// ── Filter by change ──
	const chips = el("div", "filter-chip-bar cmp-chips");
	const chipCounts = new Map<DiffChange, HTMLElement>();
	for (const change of DIFF_CHANGES) {
		const chip = button("filter-chip cmp-chip", "", () => {
			if (!state.changes.delete(change)) state.changes.add(change);
			chip.classList.toggle("cmp-chip--off", !state.changes.has(change));
			chip.setAttribute("aria-pressed", String(state.changes.has(change)));
			update(true);
		});
		chip.classList.add(`cmp-${change}`);
		chip.classList.toggle("cmp-chip--off", !state.changes.has(change));
		chip.setAttribute("aria-pressed", String(state.changes.has(change)));
		chip.title = CHANGE_FILTERS[change].hint;
		const count = el("span", "cmp-chip-count");
		chipCounts.set(change, count);
		chip.append(el("span", "cmp-chip-mark", CHANGE_MARKS[change]), count, CHANGE_FILTERS[change].label);
		chips.appendChild(chip);
	}

	// ── Filter by binary and section ──
	const tools = el("div", "cmp-tools");
	if (filterable.length > 1) {
		const titles = filterable.map((group) => group.title);
		const label = (group: DiffGroup) => {
			const isRepeated = titles.indexOf(group.title) !== titles.lastIndexOf(group.title);
			return printable(isRepeated ? `${group.title} (${group.place ?? group.title})` : group.title);
		};
		const binarySizes = new Map<string, string>();
		for (const [index, binary] of diff.binaries.entries()) {
			const oldSize = binary.old?.size;
			const newSize = binary.new?.size;
			const size = newSize ?? oldSize;
			if (size === undefined) continue;
			const meta =
				oldSize !== undefined && newSize !== undefined && oldSize !== newSize
					? `${formatSize(oldSize)} \u2192 ${formatSize(newSize)}`
					: formatSize(size);
			binarySizes.set(`binary-${index}`, meta);
		}
		tools.appendChild(
			buildSelect(
				"Filter by binary",
				"All binaries",
				filterable.map((group) => ({
					value: group.key,
					label: label(group),
					meta: binarySizes.get(group.key)
				})),
				state.group,
				(group) => {
					state.group = group;
					update(true);
				}
			)
		);
	}
	if (sections.length > 1) {
		tools.appendChild(
			buildSelect(
				"Filter by section",
				"All sections",
				sections.map((section) => ({ value: section, label: SECTION_TITLES[section] })),
				state.section,
				(section) => {
					state.section = section;
					update(true);
				}
			)
		);
	}
	const setAll = (isOpen: boolean) => {
		// Closing leaves the binaries open, to show what each has
		const groupKeys = new Set(groups.map((group) => group.key));
		for (const key of headingKeys(groups)) headings().set(key, isOpen || groupKeys.has(key));
		update(true);
	};
	tools.append(
		button("cmp-btn", "Expand all", () => setAll(true)),
		button("cmp-btn", "Collapse all", () => setAll(false))
	);

	// ── Search ──
	const searchBar = new SearchBar((term, isRegex, caseSensitive) => {
		const last = getSearchState(sessionId, "compare");
		if (last?.term !== term || last.isRegex !== isRegex || last.caseSensitive !== caseSensitive) {
			state.searchHeadings.clear();
		}
		matches = compileSearchMatcher(term, isRegex, caseSensitive);
		saveSearchState(sessionId, "compare", term, isRegex, caseSensitive);
		if (isReady) update(true);
	});
	const search = el("div", "cmp-search");
	searchBar.mount(search);
	registerSearchBar(sessionId, "compare", searchBar);

	// ── List ──
	let rows: DiffRow[] = [];
	const toggle = (row: DiffRow): void => {
		if (!("isOpen" in row) || row.isOpen === undefined) return;
		if (row.type !== "item") headings().set(row.key, !row.isOpen);
		else {
			if (!state.openItems.delete(row.item)) state.openItems.add(row.item);
		}
		update(false);
	};
	const list = new VirtualList<DiffRow>({
		rowHeight: ROW_HEIGHT,
		renderRow,
		onActivate: toggle,
		onDoubleClick: copyRow,
		onKey: (key, row, index) => {
			const isOpen = "isOpen" in row ? row.isOpen : undefined;
			if (key === "ArrowRight") {
				if (isOpen === false) toggle(row);
				else if (isOpen) list.select(index + 1);
				return true;
			}
			if (key !== "ArrowLeft") return false;
			if (isOpen) toggle(row);
			else {
				let parent = index - 1;
				while (parent >= 0 && rows[parent]!.depth >= row.depth) parent--;
				list.select(parent);
			}
			return true;
		}
	});
	searchBar.onEscape = () => list.focus();
	const noMatches = el("div", "cmp-no-matches hidden", "Nothing matches the current filters.");
	const listWrap = el("div", "cmp-list");
	listWrap.append(list.element, noMatches);

	const total = buildDiffView(
		groups,
		{ changes: new Set(DIFF_CHANGES), group: null, section: null, matches: null },
		{ headings: new Map(), items: new Set() }
	).shown;

	function update(toTop: boolean): void {
		const view = buildDiffView(
			groups,
			{ changes: state.changes, group: state.group, section: state.section, matches },
			{ headings: headings(), items: state.openItems }
		);
		rows = view.rows;
		for (const [change, count] of chipCounts) {
			count.textContent = view.counts[change].toLocaleString();
			count.parentElement!.classList.toggle("cmp-chip--empty", view.counts[change] === 0);
		}
		searchBar.updateCount(view.shown, total, plural(total, "difference"));
		noMatches.classList.toggle("hidden", rows.length > 0);
		list.setRows(rows, toTop);
	}

	const filters = el("div", "cmp-filters");
	filters.append(chips, tools);
	body.append(filters, search, listWrap);
	const saved = getSearchState(sessionId, "compare");
	if (saved?.term || saved?.caseSensitive) searchBar.setValue(saved.term, saved.isRegex, saved.caseSensitive);
	isReady = true;
	update(true);
}

function drawBody(state: CompareState): void {
	const { body, outcome, otherPath, sessionId } = state;
	body.replaceChildren();
	registerSearchBar(sessionId, "compare", { focus: () => {} });
	if (!outcome) {
		new EmptyState({
			icon: "\u21C4",
			message: "Choose another version of this file to see what changed.",
			actionLabel: "Browse file",
			onAction: () => void browse(state, "file")
		}).mount(body);
	} else if (outcome.status === "running") {
		const loading = el("div", "ld-root");
		loading.append(el("div", "ld-spinner"), el("div", "ld-phase", "Comparing\u2026"));
		body.appendChild(loading);
	} else if (outcome.status === "failed") {
		new EmptyState({
			icon: "\u26A0",
			message: outcome.message,
			actionLabel: "Try again",
			onAction: () => void run(state)
		}).mount(body);
	} else if (isSameThroughout(outcome.diff)) {
		new EmptyState({
			icon: "=",
			message:
				otherPath === sessionId
					? "No differences. Both sides are the same file."
					: "No differences. Everything in both versions is the same."
		}).mount(body);
	} else {
		drawDiff(state, outcome.diff);
	}
}

function draw(state: CompareState): void {
	drawSides(state);
	// Buttons in place of a result start a comparison, which takes them away
	const hadFocus = state.body.contains(document.activeElement);
	drawBody(state);
	if (hadFocus) state.sides.querySelector<HTMLElement>(".cmp-swap")?.focus();
}

/** Show the comparison of an open file, or the choice of what to compare it with. */
export function renderCompare(container: HTMLElement, sessionId: string): void {
	const sides = el("div", "cmp-sides");
	const body = el("div", "cmp-body");
	let state = states.get(sessionId);
	if (state) {
		state.sides = sides;
		state.body = body;
	} else {
		state = {
			sessionId,
			otherPath: null,
			isOtherNewer: false,
			run: 0,
			outcome: null,
			changes: new Set(DIFF_CHANGES),
			group: null,
			section: null,
			headings: new Map(),
			searchHeadings: new Map(),
			openItems: new Set(),
			sides,
			body
		};
		states.set(sessionId, state);
	}
	const wrapper = el("div", "cmp-wrapper");
	wrapper.append(sides, body);
	container.replaceChildren(wrapper);
	draw(state);
}

/** Bring the files on offer up to date with those open. */
export function refreshCompareFiles(sessionId: string): void {
	const state = states.get(sessionId);
	if (state) updateNames(state, state.sides);
}

/** Drop a file tab's comparison (call when closing the file tab). */
export function cleanupCompareSession(sessionId: string): void {
	states.delete(sessionId);
}
