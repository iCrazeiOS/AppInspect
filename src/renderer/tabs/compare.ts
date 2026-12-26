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
import {
	buildButton,
	buildEmptyState,
	buildHint,
	buildLoading,
	caret,
	Dropdown,
	FilterChips,
	SearchBar,
	type Tone,
	toned,
	VirtualList
} from "../components";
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

/** Characters of a name or value put in a row, more than fit in any window. */
const MAX_ROW_TEXT = 400;
const MAX_TOOLTIP_TEXT = 2000;

const CHANGE_STYLES: Record<DiffChange, { mark: string; tone: Tone; label: string; title: string }> = {
	added: { mark: "+", tone: "green", label: "Added", title: "Only in the new version" },
	removed: { mark: "\u2212", tone: "red", label: "Removed", title: "Only in the old version" },
	changed: {
		mark: "~",
		tone: "yellow",
		label: "Changed",
		title: "In both versions, with a different value or contents"
	},
	renamed: {
		mark: "\u2192",
		tone: "accent",
		label: "Likely renamed",
		title: "The same but for its name, as when code is obfuscated again"
	},
	unpaired: {
		mark: "?",
		tone: "purple",
		label: "Renamed, can't be paired",
		title: "Renamed, but too alike to tell which became which"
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
		const side = el("div", "card cmp-side");
		const top = el("div", "toolbar cmp-side-top");
		top.appendChild(el("span", "heading", isNew ? "New" : "Old"));
		const described = outcome?.status === "done" ? outcome.diff[isNew ? "new" : "old"] : null;
		// Without a version the name is only that of the file
		if (described?.version !== undefined) {
			const about = `${described.appName} ${described.version}`;
			const aboutEl = el("span", "cmp-side-about note spacer", shorten(about, MAX_ROW_TEXT));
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
			const row = el("div", "toolbar");
			const browseFile = buildButton("Browse\u2026", () => void browse(state, "file"));
			const browseFolder = buildButton("Folder\u2026", () => void browse(state, "folder"));
			browseFile.classList.add("cmp-browse-file");
			browseFolder.classList.add("cmp-browse-folder");
			row.append(fileChoice, browseFile, browseFolder);
			side.appendChild(row);
		} else {
			side.appendChild(el("div", "cmp-side-name"));
		}
		const pathEl = el(
			"div",
			"cmp-side-path note",
			path === null ? "Another version of this file" : printable(path)
		);
		if (path !== null) pathEl.title = pathEl.textContent!;
		side.appendChild(pathEl);
		if (described?.hasChangedSinceOpened) {
			side.appendChild(
				el(
					"div",
					"notice tone-yellow",
					"Changed since it was opened. Compared as it is now; its other tabs show it as it was."
				)
			);
		}
		return side;
	};

	const swapBtn = buildButton("\u21C4", () => swap(state), { variant: "icon", title: "Swap old and new" });
	swapBtn.classList.add("cmp-swap");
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
			el(
				"span",
				toned("cmp-count", CHANGE_STYLES[change].tone),
				`${CHANGE_STYLES[change].mark}${counts[change].toLocaleString()}`
			)
		);
	}
	return root;
}

function buildMark(change: DiffChange): HTMLElement {
	const mark = el("span", toned("cmp-mark", CHANGE_STYLES[change].tone), CHANGE_STYLES[change].mark);
	mark.title = CHANGE_STYLES[change].label;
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
	return el("span", "cmp-caret", isOpen === undefined ? "" : caret(isOpen));
}

function setTitle(element: HTMLElement): void {
	element.title = element.textContent!.slice(0, MAX_TOOLTIP_TEXT);
}

function renderRow(row: DiffRow): HTMLElement {
	const root = el("div", `cmp-row cmp-row--${row.type}`);
	root.style.paddingLeft = `${8 + row.depth * 16}px`;
	root.setAttribute("role", "treeitem");
	root.setAttribute("aria-level", String(row.depth + 1));
	if ("isOpen" in row && row.isOpen !== undefined) root.setAttribute("aria-expanded", String(row.isOpen));

	switch (row.type) {
		case "group": {
			root.append(buildCaret(row.isOpen), el("span", "cmp-title", printable(row.group.title)));
			for (const detail of row.group.details) root.appendChild(el("span", "note", printable(detail)));
			if (row.group.place !== undefined) {
				root.appendChild(el("span", "cmp-place note", printable(row.group.place)));
			}
			root.appendChild(buildCounts(row.counts));
			break;
		}
		case "part": {
			root.append(buildCaret(row.isOpen), el("span", "cmp-title", row.part.title));
			if (row.part.skipped !== undefined) {
				root.appendChild(el("span", "cmp-text note", `Not compared. ${row.part.skipped}`));
			}
			root.appendChild(buildCounts(row.counts));
			break;
		}
		case "note":
			root.append(
				el(
					"span",
					toned("cmp-mark", row.note.isWarning ? "yellow" : undefined),
					row.note.isWarning ? "\u26A0" : "\u00B7"
				),
				el("span", row.note.isWarning ? "cmp-text cmp-text--warning note" : "cmp-text note", row.note.text)
			);
			break;
		case "item": {
			const { kind, name, oldName, value } = describeItem(row.item, row.section, MAX_ROW_TEXT);
			root.append(buildCaret(row.isOpen), buildMark(row.item.change));
			if (kind) root.appendChild(el("span", "cmp-kind note", kind));
			const nameEl = el("span", "cmp-name mono");
			if (oldName !== undefined) {
				nameEl.append(el("span", "cmp-old-name", oldName), " \u2192 ");
			}
			nameEl.append(name);
			root.appendChild(nameEl);
			if (value) root.appendChild(el("span", "cmp-value mono", value));
			break;
		}
		case "detail":
			root.append(buildCaret(undefined), row.change ? buildMark(row.change) : el("span", "cmp-mark"));
			if (row.label) root.appendChild(el("span", "cmp-kind note", row.label));
			root.appendChild(el("span", "cmp-name mono", row.text.slice(0, MAX_ROW_TEXT)));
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
	const chips = new FilterChips(
		DIFF_CHANGES.map((change) => ({ value: change, ...CHANGE_STYLES[change], count: 0 })),
		(change) => state.changes.has(change),
		(change) => {
			if (!state.changes.delete(change)) state.changes.add(change);
			update(true);
		}
	);

	// ── Filter by binary and section ──
	const tools = el("div", "toolbar spacer");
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
		buildButton("Expand all", () => setAll(true)),
		buildButton("Collapse all", () => setAll(false))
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
		role: "tree",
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
				if (parent >= 0) list.select(parent);
			}
			return true;
		}
	});
	searchBar.onEscape = () => list.focus();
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
		chips.setCounts(view.counts);
		searchBar.updateCount(view.shown, total, plural(total, "difference"));
		list.setPlaceholder(rows.length > 0 ? null : buildHint("Nothing matches the current filters."));
		list.setRows(rows, toTop);
	}

	const filters = el("div", "toolbar");
	filters.append(chips.element, tools);
	const frame = el("div", "cmp-list");
	frame.appendChild(list.element);
	searchBar.mount(body);
	body.append(filters, frame);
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
		body.appendChild(
			buildEmptyState({
				icon: "\u21C4",
				message: "Choose another version of this file to see what changed.",
				action: { label: "Browse file", onClick: () => void browse(state, "file") }
			})
		);
	} else if (outcome.status === "running") {
		body.appendChild(buildLoading("Comparing\u2026"));
	} else if (outcome.status === "failed") {
		body.appendChild(
			buildEmptyState({
				icon: "\u26A0",
				message: outcome.message,
				action: { label: "Try again", onClick: () => void run(state) }
			})
		);
	} else if (isSameThroughout(outcome.diff)) {
		body.appendChild(
			buildEmptyState({
				icon: "=",
				message:
					otherPath === sessionId
						? "No differences. Both sides are the same file."
						: "No differences. Everything in both versions is the same."
			})
		);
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
	const body = el("div", "cmp-body fill");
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
	const wrapper = el("div", "cmp-wrapper tab-view tab-view--fill");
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
