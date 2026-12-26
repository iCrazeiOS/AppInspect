/**
 * Reusable file browser: resizable tree sidebar with search and a preview pane.
 * Backend-agnostic — callers supply entries, badges, context menu and a preview
 * reader, so the Files and Electron tabs share one implementation.
 */

import { announce } from "../navigation";
import { getSearchState, registerSearchBar, saveSearchState } from "../search-state";
import { getTabState, setTabState } from "../tab-state";
import { el } from "../utils/dom";
import type { BrowserTreeNode, FileBadge, FileSortKey, SortDirection } from "../utils/file-browser";
import {
	ancestorPaths,
	collectMatchedPaths,
	countMatchedFiles,
	countTreeFiles,
	fileIcon,
	findEntry,
	sortTree
} from "../utils/file-browser";
import { formatRelativeTime, formatSize, plural } from "../utils/format";
import { compileSearchMatcher } from "../utils/search-matcher";
import { type ContextMenuItem, closeContextMenu, showContextMenu } from "./context-menu";
import { buildHint, caret, toned } from "./elements";
import { FilePreviewPane, type FilePreviewReader } from "./file-preview";
import { SearchBar } from "./search-bar";
import { SplitView } from "./split-view";

const SORT_LABELS: Record<FileSortKey, string> = {
	name: "Name",
	size: "Size",
	modified: "Modified"
};

const SORT_NAMES: Record<FileSortKey, string> = {
	name: "name",
	size: "size",
	modified: "modification time"
};

const SORT_DIRECTIONS: Record<FileSortKey, SortDirection> = {
	name: "asc",
	size: "desc",
	modified: "desc"
};

const SORT_ORDER_LABELS: Record<FileSortKey, Record<SortDirection, string>> = {
	name: { asc: "A to Z", desc: "Z to A" },
	size: { asc: "smallest first", desc: "largest first" },
	modified: { asc: "oldest first", desc: "newest first" }
};

interface FileBrowserOptions<T extends BrowserTreeNode> {
	entries: T[];
	sessionId: string;
	/** Tab-state namespace: "files" or "electron". */
	stateKey: string;
	/** localStorage key for the sidebar width, e.g. "files-tree". */
	widthKey: string;
	readPreview: FilePreviewReader;
	/** Optional path used for search; defaults to entry.path. */
	searchPath?: (entry: T) => string;
	badges?: (entry: T) => FileBadge[];
	/** May be async (e.g. platform lookup). */
	contextMenu: (entry: T) => ContextMenuItem[] | Promise<ContextMenuItem[]>;
	/** Double-click for real filesystem entries. */
	onOpen: (entry: T) => void;
	emptyMessage: string;
}

/** Have a browser that is yet to be mounted open at a file, with no search that could hide it. */
export function selectFile(sessionId: string, stateKey: string, path: string): void {
	const expanded = new Set(getTabState<string[]>(sessionId, stateKey, "expanded"));
	for (const ancestor of ancestorPaths(path)) expanded.add(ancestor);
	setTabState(sessionId, stateKey, "expanded", [...expanded]);
	setTabState(sessionId, stateKey, "selected", path);
	saveSearchState(sessionId, stateKey, "", false, getSearchState(sessionId, stateKey)?.caseSensitive);
}

export class FileBrowser<T extends BrowserTreeNode> {
	private options: FileBrowserOptions<T>;
	private treeEl: HTMLElement | null = null;
	private previewPane: FilePreviewPane | null = null;

	private expandedSet = new Set<string>();
	private selectedPath: string | null = null;
	private matchSet: Set<string> | null = null;
	private activeMatcher: ((value: string) => boolean) | null = null;
	private rowMap = new Map<string, HTMLElement>();
	private totalFileCount = 0;

	private sortedEntries: T[] = [];
	private sortKey: FileSortKey = "name";
	private sortDir: SortDirection = "asc";
	private supportsModified = false;
	private sortGroup: HTMLElement | null = null;

	/** Number of the latest right click. The items of any other come too late. */
	private menuRequestId = 0;

	constructor(options: FileBrowserOptions<T>) {
		this.options = options;
	}

	mount(container: HTMLElement): void {
		const { entries, sessionId, stateKey, widthKey } = this.options;

		this.supportsModified = entries.some((entry) => typeof entry.mtimeMs === "number");
		const keys = this.sortKeys();
		const savedKey = getTabState<FileSortKey>(sessionId, stateKey, "sortKey");
		const savedDir = getTabState<SortDirection>(sessionId, stateKey, "sortDir");
		this.sortKey = savedKey && keys.includes(savedKey) ? savedKey : "name";
		this.sortDir =
			savedKey === this.sortKey && (savedDir === "asc" || savedDir === "desc")
				? savedDir
				: SORT_DIRECTIONS[this.sortKey];
		this.sortedEntries = sortTree(entries, this.sortKey, this.sortDir);

		const split = new SplitView({ storageKey: widthKey });
		const treeEl = el("div", "fb-tree");
		split.side.appendChild(this.buildSortBar());
		container.appendChild(split.element);

		this.treeEl = treeEl;
		this.totalFileCount = countTreeFiles(entries);

		const previewPane = new FilePreviewPane({
			read: this.options.readPreview,
			onOpen: (path) => {
				const entry = findEntry(entries, path);
				if (entry && !entry.isDirectory) this.options.onOpen(entry);
			}
		});
		previewPane.mount(split.main);
		this.previewPane = previewPane;

		const savedExpanded = getTabState<string[]>(sessionId, stateKey, "expanded");
		this.expandedSet = new Set(Array.isArray(savedExpanded) ? savedExpanded : []);
		this.selectedPath = getTabState<string>(sessionId, stateKey, "selected") ?? null;

		const showCount = (shown: number): void =>
			searchBar.updateCount(shown, this.totalFileCount, plural(this.totalFileCount, "file"));
		const searchBar = new SearchBar((term, isRegex, caseSensitive) => {
			saveSearchState(sessionId, stateKey, term, isRegex, caseSensitive);

			if (!term) {
				this.matchSet = null;
				this.activeMatcher = null;
				this.renderTree();
				showCount(this.totalFileCount);
				return;
			}

			const test = compileSearchMatcher(term, isRegex, caseSensitive);
			// Invalid regex: leave the current tree untouched.
			if (!test) return;
			this.activeMatcher = test;
			this.matchSet = collectMatchedPaths(entries, (entry) => test(this.searchValue(entry)));
			this.renderTree();
			showCount(countMatchedFiles(entries, (entry) => test(this.searchValue(entry))));
		});
		searchBar.mount(split.side);
		split.side.appendChild(treeEl);
		registerSearchBar(sessionId, stateKey, searchBar);

		// Render the unfiltered tree first so an invalid saved pattern cannot
		// leave the sidebar blank.
		this.renderTree();
		showCount(this.totalFileCount);

		const savedSearch = getSearchState(sessionId, stateKey);
		if (savedSearch?.term || savedSearch?.caseSensitive) {
			searchBar.setValue(savedSearch.term, savedSearch.isRegex, savedSearch.caseSensitive);
		}

		if (this.selectedPath) {
			const entry = findEntry(entries, this.selectedPath);
			if (entry && !entry.isDirectory) previewPane.show(entry);
		}
	}

	private searchValue(entry: T): string {
		const value = this.options.searchPath?.(entry) ?? entry.path;
		return value.replaceAll("\\", "/");
	}

	private sortKeys(): FileSortKey[] {
		return this.supportsModified ? ["name", "size", "modified"] : ["name", "size"];
	}

	private buildSortBar(): HTMLElement {
		const group = el("div", "segmented");
		group.setAttribute("role", "group");
		group.setAttribute("aria-label", "Sort files by");
		this.sortGroup = group;

		for (const key of this.sortKeys()) {
			const button = el("button", "segmented-btn");
			button.type = "button";
			button.dataset.sort = key;
			button.addEventListener("click", () => this.changeSort(key));
			group.appendChild(button);
		}

		this.updateSortButtons();
		return group;
	}

	private sortDescription(key: FileSortKey): string {
		if (key !== this.sortKey) return `Sort by ${SORT_NAMES[key]}`;
		return `Sorted ${SORT_ORDER_LABELS[key][this.sortDir]}, click to reverse`;
	}

	private updateSortButtons(): void {
		if (!this.sortGroup) return;
		this.sortGroup.querySelectorAll<HTMLButtonElement>(".segmented-btn").forEach((button) => {
			const key = button.dataset.sort as FileSortKey;
			const active = key === this.sortKey;
			const description = this.sortDescription(key);
			button.classList.toggle("segmented-btn--active", active);
			button.setAttribute("aria-pressed", String(active));
			button.setAttribute("aria-label", description);
			button.title = description;
			button.textContent = SORT_LABELS[key];
			if (active) {
				const arrow = el("span", undefined, this.sortDir === "asc" ? "\u25B2" : "\u25BC");
				arrow.setAttribute("aria-hidden", "true");
				button.appendChild(arrow);
			}
		});
	}

	private changeSort(key: FileSortKey): void {
		if (key === this.sortKey) {
			this.sortDir = this.sortDir === "asc" ? "desc" : "asc";
		} else {
			this.sortKey = key;
			this.sortDir = SORT_DIRECTIONS[key];
		}
		setTabState(this.options.sessionId, this.options.stateKey, "sortKey", this.sortKey);
		setTabState(this.options.sessionId, this.options.stateKey, "sortDir", this.sortDir);
		this.sortedEntries = sortTree(this.options.entries, this.sortKey, this.sortDir);
		this.updateSortButtons();
		this.renderTree();
		announce(`Sorted by ${SORT_NAMES[this.sortKey]}, ${SORT_ORDER_LABELS[this.sortKey][this.sortDir]}`);
	}

	private renderTree(): void {
		const treeEl = this.treeEl;
		if (!treeEl) return;
		this.menuRequestId++;
		closeContextMenu();
		treeEl.innerHTML = "";
		this.rowMap.clear();
		if (this.sortedEntries.length === 0) {
			treeEl.appendChild(buildHint(this.options.emptyMessage));
			return;
		}
		const fragment = document.createDocumentFragment();
		for (const entry of this.sortedEntries) {
			fragment.appendChild(this.renderNode(entry, 0));
		}
		treeEl.appendChild(fragment);
	}

	private renderNode(entry: T, depth: number): HTMLElement {
		const wrap = el("div");
		if (this.matchSet && !this.matchSet.has(entry.path)) {
			wrap.classList.add("hidden");
			return wrap;
		}

		const row = el("div", "fb-tree-row");
		row.style.paddingLeft = `${depth * 16 + 8}px`;
		this.rowMap.set(entry.path, row);

		const hasChildren = entry.isDirectory && entry.children !== undefined && entry.children.length > 0;
		const isExpanded = this.expandedSet.has(entry.path) || this.matchSet?.has(entry.path) === true;

		const toggle = el("span", "fb-tree-toggle", hasChildren ? caret(isExpanded) : "");
		row.appendChild(toggle);

		row.appendChild(el("span", "fb-tree-icon", fileIcon(entry.name, entry.isDirectory)));

		const nameEl = el("span", "fb-tree-name", entry.name);
		nameEl.title = entry.name;
		if (this.activeMatcher?.(entry.name)) nameEl.classList.add("match");
		row.appendChild(nameEl);

		for (const badge of this.options.badges?.(entry) ?? []) {
			const badgeEl = el("span", toned(badge.label ? "badge" : "dot", badge.tone), badge.label);
			if (badge.title) badgeEl.title = badge.title;
			row.appendChild(badgeEl);
		}

		const meta = el("div", "fb-tree-meta note");
		const sizeEl = el("span", "fb-tree-size", formatSize(entry.size));
		sizeEl.title = entry.isDirectory ? "Total size of folder contents" : "File size";
		meta.appendChild(sizeEl);
		if (this.supportsModified && typeof entry.mtimeMs === "number") {
			const modifiedEl = el("span", "fb-tree-modified", formatRelativeTime(entry.mtimeMs));
			modifiedEl.title = `${entry.isDirectory ? "Latest modification" : "Modified"}: ${new Date(entry.mtimeMs).toLocaleString()}`;
			meta.appendChild(modifiedEl);
		}
		row.appendChild(meta);

		row.classList.toggle("fb-tree-row--selected", entry.path === this.selectedPath);
		wrap.appendChild(row);

		row.addEventListener("contextmenu", (event) => {
			void this.openMenu(event, entry, row);
		});

		if (hasChildren && entry.children) {
			const childrenEl = el("div", isExpanded ? undefined : "hidden");
			for (const child of entry.children) {
				childrenEl.appendChild(this.renderNode(child as T, depth + 1));
			}
			wrap.appendChild(childrenEl);

			row.addEventListener("click", () => {
				const isOpen = !childrenEl.classList.toggle("hidden");
				if (isOpen) this.expandedSet.add(entry.path);
				else this.expandedSet.delete(entry.path);
				toggle.textContent = caret(isOpen);
				setTabState(this.options.sessionId, this.options.stateKey, "expanded", [...this.expandedSet]);
			});
		} else if (!entry.isDirectory) {
			row.addEventListener("click", () => {
				this.selectedPath = entry.path;
				setTabState(this.options.sessionId, this.options.stateKey, "selected", entry.path);
				this.updateSelection();
				this.previewPane?.show(entry);
			});
			row.addEventListener("dblclick", (event) => {
				event.stopPropagation();
				this.options.onOpen(entry);
			});
		}

		return wrap;
	}

	/** Scroll to the selected file. */
	revealSelection(): void {
		if (this.selectedPath) this.rowMap.get(this.selectedPath)?.scrollIntoView({ block: "center" });
	}

	private updateSelection(): void {
		for (const [path, row] of this.rowMap) {
			row.classList.toggle("fb-tree-row--selected", path === this.selectedPath);
		}
	}

	private async openMenu(event: MouseEvent, entry: T, row: HTMLElement): Promise<void> {
		event.preventDefault();
		closeContextMenu();
		const requestId = ++this.menuRequestId;
		const items = await this.options.contextMenu(entry);
		if (requestId !== this.menuRequestId || !row.isConnected) return;
		row.classList.add("fb-tree-row--focus");
		showContextMenu(event, items, () => row.classList.remove("fb-tree-row--focus"));
	}
}
