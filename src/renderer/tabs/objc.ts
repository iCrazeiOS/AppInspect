/**
 * Objective-C tab: three-panel layout — class/category/protocol list on the left,
 * a member list (properties, instance variables, instance + class methods) in the
 * middle, and a member detail sidebar on the right.
 */

import { declareVariable } from "../../shared/objc";
import { SearchBar } from "../components";
import { showToast } from "../components/toast";
import { getSearchState, registerSearchBar, saveSearchState } from "../search-state";
import { copyText } from "../utils/clipboard";
import {
	addAllBinariesToggle,
	binaryTypeBadge,
	buildShowAllLink,
	createCrossBinaryState,
	doCrossBinarySearch,
	exitCrossBinaryMode,
	mountEmptyBinaryState,
	showAllAcrossBinaries
} from "../utils/cross-binary-search";
import { formatCount, plural } from "../utils/format";
import { highlightLogos, highlightObjC } from "../utils/highlight";
import { loadWidths } from "../utils/layout-store";
import { generateLogosHook, parseMethodSignature } from "../utils/logos-hook";
import { initPanelResize } from "../utils/panel-resize";
import { compileSearchMatcher } from "../utils/search-matcher";

interface ObjCMethod {
	selector: string;
	signature: string;
	_isClassMethod?: boolean;
}

interface ObjCProperty {
	name: string;
	type: string;
	attributes: string;
	attributeList: string[];
	ivar?: string;
}

interface ObjCIvar {
	name: string;
	type: string;
	offset: number;
}

interface ObjCClass {
	name: string;
	superclass?: string;
	methods: ObjCMethod[];
	protocols?: string[];
	properties?: ObjCProperty[];
	ivars?: ObjCIvar[];
}

interface ObjCCategory {
	name: string;
	className: string;
	methods: ObjCMethod[];
	properties: ObjCProperty[];
	protocols: string[];
}

interface ObjCProtocol {
	name: string;
	protocols?: string[];
	properties?: ObjCProperty[];
	instanceMethods: ObjCMethod[];
	classMethods: ObjCMethod[];
	optionalInstanceMethods: ObjCMethod[];
	optionalClassMethods: ObjCMethod[];
}

interface ObjCData {
	classes: ObjCClass[];
	categories: ObjCCategory[];
	protocols: string[];
	protocolDetails: ObjCProtocol[];
}

/** A property or ivar selected in the detail list, shown in the sidebar. */
type SelectedMember =
	| { kind: "property"; property: ObjCProperty; owner: string }
	| { kind: "ivar"; ivar: ObjCIvar; owner: string };

/** A single member hit in the cross-class ("All classes") search. */
type GlobalMatch = { className: string } & (
	| { kind: "property"; property: ObjCProperty }
	| { kind: "ivar"; ivar: ObjCIvar }
	| { kind: "method"; method: ObjCMethod }
);

const ROW_HEIGHT = 28;
const BUFFER = 20;

/** Set externally (e.g. by cross-binary click) to auto-select a class after render. */
let pendingClassSelect: string | null = null;

// ── Context menu ──

let contextMenu: HTMLElement | null = null;

function onContextMenuMouseDown(e: MouseEvent): void {
	if (contextMenu && !contextMenu.contains(e.target as Node)) closeContextMenu();
}

function onContextMenuKeyDown(e: KeyboardEvent): void {
	if (e.key === "Escape") closeContextMenu();
}

function closeContextMenu(): void {
	if (!contextMenu) return;
	contextMenu.remove();
	contextMenu = null;
	document.removeEventListener("mousedown", onContextMenuMouseDown);
	document.removeEventListener("keydown", onContextMenuKeyDown);
	window.removeEventListener("blur", closeContextMenu);
	window.removeEventListener("resize", closeContextMenu);
}

interface ContextMenuItem {
	label: string;
	action: () => void;
}

function showContextMenu(event: MouseEvent, items: ContextMenuItem[]): void {
	event.preventDefault();
	closeContextMenu();
	if (items.length === 0) return;

	const menu = document.createElement("div");
	menu.className = "cls-ctx-menu";
	menu.style.left = `${event.clientX}px`;
	menu.style.top = `${event.clientY}px`;
	for (const item of items) {
		const menuItem = document.createElement("div");
		menuItem.className = "cls-ctx-item";
		menuItem.textContent = item.label;
		menuItem.addEventListener("click", () => {
			closeContextMenu();
			item.action();
		});
		menu.appendChild(menuItem);
	}
	document.body.appendChild(menu);
	contextMenu = menu;

	requestAnimationFrame(() => {
		if (!menu.isConnected) return;
		const rect = menu.getBoundingClientRect();
		if (rect.right > window.innerWidth) {
			menu.style.left = `${Math.max(4, window.innerWidth - rect.width - 4)}px`;
		}
		if (rect.bottom > window.innerHeight) {
			menu.style.top = `${Math.max(4, window.innerHeight - rect.height - 4)}px`;
		}
	});

	document.addEventListener("mousedown", onContextMenuMouseDown);
	document.addEventListener("keydown", onContextMenuKeyDown);
	window.addEventListener("blur", closeContextMenu);
	window.addEventListener("resize", closeContextMenu);
}

// ── Main render ──

export function renderObjC(
	container: HTMLElement,
	data: ObjCData | null,
	binaryCount: number = 1,
	sessionId: string = "",
	browseAllBinaries = false
): void {
	closeContextMenu();
	container.innerHTML = "";
	container.classList.add("cls-container");

	const objcData: ObjCData = data ?? {
		classes: [],
		categories: [],
		protocols: [],
		protocolDetails: []
	};
	const isEmpty = !objcData.classes?.length && !objcData.categories?.length && !objcData.protocols?.length;
	if (isEmpty && !(browseAllBinaries && binaryCount > 1)) {
		mountEmptyBinaryState(container, {
			icon: "\u{1F3D7}",
			message: "No Objective-C classes, categories or protocols in this binary.",
			binaryCount,
			label: "classes",
			onBrowseAll: () => renderObjC(container, data, binaryCount, sessionId, true)
		});
		return;
	}

	const allClasses = [...(objcData.classes ?? [])].sort((a, b) => a.name.localeCompare(b.name));
	const allCategories = [...(objcData.categories ?? [])].sort((a, b) =>
		`${a.className}+${a.name}`.localeCompare(`${b.className}+${b.name}`)
	);
	const allProtocols = [...(objcData.protocols ?? [])].sort((a, b) => a.localeCompare(b));
	const protocolDetailsMap = new Map<string, ObjCProtocol>();
	for (const p of objcData.protocolDetails ?? []) {
		protocolDetailsMap.set(p.name, p);
	}
	let filteredClasses = allClasses;
	let selectedClass: ObjCClass | null = null;
	let selectedMethod: ObjCMethod | null = null;
	let selectedMember: SelectedMember | null = null;
	let selectedClassIndex = -1;
	let selectedProtocol: ObjCProtocol | null = null;
	let selectedProtoMethod: { method: ObjCMethod; isClassMethod: boolean } | null = null;
	let selectedCategory: ObjCCategory | null = null;
	/** Member-group titles (e.g. "Properties") the user has collapsed; persists across re-renders. */
	const collapsedGroups = new Set<string>();
	/** Whether the "Conforms to" protocol badge list is collapsed; persists across re-renders. */
	let protocolsCollapsed = false;

	/** Stable key for a category (className+name), used for nav + highlighting. */
	const categoryKey = (c: ObjCCategory): string => `${c.className}+${c.name}`;

	// Navigation history
	type NavState =
		| { type: "class"; name: string }
		| { type: "protocol"; name: string }
		| { type: "category"; name: string };
	const navHistory: NavState[] = [];
	let navIndex = -1;
	let isNavigating = false; // Prevent history push during back/forward

	// ── Cross-binary search state ──
	const xbin = createCrossBinaryState();

	// Stats bar with navigation
	const statsBar = document.createElement("div");
	statsBar.className = "cls-stats-bar";
	container.appendChild(statsBar);

	// Navigation buttons
	const navBtns = document.createElement("div");
	navBtns.className = "cls-nav-btns";
	statsBar.appendChild(navBtns);

	const backBtn = document.createElement("button");
	backBtn.className = "cls-nav-btn";
	backBtn.textContent = "\u276E";
	backBtn.title = "Back";
	backBtn.disabled = true;
	navBtns.appendChild(backBtn);

	const forwardBtn = document.createElement("button");
	forwardBtn.className = "cls-nav-btn";
	forwardBtn.textContent = "\u276F";
	forwardBtn.title = "Forward";
	forwardBtn.disabled = true;
	navBtns.appendChild(forwardBtn);

	const stats = document.createElement("div");
	stats.className = "cls-stats";
	const totalMethods = allClasses.reduce((s, c) => s + c.methods.length, 0);
	const totalMembers = allClasses.reduce(
		(s, c) => s + c.methods.length + (c.properties?.length ?? 0) + (c.ivars?.length ?? 0),
		0
	);
	const statParts = [
		formatCount(allClasses.length, "class", "classes"),
		...(allCategories.length > 0 ? [formatCount(allCategories.length, "category", "categories")] : []),
		formatCount(totalMethods, "method"),
		formatCount(allProtocols.length, "protocol")
	];
	stats.textContent = isEmpty
		? `Classes from all ${formatCount(binaryCount, "binary", "binaries")} \u00B7 this binary defines none`
		: statParts.join(" \u00B7 ");
	statsBar.appendChild(stats);

	const exportBtn = document.createElement("button");
	exportBtn.type = "button";
	exportBtn.className = "cls-export-btn";
	exportBtn.textContent = "Export headers";
	exportBtn.title = "Write .h files for every class, category, and protocol in this binary to a folder";
	exportBtn.addEventListener("click", async () => {
		exportBtn.disabled = true;
		try {
			const result = await window.api.exportHeaders(sessionId);
			if (result.success) {
				showToast(`Exported ${formatCount(result.files ?? 0, "header file")} to ${result.path}`, "success");
			}
		} catch (err) {
			console.error("[AppInspect] Header export failed:", err);
			showToast("Header export failed", "error");
		} finally {
			exportBtn.disabled = false;
		}
	});
	// Nothing in this binary to write headers for
	if (!isEmpty) statsBar.appendChild(exportBtn);

	// Navigation functions
	function updateNavButtons(): void {
		backBtn.disabled = navIndex <= 0;
		forwardBtn.disabled = navIndex >= navHistory.length - 1;
	}

	function pushNav(state: NavState): void {
		if (isNavigating) return;
		// Remove forward history when pushing new state
		if (navIndex < navHistory.length - 1) {
			navHistory.splice(navIndex + 1);
		}
		navHistory.push(state);
		navIndex = navHistory.length - 1;
		updateNavButtons();
	}

	function navigateTo(state: NavState): void {
		isNavigating = true;
		if (state.type === "class") {
			const cls = allClasses.find((c) => c.name === state.name);
			if (cls) {
				selectClass(cls);
				if (selectedClassIndex >= 0) scrollContainer.scrollTop = selectedClassIndex * ROW_HEIGHT;
			}
		} else if (state.type === "protocol") {
			selectProtocol(state.name);
		} else if (state.type === "category") {
			const cat = allCategories.find((c) => categoryKey(c) === state.name);
			if (cat) selectCategory(cat);
		}
		isNavigating = false;
		updateNavButtons();
	}

	/** Clear active highlighting on protocol and category list items. */
	function clearListHighlights(): void {
		for (const el of protoItems.values()) el.classList.remove("cls-proto-item-active");
		for (const el of categoryItems.values()) el.classList.remove("cls-proto-item-active");
	}

	/** Return the detail pane from "All classes" results to the selected item. */
	function leaveGlobalSearch(): void {
		if (!searchAllClasses || !methodSearchTerm) return;
		searchAllClasses = false;
		scopeToggle.classList.remove("cls-scope-toggle--active");
		methodSearchBar.setValue("", false);
	}

	/** Make a class the only selection and show it. */
	function selectClass(cls: ObjCClass): void {
		leaveGlobalSearch();
		selectedClass = cls;
		selectedClassIndex = xbin.active ? -1 : filteredClasses.indexOf(cls);
		selectedCategory = null;
		selectedProtocol = null;
		selectedProtoMethod = null;
		selectedMethod = null;
		selectedMember = null;
		clearListHighlights();
		renderVisibleRows();
		renderDetail();
		renderSidebar();
	}

	function goBack(): void {
		if (navIndex > 0) {
			navIndex--;
			navigateTo(navHistory[navIndex]!);
		}
	}

	function goForward(): void {
		if (navIndex < navHistory.length - 1) {
			navIndex++;
			navigateTo(navHistory[navIndex]!);
		}
	}

	backBtn.addEventListener("click", goBack);
	forwardBtn.addEventListener("click", goForward);

	// Three-panel layout wrapper
	const wrapper = document.createElement("div");
	wrapper.className = "cls-panels";
	container.appendChild(wrapper);

	// Mouse button 4/5 for back/forward. The container outlives this render, so it must not hold the listener.
	for (const target of [statsBar, wrapper]) {
		target.addEventListener("mouseup", (e) => {
			if (e.button === 3) {
				// Mouse back button
				e.preventDefault();
				goBack();
			} else if (e.button === 4) {
				// Mouse forward button
				e.preventDefault();
				goForward();
			}
		});
	}

	// ── Left panel ──
	const leftPanel = document.createElement("div");
	leftPanel.className = "cls-left";
	wrapper.appendChild(leftPanel);

	// ── Resize handle: left ↔ middle ──
	const leftHandle = document.createElement("div");
	leftHandle.className = "cls-resize-handle";
	wrapper.appendChild(leftHandle);

	// Search bar
	const searchBar = new SearchBar((term, isRegex, caseSensitive) => {
		selectedClassIndex = -1;
		if (xbin.active) {
			doCrossBinarySearch(
				sessionId,
				term,
				"objc",
				xbin,
				() => {
					searchBar.updateCount(xbin.results.length, xbin.results.length);
					renderList();
				},
				isRegex,
				caseSensitive
			);
			return;
		}

		const matches = compileSearchMatcher(term, isRegex, caseSensitive);
		// An invalid pattern keeps the current list.
		if (term && !matches) return;
		filteredClasses = matches ? allClasses.filter((c) => matches(c.name)) : allClasses;
		saveSearchState(sessionId, "objc", term, isRegex, caseSensitive);
		searchBar.updateCount(filteredClasses.length, allClasses.length);
		renderList();
	});
	searchBar.mount(leftPanel);
	registerSearchBar(sessionId, "objc", searchBar);
	searchBar.updateCount(filteredClasses.length, allClasses.length);

	// Browsing from the empty state: open with every binary's classes listed
	if (isEmpty) xbin.active = true;
	addAllBinariesToggle(searchBar, binaryCount, xbin, (active) => {
		// Nothing of its own to fall back to: return to the empty state
		if (!active && isEmpty) {
			renderObjC(container, data, binaryCount, sessionId);
			return;
		}
		const t = searchBar.getValue();
		searchBar.setValue(t, searchBar.isRegexMode(), searchBar.isCaseSensitive());
	});

	// Virtual scroll container for class list
	const scrollContainer = document.createElement("div");
	scrollContainer.className = "cls-scroll";
	scrollContainer.tabIndex = 0;
	leftPanel.appendChild(scrollContainer);

	const spacer = document.createElement("div");
	spacer.className = "cls-spacer";
	scrollContainer.appendChild(spacer);

	const rowContainer = document.createElement("div");
	rowContainer.className = "cls-rows";
	scrollContainer.appendChild(rowContainer);

	const CROSS_ROW_HEIGHT = 44; // taller rows for cross-binary results

	function renderList(): void {
		if (xbin.active) {
			const rh = CROSS_ROW_HEIGHT;
			spacer.style.height = `${xbin.results.length * rh}px`;
		} else {
			spacer.style.height = `${filteredClasses.length * ROW_HEIGHT}px`;
		}
		renderVisibleRows();
	}

	function renderVisibleRows(): void {
		if (xbin.active) {
			renderCrossBinaryRows();
			return;
		}

		const scrollTop = scrollContainer.scrollTop;
		const viewportHeight = scrollContainer.clientHeight;
		const total = filteredClasses.length;

		const startIndex = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - BUFFER);
		const visibleCount = Math.ceil(viewportHeight / ROW_HEIGHT);
		const endIndex = Math.min(total, startIndex + visibleCount + BUFFER * 2);

		rowContainer.style.transform = `translateY(${startIndex * ROW_HEIGHT}px)`;

		const fragment = document.createDocumentFragment();
		for (let i = startIndex; i < endIndex; i++) {
			const cls = filteredClasses[i];
			if (!cls) continue;
			const row = document.createElement("div");
			row.className = "cls-row";
			if (selectedClass && selectedClass.name === cls.name) {
				row.classList.add("cls-row-active");
			}
			row.style.height = `${ROW_HEIGHT}px`;
			row.textContent = cls.name;
			row.title = cls.name;
			row.addEventListener("click", () => {
				pushNav({ type: "class", name: cls.name });
				scrollContainer.focus();
				selectClass(cls);
			});
			row.addEventListener("contextmenu", (event) => {
				showContextMenu(event, [
					{ label: "Copy class name", action: () => copyText(cls.name, "Copied class name") }
				]);
			});
			fragment.appendChild(row);
		}
		rowContainer.innerHTML = "";
		rowContainer.appendChild(fragment);
	}

	function renderCrossBinaryRows(): void {
		if (xbin.loading) {
			rowContainer.innerHTML = "";
			rowContainer.style.transform = "";
			const loading = document.createElement("div");
			loading.className = "cls-cross-loading";
			loading.textContent = "Indexing binaries\u2026";
			rowContainer.appendChild(loading);
			return;
		}

		if (xbin.results.length === 0) {
			rowContainer.innerHTML = "";
			rowContainer.style.transform = "";
			const hint = document.createElement("div");
			hint.className = "cls-cross-loading";
			if (searchBar.getValue()) {
				hint.textContent = "No classes found across binaries.";
			} else if (xbin.exhausted) {
				// Swept every binary and found none — a dead end, not a prompt to search again.
				hint.textContent = `No Objective-C classes in any of the ${formatCount(binaryCount, "binary", "binaries")}.`;
			} else {
				hint.textContent = "Type a class name to search across all binaries.";
				const showAll = buildShowAllLink(sessionId, "classes", "objc", xbin, () => {
					searchBar.updateCount(xbin.results.length, xbin.results.length);
					renderList();
				});
				hint.appendChild(document.createElement("br"));
				hint.appendChild(showAll);
			}
			rowContainer.appendChild(hint);
			return;
		}

		const rh = CROSS_ROW_HEIGHT;
		const scrollTop = scrollContainer.scrollTop;
		const viewportHeight = scrollContainer.clientHeight;
		const total = xbin.results.length;

		const startIndex = Math.max(0, Math.floor(scrollTop / rh) - BUFFER);
		const visibleCount = Math.ceil(viewportHeight / rh);
		const endIndex = Math.min(total, startIndex + visibleCount + BUFFER * 2);

		rowContainer.style.transform = `translateY(${startIndex * rh}px)`;

		const fragment = document.createDocumentFragment();
		for (let i = startIndex; i < endIndex; i++) {
			const result = xbin.results[i];
			if (!result) continue;

			const row = document.createElement("div");
			row.className = "cls-row cls-cross-row";
			row.style.height = `${rh}px`;
			row.title = `${result.match} in ${result.binaryName}`;

			const nameSpan = document.createElement("span");
			nameSpan.className = "cls-cross-name";
			nameSpan.textContent = result.match;
			row.appendChild(nameSpan);

			const binSpan = document.createElement("span");
			binSpan.className = "cls-cross-binary";
			binSpan.textContent = `${result.binaryName}  [${binaryTypeBadge(result.binaryType)}]`;
			row.appendChild(binSpan);

			row.classList.toggle("cls-row-active", i === selectedClassIndex);
			row.addEventListener("click", () => activateCrossResult(i));
			row.addEventListener("contextmenu", (event) => {
				showContextMenu(event, [
					{ label: "Copy class name", action: () => copyText(result.match, "Copied class name") }
				]);
			});

			fragment.appendChild(row);
		}
		rowContainer.innerHTML = "";
		rowContainer.appendChild(fragment);
	}

	/** Open an all-binaries result, switching binary when it belongs to another one. */
	function activateCrossResult(index: number): void {
		const result = xbin.results[index];
		if (!result) return;
		const dropdown = document.getElementById("binary-dropdown") as HTMLSelectElement | null;
		const sameBinary = !dropdown || dropdown.value === String(result.binaryIndex);

		if (sameBinary) {
			const cls = allClasses.find((c) => c.name === result.match);
			if (!cls) return;
			exitCrossBinaryMode(xbin, leftPanel);
			searchBar.setValue("", false);
			filteredClasses = allClasses;
			searchBar.updateCount(filteredClasses.length, allClasses.length);
			renderList();
			selectClass(cls);
			scrollContainer.scrollTop = selectedClassIndex * ROW_HEIGHT;
		} else {
			// Queue the class name, then switch
			pendingClassSelect = result.match;
			dropdown.value = String(result.binaryIndex);
			dropdown.dispatchEvent(new Event("change", { bubbles: true }));
		}
	}

	let rafId = 0;
	scrollContainer.addEventListener(
		"scroll",
		() => {
			if (rafId) return;
			rafId = requestAnimationFrame(() => {
				rafId = 0;
				renderVisibleRows();
			});
		},
		{ passive: true }
	);

	// ── Class list keyboard navigation ──

	function moveClassSelection(delta: number): void {
		const total = xbin.active ? xbin.results.length : filteredClasses.length;
		if (total === 0) return;
		let next = selectedClassIndex + delta;
		if (selectedClassIndex === -1) next = delta > 0 ? 0 : total - 1;
		if (next < 0) next = total - 1;
		if (next >= total) next = 0;
		setClassSelection(next);
	}

	function setClassSelection(index: number): void {
		if (index === selectedClassIndex) return;
		selectedClassIndex = index;

		// Scroll into view
		const rh = xbin.active ? CROSS_ROW_HEIGHT : ROW_HEIGHT;
		const rowTop = index * rh;
		const rowBottom = rowTop + rh;
		const viewTop = scrollContainer.scrollTop;
		const viewBottom = viewTop + scrollContainer.clientHeight;
		if (rowTop < viewTop) {
			scrollContainer.scrollTop = rowTop;
		} else if (rowBottom > viewBottom) {
			scrollContainer.scrollTop = rowBottom - scrollContainer.clientHeight;
		}

		if (rafId) {
			cancelAnimationFrame(rafId);
			rafId = 0;
		}

		// Auto-select the class on navigation
		const cls = xbin.active ? undefined : filteredClasses[index];
		if (cls) selectClass(cls);
		else renderVisibleRows();
	}

	scrollContainer.addEventListener("keydown", (e: KeyboardEvent) => {
		const target = e.target as HTMLElement;
		if (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.tagName === "SELECT") return;
		const total = xbin.active ? xbin.results.length : filteredClasses.length;
		if (total === 0) return;

		switch (e.key) {
			case "ArrowDown":
				e.preventDefault();
				moveClassSelection(1);
				break;
			case "ArrowUp":
				e.preventDefault();
				moveClassSelection(-1);
				break;
			case "Home":
				e.preventDefault();
				setClassSelection(0);
				break;
			case "End":
				e.preventDefault();
				setClassSelection(total - 1);
				break;
			case "PageDown": {
				e.preventDefault();
				const rh = xbin.active ? CROSS_ROW_HEIGHT : ROW_HEIGHT;
				const page = Math.floor(scrollContainer.clientHeight / rh);
				moveClassSelection(page);
				break;
			}
			case "PageUp": {
				e.preventDefault();
				const rh = xbin.active ? CROSS_ROW_HEIGHT : ROW_HEIGHT;
				const page = Math.floor(scrollContainer.clientHeight / rh);
				moveClassSelection(-page);
				break;
			}
			case "Enter":
				if (xbin.active) {
					activateCrossResult(selectedClassIndex);
				} else {
					const cls = filteredClasses[selectedClassIndex];
					if (cls) selectClass(cls);
				}
				break;
		}
	});

	searchBar.onEscape = () => scrollContainer.focus();

	// Restore saved search state (must happen after spacer/rowContainer are created)
	const savedState = getSearchState(sessionId, "objc");
	if (savedState?.term) {
		searchBar.setValue(savedState.term, savedState.isRegex, savedState.caseSensitive);
	}

	// Protocols collapsible section
	let protoExpanded = false;
	let protoHeader: HTMLButtonElement | null = null;
	let protoList: HTMLDivElement | null = null;
	const protoItems = new Map<string, HTMLDivElement>();

	if (allProtocols.length > 0) {
		const protoSection = document.createElement("div");
		protoSection.className = "cls-proto-section";

		protoHeader = document.createElement("button");
		protoHeader.className = "cls-proto-header";
		protoHeader.textContent = `\u25B6 ${plural(allProtocols.length, "Protocol")} (${allProtocols.length})`;

		protoList = document.createElement("div");
		protoList.className = "cls-proto-list";
		protoList.style.display = "none";

		for (const p of allProtocols) {
			const item = document.createElement("div");
			item.className = "cls-proto-item";
			item.textContent = p;
			item.addEventListener("click", () => selectProtocol(p));
			protoList.appendChild(item);
			protoItems.set(p, item);
		}

		protoHeader.addEventListener("click", () => {
			protoExpanded = !protoExpanded;
			protoHeader!.textContent = `${protoExpanded ? "\u25BC" : "\u25B6"} ${plural(allProtocols.length, "Protocol")} (${allProtocols.length})`;
			protoList!.style.display = protoExpanded ? "block" : "none";
		});

		protoSection.appendChild(protoHeader);
		protoSection.appendChild(protoList);
		leftPanel.appendChild(protoSection);
	}

	// Categories collapsible section
	let catExpanded = false;
	const categoryItems = new Map<string, HTMLDivElement>();

	if (allCategories.length > 0) {
		const catSection = document.createElement("div");
		catSection.className = "cls-proto-section";

		const catHeader = document.createElement("button");
		catHeader.className = "cls-proto-header";
		catHeader.textContent = `▶ ${plural(allCategories.length, "Category", "Categories")} (${allCategories.length})`;

		const catList = document.createElement("div");
		catList.className = "cls-proto-list";
		catList.style.display = "none";

		for (const cat of allCategories) {
			const item = document.createElement("div");
			item.className = "cls-proto-item";
			item.textContent = `${cat.className} (${cat.name})`;
			item.title = `${cat.className} (${cat.name})`;
			item.addEventListener("click", () => selectCategory(cat));
			catList.appendChild(item);
			categoryItems.set(categoryKey(cat), item);
		}

		catHeader.addEventListener("click", () => {
			catExpanded = !catExpanded;
			catHeader.textContent = `${catExpanded ? "▼" : "▶"} ${plural(allCategories.length, "Category", "Categories")} (${allCategories.length})`;
			catList.style.display = catExpanded ? "block" : "none";
		});

		catSection.appendChild(catHeader);
		catSection.appendChild(catList);
		leftPanel.appendChild(catSection);
	}

	function selectCategory(cat: ObjCCategory): void {
		leaveGlobalSearch();
		clearListHighlights();
		const item = categoryItems.get(categoryKey(cat));
		if (item) item.classList.add("cls-proto-item-active");

		pushNav({ type: "category", name: categoryKey(cat) });
		selectedCategory = cat;
		selectedClass = null;
		selectedClassIndex = -1;
		selectedProtocol = null;
		selectedProtoMethod = null;
		selectedMethod = null;
		selectedMember = null;
		renderDetail();
		renderSidebar();
	}

	function selectProtocol(name: string): void {
		clearListHighlights();

		// Highlight selected
		const item = protoItems.get(name);
		if (item) {
			item.classList.add("cls-proto-item-active");
		}

		// Show protocol details
		const proto = protocolDetailsMap.get(name);
		if (proto) {
			leaveGlobalSearch();
			pushNav({ type: "protocol", name });
			selectedProtocol = proto;
			selectedProtoMethod = null;
			selectedClass = null;
			selectedCategory = null;
			selectedMember = null;
			selectedClassIndex = -1;
			renderDetail();
			renderSidebar();
		}
	}

	function scrollToProtocol(name: string): void {
		if (!protoHeader || !protoList) return;
		const item = protoItems.get(name);
		if (!item) return;

		// Expand if collapsed
		if (!protoExpanded) {
			protoExpanded = true;
			protoHeader.textContent = `\u25BC ${plural(allProtocols.length, "Protocol")} (${allProtocols.length})`;
			protoList.style.display = "block";
		}

		// Select and scroll
		selectProtocol(name);
		item.scrollIntoView({ behavior: "smooth", block: "nearest" });
	}

	function renderProtocolDetail(): void {
		if (!selectedProtocol) return;

		const heading = document.createElement("h3");
		heading.className = "cls-detail-name";
		heading.textContent = `@protocol ${selectedProtocol.name}`;
		detailHeader.appendChild(heading);

		const matcher = buildSearchMatcher();
		const allProperties = selectedProtocol.properties ?? [];
		const properties = allProperties.filter((p) => !matcher || matcher(formatProperty(p)) || matcher(p.name));
		let shown = properties.length;
		let total = allProperties.length;
		const inheritedProtocols = selectedProtocol.protocols ?? [];
		const hasProtocols = appendProtocolGroup(methodListContainer, inheritedProtocols, "cls-proto-method-group");

		const methodList = document.createElement("ul");
		methodList.className = "cls-method-list";

		if (properties.length > 0) {
			const groupHeader = document.createElement("li");
			groupHeader.className = "cls-proto-method-group";
			groupHeader.textContent = `${plural(properties.length, "Property", "Properties")} (${properties.length})`;
			methodList.appendChild(groupHeader);

			for (const p of properties) {
				const li = document.createElement("li");
				li.className = "cls-method-item";
				if (selectedMember?.kind === "property" && selectedMember.property === p) {
					li.classList.add("cls-method-active");
				}
				li.innerHTML = highlightObjC(formatProperty(p));
				li.title = formatProperty(p);
				li.addEventListener("click", () => {
					selectedProtoMethod = null;
					selectedMember = {
						kind: "property",
						property: p,
						owner: selectedProtocol!.name
					};
					renderDetail();
					renderSidebar();
				});
				li.addEventListener("contextmenu", (event) => {
					showContextMenu(
						event,
						memberMenuItems({ kind: "property", property: p, owner: selectedProtocol!.name })
					);
				});
				methodList.appendChild(li);
			}
		}

		const addMethodGroup = (title: string, allMethods: ObjCMethod[], isClassMethod: boolean) => {
			const methods = allMethods.filter((m) => !matcher || matcher(m.signature || m.selector));
			shown += methods.length;
			total += allMethods.length;
			if (methods.length === 0) return;
			const groupHeader = document.createElement("li");
			groupHeader.className = "cls-proto-method-group";
			groupHeader.textContent = `${plural(methods.length, title)} (${methods.length})`;
			methodList.appendChild(groupHeader);

			for (const m of methods) {
				const li = document.createElement("li");
				li.className = "cls-method-item";
				if (selectedProtoMethod?.method === m) {
					li.classList.add("cls-method-active");
				}
				li.innerHTML = highlightObjC(m.signature || m.selector);
				li.title = m.selector;
				li.addEventListener("click", () => {
					selectedMember = null;
					selectedProtoMethod = { method: m, isClassMethod };
					renderDetail();
					renderSidebar();
				});
				li.addEventListener("contextmenu", (event) => {
					showContextMenu(event, methodMenuItems(m));
				});
				methodList.appendChild(li);
			}
		};

		addMethodGroup("Required instance method", selectedProtocol.instanceMethods, false);
		addMethodGroup("Required class method", selectedProtocol.classMethods, true);
		addMethodGroup("Optional instance method", selectedProtocol.optionalInstanceMethods, false);
		addMethodGroup("Optional class method", selectedProtocol.optionalClassMethods, true);
		methodSearchBar.updateCount(shown, total);

		if (shown === 0 && !hasProtocols) {
			const hint = document.createElement("div");
			hint.className = "cls-detail-hint";
			hint.textContent = methodSearchTerm
				? "No matching members."
				: "No methods or properties defined in this protocol.";
			methodListContainer.appendChild(hint);
			return;
		}

		methodListContainer.appendChild(methodList);
	}

	// ── Middle panel (method list) ──
	const rightPanel = document.createElement("div");
	rightPanel.className = "cls-right";
	wrapper.appendChild(rightPanel);

	// Method search bar + scope toggle (persistent across re-renders)
	const methodSearchWrap = document.createElement("div");
	methodSearchWrap.className = "cls-method-search-wrap";
	rightPanel.appendChild(methodSearchWrap);

	let methodSearchTerm = "";
	let methodSearchRegex = false;
	let methodSearchCaseSensitive = true;
	let searchAllClasses = false;

	const methodSearchBar = new SearchBar((term, isRegex, caseSensitive) => {
		methodSearchTerm = term;
		methodSearchRegex = isRegex;
		methodSearchCaseSensitive = caseSensitive;
		renderDetail();
	});
	methodSearchBar.mount(methodSearchWrap);

	const scopeToggle = document.createElement("button");
	scopeToggle.className = "cls-scope-toggle";
	scopeToggle.textContent = "All classes";
	scopeToggle.title = "Search across all classes";
	scopeToggle.addEventListener("click", () => {
		searchAllClasses = !searchAllClasses;
		scopeToggle.classList.toggle("cls-scope-toggle--active", searchAllClasses);
		renderDetail();
	});
	methodSearchWrap.appendChild(scopeToggle);

	// Header area (class name + method count) — re-rendered
	const detailHeader = document.createElement("div");
	detailHeader.className = "cls-detail-header";
	rightPanel.appendChild(detailHeader);

	// Scrollable method list area
	const methodListContainer = document.createElement("div");
	methodListContainer.className = "cls-method-scroll";
	rightPanel.appendChild(methodListContainer);

	// ── Resize handle: middle ↔ sidebar ──
	const rightHandle = document.createElement("div");
	rightHandle.className = "cls-resize-handle cls-resize-handle-right";
	rightHandle.style.display = "none"; // hidden until sidebar opens
	wrapper.appendChild(rightHandle);

	// ── Right sidebar (method detail) ──
	const sidebar = document.createElement("div");
	sidebar.className = "cls-sidebar";
	wrapper.appendChild(sidebar);

	// ── Panel resize drag logic ──
	/** Minimum width the middle (methods) panel is allowed to shrink to. */
	const MIN_MIDDLE = 360;
	/** Width bounds for the class list panel. */
	const MIN_LEFT = 260;
	const MAX_LEFT = 560;

	/**
	 * Compute the maximum width a side panel may occupy right now,
	 * ensuring the methods pane always keeps at least MIN_MIDDLE px.
	 */
	function panelMax(side: "left" | "right"): number {
		const containerW = wrapper.getBoundingClientRect().width;
		const sidebarOpen = sidebar.classList.contains("cls-sidebar--open");
		const siblingW =
			side === "left"
				? sidebarOpen
					? sidebar.getBoundingClientRect().width
					: 0
				: leftPanel.getBoundingClientRect().width;
		// ~10px accounts for the resize handles
		const available = Math.max(180, containerW - siblingW - MIN_MIDDLE - 10);
		return side === "left" ? Math.min(MAX_LEFT, available) : available;
	}

	initPanelResize(leftHandle, () => leftPanel, {
		side: "left",
		min: MIN_LEFT,
		max: () => panelMax("left"),
		storageKey: "panels:classes:left",
		activeClass: "cls-resize-handle--active"
	});
	initPanelResize(rightHandle, () => sidebar, {
		side: "right",
		max: () => panelMax("right"),
		storageKey: "panels:classes:sidebar",
		activeClass: "cls-resize-handle--active",
		pinMinWidth: true,
		restore: false
	});

	// Re-clamp panels when the container resizes (e.g. window resize)
	new ResizeObserver(() => {
		const leftMax = panelMax("left");
		const leftW = leftPanel.getBoundingClientRect().width;
		if (leftW > leftMax) {
			leftPanel.style.width = `${leftMax}px`;
		}

		if (sidebar.classList.contains("cls-sidebar--open")) {
			const rightMax = panelMax("right");
			const sidebarW = sidebar.getBoundingClientRect().width;
			if (sidebarW > rightMax) {
				const w = `${rightMax}px`;
				sidebar.style.width = w;
				sidebar.style.minWidth = w;
			}
		}
	}).observe(wrapper);

	/** Build a matcher for the current method search term, or null (no filter). */
	function buildSearchMatcher(): ((s: string) => boolean) | null | false {
		if (!methodSearchTerm) return null;
		// An invalid pattern matches nothing.
		return compileSearchMatcher(methodSearchTerm, methodSearchRegex, methodSearchCaseSensitive) ?? false;
	}

	/** Every member (property, ivar, method) across all classes that matches the term. */
	function getGlobalMatches(matcher: ((s: string) => boolean) | null): GlobalMatch[] {
		const results: GlobalMatch[] = [];
		for (const cls of allClasses) {
			for (const p of cls.properties ?? []) {
				if (!matcher || matcher(formatProperty(p)) || matcher(p.name)) {
					results.push({ className: cls.name, kind: "property", property: p });
				}
			}
			for (const iv of cls.ivars ?? []) {
				if (!matcher || matcher(formatIvar(iv)) || matcher(iv.name)) {
					results.push({ className: cls.name, kind: "ivar", ivar: iv });
				}
			}
			for (const m of cls.methods) {
				if (!matcher || matcher(m.signature)) {
					results.push({ className: cls.name, kind: "method", method: m });
				}
			}
		}
		return results;
	}

	/** `@property (attrs) Type name;` for list display. */
	function formatProperty(p: ObjCProperty): string {
		const attrs = p.attributeList.length > 0 ? ` (${p.attributeList.join(", ")})` : "";
		return `@property${attrs} ${declareVariable(p.type || "id", p.name)};`;
	}

	/** `Type name;` for ivar list display. */
	function formatIvar(iv: ObjCIvar): string {
		return `${declareVariable(iv.type || "id", iv.name)};`;
	}

	function methodMenuItems(m: ObjCMethod): ContextMenuItem[] {
		const sig = m.signature || m.selector;
		const items: ContextMenuItem[] = [{ label: "Copy signature", action: () => copyText(sig, "Copied signature") }];
		if (parseMethodSignature(sig)) {
			items.push({ label: "Copy selector", action: () => copyText(m.selector, "Copied selector") });
		}
		return items;
	}

	function memberMenuItems(member: SelectedMember): ContextMenuItem[] {
		const declaration = member.kind === "property" ? formatProperty(member.property) : formatIvar(member.ivar);
		const name = member.kind === "property" ? member.property.name : member.ivar.name;
		const items: ContextMenuItem[] = [
			{
				label: "Copy name",
				action: () => copyText(name, member.kind === "property" ? "Copied property name" : "Copied ivar name")
			},
			{ label: "Copy declaration", action: () => copyText(declaration, "Copied declaration") }
		];
		if (member.kind === "property" && member.property.attributes) {
			items.push({
				label: "Copy attributes",
				action: () => copyText(member.property.attributes, "Copied attributes")
			});
		}
		return items;
	}

	function renderDetail(): void {
		detailHeader.innerHTML = "";
		methodListContainer.innerHTML = "";

		if (searchAllClasses && methodSearchTerm) {
			renderGlobalMethodSearch();
			return;
		}

		if (selectedProtocol) {
			renderProtocolDetail();
			return;
		}

		if (selectedCategory) {
			renderCategoryDetail();
			return;
		}

		if (!selectedClass) {
			const hint = document.createElement("div");
			hint.className = "cls-detail-hint";
			hint.textContent = "Select a class to view its members";
			methodListContainer.appendChild(hint);
			methodSearchBar.updateCount(0, 0);
			return;
		}

		renderClassDetail(selectedClass);
	}

	/** Append a group header + items for a set of methods, properties, or ivars. */
	function appendMemberGroup(
		list: HTMLUListElement,
		title: string,
		singular: string,
		entries: {
			text: string;
			title: string;
			active: boolean;
			onClick: () => void;
			onContextMenu?: (event: MouseEvent) => void;
			highlight?: boolean;
		}[]
	): void {
		if (entries.length === 0) return;
		const groupHeader = document.createElement("li");
		groupHeader.className = "cls-member-group";
		const setLabel = () => {
			const arrow = collapsedGroups.has(title) ? "▶" : "▼";
			groupHeader.textContent = `${arrow} ${plural(entries.length, singular, title)} (${entries.length})`;
		};
		setLabel();
		list.appendChild(groupHeader);

		const items: HTMLLIElement[] = [];
		for (const entry of entries) {
			const li = document.createElement("li");
			li.className = "cls-method-item";
			if (entry.active) li.classList.add("cls-method-active");
			if (entry.highlight !== false) li.innerHTML = highlightObjC(entry.text);
			else li.textContent = entry.text;
			li.title = entry.title;
			li.addEventListener("click", entry.onClick);
			if (entry.onContextMenu) li.addEventListener("contextmenu", entry.onContextMenu);
			if (collapsedGroups.has(title)) li.style.display = "none";
			items.push(li);
			list.appendChild(li);
		}

		groupHeader.addEventListener("click", () => {
			const collapsed = !collapsedGroups.has(title);
			if (collapsed) collapsedGroups.add(title);
			else collapsedGroups.delete(title);
			for (const li of items) li.style.display = collapsed ? "none" : "";
			setLabel();
		});
	}

	/** Render the grouped member list (properties, ivars, methods) for a class. */
	function renderClassDetail(cls: ObjCClass): void {
		const heading = document.createElement("h3");
		heading.className = "cls-detail-name";
		if (cls.superclass) {
			heading.append(`${cls.name} : `);
			const superclass = allClasses.find((c) => c.name === cls.superclass);
			if (superclass) {
				const link = document.createElement("button");
				link.type = "button";
				link.className = "cls-superclass-link";
				link.textContent = cls.superclass;
				link.title = `Select ${cls.superclass}`;
				link.addEventListener("click", () => {
					pushNav({ type: "class", name: superclass.name });
					navigateTo({ type: "class", name: superclass.name });
				});
				heading.appendChild(link);
			} else {
				heading.append(cls.superclass);
			}
		} else {
			heading.textContent = cls.name;
		}
		detailHeader.appendChild(heading);

		const properties = cls.properties ?? [];
		const ivars = cls.ivars ?? [];
		const instanceMethods = cls.methods.filter((m) => !m._isClassMethod);
		const classMethods = cls.methods.filter((m) => m._isClassMethod);

		const matcher = buildSearchMatcher();
		const total = properties.length + ivars.length + cls.methods.length;

		const countEl = document.createElement("div");
		countEl.className = "cls-detail-count";
		countEl.textContent = [
			formatCount(cls.methods.length, "method"),
			...(properties.length > 0 ? [formatCount(properties.length, "property", "properties")] : []),
			...(ivars.length > 0 ? [formatCount(ivars.length, "ivar")] : [])
		].join(" · ");
		detailHeader.appendChild(countEl);

		const hasProtocols = appendProtocolGroup(methodListContainer, cls.protocols ?? [], "cls-member-group");

		const list = document.createElement("ul");
		list.className = "cls-method-list";

		const propEntries = properties
			.filter((p) => !matcher || matcher(formatProperty(p)) || matcher(p.name))
			.map((p) => ({
				text: formatProperty(p),
				title: formatProperty(p),
				active: selectedMember?.kind === "property" && selectedMember.property === p,
				onClick: () => {
					selectedMethod = null;
					selectedMember = { kind: "property", property: p, owner: cls.name };
					renderDetail();
					renderSidebar();
				},
				onContextMenu: (event: MouseEvent) => {
					showContextMenu(event, memberMenuItems({ kind: "property", property: p, owner: cls.name }));
				}
			}));

		const ivarEntries = ivars
			.filter((iv) => !matcher || matcher(formatIvar(iv)) || matcher(iv.name))
			.map((iv) => ({
				text: formatIvar(iv),
				title: `${formatIvar(iv)}  // offset ${iv.offset}`,
				active: selectedMember?.kind === "ivar" && selectedMember.ivar === iv,
				onClick: () => {
					selectedMethod = null;
					selectedMember = { kind: "ivar", ivar: iv, owner: cls.name };
					renderDetail();
					renderSidebar();
				},
				onContextMenu: (event: MouseEvent) => {
					showContextMenu(event, memberMenuItems({ kind: "ivar", ivar: iv, owner: cls.name }));
				}
			}));

		const methodEntry = (m: ObjCMethod) => ({
			text: m.signature,
			title: m.signature,
			active: selectedMethod === m,
			onClick: () => {
				selectedMember = null;
				selectedMethod = m;
				renderDetail();
				renderSidebar();
			},
			onContextMenu: (event: MouseEvent) => {
				showContextMenu(event, methodMenuItems(m));
			}
		});
		const instanceEntries = instanceMethods.filter((m) => !matcher || matcher(m.signature)).map(methodEntry);
		const classEntries = classMethods.filter((m) => !matcher || matcher(m.signature)).map(methodEntry);

		appendMemberGroup(list, "Properties", "Property", propEntries);
		appendMemberGroup(list, "Instance variables", "Instance variable", ivarEntries);
		appendMemberGroup(list, "Instance methods", "Instance method", instanceEntries);
		appendMemberGroup(list, "Class methods", "Class method", classEntries);

		const shown = propEntries.length + ivarEntries.length + instanceEntries.length + classEntries.length;
		methodSearchBar.updateCount(shown, total);

		if (shown === 0 && !hasProtocols) {
			const hint = document.createElement("div");
			hint.className = "cls-detail-hint";
			hint.textContent = methodSearchTerm ? "No matching members." : "No members for this class.";
			methodListContainer.appendChild(hint);
			return;
		}

		methodListContainer.appendChild(list);
	}

	/** Render a category's members. */
	function renderCategoryDetail(): void {
		const cat = selectedCategory;
		if (!cat) return;

		const heading = document.createElement("h3");
		heading.className = "cls-detail-name";
		heading.textContent = `${cat.className} (${cat.name})`;
		detailHeader.appendChild(heading);

		const countEl = document.createElement("div");
		countEl.className = "cls-detail-count";
		countEl.textContent = [
			formatCount(cat.methods.length, "method"),
			...(cat.properties.length > 0 ? [formatCount(cat.properties.length, "property", "properties")] : [])
		].join(" · ");
		detailHeader.appendChild(countEl);

		const matcher = buildSearchMatcher();
		const instanceMethods = cat.methods.filter((m) => !m._isClassMethod);
		const classMethods = cat.methods.filter((m) => m._isClassMethod);

		const list = document.createElement("ul");
		list.className = "cls-method-list";

		const hasProtocols = appendProtocolGroup(methodListContainer, cat.protocols, "cls-member-group");

		const propEntries = cat.properties
			.filter((p) => !matcher || matcher(formatProperty(p)) || matcher(p.name))
			.map((p) => ({
				text: formatProperty(p),
				title: formatProperty(p),
				active: selectedMember?.kind === "property" && selectedMember.property === p,
				onClick: () => {
					selectedMethod = null;
					selectedMember = {
						kind: "property",
						property: p,
						owner: `${cat.className} (${cat.name})`
					};
					renderDetail();
					renderSidebar();
				},
				onContextMenu: (event: MouseEvent) => {
					showContextMenu(
						event,
						memberMenuItems({
							kind: "property",
							property: p,
							owner: `${cat.className} (${cat.name})`
						})
					);
				}
			}));

		const methodEntry = (m: ObjCMethod) => ({
			text: m.signature,
			title: m.signature,
			active: selectedMethod === m,
			onClick: () => {
				selectedMember = null;
				selectedMethod = m;
				renderDetail();
				renderSidebar();
			},
			onContextMenu: (event: MouseEvent) => {
				showContextMenu(event, methodMenuItems(m));
			}
		});

		const instanceEntries = instanceMethods.filter((m) => !matcher || matcher(m.signature)).map(methodEntry);
		const classEntries = classMethods.filter((m) => !matcher || matcher(m.signature)).map(methodEntry);

		appendMemberGroup(list, "Properties", "Property", propEntries);
		appendMemberGroup(list, "Instance methods", "Instance method", instanceEntries);
		appendMemberGroup(list, "Class methods", "Class method", classEntries);

		const shown = propEntries.length + instanceEntries.length + classEntries.length;
		methodSearchBar.updateCount(shown, cat.properties.length + cat.methods.length);

		if (shown === 0 && !hasProtocols) {
			const hint = document.createElement("div");
			hint.className = "cls-detail-hint";
			hint.textContent = methodSearchTerm ? "No matching members." : "No members in this category.";
			methodListContainer.appendChild(hint);
		} else {
			methodListContainer.appendChild(list);
		}
	}

	/** Render the cross-class member search results (All Classes scope). */
	function renderGlobalMethodSearch(): void {
		const matcher = buildSearchMatcher();
		const filtered = matcher === false ? [] : getGlobalMatches(matcher);

		const heading = document.createElement("h3");
		heading.className = "cls-detail-name";
		heading.textContent = "Search";
		detailHeader.appendChild(heading);

		const countEl = document.createElement("div");
		countEl.className = "cls-detail-count";
		countEl.textContent = `${formatCount(filtered.length, "result")} across all classes`;
		detailHeader.appendChild(countEl);
		methodSearchBar.updateCount(filtered.length, totalMembers);

		if (filtered.length === 0) {
			const hint = document.createElement("div");
			hint.className = "cls-detail-hint";
			hint.textContent = "No matching members.";
			methodListContainer.appendChild(hint);
			return;
		}

		const list = document.createElement("ul");
		list.className = "cls-method-list";
		let lastClassName = "";
		for (const match of filtered) {
			const clsName = match.className;
			if (clsName !== lastClassName) {
				lastClassName = clsName;
				const groupHeader = document.createElement("li");
				groupHeader.className = "cls-method-group";
				groupHeader.textContent = clsName;
				groupHeader.addEventListener("click", () => {
					const cls = allClasses.find((c) => c.name === clsName);
					if (cls) selectClass(cls);
				});
				list.appendChild(groupHeader);
			}

			const text =
				match.kind === "method"
					? match.method.signature
					: match.kind === "property"
						? formatProperty(match.property)
						: formatIvar(match.ivar);
			const active =
				match.kind === "method"
					? selectedMethod === match.method
					: match.kind === "property"
						? selectedMember?.kind === "property" && selectedMember.property === match.property
						: selectedMember?.kind === "ivar" && selectedMember.ivar === match.ivar;

			const li = document.createElement("li");
			li.className = "cls-method-item";
			if (active) li.classList.add("cls-method-active");
			li.innerHTML = highlightObjC(text);
			li.title = text;
			li.addEventListener("click", () => {
				const cls = allClasses.find((c) => c.name === clsName);
				if (cls) selectedClass = cls;
				selectedCategory = null;
				selectedProtocol = null;
				selectedProtoMethod = null;
				clearListHighlights();
				renderVisibleRows();
				if (match.kind === "method") {
					selectedMember = null;
					selectedMethod = match.method;
				} else if (match.kind === "property") {
					selectedMethod = null;
					selectedMember = { kind: "property", property: match.property, owner: clsName };
				} else {
					selectedMethod = null;
					selectedMember = { kind: "ivar", ivar: match.ivar, owner: clsName };
				}
				renderDetail();
				renderSidebar();
			});
			li.addEventListener("contextmenu", (event) => {
				if (match.kind === "method") {
					showContextMenu(event, methodMenuItems(match.method));
				} else if (match.kind === "property") {
					showContextMenu(
						event,
						memberMenuItems({ kind: "property", property: match.property, owner: clsName })
					);
				} else {
					showContextMenu(event, memberMenuItems({ kind: "ivar", ivar: match.ivar, owner: clsName }));
				}
			});
			list.appendChild(li);
		}
		methodListContainer.appendChild(list);
	}

	/** Append a collapsible "Conforms to" protocol badge group; returns false when there are none. */
	function appendProtocolGroup(container: HTMLElement, protocols: string[], headerClass: string): boolean {
		if (protocols.length === 0) return false;

		const section = document.createElement("div");
		section.className = "cls-protocol-section";

		const header = document.createElement("div");
		header.className = `${headerClass} cls-protocol-toggle`;
		const setLabel = () => {
			header.textContent = `${protocolsCollapsed ? "▶" : "▼"} Conforms to (${protocols.length})`;
		};
		setLabel();

		const body = document.createElement("div");
		body.className = "cls-protocol-badges";
		body.hidden = protocolsCollapsed;

		for (const proto of protocols) {
			const badge = document.createElement("span");
			badge.className = "cls-proto-badge";
			badge.textContent = proto;
			badge.title = `Click to view ${proto}`;
			badge.addEventListener("click", () => scrollToProtocol(proto));
			body.appendChild(badge);
		}

		header.addEventListener("click", () => {
			protocolsCollapsed = !protocolsCollapsed;
			body.hidden = protocolsCollapsed;
			setLabel();
		});

		section.appendChild(header);
		section.appendChild(body);
		container.appendChild(section);
		return true;
	}

	/** Open the sidebar and restore its persisted width. Returns the inner container. */
	function openSidebar(): HTMLDivElement {
		sidebar.classList.add("cls-sidebar--open");
		const saved = loadWidths("panels:classes:sidebar");
		if (saved?.width) {
			const max = panelMax("right");
			const parsed = parseInt(saved.width, 10);
			const clamped = Number.isFinite(parsed) ? Math.min(parsed, max) : parsed;
			const w = `${clamped}px`;
			sidebar.style.width = w;
			sidebar.style.minWidth = w;
		}
		rightHandle.style.display = "";
		const inner = document.createElement("div");
		inner.className = "cls-sb-inner";
		sidebar.appendChild(inner);
		return inner;
	}

	/** Close button that clears a selection and re-renders the detail list. */
	function makeCloseButton(onClose: () => void): HTMLButtonElement {
		const closeBtn = document.createElement("button");
		closeBtn.className = "cls-sb-close";
		closeBtn.textContent = "×";
		closeBtn.title = "Close";
		closeBtn.addEventListener("click", () => {
			onClose();
			sidebar.classList.remove("cls-sidebar--open");
			sidebar.style.width = "";
			sidebar.style.minWidth = "";
			sidebar.innerHTML = "";
			rightHandle.style.display = "none";
			renderDetail();
		});
		return closeBtn;
	}

	function renderSidebar(): void {
		sidebar.innerHTML = "";

		// Handle protocol method selection
		if (selectedProtoMethod && selectedProtocol) {
			renderProtoMethodSidebar();
			return;
		}

		if (selectedMember) {
			renderMemberSidebar(selectedMember);
			return;
		}

		const hookClassName = selectedClass?.name ?? selectedCategory?.className ?? "";
		const displayOwner =
			selectedClass?.name ?? (selectedCategory ? `${selectedCategory.className} (${selectedCategory.name})` : "");
		if (!selectedMethod || !hookClassName) {
			sidebar.classList.remove("cls-sidebar--open");
			sidebar.style.width = "";
			sidebar.style.minWidth = "";
			rightHandle.style.display = "none";
			return;
		}

		const inner = openSidebar();

		const { selector, signature: sig } = selectedMethod;
		const className = hookClassName;
		const parsed = parseMethodSignature(sig);

		inner.appendChild(
			makeCloseButton(() => {
				selectedMethod = null;
			})
		);

		// Owner (class or category)
		const classLabel = document.createElement("div");
		classLabel.className = "cls-sb-class";
		classLabel.textContent = displayOwner;
		inner.appendChild(classLabel);

		// Full method signature (wrapping)
		const sigBlock = document.createElement("div");
		sigBlock.className = "cls-sb-sig";
		sigBlock.innerHTML = highlightObjC(sig);
		inner.appendChild(sigBlock);

		// ── Copy buttons section ──
		const actions = document.createElement("div");
		actions.className = "cls-sb-actions";
		inner.appendChild(actions);

		// Copy class name
		const copyClassBtn = document.createElement("button");
		copyClassBtn.className = "cls-sb-btn";
		copyClassBtn.textContent = "Copy class name";
		copyClassBtn.addEventListener("click", () => copyText(className, "Copied class name"));
		actions.appendChild(copyClassBtn);

		if (parsed) {
			// Copy selector (e.g. "doA:withB:")
			const copySelectorBtn = document.createElement("button");
			copySelectorBtn.className = "cls-sb-btn";
			copySelectorBtn.textContent = "Copy selector";
			copySelectorBtn.addEventListener("click", () => copyText(selector, "Copied selector"));
			actions.appendChild(copySelectorBtn);

			// Copy full signature
			const copySigBtn = document.createElement("button");
			copySigBtn.className = "cls-sb-btn";
			copySigBtn.textContent = "Copy signature";
			copySigBtn.addEventListener("click", () => copyText(sig, "Copied signature"));
			actions.appendChild(copySigBtn);

			// ── Logos Hook section ──
			const hookSection = document.createElement("div");
			hookSection.className = "cls-sb-hook-section";
			inner.appendChild(hookSection);

			const hookLabel = document.createElement("div");
			hookLabel.className = "cls-sb-section-title";
			hookLabel.textContent = "Logos hook";
			hookSection.appendChild(hookLabel);

			// A signature that lost an argument (vector types have no encoding) spells another selector
			const hookCode = parsed.selector === selector ? generateLogosHook(className, parsed) : null;
			if (!hookCode) {
				const hint = document.createElement("div");
				hint.className = "cls-sb-hook-hint";
				hint.textContent =
					"Not available: the binary does not record the full type of an argument or return value.";
				hookSection.appendChild(hint);
				return;
			}

			const codeBlock = document.createElement("pre");
			codeBlock.className = "cls-sb-code";
			codeBlock.innerHTML = highlightLogos(hookCode);
			hookSection.appendChild(codeBlock);

			const copyHookBtn = document.createElement("button");
			copyHookBtn.className = "cls-sb-btn cls-sb-btn--accent";
			copyHookBtn.textContent = "Copy Logos hook";
			copyHookBtn.addEventListener("click", () => copyText(hookCode, "Copied Logos hook"));
			hookSection.appendChild(copyHookBtn);
		} else {
			// Fallback: just copy the raw signature
			const copySigBtn = document.createElement("button");
			copySigBtn.className = "cls-sb-btn";
			copySigBtn.textContent = "Copy signature";
			copySigBtn.addEventListener("click", () => copyText(sig, "Copied signature"));
			actions.appendChild(copySigBtn);
		}
	}

	function renderProtoMethodSidebar(): void {
		if (!selectedProtoMethod || !selectedProtocol) return;

		const inner = openSidebar();

		const m = selectedProtoMethod.method;
		const sig = m.signature || m.selector;

		inner.appendChild(
			makeCloseButton(() => {
				selectedProtoMethod = null;
			})
		);

		// Protocol name
		const protoLabel = document.createElement("div");
		protoLabel.className = "cls-sb-class";
		protoLabel.textContent = `@protocol ${selectedProtocol.name}`;
		inner.appendChild(protoLabel);

		// Method signature
		const sigBlock = document.createElement("div");
		sigBlock.className = "cls-sb-sig";
		sigBlock.innerHTML = highlightObjC(sig);
		inner.appendChild(sigBlock);

		// Copy buttons
		const actions = document.createElement("div");
		actions.className = "cls-sb-actions";
		inner.appendChild(actions);

		// Copy protocol name
		const copyProtoBtn = document.createElement("button");
		copyProtoBtn.className = "cls-sb-btn";
		copyProtoBtn.textContent = "Copy protocol name";
		copyProtoBtn.addEventListener("click", () => copyText(selectedProtocol!.name, "Copied protocol name"));
		actions.appendChild(copyProtoBtn);

		// Copy selector
		const copySelectorBtn = document.createElement("button");
		copySelectorBtn.className = "cls-sb-btn";
		copySelectorBtn.textContent = "Copy selector";
		copySelectorBtn.addEventListener("click", () => copyText(m.selector, "Copied selector"));
		actions.appendChild(copySelectorBtn);

		// Copy full signature
		const copySigBtn = document.createElement("button");
		copySigBtn.className = "cls-sb-btn";
		copySigBtn.textContent = "Copy signature";
		copySigBtn.addEventListener("click", () => copyText(sig, "Copied signature"));
		actions.appendChild(copySigBtn);
	}

	/** Sidebar for a selected property or instance variable. */
	function renderMemberSidebar(member: SelectedMember): void {
		const inner = openSidebar();

		inner.appendChild(
			makeCloseButton(() => {
				selectedMember = null;
			})
		);

		const ownerLabel = document.createElement("div");
		ownerLabel.className = "cls-sb-class";
		ownerLabel.textContent = member.owner;
		inner.appendChild(ownerLabel);

		const sigBlock = document.createElement("div");
		sigBlock.className = "cls-sb-sig";
		const declaration = member.kind === "property" ? formatProperty(member.property) : formatIvar(member.ivar);
		sigBlock.innerHTML = highlightObjC(declaration);
		inner.appendChild(sigBlock);

		// Member facts (type, attributes, offset, backing ivar)
		const facts = document.createElement("div");
		facts.className = "cls-sb-facts";
		const addFact = (label: string, value: string) => {
			if (!value) return;
			const row = document.createElement("div");
			row.className = "cls-sb-fact";
			const k = document.createElement("span");
			k.className = "cls-sb-fact-key";
			k.textContent = label;
			const v = document.createElement("span");
			v.className = "cls-sb-fact-value";
			v.textContent = value;
			row.appendChild(k);
			row.appendChild(v);
			facts.appendChild(row);
		};

		if (member.kind === "property") {
			addFact("Type", member.property.type || "id");
			addFact("Attributes", member.property.attributeList.join(", "));
			if (member.property.ivar) addFact("Backing ivar", member.property.ivar);
		} else {
			addFact("Type", member.ivar.type || "id");
			addFact("Offset", `${member.ivar.offset} (0x${member.ivar.offset.toString(16)})`);
		}
		inner.appendChild(facts);

		const actions = document.createElement("div");
		actions.className = "cls-sb-actions";
		inner.appendChild(actions);

		const addCopyBtn = (label: string, text: string, toast: string) => {
			if (!text) return;
			const btn = document.createElement("button");
			btn.className = "cls-sb-btn";
			btn.textContent = label;
			btn.addEventListener("click", () => copyText(text, toast));
			actions.appendChild(btn);
		};

		if (member.kind === "property") {
			addCopyBtn("Copy name", member.property.name, "Copied property name");
			addCopyBtn("Copy declaration", declaration, "Copied declaration");
			addCopyBtn("Copy attributes", member.property.attributes, "Copied attributes");
		} else {
			addCopyBtn("Copy name", member.ivar.name, "Copied ivar name");
			addCopyBtn("Copy declaration", declaration, "Copied declaration");
		}
	}

	// Check for pending class selection (from cross-binary click on a different binary)
	if (pendingClassSelect) {
		const cls = allClasses.find((c) => c.name === pendingClassSelect);
		pendingClassSelect = null;
		if (cls) {
			renderList();
			selectClass(cls);
			if (selectedClassIndex >= 0) {
				// Defer so the jump wins over the tab's stored scroll restoration.
				const top = selectedClassIndex * ROW_HEIGHT;
				requestAnimationFrame(() => {
					scrollContainer.scrollTop = top;
				});
			}
			return;
		}
	}

	// Initial render
	renderList();
	renderDetail();
	renderSidebar();
	if (isEmpty && !searchBar.getValue()) {
		showAllAcrossBinaries(sessionId, "objc", xbin, () => {
			searchBar.updateCount(xbin.results.length, xbin.results.length);
			renderList();
		});
	}
}
