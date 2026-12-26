/**
 * Swift tab: Swift 5 nominal types, stored properties, protocols, and
 * conformances parsed from the binary's Swift metadata sections.
 */

import type { CrossBinarySearchResult } from "../../shared/ipc-types";
import type {
	BinaryInfo,
	SwiftConformance,
	SwiftField,
	SwiftMetadata,
	SwiftMethod,
	SwiftProtocol,
	SwiftProtocolRequirement,
	SwiftType,
	SwiftTypeKind,
	SwiftWitnessEntry
} from "../../shared/types";
import type { ContextMenuItem } from "../components";
import { closeContextMenu, Dropdown, SearchBar, showContextMenu } from "../components";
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
import { formatCount, formatSize, plural } from "../utils/format";
import { initPanelResize } from "../utils/panel-resize";
import { compileSearchMatcher } from "../utils/search-matcher";

const ROW_HEIGHT = 28;
const CROSS_ROW_HEIGHT = 44; // taller rows for cross-binary results
const BUFFER = 20;

/** Result queued by a cross-binary click on a different binary. */
let pendingSwiftSelect: CrossBinarySearchResult | null = null;

/** The type a search result stands for. Its address decides between types that share a name. */
export function findSwiftType(types: SwiftType[], result: CrossBinarySearchResult): SwiftType | undefined {
	const named = types.filter((type) => type.fullName === result.match);
	return named.find((type) => type.descriptorAddress === result.descriptorAddress) ?? named[0];
}

const KIND_BADGE: Record<SwiftTypeKind, string> = {
	class: "C",
	struct: "S",
	enum: "E"
};

const REQUIREMENT_KIND_LABEL: Record<string, string> = {
	"base-protocol": "base protocol",
	"associated-type": "associated type",
	"associated-conformance": "associated conformance"
};

type KindFilter = SwiftTypeKind | "all";

const KIND_FILTERS: Array<{ id: KindFilter; label: string }> = [
	{ id: "all", label: "All" },
	{ id: "class", label: "Classes" },
	{ id: "struct", label: "Structs" },
	{ id: "enum", label: "Enums" }
];

const HIDE_MODULE_PREFIX_KEY = "appinspect:swift:hide-module-prefix";

function loadHideModulePrefix(): boolean {
	try {
		return localStorage.getItem(HIDE_MODULE_PREFIX_KEY) === "true";
	} catch {
		return false;
	}
}

function saveHideModulePrefix(value: boolean): void {
	try {
		localStorage.setItem(HIDE_MODULE_PREFIX_KEY, String(value));
	} catch {}
}

function countByKind(types: SwiftType[], kind: SwiftTypeKind): number {
	return types.reduce((total, type) => total + (type.kind === kind ? 1 : 0), 0);
}

export function renderSwift(
	container: HTMLElement,
	metadata: SwiftMetadata | null,
	sessionId: string,
	binary?: BinaryInfo,
	binaryCount: number = 1,
	browseAllBinaries = false
): void {
	closeContextMenu();
	container.innerHTML = "";
	container.classList.add("cls-container", "swift-container");

	const data: SwiftMetadata = metadata ?? {
		types: [],
		protocols: [],
		conformances: [],
		present: false,
		unresolvedConformances: 0
	};
	const isEmpty = data.types.length === 0 && data.protocols.length === 0;
	if (isEmpty && !(browseAllBinaries && binaryCount > 1)) {
		mountEmptyBinaryState(container, {
			icon: "\u{1F9E9}",
			message: data.present
				? "Swift metadata sections are present in this binary, but no types or protocols were decoded."
				: "No Swift types or protocols in this binary.",
			binaryCount,
			label: "Swift types",
			onBrowseAll: () => renderSwift(container, metadata, sessionId, binary, binaryCount, true)
		});
		pendingSwiftSelect = null;
		return;
	}

	const allTypes = data.types;
	const allConformances = data.conformances;
	// Folder binaries are named by relative path, so compare only the basename.
	const binaryBaseName = binary?.name.split(/[\\/]/).pop() ?? "";
	const mainModuleName =
		binary?.type === "main" || binary?.type === "app"
			? binaryBaseName.replace(/\.(?:dylib|so|app|framework|bundle)$/i, "")
			: "";
	// Private and local types can share a full name, so conformances are matched by descriptor
	const typeByAddress = new Map(allTypes.map((type) => [type.descriptorAddress, type]));
	const protocolByAddress = new Map(data.protocols.map((protocol) => [protocol.descriptorAddress, protocol]));

	const typesByModule = new Map<string, number>();
	for (const type of allTypes) {
		const module = type.module || "";
		typesByModule.set(module, (typesByModule.get(module) ?? 0) + 1);
	}
	const modules = [...typesByModule.keys()].sort((a, b) => {
		if (a === "") return 1;
		if (b === "") return -1;
		return a.localeCompare(b);
	});

	let kindFilter: KindFilter = "all";
	let moduleFilter = "";
	let hideModulePrefix = loadHideModulePrefix();
	let filteredTypes = allTypes;
	let selectedType: SwiftType | null = null;
	let selectedProtocol: SwiftProtocol | null = null;
	let selectedIndex = -1;
	const xbin = createCrossBinaryState();

	// ── Stats ──
	const statsBar = document.createElement("div");
	statsBar.className = "cls-stats-bar";
	const stats = document.createElement("div");
	stats.className = "cls-stats";
	const external = data.unresolvedConformances;
	stats.textContent = isEmpty
		? `Swift types from all ${formatCount(binaryCount, "binary", "binaries")} \u00B7 this binary defines none`
		: `${formatCount(allTypes.length, "type")} \u00B7 ` +
			`${formatCount(countByKind(allTypes, "class"), "class", "classes")} \u00B7 ` +
			`${formatCount(countByKind(allTypes, "struct"), "struct")} \u00B7 ` +
			`${formatCount(countByKind(allTypes, "enum"), "enum")} \u00B7 ` +
			`${formatCount(data.protocols.length, "protocol")} \u00B7 ` +
			`${formatCount(allConformances.length, "conformance")}`;
	if (external > 0) {
		stats.title = `${formatCount(external, "additional conformance record")} ${
			external === 1 ? "references" : "reference"
		} protocols in other images and cannot be resolved offline.`;
	}
	statsBar.appendChild(stats);
	container.appendChild(statsBar);

	// ── Panels ──
	const wrapper = document.createElement("div");
	wrapper.className = "cls-panels";
	container.appendChild(wrapper);

	const leftPanel = document.createElement("div");
	leftPanel.className = "cls-left";
	wrapper.appendChild(leftPanel);

	const leftHandle = document.createElement("div");
	leftHandle.className = "cls-resize-handle";
	wrapper.appendChild(leftHandle);

	const rightPanel = document.createElement("div");
	rightPanel.className = "cls-right";
	wrapper.appendChild(rightPanel);

	/** Minimum width the detail panel is allowed to shrink to. */
	const MIN_DETAIL = 360;

	function leftPanelMax(): number {
		// ~10px accounts for the resize handles
		return Math.max(180, wrapper.getBoundingClientRect().width - MIN_DETAIL - 10);
	}

	initPanelResize(leftHandle, () => leftPanel, {
		side: "left",
		max: leftPanelMax,
		storageKey: "panels:swift:left",
		activeClass: "cls-resize-handle--active"
	});

	// Re-clamp the list when the container resizes (e.g. window resize)
	new ResizeObserver(() => {
		const max = leftPanelMax();
		if (leftPanel.getBoundingClientRect().width > max) {
			leftPanel.style.width = `${max}px`;
		}
	}).observe(wrapper);

	// ── Search ──
	const searchBar = new SearchBar((term, isRegex, caseSensitive) => {
		if (xbin.active) {
			doCrossBinarySearch(
				sessionId,
				term,
				"swift",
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
		filterTerm = term;
		filterRegex = isRegex;
		filterCase = caseSensitive;
		saveSearchState(sessionId, "swift", term, isRegex, caseSensitive);
		applyFilters();
	});
	searchBar.mount(leftPanel);
	registerSearchBar(sessionId, "swift", searchBar);

	// Browsing from the empty state: open with every binary's types listed
	if (isEmpty) xbin.active = true;
	addAllBinariesToggle(searchBar, binaryCount, xbin, (active) => {
		// Nothing of its own to fall back to: return to the empty state
		if (!active && isEmpty) {
			renderSwift(container, metadata, sessionId, binary, binaryCount);
			return;
		}
		updateFilterBarDisabled();
		if (!active) selectedIndex = selectedType ? filteredTypes.indexOf(selectedType) : -1;
		else selectedIndex = -1;
		searchBar.setValue(searchBar.getValue(), searchBar.isRegexMode(), searchBar.isCaseSensitive());
	});

	// ── Filters ──
	const filterBar = document.createElement("div");
	filterBar.className = "swift-filter-bar";
	leftPanel.appendChild(filterBar);

	const kindButtons: HTMLButtonElement[] = [];
	for (const filter of KIND_FILTERS) {
		const button = document.createElement("button");
		button.className = "swift-filter-btn";
		button.textContent = filter.label;
		button.classList.toggle("swift-filter-btn--active", filter.id === "all");
		button.addEventListener("click", () => {
			kindFilter = filter.id;
			for (const btn of kindButtons) {
				btn.classList.toggle("swift-filter-btn--active", btn === button);
			}
			applyFilters();
		});
		kindButtons.push(button);
		filterBar.appendChild(button);
	}

	const moduleDropdownRoot = document.createElement("div");
	moduleDropdownRoot.className = "swift-module-dropdown";
	const moduleSelect = document.createElement("select");
	moduleSelect.hidden = true;
	moduleSelect.setAttribute("aria-label", "Filter by Swift module");
	const allOption = document.createElement("option");
	allOption.value = "";
	allOption.textContent = "All modules";
	moduleSelect.appendChild(allOption);
	for (const module of modules) {
		const option = document.createElement("option");
		option.value = module;
		const label = module || "(no module)";
		const isMain = mainModuleName !== "" && module.toLowerCase() === mainModuleName.toLowerCase();
		option.textContent = `${label}${isMain ? "\u00A0\u00A0[Main]" : ""}`;
		option.dataset.meta = String(typesByModule.get(module) ?? 0);
		moduleSelect.appendChild(option);
	}
	moduleDropdownRoot.appendChild(moduleSelect);
	const moduleDropdown = new Dropdown(moduleSelect);
	const prefixToggle = document.createElement("button");
	prefixToggle.type = "button";
	prefixToggle.className = "swift-filter-btn swift-prefix-toggle";
	prefixToggle.addEventListener("click", () => {
		if (!moduleFilter) return;
		hideModulePrefix = !hideModulePrefix;
		saveHideModulePrefix(hideModulePrefix);
		updatePrefixToggle();
		renderVisibleRows();
	});

	function updatePrefixToggle(): void {
		const hidePrefix = hideModulePrefix && moduleFilter !== "";
		prefixToggle.disabled = xbin.active || moduleFilter === "";
		prefixToggle.textContent = "Hide prefix";
		prefixToggle.classList.toggle("swift-filter-btn--active", hidePrefix);
		prefixToggle.title = hidePrefix
			? "Show the selected module name in type names"
			: moduleFilter
				? "Hide the selected module name from type names"
				: "Select a module to hide its name prefix";
	}

	function updateFilterBarDisabled(): void {
		for (const btn of kindButtons) btn.disabled = xbin.active;
		moduleDropdown.disabled = xbin.active;
		updatePrefixToggle();
	}

	moduleSelect.addEventListener("change", () => {
		moduleFilter = moduleSelect.value;
		updatePrefixToggle();
		applyFilters();
	});
	const moduleGroup = document.createElement("div");
	moduleGroup.className = "swift-module-group";
	moduleGroup.appendChild(prefixToggle);
	moduleGroup.appendChild(moduleDropdownRoot);
	filterBar.appendChild(moduleGroup);
	updatePrefixToggle();

	// ── Type list ──
	const scrollContainer = document.createElement("div");
	scrollContainer.className = "cls-scroll";
	scrollContainer.tabIndex = 0;
	leftPanel.appendChild(scrollContainer);

	const spacer = document.createElement("div");
	spacer.className = "cls-spacer";
	scrollContainer.appendChild(spacer);

	const rowContainer = document.createElement("div");
	rowContainer.className = "cls-rows swift-rows";
	scrollContainer.appendChild(rowContainer);

	let filterTerm = "";
	let filterRegex = false;
	let filterCase = false;

	function listTypeName(fullName: string): string {
		if (!hideModulePrefix || !moduleFilter) return fullName;
		const prefix = `${moduleFilter}.`;
		return fullName.startsWith(prefix) ? fullName.slice(prefix.length) : fullName;
	}

	function shortMemberName(owner: string, name: string): string {
		const prefix = `${owner}.`;
		return name.startsWith(prefix) ? name.slice(prefix.length) : name;
	}

	function typeMenuItems(type: SwiftType): ContextMenuItem[] {
		return [{ label: "Copy type name", action: () => copyText(type.fullName, "Copied type name") }];
	}

	function protocolMenuItems(protocol: SwiftProtocol): ContextMenuItem[] {
		return [{ label: "Copy protocol name", action: () => copyText(protocol.fullName, "Copied protocol name") }];
	}

	function fieldMenuItems(field: SwiftField): ContextMenuItem[] {
		const fieldType = field.type;
		const items: ContextMenuItem[] = [
			{ label: "Copy name", action: () => copyText(field.name, "Copied field name") }
		];
		if (fieldType) {
			const declaration = `${field.name}: ${fieldType}`;
			items.push(
				{ label: "Copy type", action: () => copyText(fieldType, "Copied type") },
				{ label: "Copy declaration", action: () => copyText(declaration, "Copied declaration") }
			);
		}
		if (field.offset !== undefined) {
			const offset = field.offset;
			items.push({ label: "Copy offset", action: () => copyText(String(offset), "Copied offset") });
		}
		return items;
	}

	function methodMenuItems(owner: string, method: SwiftMethod): ContextMenuItem[] {
		const shortName = shortMemberName(owner, method.name);
		const items: ContextMenuItem[] = [
			{ label: "Copy name", action: () => copyText(shortName, "Copied method name") }
		];
		if (method.name !== shortName) {
			items.push({ label: "Copy full name", action: () => copyText(method.name, "Copied full name") });
		}
		items.push({ label: "Copy address", action: () => copyText(method.address, "Copied address") });
		const symbol = method.symbol;
		if (symbol) {
			items.push({ label: "Copy symbol", action: () => copyText(symbol, "Copied symbol") });
		}
		return items;
	}

	function requirementMenuItems(protocol: SwiftProtocol, requirement: SwiftProtocolRequirement): ContextMenuItem[] {
		const items: ContextMenuItem[] = [];
		const name = requirement.name;
		if (name) {
			const shortName = shortMemberName(protocol.fullName, name);
			items.push({ label: "Copy name", action: () => copyText(shortName, "Copied requirement name") });
			if (name !== shortName) {
				items.push({ label: "Copy full name", action: () => copyText(name, "Copied full name") });
			}
		}
		const address = requirement.defaultImplementation;
		if (address) {
			items.push({ label: "Copy address", action: () => copyText(address, "Copied address") });
		}
		const symbol = requirement.symbol;
		if (symbol) {
			items.push({ label: "Copy symbol", action: () => copyText(symbol, "Copied symbol") });
		}
		return items;
	}

	function witnessMenuItems(entry: SwiftWitnessEntry): ContextMenuItem[] {
		const items: ContextMenuItem[] = [];
		const name = entry.name;
		if (name) {
			items.push({ label: "Copy name", action: () => copyText(name, "Copied witness name") });
		}
		const address = entry.address;
		if (address) {
			items.push({ label: "Copy address", action: () => copyText(address, "Copied address") });
		}
		const symbol = entry.symbol;
		if (symbol) {
			items.push({ label: "Copy symbol", action: () => copyText(symbol, "Copied symbol") });
		}
		return items;
	}

	function conformanceMenuItems(conformance: SwiftConformance): ContextMenuItem[] {
		const items: ContextMenuItem[] = [
			{ label: "Copy type name", action: () => copyText(conformance.typeName, "Copied type name") }
		];
		const address = conformance.witnessTable?.address;
		if (address) {
			items.push({ label: "Copy witness table address", action: () => copyText(address, "Copied address") });
		}
		return items;
	}

	function witnessTableMenuItems(conformance: SwiftConformance): ContextMenuItem[] {
		const table = conformance.witnessTable;
		const items: ContextMenuItem[] = [
			{
				label: "Copy protocol name",
				action: () => copyText(conformance.protocolName, "Copied protocol name")
			}
		];
		if (table?.address) {
			const address = table.address;
			items.push({ label: "Copy table address", action: () => copyText(address, "Copied address") });
		}
		if (table?.accessorAddress) {
			const address = table.accessorAddress;
			items.push({ label: "Copy accessor address", action: () => copyText(address, "Copied address") });
		}
		return items;
	}

	function witnessDisplayName(entry: SwiftWitnessEntry, protocolName: string): string {
		const name = entry.name;
		if (!name) return entry.symbol ?? (entry.mangledName ? "(mangled type name)" : "(no symbol)");
		if (entry.kind === "base-protocol" && name.startsWith("protocol witness table for ")) {
			// "protocol witness table for T : P in M" -> "P"
			const rest = name.slice("protocol witness table for ".length);
			const colon = rest.lastIndexOf(" : ");
			const qualified = colon === -1 ? rest : rest.slice(colon + 3);
			const end = qualified.indexOf(" in ");
			return end === -1 ? qualified : qualified.slice(0, end);
		}
		if (name.startsWith("protocol witness for ")) {
			const rest = name.slice("protocol witness for ".length);
			const end = rest.indexOf(" in conformance ");
			const qualified = end === -1 ? rest : rest.slice(0, end);
			const prefix = `${protocolName}.`;
			return qualified.startsWith(prefix) ? qualified.slice(prefix.length) : qualified;
		}
		return name;
	}

	function appendBadge(row: HTMLElement, text: string, className = "swift-member-badge"): void {
		const badge = document.createElement("span");
		badge.className = className;
		badge.textContent = text;
		row.appendChild(badge);
	}

	function methodRow(type: SwiftType, method: SwiftMethod): HTMLElement {
		const row = document.createElement("div");
		row.className = "swift-method-row";

		const address = document.createElement("span");
		address.className = "swift-method-address";
		address.textContent = method.address;
		address.title = "Copy address";
		address.addEventListener("click", () => copyText(method.address, "Copied address"));
		row.appendChild(address);

		const name = document.createElement("span");
		name.className = "swift-method-name";
		name.textContent = shortMemberName(type.fullName, method.name);
		row.appendChild(name);

		if (method.slot !== undefined) appendBadge(row, `vtable ${method.slot}`);
		if (method.kind && method.kind !== "method") {
			appendBadge(row, method.kind);
		}
		if (method.static) appendBadge(row, "static");
		if (method.async) appendBadge(row, "async");
		if (method.dynamic) appendBadge(row, "dynamic");

		const tooltipParts = [method.name, method.address];
		if (method.symbol) tooltipParts.push(method.symbol);
		row.title = tooltipParts.join("\n");
		row.addEventListener("dblclick", () => {
			copyText(`${method.address}  ${method.name}`, "Copied method");
		});
		row.addEventListener("contextmenu", (event) => {
			showContextMenu(event, methodMenuItems(type.fullName, method));
		});
		return row;
	}

	function witnessEntryRow(entry: SwiftWitnessEntry, protocolName: string): HTMLElement {
		const row = document.createElement("div");
		row.className = "swift-witness-row";

		const index = document.createElement("span");
		index.className = "swift-witness-index";
		index.textContent = `[${entry.index}]`;
		row.appendChild(index);

		if (entry.address) {
			const address = document.createElement("span");
			address.className = "swift-method-address";
			address.textContent = entry.address;
			address.title = "Copy address";
			address.addEventListener("click", () => copyText(entry.address!, "Copied address"));
			row.appendChild(address);
		} else {
			const external = document.createElement("span");
			external.className = "swift-method-address";
			external.textContent = "external";
			row.appendChild(external);
		}

		const name = document.createElement("span");
		name.className = "swift-method-name";
		name.textContent = witnessDisplayName(entry, protocolName);
		row.appendChild(name);

		if (entry.kind) appendBadge(row, REQUIREMENT_KIND_LABEL[entry.kind] ?? entry.kind);
		if (entry.mangledName) appendBadge(row, "mangled name");
		if (entry.relative) appendBadge(row, "relative");

		const tooltipParts = [entry.name ?? "(unnamed)", entry.address ?? "external"];
		if (entry.symbol) tooltipParts.push(entry.symbol);
		row.title = tooltipParts.join("\n");
		row.addEventListener("dblclick", () => {
			copyText([entry.address, entry.symbol ?? entry.name].filter(Boolean).join("  "), "Copied witness");
		});
		row.addEventListener("contextmenu", (event) => {
			showContextMenu(event, witnessMenuItems(entry));
		});
		return row;
	}

	/** One row for a run of witnesses the optimizer replaced with swift_deletedMethodError. */
	function deletedWitnessRow(run: SwiftWitnessEntry[]): HTMLElement {
		const row = document.createElement("div");
		row.className = "swift-witness-row swift-witness-row--deleted";

		const first = run[0]!.index;
		const last = run[run.length - 1]!.index;
		const index = document.createElement("span");
		index.className = "swift-witness-index";
		index.textContent = first === last ? `[${first}]` : `[${first}\u2013${last}]`;
		row.appendChild(index);

		const name = document.createElement("span");
		name.className = "swift-method-name";
		name.textContent =
			run.length === 1 ? "Removed by the optimizer" : `${run.length} witnesses removed by the optimizer`;
		row.appendChild(name);

		const kindCounts = new Map<string, number>();
		for (const entry of run) {
			const label = entry.kind ? (REQUIREMENT_KIND_LABEL[entry.kind] ?? entry.kind) : "unknown";
			kindCounts.set(label, (kindCounts.get(label) ?? 0) + 1);
		}
		for (const [label, count] of kindCounts) {
			appendBadge(row, count === 1 ? label : `${label} \u00D7${count}`);
		}

		row.title =
			"Dead witness elimination removed these implementations because nothing in this image " +
			"calls them through the protocol. Each slot is bound to swift_deletedMethodError, " +
			"which traps if called.";
		return row;
	}

	function appendWitnessEntries(list: HTMLElement, entries: SwiftWitnessEntry[], protocolName: string): void {
		let run: SwiftWitnessEntry[] = [];
		const flush = (): void => {
			if (run.length > 0) list.appendChild(deletedWitnessRow(run));
			run = [];
		};
		for (const entry of entries) {
			if (entry.deleted && (run.length === 0 || run[run.length - 1]!.index === entry.index - 1)) {
				run.push(entry);
				continue;
			}
			flush();
			if (entry.deleted) run.push(entry);
			else list.appendChild(witnessEntryRow(entry, protocolName));
		}
		flush();
	}

	function requirementsSection(protocol: SwiftProtocol): void {
		const requirements = protocol.requirements ?? [];
		if (requirements.length === 0) return;

		const title = document.createElement("div");
		title.className = "swift-section-title";
		title.textContent = `${plural(requirements.length, "Requirement")} (${requirements.length})`;
		detailScroll.appendChild(title);

		const list = document.createElement("div");
		list.className = "swift-method-list";
		for (const requirement of requirements) {
			list.appendChild(requirementRow(protocol, requirement));
		}
		detailScroll.appendChild(list);
	}

	function requirementRow(protocol: SwiftProtocol, requirement: SwiftProtocolRequirement): HTMLElement {
		const row = document.createElement("div");
		row.className = "swift-method-row";

		const index = document.createElement("span");
		index.className = "swift-witness-index";
		index.textContent = `[${requirement.index}]`;
		row.appendChild(index);

		const name = document.createElement("span");
		name.className = "swift-method-name";
		name.textContent = requirement.name
			? shortMemberName(protocol.fullName, requirement.name)
			: `requirement ${requirement.index}`;
		row.appendChild(name);

		appendBadge(row, REQUIREMENT_KIND_LABEL[requirement.kind] ?? requirement.kind);
		if (requirement.instance) appendBadge(row, "instance");
		if (requirement.async) appendBadge(row, "async");

		if (requirement.defaultImplementation) {
			const address = document.createElement("span");
			address.className = "swift-method-address";
			address.textContent = requirement.defaultImplementation;
			address.title = "Default implementation — click to copy";
			address.addEventListener("click", () => copyText(requirement.defaultImplementation!, "Copied address"));
			row.appendChild(address);
		}

		const tooltipParts = [requirement.name ?? `requirement ${requirement.index}`];
		if (requirement.defaultImplementation) tooltipParts.push(requirement.defaultImplementation);
		if (requirement.symbol) tooltipParts.push(requirement.symbol);
		row.title = tooltipParts.join("\n");
		row.addEventListener("contextmenu", (event) => {
			showContextMenu(event, requirementMenuItems(protocol, requirement));
		});
		return row;
	}

	function methodsSection(type: SwiftType): void {
		const methods = type.methods ?? [];
		if (methods.length === 0) return;

		const title = document.createElement("div");
		title.className = "swift-section-title";
		title.textContent = `${plural(methods.length, "Method")} (${methods.length})`;
		detailScroll.appendChild(title);

		const list = document.createElement("div");
		list.className = "swift-method-list";
		for (const method of methods) list.appendChild(methodRow(type, method));
		detailScroll.appendChild(list);
	}

	function witnessTablesSection(typeConformances: SwiftConformance[]): void {
		const conformances = typeConformances.filter((conformance) => conformance.witnessTable);
		if (conformances.length === 0) return;

		const title = document.createElement("div");
		title.className = "swift-section-title";
		title.textContent = `${plural(conformances.length, "Witness table")} (${conformances.length})`;
		detailScroll.appendChild(title);

		for (const conformance of conformances) {
			const table = conformance.witnessTable!;
			const block = document.createElement("details");
			block.className = "swift-witness-block";
			block.open = !table.lazy;

			const summary = document.createElement("summary");
			summary.className = "swift-witness-summary";
			summary.addEventListener("contextmenu", (event) => {
				showContextMenu(event, witnessTableMenuItems(conformance));
			});
			const summaryName = document.createElement("span");
			summaryName.className = "swift-witness-protocol";
			summaryName.textContent = conformance.protocolName;
			summary.appendChild(summaryName);

			const summaryMeta = document.createElement("span");
			summaryMeta.className = "swift-witness-meta";
			if (table.address) summaryMeta.textContent = table.address;
			else if (table.lazy) summaryMeta.textContent = "lazy";
			else summaryMeta.textContent = "no table";
			summary.appendChild(summaryMeta);
			block.appendChild(summary);

			const info = document.createElement("div");
			info.className = "swift-witness-info";
			if (table.lazy) {
				info.textContent = table.accessorAddress
					? `Runtime-instantiated; lazy accessor at ${table.accessorAddress}.`
					: "Runtime-instantiated; no accessor symbol in this image.";
				if (table.accessorName) info.title = table.accessorName;
			} else if (table.name) {
				info.textContent = table.name;
				info.title = table.address ? `${table.address}\n${table.name}` : table.name;
			} else {
				info.textContent = "Statically materialised witness table.";
			}
			block.appendChild(info);

			const flagParts: string[] = [];
			if (conformance.retroactive) flagParts.push("retroactive");
			if (conformance.synthesized) flagParts.push("synthesized");
			if (conformance.conditionalRequirements) {
				flagParts.push(
					`${conformance.conditionalRequirements} conditional ${plural(
						conformance.conditionalRequirements,
						"requirement"
					)}`
				);
			}
			if (conformance.resilientWitnesses) flagParts.push("resilient");
			if (conformance.genericWitnessTable) flagParts.push("generic");
			if (conformance.typeReferenceKind) flagParts.push(conformance.typeReferenceKind);
			const deleted = table.entries.filter((entry) => entry.deleted).length;
			if (deleted > 0) flagParts.push(`${deleted} of ${table.entries.length} removed`);
			if (flagParts.length > 0) {
				const flags = document.createElement("div");
				flags.className = "swift-witness-flags";
				for (const part of flagParts) appendBadge(flags, part);
				block.appendChild(flags);
			}

			const entries = document.createElement("div");
			entries.className = "swift-witness-list";
			if (table.entries.length === 0) {
				const empty = document.createElement("div");
				empty.className = "swift-empty-line";
				empty.textContent = table.lazy
					? "No statically materialised entries."
					: "No witness entries were decoded.";
				entries.appendChild(empty);
			} else {
				appendWitnessEntries(entries, table.entries, conformance.protocolName);
			}
			block.appendChild(entries);
			detailScroll.appendChild(block);
		}
	}

	function applyFilters(): void {
		const matcher = compileSearchMatcher(filterTerm, filterRegex, filterCase);
		filteredTypes = allTypes.filter((type) => {
			if (kindFilter !== "all" && type.kind !== kindFilter) return false;
			if (moduleFilter && type.module !== moduleFilter) return false;
			if (!matcher) return true;
			if (matcher(type.fullName)) return true;
			return (
				type.methods?.some(
					(method) => matcher(method.name) || (method.symbol !== undefined && matcher(method.symbol))
				) ?? false
			);
		});
		searchBar.updateCount(filteredTypes.length, allTypes.length);
		if (selectedType) {
			const index = filteredTypes.indexOf(selectedType);
			if (index === -1) {
				selectedType = null;
				selectedIndex = -1;
			} else {
				selectedIndex = index;
			}
		}
		renderList();
		renderDetail();
	}

	function renderList(): void {
		const rowHeight = xbin.active ? CROSS_ROW_HEIGHT : ROW_HEIGHT;
		const total = xbin.active ? xbin.results.length : filteredTypes.length;
		spacer.style.height = `${total * rowHeight}px`;
		renderVisibleRows();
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
				hint.textContent = "No Swift types found across binaries.";
			} else if (xbin.exhausted) {
				// Swept every binary and found none — a dead end, not a prompt to search again.
				hint.textContent = `No Swift types in any of the ${formatCount(binaryCount, "binary", "binaries")}.`;
			} else {
				hint.textContent = "Type a Swift type name to search across all binaries.";
				const showAll = buildShowAllLink(sessionId, "Swift types", "swift", xbin, () => {
					searchBar.updateCount(xbin.results.length, xbin.results.length);
					renderList();
				});
				hint.appendChild(document.createElement("br"));
				hint.appendChild(showAll);
			}
			rowContainer.appendChild(hint);
			return;
		}

		const scrollTop = scrollContainer.scrollTop;
		const viewportHeight = scrollContainer.clientHeight;
		const total = xbin.results.length;
		const startIndex = Math.max(0, Math.floor(scrollTop / CROSS_ROW_HEIGHT) - BUFFER);
		const visibleCount = Math.ceil(viewportHeight / CROSS_ROW_HEIGHT);
		const endIndex = Math.min(total, startIndex + visibleCount + BUFFER * 2);

		rowContainer.style.transform = `translateY(${startIndex * CROSS_ROW_HEIGHT}px)`;

		const fragment = document.createDocumentFragment();
		for (let i = startIndex; i < endIndex; i++) {
			const result = xbin.results[i];
			if (!result) continue;

			const row = document.createElement("div");
			row.className = "cls-row cls-cross-row";
			if (i === selectedIndex) row.classList.add("cls-row-active");
			row.style.height = `${CROSS_ROW_HEIGHT}px`;
			row.title = `${result.match} in ${result.binaryName}`;

			const nameSpan = document.createElement("span");
			nameSpan.className = "cls-cross-name";
			nameSpan.textContent = result.match;
			row.appendChild(nameSpan);

			const binSpan = document.createElement("span");
			binSpan.className = "cls-cross-binary";
			binSpan.textContent = `${result.binaryName}  [${binaryTypeBadge(result.binaryType)}]`;
			row.appendChild(binSpan);

			row.addEventListener("click", () => activateCrossResult(i));
			row.addEventListener("contextmenu", (event) => {
				showContextMenu(event, [
					{ label: "Copy type name", action: () => copyText(result.match, "Copied type name") }
				]);
			});
			fragment.appendChild(row);
		}
		rowContainer.innerHTML = "";
		rowContainer.appendChild(fragment);
	}

	function activateCrossResult(index: number): void {
		const result = xbin.results[index];
		if (!result) return;
		const dropdown = document.getElementById("binary-dropdown") as HTMLSelectElement | null;
		const sameBinary = !dropdown || dropdown.value === String(result.binaryIndex);

		if (sameBinary) {
			const type = findSwiftType(allTypes, result);
			if (!type) return;
			selectAndRevealType(type);
		} else if (dropdown) {
			pendingSwiftSelect = result;
			dropdown.value = String(result.binaryIndex);
			dropdown.dispatchEvent(new Event("change", { bubbles: true }));
		}
	}

	function renderVisibleRows(): void {
		if (xbin.active) {
			renderCrossBinaryRows();
			return;
		}

		const scrollTop = scrollContainer.scrollTop;
		const viewportHeight = scrollContainer.clientHeight;
		const total = filteredTypes.length;
		const startIndex = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - BUFFER);
		const visibleCount = Math.ceil(viewportHeight / ROW_HEIGHT);
		const endIndex = Math.min(total, startIndex + visibleCount + BUFFER * 2);

		rowContainer.style.transform = `translateY(${startIndex * ROW_HEIGHT}px)`;

		const fragment = document.createDocumentFragment();
		for (let i = startIndex; i < endIndex; i++) {
			const type = filteredTypes[i];
			if (!type) continue;

			const row = document.createElement("div");
			row.className = "cls-row swift-row";
			if (selectedType === type) row.classList.add("cls-row-active");
			row.style.height = `${ROW_HEIGHT}px`;
			row.title = type.fullName;

			const badge = document.createElement("span");
			badge.className = `swift-kind-badge swift-kind-${type.kind}`;
			badge.textContent = KIND_BADGE[type.kind];
			row.appendChild(badge);

			const name = document.createElement("span");
			name.className = "swift-row-name";
			name.textContent = listTypeName(type.fullName);
			row.appendChild(name);

			const meta = document.createElement("span");
			meta.className = "swift-row-meta";
			if (type.fieldCount > 0) {
				const isEnum = type.kind === "enum";
				meta.textContent = isEnum
					? formatCount(type.fieldCount, "case")
					: formatCount(type.fieldCount, "property", "properties");
				meta.title = isEnum
					? formatCount(type.fieldCount, "enum case")
					: formatCount(type.fieldCount, "stored property", "stored properties");
			}
			row.appendChild(meta);

			row.addEventListener("click", () => {
				selectedIndex = i;
				selectType(type);
			});
			row.addEventListener("contextmenu", (event) => {
				showContextMenu(event, typeMenuItems(type));
			});

			fragment.appendChild(row);
		}
		rowContainer.innerHTML = "";
		rowContainer.appendChild(fragment);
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

	// ── Detail panel ──
	const detailHeader = document.createElement("div");
	detailHeader.className = "cls-detail-header";
	rightPanel.appendChild(detailHeader);

	const detailScroll = document.createElement("div");
	detailScroll.className = "cls-method-scroll swift-detail-scroll";
	rightPanel.appendChild(detailScroll);

	function renderDetail(): void {
		detailHeader.innerHTML = "";
		detailScroll.innerHTML = "";

		if (selectedProtocol) {
			renderProtocolDetail(selectedProtocol);
			return;
		}

		if (!selectedType) {
			const hint = document.createElement("div");
			hint.className = "cls-detail-hint";
			hint.textContent = "Select a Swift type to inspect its stored properties and conformances";
			detailScroll.appendChild(hint);
			return;
		}

		const type = selectedType;

		const heading = document.createElement("h3");
		heading.className = "cls-detail-name swift-detail-name";
		const badge = document.createElement("span");
		badge.className = `swift-kind-badge swift-kind-${type.kind}`;
		badge.textContent = KIND_BADGE[type.kind];
		heading.appendChild(badge);
		heading.appendChild(document.createTextNode(type.fullName));
		heading.addEventListener("contextmenu", (event) => {
			showContextMenu(event, typeMenuItems(type));
		});
		detailHeader.appendChild(heading);

		const meta = document.createElement("div");
		meta.className = "cls-detail-count";
		const parts = [type.kind, type.module || "(no module)"];
		if (type.generic) parts.push("generic");
		if (type.instanceSize !== undefined) parts.push(`${formatSize(type.instanceSize)} instance`);
		if (type.classSize !== undefined) parts.push(`${formatSize(type.classSize)} class object`);
		meta.textContent = parts.join(" \u00B7 ");
		detailHeader.appendChild(meta);

		if (type.descriptorAddress || type.metadataAddress) {
			const addresses = document.createElement("div");
			addresses.className = "swift-detail-addresses";
			if (type.descriptorAddress) {
				const descriptor = document.createElement("span");
				descriptor.textContent = `descriptor ${type.descriptorAddress}`;
				descriptor.title = "Copy descriptor address";
				descriptor.addEventListener("click", () => copyText(type.descriptorAddress!, "Copied address"));
				addresses.appendChild(descriptor);
			}
			if (type.metadataAddress) {
				const metadata = document.createElement("span");
				metadata.textContent = `metadata ${type.metadataAddress}`;
				metadata.title = "Copy metadata address";
				metadata.addEventListener("click", () => copyText(type.metadataAddress!, "Copied address"));
				addresses.appendChild(metadata);
			}
			detailHeader.appendChild(addresses);
		}

		const superclass = type.superclass;
		if (superclass) {
			const superLine = document.createElement("div");
			superLine.className = "cls-detail-protos";
			const label = document.createElement("span");
			label.className = "cls-detail-protos-label";
			label.textContent = "Inherits:";
			superLine.appendChild(label);
			const superclassType =
				allTypes.find((candidate) => candidate.fullName === superclass) ??
				allTypes.find(
					(candidate) =>
						candidate.kind === "class" && candidate.name === superclass && candidate.module === type.module
				);
			const badge = document.createElement("span");
			badge.className = "cls-proto-badge";
			badge.textContent = superclass;
			if (superclassType) {
				badge.title = `Select ${superclass}`;
				badge.addEventListener("click", () => selectAndRevealType(superclassType));
			}
			badge.addEventListener("contextmenu", (event) => {
				showContextMenu(event, [
					{
						label: "Copy superclass name",
						action: () => copyText(superclass, "Copied superclass name")
					}
				]);
			});
			superLine.appendChild(badge);
			detailHeader.appendChild(superLine);
		}

		const conformances = allConformances.filter((c) => c.typeDescriptorAddress === type.descriptorAddress);
		if (conformances.length > 0) {
			const protoLine = document.createElement("div");
			protoLine.className = "cls-detail-protos";
			const label = document.createElement("span");
			label.className = "cls-detail-protos-label";
			label.textContent = "Conforms to:";
			protoLine.appendChild(label);
			for (const { protocolName, protocolDescriptorAddress } of conformances) {
				const protoBadge = document.createElement("span");
				protoBadge.className = "cls-proto-badge";
				protoBadge.textContent = protocolName;
				protoBadge.title = `View ${protocolName}`;
				protoBadge.addEventListener("click", () => {
					const protocol = protocolDescriptorAddress && protocolByAddress.get(protocolDescriptorAddress);
					if (protocol) selectProtocol(protocol);
				});
				protoBadge.addEventListener("contextmenu", (event) => {
					showContextMenu(event, [
						{
							label: "Copy protocol name",
							action: () => copyText(protocolName, "Copied protocol name")
						}
					]);
				});
				protoLine.appendChild(protoBadge);
			}
			detailHeader.appendChild(protoLine);
		}

		const fieldsTitle = document.createElement("div");
		fieldsTitle.className = "swift-section-title";
		fieldsTitle.textContent =
			type.kind === "enum"
				? `${plural(type.fields.length, "Case")} (${type.fields.length})`
				: `${plural(type.fields.length, "Stored property", "Stored properties")} (${type.fields.length})`;
		detailScroll.appendChild(fieldsTitle);

		if (type.fields.length === 0) {
			const none = document.createElement("div");
			none.className = "swift-empty-line";
			none.textContent = type.kind === "enum" ? "No enum cases." : "No stored properties.";
			detailScroll.appendChild(none);
		} else {
			const list = document.createElement("div");
			list.className = "swift-field-list";
			for (const field of type.fields) {
				const row = document.createElement("div");
				row.className = "swift-field-row";
				const fieldName = document.createElement("span");
				fieldName.className = "swift-field-name";
				fieldName.textContent = field.name;
				row.appendChild(fieldName);

				const fieldType = document.createElement("span");
				fieldType.className = "swift-field-type";
				fieldType.textContent = field.type ?? "";
				row.appendChild(fieldType);

				if (field.offset !== undefined) {
					const offset = document.createElement("span");
					offset.className = "swift-field-offset";
					offset.textContent = `+${field.offset}`;
					offset.title = `Offset ${formatCount(field.offset, "byte")}`;
					row.appendChild(offset);
				}

				if (field.indirect) {
					const indirect = document.createElement("span");
					indirect.className = "swift-field-indirect";
					indirect.textContent = "indirect";
					row.appendChild(indirect);
				}

				row.title = field.type ? `${field.name}: ${field.type}` : field.name;
				row.addEventListener("dblclick", () => {
					copyText(field.type ? `${field.name}: ${field.type}` : field.name, "Copied field");
				});
				row.addEventListener("contextmenu", (event) => {
					showContextMenu(event, fieldMenuItems(field));
				});
				list.appendChild(row);
			}
			detailScroll.appendChild(list);
		}

		const prefix = `${type.fullName}.`;
		const nested = allTypes.filter(
			(candidate) =>
				candidate.fullName.startsWith(prefix) &&
				!candidate.fullName.slice(prefix.length).includes(".") &&
				(!candidate.parentAddress || candidate.parentAddress === type.descriptorAddress)
		);
		if (nested.length > 0) {
			const nestedTitle = document.createElement("div");
			nestedTitle.className = "swift-section-title";
			nestedTitle.textContent = `${plural(nested.length, "Nested type")} (${nested.length})`;
			detailScroll.appendChild(nestedTitle);

			const nestedList = document.createElement("div");
			nestedList.className = "swift-nested-list";
			for (const child of nested) {
				const item = document.createElement("button");
				item.className = "swift-nested-item";
				const childBadge = document.createElement("span");
				childBadge.className = `swift-kind-badge swift-kind-${child.kind}`;
				childBadge.textContent = KIND_BADGE[child.kind];
				item.appendChild(childBadge);
				item.appendChild(document.createTextNode(child.name));
				item.addEventListener("click", () => selectAndRevealType(child));
				item.addEventListener("contextmenu", (event) => {
					showContextMenu(event, typeMenuItems(child));
				});
				nestedList.appendChild(item);
			}
			detailScroll.appendChild(nestedList);
		}

		methodsSection(type);
		witnessTablesSection(conformances);
	}

	function renderProtocolDetail(protocol: SwiftProtocol): void {
		const heading = document.createElement("h3");
		heading.className = "cls-detail-name swift-detail-name";
		const badge = document.createElement("span");
		badge.className = "swift-kind-badge swift-kind-protocol";
		badge.textContent = "P";
		heading.appendChild(badge);
		heading.appendChild(document.createTextNode(protocol.fullName));
		heading.addEventListener("contextmenu", (event) => {
			showContextMenu(event, protocolMenuItems(protocol));
		});
		detailHeader.appendChild(heading);

		const meta = document.createElement("div");
		meta.className = "cls-detail-count";
		meta.textContent =
			`protocol \u00B7 ${protocol.module || "(no module)"} \u00B7 ` +
			formatCount(protocol.requirementCount, "requirement");
		detailHeader.appendChild(meta);

		if (protocol.descriptorAddress) {
			const addresses = document.createElement("div");
			addresses.className = "swift-detail-addresses";
			const descriptor = document.createElement("span");
			descriptor.textContent = `descriptor ${protocol.descriptorAddress}`;
			descriptor.title = "Copy descriptor address";
			descriptor.addEventListener("click", () => copyText(protocol.descriptorAddress!, "Copied address"));
			addresses.appendChild(descriptor);
			detailHeader.appendChild(addresses);
		}

		const title = document.createElement("div");
		title.className = "swift-section-title";
		title.textContent = `${plural(protocol.conformingTypes.length, "Conforming type")} (${protocol.conformingTypes.length})`;
		detailScroll.appendChild(title);

		if (protocol.conformingTypes.length === 0) {
			const none = document.createElement("div");
			none.className = "swift-empty-line";
			none.textContent = "No in-binary conforming types were resolved.";
			detailScroll.appendChild(none);
		} else {
			conformingTypesList(protocol);
		}

		requirementsSection(protocol);
	}

	function conformingTypesList(protocol: SwiftProtocol): void {
		const conformances = allConformances.filter((c) => c.protocolDescriptorAddress === protocol.descriptorAddress);
		const list = document.createElement("div");
		list.className = "swift-nested-list";
		for (const conformance of conformances) {
			const type = typeByAddress.get(conformance.typeDescriptorAddress);
			const item = document.createElement("button");
			item.className = "swift-nested-item";
			if (type) {
				const typeBadge = document.createElement("span");
				typeBadge.className = `swift-kind-badge swift-kind-${type.kind}`;
				typeBadge.textContent = KIND_BADGE[type.kind];
				item.appendChild(typeBadge);
			}
			item.appendChild(document.createTextNode(conformance.typeName));
			const table = conformance.witnessTable;
			if (table?.address) {
				const witness = document.createElement("span");
				witness.className = "swift-conforming-witness";
				witness.textContent = table.address;
				item.appendChild(witness);
			} else if (table?.lazy) {
				const witness = document.createElement("span");
				witness.className = "swift-conforming-witness";
				witness.textContent = "lazy";
				item.appendChild(witness);
			}
			if (type) {
				item.addEventListener("click", () => selectAndRevealType(type));
			}
			item.addEventListener("contextmenu", (event) => {
				showContextMenu(event, conformanceMenuItems(conformance));
			});
			list.appendChild(item);
		}
		detailScroll.appendChild(list);
	}

	function selectType(type: SwiftType): void {
		selectedType = type;
		selectedProtocol = null;
		clearProtocolHighlight();
		renderDetail();
		renderVisibleRows();
	}

	/** Select a type reached from the detail pane and reveal it in the list. */
	function selectAndRevealType(type: SwiftType): void {
		const leavingCrossBinary = xbin.active;
		if (leavingCrossBinary) exitCrossBinaryMode(xbin, leftPanel);

		let index = filteredTypes.indexOf(type);
		if (leavingCrossBinary || index === -1) {
			// Reset filters so the selected type cannot be filtered out of the list.
			kindFilter = "all";
			moduleFilter = "";
			for (const [i, btn] of kindButtons.entries()) {
				btn.classList.toggle("swift-filter-btn--active", KIND_FILTERS[i]?.id === "all");
			}
			moduleDropdown.value = "";
			updateFilterBarDisabled();
			searchBar.setValue("", false);
			filterTerm = "";
			filterRegex = false;
			filterCase = false;
			applyFilters();
			index = filteredTypes.indexOf(type);
		}

		if (index >= 0) {
			setSelection(index);
		} else {
			selectType(type);
		}
	}

	function selectProtocol(protocol: SwiftProtocol): void {
		selectedProtocol = protocol;
		selectedType = null;
		selectedIndex = -1;
		highlightProtocol(protocol);
		renderVisibleRows();
		renderDetail();
	}

	// ── Protocol list ──
	let protocolExpanded = false;
	let protocolHeader: HTMLButtonElement | null = null;
	let protocolList: HTMLDivElement | null = null;
	let protocolItemsBuilt = false;
	const protocolItems = new Map<SwiftProtocol, HTMLDivElement>();

	function buildProtocolItems(): void {
		if (protocolItemsBuilt || !protocolList) return;
		protocolItemsBuilt = true;
		for (const protocol of data!.protocols) {
			const item = document.createElement("div");
			item.className = "cls-proto-item";
			item.textContent = protocol.fullName;
			item.title = `${protocol.fullName} \u2014 ${formatCount(protocol.conformingTypes.length, "conforming type")}`;
			item.addEventListener("click", () => selectProtocol(protocol));
			item.addEventListener("contextmenu", (event) => {
				showContextMenu(event, protocolMenuItems(protocol));
			});
			protocolList.appendChild(item);
			protocolItems.set(protocol, item);
		}
		if (selectedProtocol) {
			protocolItems.get(selectedProtocol)?.classList.add("cls-proto-item-active");
		}
	}

	function highlightProtocol(protocol: SwiftProtocol): void {
		for (const [candidate, el] of protocolItems) {
			el.classList.toggle("cls-proto-item-active", candidate === protocol);
		}
	}

	function clearProtocolHighlight(): void {
		for (const el of protocolItems.values()) {
			el.classList.remove("cls-proto-item-active");
		}
	}

	if (data.protocols.length > 0) {
		const section = document.createElement("div");
		section.className = "cls-proto-section";

		protocolHeader = document.createElement("button");
		protocolHeader.className = "cls-proto-header";
		protocolHeader.textContent = `\u25B6 ${plural(data.protocols.length, "Protocol")} (${data.protocols.length})`;

		protocolList = document.createElement("div");
		protocolList.className = "cls-proto-list";
		protocolList.style.display = "none";

		protocolHeader.addEventListener("click", () => {
			protocolExpanded = !protocolExpanded;
			buildProtocolItems();
			protocolHeader!.textContent = `${protocolExpanded ? "\u25BC" : "\u25B6"} ${plural(data!.protocols.length, "Protocol")} (${data!.protocols.length})`;
			protocolList!.style.display = protocolExpanded ? "block" : "none";
		});

		section.appendChild(protocolHeader);
		section.appendChild(protocolList);
		leftPanel.appendChild(section);
	}

	// ── Keyboard navigation ──
	function listLength(): number {
		return xbin.active ? xbin.results.length : filteredTypes.length;
	}

	function setSelection(next: number): void {
		const total = listLength();
		if (total === 0) return;
		const index = Math.max(0, Math.min(total - 1, next));
		selectedIndex = index;
		const type = xbin.active ? null : filteredTypes[index];
		if (!xbin.active && !type) return;

		const rowHeight = xbin.active ? CROSS_ROW_HEIGHT : ROW_HEIGHT;
		const top = index * rowHeight;
		const bottom = top + rowHeight;
		if (top < scrollContainer.scrollTop) {
			scrollContainer.scrollTop = top;
		} else if (bottom > scrollContainer.scrollTop + scrollContainer.clientHeight) {
			scrollContainer.scrollTop = bottom - scrollContainer.clientHeight;
		}

		if (type) selectType(type);
		else renderVisibleRows();
	}

	function moveSelection(delta: number): void {
		const total = listLength();
		if (total === 0) return;
		if (selectedIndex === -1) {
			setSelection(delta > 0 ? 0 : total - 1);
			return;
		}
		let next = selectedIndex + delta;
		if (next < 0) next = total - 1;
		if (next >= total) next = 0;
		setSelection(next);
	}

	scrollContainer.addEventListener("keydown", (event: KeyboardEvent) => {
		if (listLength() === 0) return;
		const rowHeight = xbin.active ? CROSS_ROW_HEIGHT : ROW_HEIGHT;
		switch (event.key) {
			case "Enter":
				if (xbin.active && selectedIndex >= 0) {
					event.preventDefault();
					activateCrossResult(selectedIndex);
				}
				break;
			case "ArrowDown":
				event.preventDefault();
				moveSelection(1);
				break;
			case "ArrowUp":
				event.preventDefault();
				moveSelection(-1);
				break;
			case "Home":
				event.preventDefault();
				setSelection(0);
				break;
			case "End":
				event.preventDefault();
				setSelection(listLength() - 1);
				break;
			case "PageDown": {
				event.preventDefault();
				const page = Math.max(1, Math.floor(scrollContainer.clientHeight / rowHeight));
				moveSelection(page);
				break;
			}
			case "PageUp": {
				event.preventDefault();
				const page = Math.max(1, Math.floor(scrollContainer.clientHeight / rowHeight));
				moveSelection(-page);
				break;
			}
		}
	});

	searchBar.onEscape = () => scrollContainer.focus();

	// Restore saved search state
	const saved = getSearchState(sessionId, "swift");
	if (saved?.term) {
		searchBar.setValue(saved.term, saved.isRegex, saved.caseSensitive);
	} else {
		searchBar.updateCount(allTypes.length, allTypes.length);
	}

	renderList();
	renderDetail();
	if (isEmpty && !searchBar.getValue()) {
		updateFilterBarDisabled();
		showAllAcrossBinaries(sessionId, "swift", xbin, () => {
			searchBar.updateCount(xbin.results.length, xbin.results.length);
			renderList();
		});
	}

	// Pending selection from a cross-binary click on a different binary.
	if (pendingSwiftSelect) {
		const type = findSwiftType(allTypes, pendingSwiftSelect);
		pendingSwiftSelect = null;
		if (type) {
			selectedIndex = filteredTypes.indexOf(type);
			selectType(type);
			if (selectedIndex >= 0) {
				// Defer so the jump wins over the tab's stored scroll restoration.
				const top = selectedIndex * ROW_HEIGHT;
				requestAnimationFrame(() => {
					scrollContainer.scrollTop = top;
				});
			}
		}
	}
}
