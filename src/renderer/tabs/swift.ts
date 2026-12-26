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
import {
	buildButton,
	buildEmptyState,
	buildHint,
	buildStats,
	buildTag,
	CollapsibleList,
	type ContextMenuItem,
	closeContextMenu,
	copyItems,
	Dropdown,
	FilterChips,
	SplitView,
	showContextMenu,
	type Tone,
	TypeList
} from "../components";
import { copyText } from "../utils/clipboard";
import { el } from "../utils/dom";
import { countTitle, formatCount, formatSize, plural } from "../utils/format";

/** The type a search result stands for. Its address decides between types that share a name. */
export function findSwiftType(types: SwiftType[], result: CrossBinarySearchResult): SwiftType | undefined {
	const named = types.filter((type) => type.fullName === result.match);
	return named.find((type) => type.descriptorAddress === result.descriptorAddress) ?? named[0];
}

const KIND_TAGS: Record<SwiftTypeKind | "protocol", { letter: string; tone: Tone }> = {
	class: { letter: "C", tone: "accent" },
	struct: { letter: "S", tone: "green" },
	enum: { letter: "E", tone: "yellow" },
	protocol: { letter: "P", tone: "purple" }
};

const REQUIREMENT_KIND_LABEL: Record<string, string> = {
	"base-protocol": "base protocol",
	"associated-type": "associated type",
	"associated-conformance": "associated conformance"
};

type KindFilter = SwiftTypeKind | "all";

const KIND_FILTERS: { value: KindFilter; label: string }[] = [
	{ value: "all", label: "All" },
	{ value: "class", label: "Classes" },
	{ value: "struct", label: "Structs" },
	{ value: "enum", label: "Enums" }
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

// ── Names and menus ──

function shortMemberName(owner: string, name: string): string {
	const prefix = `${owner}.`;
	return name.startsWith(prefix) ? name.slice(prefix.length) : name;
}

function kindLabel(kind: string): string {
	return REQUIREMENT_KIND_LABEL[kind] ?? kind;
}

/** A field as it would be declared. */
function fieldDeclaration({ name, type }: SwiftField): string {
	return type ? `${name}: ${type}` : name;
}

/** Copies the name without its owner's, and the full name when that is different. */
function copyNameItems(owner: string, name: string | undefined): ContextMenuItem[] {
	const shortName = name && shortMemberName(owner, name);
	return copyItems(["name", shortName], ["full name", name === shortName ? undefined : name]);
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

// ── Rows ──

function buildKindTag(kind: SwiftTypeKind | "protocol"): HTMLElement {
	const { letter, tone } = KIND_TAGS[kind];
	const tag = buildTag(letter, tone);
	tag.classList.add("swift-kind");
	return tag;
}

/** An address that a click copies. */
function buildAddress(address: string, title = "Copy address"): HTMLElement {
	const button = el("button", "link", address);
	button.type = "button";
	button.title = title;
	button.addEventListener("click", () => copyText(address, "Copied address"));
	return button;
}

interface RowOptions {
	/** Position in its table. */
	index?: string;
	address?: HTMLElement;
	name: string;
	type?: string;
	tags?: (string | false | undefined)[];
	/** Lines of the tooltip. */
	tooltip: (string | undefined)[];
	/** Copied with a double click. */
	copy?: string;
	menu?: ContextMenuItem[];
}

function buildRow({ index, address, name, type, tags = [], tooltip, copy, menu }: RowOptions): HTMLElement {
	const row = el("div", "swift-row mono");
	if (index !== undefined) row.appendChild(el("span", "note", index));
	if (address) row.appendChild(address);
	row.appendChild(el("span", "swift-row-name", name));
	if (type !== undefined) row.appendChild(el("span", "swift-row-type", type));
	row.append(...tags.flatMap((tag) => (tag ? [buildTag(tag)] : [])));
	row.title = tooltip.filter(Boolean).join("\n");
	if (copy) row.addEventListener("dblclick", () => copyText(copy));
	if (menu) row.addEventListener("contextmenu", (event) => showContextMenu(event, menu));
	return row;
}

function buildFieldRow(field: SwiftField): HTMLElement {
	const { name, type, offset, indirect } = field;
	const row = buildRow({
		name,
		type: type ?? "",
		tags: [indirect && "indirect"],
		tooltip: [fieldDeclaration(field)],
		copy: fieldDeclaration(field),
		menu: copyItems(
			["name", name],
			["type", type],
			["declaration", type && fieldDeclaration(field)],
			["offset", offset?.toString()]
		)
	});
	if (offset !== undefined) {
		const offsetEl = el("span", "note", `+${offset}`);
		offsetEl.title = `Offset ${formatCount(offset, "byte")}`;
		row.appendChild(offsetEl);
	}
	return row;
}

function buildMethodRow(type: SwiftType, method: SwiftMethod): HTMLElement {
	const { name, address, symbol, slot, kind } = method;
	return buildRow({
		address: buildAddress(address),
		name: shortMemberName(type.fullName, name),
		tags: [
			slot !== undefined && `vtable ${slot}`,
			kind !== "method" && kind,
			method.static && "static",
			method.async && "async",
			method.dynamic && "dynamic"
		],
		tooltip: [name, address, symbol],
		copy: `${address}  ${name}`,
		menu: [...copyNameItems(type.fullName, name), ...copyItems(["address", address], ["symbol", symbol])]
	});
}

function buildRequirementRow(protocol: SwiftProtocol, requirement: SwiftProtocolRequirement): HTMLElement {
	const { index, name, kind, symbol, defaultImplementation: address } = requirement;
	const label = name ?? `requirement ${index}`;
	return buildRow({
		index: `[${index}]`,
		address: address ? buildAddress(address, "Default implementation \u2014 click to copy") : undefined,
		name: shortMemberName(protocol.fullName, label),
		tags: [kindLabel(kind), requirement.instance && "instance", requirement.async && "async"],
		tooltip: [label, address, symbol],
		copy: [address, name].filter(Boolean).join("  "),
		menu: [...copyNameItems(protocol.fullName, name), ...copyItems(["address", address], ["symbol", symbol])]
	});
}

function buildWitnessRow(entry: SwiftWitnessEntry, protocolName: string): HTMLElement {
	const { index, address, name, symbol, kind, mangledName, relative } = entry;
	return buildRow({
		index: `[${index}]`,
		address: address ? buildAddress(address) : el("span", "note", "external"),
		name: witnessDisplayName(entry, protocolName),
		tags: [kind && kindLabel(kind), mangledName && "mangled name", relative && "relative"],
		tooltip: [name ?? "(unnamed)", address ?? "external", symbol],
		copy: [address, symbol ?? name].filter(Boolean).join("  "),
		menu: copyItems(["name", name], ["address", address], ["symbol", symbol])
	});
}

/** One row for a run of witnesses the optimizer replaced with swift_deletedMethodError. */
function buildDeletedRow(run: SwiftWitnessEntry[]): HTMLElement {
	const first = run[0]!.index;
	const last = run[run.length - 1]!.index;
	const kindCounts = new Map<string, number>();
	for (const { kind } of run) {
		const label = kind ? kindLabel(kind) : "unknown";
		kindCounts.set(label, (kindCounts.get(label) ?? 0) + 1);
	}
	const row = buildRow({
		index: first === last ? `[${first}]` : `[${first}\u2013${last}]`,
		name: run.length === 1 ? "Removed by the optimizer" : `${run.length} witnesses removed by the optimizer`,
		tags: [...kindCounts].map(([label, count]) => (count === 1 ? label : `${label} \u00D7${count}`)),
		tooltip: [
			"Dead witness elimination removed these implementations because nothing in this image " +
				"calls them through the protocol. Each slot is bound to swift_deletedMethodError, " +
				"which traps if called."
		]
	});
	row.classList.add("swift-row--deleted");
	return row;
}

function buildWitnessRows(entries: SwiftWitnessEntry[], protocolName: string): HTMLElement[] {
	const rows: HTMLElement[] = [];
	let run: SwiftWitnessEntry[] = [];
	const flush = (): void => {
		if (run.length > 0) rows.push(buildDeletedRow(run));
		run = [];
	};
	for (const entry of entries) {
		if (run.length > 0 && !(entry.deleted && run[run.length - 1]!.index === entry.index - 1)) flush();
		if (entry.deleted) run.push(entry);
		else rows.push(buildWitnessRow(entry, protocolName));
	}
	flush();
	return rows;
}

function buildWitnessTable(conformance: SwiftConformance): HTMLElement[] {
	const { protocolName, witnessTable: table, conditionalRequirements } = conformance;
	if (!table) return [];

	const root = el("details", "swift-rows");
	root.open = !table.lazy;
	const summary = el("summary", "swift-row mono");
	summary.append(
		el("span", "swift-row-name", protocolName),
		el("span", "note", table.address ?? (table.lazy ? "lazy" : "no table"))
	);
	summary.addEventListener("contextmenu", (event) =>
		showContextMenu(
			event,
			copyItems(
				["protocol name", protocolName],
				["table address", table.address],
				["accessor address", table.accessorAddress]
			)
		)
	);

	const info = el("div", "swift-witness-info note");
	if (table.lazy) {
		info.textContent = table.accessorAddress
			? `Runtime-instantiated; lazy accessor at ${table.accessorAddress}.`
			: "Runtime-instantiated; no accessor symbol in this image.";
		info.title = table.accessorName ?? "";
	} else {
		info.textContent = table.name ?? "Statically materialised witness table.";
		info.title = table.name ? [table.address, table.name].filter(Boolean).join("\n") : "";
	}

	const deleted = table.entries.filter((entry) => entry.deleted).length;
	const flags = [
		conformance.retroactive && "retroactive",
		conformance.synthesized && "synthesized",
		conditionalRequirements &&
			`${conditionalRequirements} conditional ${plural(conditionalRequirements, "requirement")}`,
		conformance.resilientWitnesses && "resilient",
		conformance.genericWitnessTable && "generic",
		conformance.typeReferenceKind,
		deleted > 0 && `${deleted} of ${table.entries.length} removed`
	].flatMap((flag) => (flag ? [buildTag(flag)] : []));
	info.append(...flags);

	root.append(summary, info);
	if (table.entries.length > 0) root.append(...buildWitnessRows(table.entries, protocolName));
	else {
		root.appendChild(
			el(
				"div",
				"swift-witness-info note",
				table.lazy ? "No statically materialised entries." : "No witness entries were decoded."
			)
		);
	}
	return [root];
}

/** A heading with rows under it, or `emptyText` when there are none. */
function buildSection(title: string, rows: HTMLElement[], emptyText = ""): HTMLElement[] {
	if (rows.length === 0 && !emptyText) return [];
	const heading = el("h4", "heading", title);
	if (rows.length === 0) return [heading, el("p", "note", emptyText)];
	const list = el("div", "swift-rows");
	list.append(...rows);
	return [heading, list];
}

// ── Main render ──

export function renderSwift(
	container: HTMLElement,
	data: SwiftMetadata,
	sessionId: string,
	binary?: BinaryInfo,
	binaryCount: number = 1,
	isBrowsingOthers = false
): void {
	closeContextMenu();
	container.innerHTML = "";

	const { types, protocols, conformances } = data;
	const isEmpty = types.length === 0 && protocols.length === 0;
	if (isEmpty && !isBrowsingOthers) {
		container.appendChild(
			buildEmptyState({
				icon: "\u{1F9E9}",
				message: data.present
					? "Swift metadata sections are present in this binary, but no types or protocols were decoded."
					: "No Swift types or protocols in this binary.",
				...(binaryCount > 1 && {
					action: {
						label: `Browse Swift types in all ${formatCount(binaryCount, "binary", "binaries")}`,
						onClick: () => renderSwift(container, data, sessionId, binary, binaryCount, true)
					}
				})
			})
		);
		return;
	}

	// Private and local types can share a full name, so conformances are matched by descriptor
	const typeByAddress = new Map(types.map((type) => [type.descriptorAddress, type]));
	const protocolByAddress = new Map(protocols.map((protocol) => [protocol.descriptorAddress, protocol]));

	let kindFilter: KindFilter = "all";
	let moduleFilter = "";
	let isPrefixHidden = loadHideModulePrefix();
	let isAllBinaries = false;

	// ── Header ──
	const wrapper = el("div", "tab-view tab-view--fill");
	if (isEmpty) {
		wrapper.appendChild(el("p", "note", "Swift types of every binary. This one defines none."));
	} else {
		const kindStat = (kind: SwiftTypeKind, singular: string, pluralForm?: string) => {
			const value = types.filter((type) => type.kind === kind).length;
			return { value, label: plural(value, singular, pluralForm) };
		};
		const external = data.unresolvedConformances;
		wrapper.appendChild(
			buildStats(
				{ value: types.length, label: plural(types.length, "Type") },
				kindStat("class", "Class", "Classes"),
				kindStat("struct", "Struct"),
				kindStat("enum", "Enum"),
				{ value: protocols.length, label: plural(protocols.length, "Protocol") },
				{
					value: conformances.length,
					label: plural(conformances.length, "Conformance"),
					title:
						external > 0
							? `${formatCount(external, "additional conformance record")} ${
									external === 1 ? "references" : "reference"
								} protocols in other images and cannot be resolved offline.`
							: undefined
				}
			)
		);
	}
	const split = new SplitView({ storageKey: "panels:swift:left" });
	wrapper.appendChild(split.element);
	container.appendChild(wrapper);

	// ── Filters ──
	const kindChips = new FilterChips<KindFilter>(
		KIND_FILTERS,
		(kind) => kind === kindFilter,
		(kind) => {
			kindFilter = kind;
			typeList.refresh();
		}
	);

	const moduleSelect = buildModuleSelect(types, binary);
	const moduleRoot = el("div", "swift-module");
	moduleRoot.appendChild(moduleSelect);
	const moduleDropdown = new Dropdown(moduleSelect);
	moduleSelect.addEventListener("change", () => {
		moduleFilter = moduleSelect.value;
		updateFilters();
		typeList.refresh();
	});

	const prefixToggle = buildButton("Hide prefix", () => {
		isPrefixHidden = !isPrefixHidden;
		saveHideModulePrefix(isPrefixHidden);
		updateFilters();
		typeList.render();
	});
	const moduleFilters = el("div", "toolbar");
	moduleFilters.append(moduleRoot, prefixToggle);
	const filters = el("div", "swift-filters");
	filters.append(kindChips.element, moduleFilters);

	/** Bring the filters up to date with what they can apply to. */
	function updateFilters(): void {
		const isActive = isPrefixHidden && moduleFilter !== "";
		kindChips.disabled = isAllBinaries;
		moduleDropdown.disabled = isAllBinaries;
		prefixToggle.disabled = isAllBinaries || moduleFilter === "";
		prefixToggle.classList.toggle("btn--accent", isActive);
		prefixToggle.title = isActive
			? "Show the selected module name in type names"
			: moduleFilter
				? "Hide the selected module name from type names"
				: "Select a module to hide its name prefix";
	}

	// ── Lists ──
	function buildTypeRow(type: SwiftType): HTMLElement {
		const row = el("div");
		const isHidden = isPrefixHidden && moduleFilter !== "";
		row.append(
			buildKindTag(type.kind),
			el("span", "type-row-name", isHidden ? shortMemberName(moduleFilter, type.fullName) : type.fullName)
		);
		if (type.fieldCount > 0) {
			const isEnum = type.kind === "enum";
			const fields = isEnum
				? formatCount(type.fieldCount, "case")
				: formatCount(type.fieldCount, "property", "properties");
			row.appendChild(el("span", "note", fields));
		}
		return row;
	}

	const typeList = new TypeList<SwiftType>(split.side, {
		sessionId,
		section: "swift",
		binaryCount,
		nouns: ["type", "types"],
		items: types,
		nameOf: (type) => type.fullName,
		renderRow: buildTypeRow,
		isShown: (type, matches) => {
			if (kindFilter !== "all" && type.kind !== kindFilter) return false;
			if (moduleFilter && type.module !== moduleFilter) return false;
			if (!matches || matches(type.fullName)) return true;
			return type.methods?.some(({ name, symbol }) => matches(name) || (!!symbol && matches(symbol))) ?? false;
		},
		findResult: (result) => findSwiftType(types, result),
		onSelect: (type) => {
			protocolList.select(null);
			showDetail(buildTypeDetail(type));
		},
		filters,
		resetFilters: () => {
			kindFilter = "all";
			moduleFilter = "";
			kindChips.refresh();
			moduleDropdown.value = "";
		},
		onScopeChange: (isAll) => {
			isAllBinaries = isAll;
			updateFilters();
		},
		onLeaveOtherBinaries: isEmpty ? () => renderSwift(container, data, sessionId, binary, binaryCount) : undefined
	});

	const protocolList = new CollapsibleList<SwiftProtocol>({
		title: countTitle(protocols.length, "Protocol"),
		items: protocols,
		nameOf: (protocol) => protocol.fullName,
		tooltipOf: ({ fullName, conformingTypes }) =>
			`${fullName} \u2014 ${formatCount(conformingTypes.length, "conforming type")}`,
		menuOf: (protocol) => copyItems(["protocol name", protocol.fullName]),
		onSelect: openProtocol
	});
	if (protocols.length > 0) split.side.appendChild(protocolList.element);

	function openProtocol(protocol: SwiftProtocol): void {
		typeList.highlight(null);
		protocolList.select(protocol);
		showDetail(buildProtocolDetail(protocol));
	}

	// ── Detail ──
	const detail = el("div", "detail");
	split.main.appendChild(detail);

	function showDetail(elements: HTMLElement[]): void {
		detail.replaceChildren(...elements);
		detail.scrollTop = 0;
	}

	function buildHeading(kind: SwiftTypeKind | "protocol", name: string, facts: string[]): HTMLElement[] {
		const heading = el("h3", "detail-name mono");
		heading.append(buildKindTag(kind), name);
		const menu = copyItems([kind === "protocol" ? "protocol name" : "type name", name]);
		heading.addEventListener("contextmenu", (event) => showContextMenu(event, menu));
		return [heading, el("div", "note", facts.join(" \u00B7 "))];
	}

	/** Addresses in the binary, which a click copies. */
	function buildAddresses(addresses: Record<string, string | undefined>): HTMLElement[] {
		const items = Object.entries(addresses).flatMap(([what, address]) => {
			if (!address) return [];
			const item = el("span", "note mono", `${what} `);
			item.appendChild(buildAddress(address, `Copy ${what} address`));
			return [item];
		});
		if (items.length === 0) return [];
		const row = el("div", "toolbar");
		row.append(...items);
		return [row];
	}

	/** Names after a label, which open what they name when it is in this binary. */
	function buildLinks(label: string, what: string, links: { name: string; onClick?: () => void }[]): HTMLElement[] {
		if (links.length === 0) return [];
		const row = el("div", "tag-list");
		row.appendChild(el("span", "note", label));
		for (const { name, onClick } of links) {
			const tag = buildTag(name, "accent");
			if (onClick) {
				tag.classList.add("tag--clickable");
				tag.title = `View ${name}`;
				tag.addEventListener("click", onClick);
			}
			tag.addEventListener("contextmenu", (event) => showContextMenu(event, copyItems([`${what} name`, name])));
			row.appendChild(tag);
		}
		return [row];
	}

	/** A row for a type, which opens it when it is in this binary. */
	function buildTypeLink(type: SwiftType | undefined, name: string, menu: ContextMenuItem[], note = ""): HTMLElement {
		const row: HTMLElement = el(type ? "button" : "div", "swift-row mono");
		if (type) row.appendChild(buildKindTag(type.kind));
		row.appendChild(el("span", "swift-row-name", name));
		if (note) row.appendChild(el("span", "note", note));
		if (type) row.addEventListener("click", () => typeList.reveal(type));
		row.addEventListener("contextmenu", (event) => showContextMenu(event, menu));
		return row;
	}

	function buildTypeDetail(type: SwiftType): HTMLElement[] {
		const { fullName, superclass, fields, methods = [], descriptorAddress } = type;
		const facts = [type.kind, type.module || "(no module)"];
		if (type.generic) facts.push("generic");
		if (type.instanceSize !== undefined) facts.push(`${formatSize(type.instanceSize)} instance`);
		if (type.classSize !== undefined) facts.push(`${formatSize(type.classSize)} class object`);

		const superclassType =
			superclass &&
			(types.find((candidate) => candidate.fullName === superclass) ??
				types.find(
					({ kind, name, module }) => kind === "class" && name === superclass && module === type.module
				));
		const typeConformances = conformances.filter((c) => c.typeDescriptorAddress === descriptorAddress);
		const prefix = `${fullName}.`;
		const nested = types.filter(
			(candidate) =>
				candidate.fullName.startsWith(prefix) &&
				!candidate.fullName.slice(prefix.length).includes(".") &&
				(!candidate.parentAddress || candidate.parentAddress === descriptorAddress)
		);
		const witnessTables = typeConformances.flatMap(buildWitnessTable);
		const isEnum = type.kind === "enum";

		return [
			...buildHeading(type.kind, fullName, facts),
			...buildAddresses({ descriptor: descriptorAddress, metadata: type.metadataAddress }),
			...buildLinks(
				"Inherits:",
				"superclass",
				superclass
					? [
							{
								name: superclass,
								onClick: superclassType ? () => typeList.reveal(superclassType) : undefined
							}
						]
					: []
			),
			...buildLinks(
				"Conforms to:",
				"protocol",
				typeConformances.map(({ protocolName, protocolDescriptorAddress }) => {
					const protocol = protocolDescriptorAddress && protocolByAddress.get(protocolDescriptorAddress);
					return { name: protocolName, onClick: protocol ? () => openProtocol(protocol) : undefined };
				})
			),
			...buildSection(
				isEnum
					? countTitle(fields.length, "Case")
					: countTitle(fields.length, "Stored property", "Stored properties"),
				fields.map(buildFieldRow),
				isEnum ? "No enum cases." : "No stored properties."
			),
			...buildSection(
				countTitle(nested.length, "Nested type"),
				nested.map((child) => buildTypeLink(child, child.name, copyItems(["type name", child.fullName])))
			),
			...buildSection(
				countTitle(methods.length, "Method"),
				methods.map((method) => buildMethodRow(type, method))
			),
			...(witnessTables.length > 0
				? [el("h4", "heading", countTitle(witnessTables.length, "Witness table")), ...witnessTables]
				: [])
		];
	}

	function buildProtocolDetail(protocol: SwiftProtocol): HTMLElement[] {
		const { fullName, descriptorAddress, conformingTypes, requirements = [] } = protocol;
		const rows = conformances
			.filter((conformance) => conformance.protocolDescriptorAddress === descriptorAddress)
			.map(({ typeName, typeDescriptorAddress, witnessTable: table }) =>
				buildTypeLink(
					typeByAddress.get(typeDescriptorAddress),
					typeName,
					copyItems(["type name", typeName], ["witness table address", table?.address]),
					table?.address ?? (table?.lazy ? "lazy" : "")
				)
			);
		return [
			...buildHeading("protocol", fullName, [
				"protocol",
				protocol.module || "(no module)",
				formatCount(protocol.requirementCount, "requirement")
			]),
			...buildAddresses({ descriptor: descriptorAddress }),
			...buildSection(
				countTitle(conformingTypes.length, "Conforming type"),
				conformingTypes.length > 0 ? rows : [],
				"No in-binary conforming types were resolved."
			),
			...buildSection(
				countTitle(requirements.length, "Requirement"),
				requirements.map((requirement) => buildRequirementRow(protocol, requirement))
			)
		];
	}

	showDetail([buildHint("Select a type to view its stored properties and conformances.")]);
	typeList.start();
}

/** The modules that types are in, with how many each has. */
function buildModuleSelect(types: SwiftType[], binary: BinaryInfo | undefined): HTMLSelectElement {
	const counts = new Map<string, number>();
	for (const { module } of types) counts.set(module, (counts.get(module) ?? 0) + 1);
	const modules = [...counts].sort(([a], [b]) => {
		if (a === "" || b === "") return a === "" ? 1 : -1;
		return a.localeCompare(b);
	});

	// Folder binaries are named by relative path, so compare only the basename.
	const isMainBinary = binary?.type === "main" || binary?.type === "app";
	const mainModule = isMainBinary
		? binary.name
				.split(/[\\/]/)
				.pop()
				?.replace(/\.(?:dylib|so|app|framework|bundle)$/i, "")
				.toLowerCase()
		: undefined;

	const select = el("select");
	select.hidden = true;
	select.setAttribute("aria-label", "Filter by Swift module");
	const addOption = (value: string, label: string): HTMLOptionElement => {
		const option = el("option", undefined, label);
		option.value = value;
		select.appendChild(option);
		return option;
	};
	addOption("", "All modules");
	for (const [module, count] of modules) {
		const isMain = module !== "" && module.toLowerCase() === mainModule;
		const option = addOption(module, `${module || "(no module)"}${isMain ? "\u00A0\u00A0[Main]" : ""}`);
		option.dataset.meta = String(count);
	}
	return select;
}
