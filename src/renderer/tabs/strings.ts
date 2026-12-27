/**
 * Strings tab: displays extracted string entries with search and filters by
 * section. Supports switching between binary strings, localisation strings and endpoints.
 */

import type { StringsSectionData } from "../../shared/ipc-types";
import type { Endpoint, StringEntry, StringReferences } from "../../shared/types";
import {
	type Column,
	copyItems,
	FilterChips,
	SearchTable,
	Segmented,
	showContextMenu,
	type TableRow
} from "../components";
import { announce, navigateTo, takePendingTarget } from "../navigation";
import { getTabState, setTabState } from "../tab-state";
import { el } from "../utils/dom";
import { binaryLabel } from "../utils/format";
import { resolveFile } from "../utils/security-references";

const BINARY_COLUMNS: Column[] = [
	{ key: "value", label: "String value" },
	{ key: "usedBy", label: "Used by", width: "260px" },
	{ key: "source", label: "Source section", width: "180px" },
	{ key: "offsetHex", label: "Offset", width: "120px" }
];

const LOCALISATION_COLUMNS: Column[] = [
	{ key: "key", label: "Key", width: "25%" },
	{ key: "value", label: "Value" },
	{ key: "language", label: "Language", width: "100px" },
	{ key: "file", label: "File", width: "30%" }
];

const ENDPOINT_COLUMNS: Column[] = [
	{ key: "host", label: "Host", width: "260px" },
	{ key: "value", label: "Endpoint" },
	{ key: "foundIn", label: "Found in", width: "240px" }
];

const ENDPOINT_KINDS: Record<Endpoint["kind"], string> = {
	url: "URLs",
	scheme: "URL schemes",
	domain: "Associated domains"
};

type Mode = "binary" | "localisation" | "endpoints";

interface StringRow extends Record<string, string | number> {
	value: string;
	/** Names of the sections the string is in, separated by ", ". */
	source: string;
	offset: number;
	offsetHex: string;
	/** The first function that uses it, and how many more do. */
	usedBy: string;
}

interface EndpointRow extends Record<string, string | number> {
	kind: Endpoint["kind"];
	host: string;
	value: string;
	foundIn: string;
	/** Position in the list of endpoints. */
	index: number;
}

/** Most functions a menu offers for one string. */
const MAX_LISTED_FUNCTIONS = 20;

export interface StringsView {
	/** Merge newly found or changed entries into the current table. */
	addEntries(entries: readonly StringEntry[]): void;
}

function splitSections(source: string): string[] {
	return source.split(", ").filter(Boolean);
}

function makeRow({ value, sectionSource = "", offset }: StringEntry): StringRow {
	const offsetHex = `0x${(offset >>> 0).toString(16).padStart(4, "0")}`;
	return { value, source: sectionSource, offset, offsetHex, usedBy: "" };
}

export function renderStrings(
	container: HTMLElement,
	{ binary: binaryEntries, localisation: localisationEntries }: StringsSectionData["data"],
	binaryCount: number = 1,
	sessionId: string = ""
): StringsView {
	container.innerHTML = "";

	const binaryRows = binaryEntries.map(makeRow);
	let references: StringReferences | null = null;

	function functionsUsing(row: TableRow): StringReferences["functions"] {
		return (references?.byOffset.get(Number(row.offset)) ?? []).map((index) => references!.functions[index]!);
	}

	function fillUsedBy(row: StringRow): void {
		const [first, ...others] = functionsUsing(row);
		if (first) row.usedBy = others.length > 0 ? `${first.name} +${others.length}` : first.name;
	}

	function openFunction({ symbol, offset }: StringReferences["functions"][number]): void {
		if (symbol !== undefined) navigateTo(sessionId, { sectionTab: "symbols", kind: "symbol", name: symbol });
		else if (offset !== undefined) navigateTo(sessionId, { sectionTab: "hex", kind: "hex", offset });
	}

	/** Go to the function that uses a string, or ask which one. */
	function openUsedBy(row: TableRow, event: MouseEvent): void {
		const functions = functionsUsing(row);
		if (functions.length === 1) {
			openFunction(functions[0]!);
			return;
		}
		const items = functions
			.slice(0, MAX_LISTED_FUNCTIONS)
			.map((fn) => ({ label: fn.name, title: fn.name, action: () => openFunction(fn) }));
		const names = functions.map((fn) => fn.name).join("\n");
		showContextMenu(event, [...items, ...copyItems(["all names", names])]);
	}

	const rowByValue = new Map(binaryRows.map((row) => [row.value, row]));
	const localisationRows = localisationEntries.map(({ key, value, language, file }) => ({
		key,
		value,
		language,
		file
	}));

	/** Sections that strings are in, those with the most strings first. */
	function listSections(): string[] {
		const counts = new Map<string, number>();
		for (const row of binaryRows) {
			for (const section of splitSections(row.source)) counts.set(section, (counts.get(section) ?? 0) + 1);
		}
		return [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([name]) => name);
	}

	// ── State ──
	let mode = getTabState<Mode>(sessionId, "strings", "mode") ?? "binary";
	let isAllBinaries = false;

	let sections = listSections();
	const savedSections = getTabState<string[]>(sessionId, "strings", "sections");
	const knownSections = savedSections?.filter((section) => sections.includes(section));
	// Another binary's sections say nothing about this one
	const activeSections = new Set(
		knownSections && (knownSections.length > 0 || savedSections?.length === 0) ? knownSections : sections
	);

	const languages = [...new Set(localisationRows.map((row) => row.language).filter(Boolean))].sort();
	// Default to English if available, otherwise show all
	const english = languages.filter((language) => /^(en([-_].+)?|english|base)$/i.test(language));
	const activeLanguages = new Set(
		getTabState<string[]>(sessionId, "strings", "languages") ?? (english.length > 0 ? english : languages)
	);

	let endpoints: Endpoint[] = [];
	let endpointRows: EndpointRow[] = [];
	const activeKinds = new Set<string>(Object.keys(ENDPOINT_KINDS));

	// ── Filter chips ──
	const activeFilters = (): Set<string> =>
		mode === "binary" ? activeSections : mode === "endpoints" ? activeKinds : activeLanguages;
	const chips = new FilterChips<string>(
		[],
		(name) => activeFilters().has(name),
		(name) => {
			const active = activeFilters();
			if (!active.delete(name)) active.add(name);
			saveFilters();
			shownSources.clear();
			table.applyFilters();
		}
	);

	function saveFilters(): void {
		if (mode === "endpoints") return;
		setTabState(sessionId, "strings", mode === "binary" ? "sections" : "languages", [...activeFilters()]);
	}

	function updateChips(): void {
		let names = mode === "binary" ? sections : languages;
		if (mode === "endpoints") {
			const kinds = Object.keys(ENDPOINT_KINDS).filter((kind) => endpointRows.some((row) => row.kind === kind));
			names = kinds.length > 1 ? kinds : [];
		}
		chips.setChips(
			names.map((name) => ({
				value: name,
				label: mode === "endpoints" ? ENDPOINT_KINDS[name as Endpoint["kind"]] : name
			}))
		);
		// The filters do not apply to other binaries
		chips.element.classList.toggle("hidden", isAllBinaries || names.length === 0);
	}

	/** Whether strings are shown, by where they are from. There are far fewer sources than strings. */
	const shownSources = new Map<string, boolean>();

	function isSourceShown(source: string): boolean {
		let isShown = shownSources.get(source);
		if (isShown === undefined) {
			const names = splitSections(source);
			isShown = names.length === 0 || names.some((name) => activeSections.has(name));
			shownSources.set(source, isShown);
		}
		return isShown;
	}

	// ── Table ──
	const binaryColumns = BINARY_COLUMNS.map((column) =>
		column.key === "usedBy" ? { ...column, onOpen: openUsedBy } : column
	);
	const endpointColumns = ENDPOINT_COLUMNS.map((column) =>
		column.key === "foundIn" ? { ...column, onOpen: openEndpoint } : column
	);
	const views: Record<Mode, () => ConstructorParameters<typeof SearchTable>[0]["view"]> = {
		binary: () => ({
			columns: binaryColumns,
			storageKey: "cols:strings:binary",
			rows: binaryRows,
			searchKeys: ["value"]
		}),
		localisation: () => ({
			columns: LOCALISATION_COLUMNS,
			storageKey: "cols:strings:localisation",
			rows: localisationRows,
			searchKeys: ["key", "value"]
		}),
		endpoints: () => ({
			columns: endpointColumns,
			storageKey: "cols:strings:endpoints",
			rows: endpointRows,
			searchKeys: ["value", "host"],
			nouns: ["endpoint", "endpoints"]
		})
	};

	updateChips();
	const table = new SearchTable({
		sessionId,
		section: "strings",
		binaryCount,
		nouns: ["string", "strings"],
		view: views[mode](),
		crossView: {
			columns: [
				{ key: "value", label: "String value" },
				{ key: "binary", label: "Binary", width: "280px" }
			],
			toRow: ({ match, binaryName, binaryType }) => ({
				value: match,
				binary: binaryLabel(binaryName, binaryType)
			})
		},
		filters: chips.element,
		isShown: ({ source, language, kind }) => {
			if (kind !== undefined) return activeKinds.has(String(kind));
			if (source !== undefined) return isSourceShown(String(source));
			return !language || activeLanguages.has(String(language));
		},
		onScopeChange: (isAll) => {
			isAllBinaries = isAll;
			updateChips();
		}
	});

	function switchMode(next: Mode): void {
		mode = next;
		setTabState(sessionId, "strings", "mode", mode);
		updateChips();
		table.setView(views[mode]());
		if (mode === "endpoints") void loadEndpoints();
	}

	const wrapper = el("div", "tab-view tab-view--fill");
	const modes = new Segmented<Mode>(
		[
			{ value: "binary", label: "Binary" },
			...(localisationEntries.length > 0 ? [{ value: "localisation" as const, label: "Localisations" }] : []),
			{ value: "endpoints", label: "Endpoints" }
		],
		mode,
		switchMode
	);
	const toolbar = el("div", "toolbar");
	toolbar.appendChild(modes.element);
	wrapper.append(toolbar, table.element);
	container.appendChild(wrapper);

	async function loadEndpoints(): Promise<void> {
		try {
			endpoints = await window.api.getEndpoints(sessionId);
		} catch (err) {
			console.error("[AppInspect] Failed to list endpoints:", err);
			return;
		}
		endpointRows = endpoints.map(({ kind, host = "", value, source = "Binary strings" }, index) => ({
			kind,
			host,
			value,
			foundIn: source,
			index
		}));
		if (mode !== "endpoints") return;
		updateChips();
		table.setView(views.endpoints());
	}
	if (mode === "endpoints") void loadEndpoints();

	async function loadReferences(): Promise<void> {
		try {
			references = await window.api.getStringReferences(sessionId);
		} catch (err) {
			console.error("[AppInspect] Failed to find where strings are used:", err);
			return;
		}
		for (const row of binaryRows) fillUsedBy(row);
		table.render();
	}
	void loadReferences();

	function addEntries(entries: readonly StringEntry[]): void {
		if (entries.length === 0) return;
		for (const entry of entries) {
			const row = makeRow(entry);
			fillUsedBy(row);
			const existing = rowByValue.get(entry.value);
			if (existing) Object.assign(existing, row);
			else {
				binaryRows.push(row);
				rowByValue.set(entry.value, row);
			}
		}
		// Show the strings of a new section, unless some sections were hidden
		const wasAllActive = sections.every((section) => activeSections.has(section));
		sections = listSections();
		if (wasAllActive) for (const section of sections) activeSections.add(section);
		shownSources.clear();
		if (mode !== "binary" || isAllBinaries) return;
		updateChips();
		table.applyFilters(false);
	}

	/** Select a string, showing it if it is hidden. */
	function showString({ offset, value }: { offset?: number; value?: string }): void {
		// The saved mode, search or filters may hide the row.
		if (mode !== "binary") {
			modes.select("binary");
			switchMode("binary");
		}
		table.setSearch("");

		const isTarget = (row: Record<string, string | number>): boolean =>
			offset !== undefined ? row.offset === offset : row.value === value;
		const row = binaryRows.find(isTarget);
		if (!row) {
			if (offset !== undefined) navigateTo(sessionId, { sectionTab: "hex", kind: "hex", offset });
			else announce("String not found in this binary");
			return;
		}

		if (!isSourceShown(row.source)) {
			for (const section of splitSections(row.source)) activeSections.add(section);
			saveFilters();
			shownSources.clear();
			chips.refresh();
			table.applyFilters();
		}
		// Defer so the tab's stored scroll restore cannot clobber the jump.
		requestAnimationFrame(() => {
			if (table.jumpTo(isTarget)) announce("Opened string in Strings");
		});
	}

	/** Go to where an endpoint was found. */
	function openEndpoint(row: TableRow): void {
		const { kind, source, path, offset } = endpoints[Number(row.index)]!;
		if (kind === "scheme") navigateTo(sessionId, { sectionTab: "infoPlist", kind: "section" });
		else if (kind === "domain") navigateTo(sessionId, { sectionTab: "entitlements", kind: "section" });
		else if (source !== undefined) navigateTo(sessionId, resolveFile(path ?? source));
		else showString({ offset });
	}

	// ── Cross-tab jump from a Security finding ──
	const target = takePendingTarget(sessionId, "strings");
	if (target?.kind === "string") showString(target);
	return { addEntries };
}
