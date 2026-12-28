/**
 * Symbols tab: displays symbol table entries with search and a filter by type.
 */

import type { SymbolEntry } from "../../shared/types";
import { type Column, type FilterChip, FilterChips, SearchTable } from "../components";
import { announce, takePendingTarget } from "../navigation";
import { getTabState, setTabState } from "../tab-state";
import { el } from "../utils/dom";
import { binaryLabel } from "../utils/format";

type TypeFilter = "all" | SymbolEntry["type"];

const TYPE_FILTERS: FilterChip<TypeFilter>[] = [
	{ value: "all", label: "All" },
	{ value: "exported", label: "Exported", tone: "green", mark: "\u25CF" },
	{ value: "imported", label: "Imported", tone: "accent", mark: "\u25CF" },
	{ value: "local", label: "Local", mark: "\u25CF" }
];

const NAME_COLUMN: Column = { key: "name", label: "Symbol name" };
const RAW_NAME_COLUMN: Column = { key: "nameRaw", label: "Raw name" };
const TYPE_COLUMN: Column = { key: "type", label: "Type", width: "120px" };

export function renderSymbols(
	container: HTMLElement,
	entries: SymbolEntry[],
	binaryCount: number = 1,
	sessionId: string = ""
): void {
	container.innerHTML = "";

	let activeType = getTabState<TypeFilter>(sessionId, "symbols", "type") ?? "all";
	const chips = new FilterChips(
		TYPE_FILTERS,
		(type) => type === activeType,
		(type) => {
			setType(type);
			table.applyFilters();
		}
	);

	function setType(type: TypeFilter): void {
		activeType = type;
		setTabState(sessionId, "symbols", "type", type);
	}

	const table = new SearchTable({
		sessionId,
		section: "symbols",
		binaryCount,
		nouns: ["symbol", "symbols"],
		view: {
			columns: [
				NAME_COLUMN,
				RAW_NAME_COLUMN,
				TYPE_COLUMN,
				{ key: "addressHex", label: "Address", width: "140px" }
			],
			storageKey: "cols:symbols",
			rows: entries.map(({ name, demangled, type, address }) => ({
				name: demangled ?? name,
				nameRaw: name,
				type,
				addressHex: `0x${BigInt(address).toString(16).padStart(8, "0")}`
			})),
			searchKeys: ["name", "nameRaw"]
		},
		crossView: {
			columns: [NAME_COLUMN, TYPE_COLUMN, { key: "binary", label: "Binary", width: "280px" }],
			toRow: ({ match, symbolType, binaryName, binaryType }) => ({
				name: match,
				type: symbolType ?? "local",
				binary: binaryLabel(binaryName, binaryType)
			})
		},
		filters: chips.element,
		isShown: (row) => activeType === "all" || row.type === activeType
	});

	const wrapper = el("div", "tab-view tab-view--fill");
	wrapper.appendChild(table.element);
	container.appendChild(wrapper);

	// ── Cross-tab jump from a Security finding ──
	const target = takePendingTarget(sessionId, "symbols");
	if (target?.kind === "symbol") {
		const { name } = target;
		// A persisted type filter would hide the target row.
		setType("all");
		chips.refresh();
		table.setSearch(name);
		requestAnimationFrame(() => {
			if (table.jumpTo((row) => row.name === name || row.nameRaw === name)) {
				announce("Opened symbol in Symbols");
			} else {
				table.searchBar.focus();
				announce("Symbol not found");
			}
		});
	}
}
