/**
 * Virtualized data table component for large datasets: sortable, resizable
 * columns of plain text over a VirtualList.
 */

import { el } from "../utils/dom";
import { loadWidths, saveWidths } from "../utils/layout-store";
import { copyItems, showContextMenu } from "./context-menu";
import { VirtualList } from "./virtual-list";

export interface Column {
	key: string;
	label: string;
	width?: string;
	/** Makes the text a link that does this. */
	onOpen?: (row: TableRow, event: MouseEvent) => void;
}

export type TableRow = Record<string, string | number>;

interface DataTableOptions {
	/** Never cut the last of two columns short, but let it scroll sideways next to the first. */
	isWide?: boolean;
	/** Gives each row a checkbox, which a click, Enter or Space toggles. */
	checks?: {
		isChecked: (row: TableRow) => boolean;
		onToggle: (row: TableRow) => void;
	};
}

/** What a table shows. */
export interface TableView {
	columns: readonly Column[];
	/** Where the column widths are kept in localStorage. */
	storageKey: string;
	rows: TableRow[];
}

function applyWidth(cell: HTMLElement, { width }: Column): void {
	if (width) cell.style.width = width;
	else cell.style.flex = "1";
}

export class DataTable {
	readonly element = el("div", "dt-root");
	private readonly header = el("div", "dt-header");
	private readonly list: VirtualList<TableRow>;

	private columns: Column[] = [];
	private storageKey = "";
	private allData: TableRow[] = [];
	private filteredData: TableRow[] = [];

	private sortKey: string | null = null;
	private sortAsc = true;
	private resizing = false;

	/** Row briefly highlighted after a cross-tab jump. */
	private jumpRow: TableRow | null = null;

	/** Width of the last column of a wide table: that of its longest text, also when that is out of view. */
	private wideWidth = "";

	constructor(private readonly options: DataTableOptions = {}) {
		const { isWide, checks } = options;
		const toggle = (row: TableRow) => {
			checks?.onToggle(row);
			this.render();
		};
		this.list = new VirtualList<TableRow>({
			role: "listbox",
			isWide,
			renderRow: (row) => this.renderRow(row),
			onActivate: checks && toggle,
			onKey: (key, row) => {
				if (!checks || key !== " ") return false;
				toggle(row);
				return true;
			}
		});
		if (checks) this.list.element.setAttribute("aria-multiselectable", "true");
		this.element.append(this.header, this.list.element);
	}

	/** Change the columns, restoring the widths saved for them, and the rows. Filter to show the rows. */
	setView({ columns, storageKey, rows }: TableView): void {
		this.storageKey = storageKey;
		// Once resized, a table saves the width of every column but the last, which fills the rest
		const saved = loadWidths(storageKey);
		this.columns = columns.map((col) => ({ ...col, width: saved ? saved[col.key] : col.width }));
		this.allData = rows;
		this.sortKey = null;
		this.sortAsc = true;
		this.renderHeader();
	}

	/** Persist current column widths to localStorage. */
	private persistWidths(): void {
		const widths: Record<string, string> = {};
		for (const col of this.columns) {
			if (col.width) widths[col.key] = col.width;
		}
		saveWidths(this.storageKey, widths);
	}

	private renderHeader(): void {
		this.header.replaceChildren(
			...this.columns.map((col, index) => {
				const cell = el("div", "dt-hcell heading");
				applyWidth(cell, col);
				cell.appendChild(el("span", undefined, col.label));
				if (this.sortKey === col.key) {
					cell.appendChild(el("span", "dt-sort", this.sortAsc ? "\u25B2" : "\u25BC"));
				}
				cell.addEventListener("click", () => this.handleSort(col.key));

				if (index < this.columns.length - 1) {
					const handle = el("div", "dt-resize-handle");
					handle.addEventListener("mousedown", (e) => {
						e.stopPropagation(); // prevent sort
						e.preventDefault();
						this.startResize(index, cell, e);
					});
					cell.appendChild(handle);
				}
				return cell;
			})
		);
	}

	private renderRow(row: TableRow): HTMLElement {
		const rowEl = el("div", row === this.jumpRow ? "dt-row jump" : "dt-row");
		const { isWide, checks } = this.options;
		for (const col of this.columns) {
			const text = String(row[col.key] ?? "");
			const cell = el("div", "dt-cell", col.onOpen ? "" : text);
			cell.title = text;
			if (text && col.onOpen) {
				const link = el("button", "link", text);
				link.type = "button";
				link.addEventListener("click", (event) => col.onOpen!(row, event));
				cell.appendChild(link);
			}
			applyWidth(cell, col);
			if (isWide) {
				if (col.width) cell.classList.add("dt-cell--pinned");
				else cell.style.minWidth = this.wideWidth;
			}
			if (checks && col === this.columns[0]) {
				const checkbox = el("input", "dt-check");
				checkbox.type = "checkbox";
				checkbox.tabIndex = -1;
				checkbox.checked = checks.isChecked(row);
				rowEl.setAttribute("aria-checked", String(checkbox.checked));
				cell.prepend(checkbox);
			}
			if (text) {
				cell.addEventListener("contextmenu", (event) =>
					showContextMenu(event, copyItems([col.label.toLowerCase(), text]))
				);
			}
			rowEl.appendChild(cell);
		}
		return rowEl;
	}

	private startResize(colIndex: number, headerCell: HTMLElement, e: MouseEvent): void {
		this.resizing = true;
		const startX = e.clientX;
		const startWidth = headerCell.getBoundingClientRect().width;

		// Freeze all non-last columns to their current pixel widths so that
		// resizing one column doesn't cause flex/% neighbours to reflow.
		const headerCells = Array.from(this.header.children) as HTMLElement[];
		const lastCol = this.columns.length - 1;
		for (let i = 0; i < this.columns.length; i++) {
			if (i === lastCol) continue; // last column stays flex
			const hc = headerCells[i];
			if (hc && !this.columns[i]!.width?.endsWith("px")) {
				const px = `${Math.round(hc.getBoundingClientRect().width)}px`;
				this.columns[i]!.width = px;
				hc.style.width = px;
				hc.style.flex = "";
			}
		}
		// Ensure last column is flex
		const lastHc = headerCells[lastCol];
		if (lastHc) {
			this.columns[lastCol]!.width = undefined;
			lastHc.style.width = "";
			lastHc.style.flex = "1";
		}
		// Apply frozen widths to visible data rows too
		this.list.render();

		// Compute max width: total header width minus 50px per other column
		const totalWidth = this.header.getBoundingClientRect().width;
		const maxWidth = totalWidth - 50 * lastCol;

		const handle = headerCell.querySelector(".dt-resize-handle") as HTMLElement | null;
		handle?.classList.add("dt-resizing");

		const prevSelect = document.body.style.userSelect;
		document.body.style.userSelect = "none";

		const clampWidth = (delta: number): number => Math.max(50, Math.min(maxWidth, startWidth + delta));

		const onMouseMove = (ev: MouseEvent): void => {
			const newWidth = clampWidth(ev.clientX - startX);
			const widthStr = `${Math.round(newWidth)}px`;

			headerCell.style.width = widthStr;
			headerCell.style.flex = "";

			for (const row of Array.from(this.list.element.querySelectorAll(".dt-row"))) {
				const cell = row.children[colIndex] as HTMLElement;
				cell.style.width = widthStr;
				cell.style.flex = "";
			}
		};

		const onMouseUp = (ev: MouseEvent): void => {
			document.removeEventListener("mousemove", onMouseMove);
			document.removeEventListener("mouseup", onMouseUp);
			document.body.style.userSelect = prevSelect;
			handle?.classList.remove("dt-resizing");

			const newWidth = clampWidth(ev.clientX - startX);
			this.columns[colIndex]!.width = `${Math.round(newWidth)}px`;
			this.persistWidths();
			this.list.render();

			// Suppress the click event that fires after mouseup on the header cell
			setTimeout(() => {
				this.resizing = false;
			}, 0);
		};

		document.addEventListener("mousemove", onMouseMove);
		document.addEventListener("mouseup", onMouseUp);
	}

	private handleSort(key: string): void {
		if (this.resizing) return;
		this.sortAsc = this.sortKey === key ? !this.sortAsc : true;
		this.sortKey = key;
		this.applySort();
		this.renderHeader();
		this.list.select(-1);
	}

	private applySort(): void {
		if (!this.sortKey) return;
		const key = this.sortKey;
		const direction = this.sortAsc ? 1 : -1;
		this.filteredData.sort((a, b) => {
			const va = a[key] ?? "";
			const vb = b[key] ?? "";
			const order =
				typeof va === "number" && typeof vb === "number" ? va - vb : String(va).localeCompare(String(vb));
			return order * direction;
		});
	}

	/** Show the rows that pass a filter. */
	setFilter(filterFn: (row: TableRow) => boolean, toTop = true): void {
		this.jumpRow = null;
		this.filteredData = this.allData.filter(filterFn);
		this.applySort();
		if (this.options.isWide) {
			const { key } = this.columns[this.columns.length - 1]!;
			const lengths = this.filteredData.map((row) => String(row[key] ?? "").length);
			// Cells are monospace
			this.wideWidth = `calc(${lengths.reduce((a, b) => Math.max(a, b), 0)}ch + 2 * var(--space-m))`;
		}
		this.list.setRows(this.filteredData, toTop);
		if (!toTop) this.list.select(-1);
	}

	/** Draw the rows again, after what is in them has changed. */
	render(): void {
		this.list.render();
	}

	get filteredCount(): number {
		return this.filteredData.length;
	}

	get totalCount(): number {
		return this.allData.length;
	}

	/** Show a message in place of the rows, or with null the rows. */
	setPlaceholder(content: HTMLElement | null): void {
		this.list.setPlaceholder(content);
	}

	/** Select, reveal and focus the first shown row matching `match`; returns true when found. */
	jumpTo(match: (row: TableRow) => boolean): boolean {
		const index = this.filteredData.findIndex(match);
		if (index < 0) return false;
		this.jumpRow = this.filteredData[index]!;
		this.list.select(index);
		this.list.focus();
		setTimeout(() => {
			this.jumpRow = null;
		}, 1600);
		return true;
	}

	/** Focus the rows for keyboard navigation. */
	focus(): void {
		this.list.focus();
	}
}
