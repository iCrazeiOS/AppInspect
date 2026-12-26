/** A list under a heading that opens and closes it. Starts closed, and builds its items when first opened. */

import { el } from "../utils/dom";
import { type ContextMenuItem, showContextMenu } from "./context-menu";
import { caret } from "./elements";

interface CollapsibleListOptions<T> {
	title: string;
	items: readonly T[];
	nameOf: (item: T) => string;
	tooltipOf?: (item: T) => string;
	menuOf: (item: T) => ContextMenuItem[];
	onSelect: (item: T) => void;
}

export class CollapsibleList<T> {
	readonly element = el("div", "collapsible");
	private readonly header: HTMLButtonElement;
	private readonly list = el("div", "collapsible-list hidden");
	private readonly rows = new Map<T, HTMLElement>();
	private isOpen = false;
	private selected: T | null = null;

	constructor(private readonly options: CollapsibleListOptions<T>) {
		this.header = el("button", "collapsible-header");
		this.header.type = "button";
		this.header.addEventListener("click", () => this.setOpen(!this.isOpen));
		this.element.append(this.header, this.list);
		this.setOpen(false);
	}

	private setOpen(isOpen: boolean): void {
		this.isOpen = isOpen;
		this.header.textContent = `${caret(isOpen)} ${this.options.title}`;
		this.header.setAttribute("aria-expanded", String(isOpen));
		this.list.classList.toggle("hidden", !isOpen);
		if (isOpen && this.rows.size === 0) this.buildRows();
	}

	private buildRows(): void {
		const { items, nameOf, tooltipOf = nameOf, menuOf, onSelect } = this.options;
		for (const item of items) {
			const row = el("div", "collapsible-row mono", nameOf(item));
			row.title = tooltipOf(item);
			row.classList.toggle("collapsible-row--selected", item === this.selected);
			row.addEventListener("click", () => onSelect(item));
			row.addEventListener("contextmenu", (event) => showContextMenu(event, menuOf(item)));
			this.rows.set(item, row);
			this.list.appendChild(row);
		}
	}

	/** Mark an item as selected, opening the list at it, or with null none. */
	select(item: T | null): void {
		const previous = this.selected === null ? undefined : this.rows.get(this.selected);
		previous?.classList.remove("collapsible-row--selected");
		this.selected = item;
		if (item === null) return;
		if (!this.isOpen) this.setOpen(true);
		const row = this.rows.get(item);
		row?.classList.add("collapsible-row--selected");
		row?.scrollIntoView({ block: "nearest" });
	}
}
