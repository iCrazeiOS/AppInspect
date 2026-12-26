/**
 * Virtualized list of rows of any content, all of one height. For tables of plain text, see DataTable.
 */

import { el } from "../utils/dom";

interface VirtualListOptions<T> {
	role: "tree" | "listbox";
	/** Let the list scroll sideways to rows wider than it, instead of cutting them short. */
	isWide?: boolean;
	renderRow: (row: T) => HTMLElement;
	/** Enter, or a click. */
	onActivate?: (row: T, index: number) => void;
	/** The keyboard moved the selection. */
	onMove?: (row: T) => void;
	/** The second click of a double click, after both have activated the row. */
	onDoubleClick?: (row: T, target: HTMLElement) => void;
	/** Keys the list does not use itself, while a row is selected. */
	onKey?: (key: string, row: T, index: number) => boolean;
}

export const ROW_HEIGHT = 28;
const BUFFER = 20;

let nextListId = 0;

export class VirtualList<T> {
	/** The scroll container. */
	readonly element = el("div", "vl-scroll");
	private readonly spacer = el("div");
	private readonly rowContainer = el("div", "vl-rows");
	private readonly placeholder = el("div", "vl-placeholder hidden");
	private readonly id = `vl-${nextListId++}`;
	private rows: readonly T[] = [];
	private rowHeight = ROW_HEIGHT;
	private selectedIndex = -1;
	private rafId = 0;

	constructor(private readonly options: VirtualListOptions<T>) {
		this.element.tabIndex = 0;
		this.element.setAttribute("role", options.role);
		this.rowContainer.classList.toggle("vl-rows--wide", options.isWide === true);
		this.rowContainer.setAttribute("role", "presentation");
		this.element.append(this.spacer, this.rowContainer, this.placeholder);
		this.element.addEventListener("scroll", () => this.scheduleRender(), { passive: true });
		this.element.addEventListener("keydown", (event) => this.handleKey(event));
		this.element.addEventListener("click", (event) => this.handleClick(event));
		// Also covers a list filled while its tab was hidden, which has no height until shown
		new ResizeObserver(() => this.scheduleRender()).observe(this.element);
	}

	/** Replace the rows. The selection stays at its index unless the list goes back to the top. */
	setRows(rows: readonly T[], toTop: boolean, rowHeight = ROW_HEIGHT): void {
		this.rows = rows;
		this.rowHeight = rowHeight;
		if (toTop) this.selectedIndex = -1;
		else this.selectedIndex = Math.min(this.selectedIndex, rows.length - 1);
		this.spacer.style.height = `${rows.length * rowHeight}px`;
		if (toTop) this.element.scrollTop = 0;
		this.render();
	}

	/** Show a message over the list, or with null the rows. */
	setPlaceholder(content: HTMLElement | null): void {
		this.placeholder.classList.toggle("hidden", content === null);
		this.placeholder.replaceChildren(...(content ? [content] : []));
	}

	focus(): void {
		this.element.focus();
	}

	/** Select a row and scroll to it, or with -1 clear the selection. */
	select(index: number, isRevealed = true): void {
		if (index < -1 || index >= this.rows.length) return;
		this.selectedIndex = index;
		if (index >= 0 && isRevealed) {
			const top = index * this.rowHeight;
			const bottom = top + this.rowHeight;
			if (top < this.element.scrollTop) this.element.scrollTop = top;
			else if (bottom > this.element.scrollTop + this.element.clientHeight) {
				this.element.scrollTop = bottom - this.element.clientHeight;
			}
		}
		this.render();
	}

	/** Draw the rows in view again, after what they show has changed. */
	render(): void {
		const { rowHeight } = this;
		const start = Math.max(0, Math.floor(this.element.scrollTop / rowHeight) - BUFFER);
		const end = Math.min(this.rows.length, start + Math.ceil(this.element.clientHeight / rowHeight) + BUFFER * 2);
		this.rowContainer.style.transform = `translateY(${start * rowHeight}px)`;
		const elements: HTMLElement[] = [];
		for (let index = start; index < end; index++) {
			const element = this.options.renderRow(this.rows[index]!);
			element.classList.add("vl-row");
			element.style.height = `${rowHeight}px`;
			element.dataset.index = String(index);
			element.id = `${this.id}-${index}`;
			if (this.options.role === "listbox") element.setAttribute("role", "option");
			element.classList.toggle("vl-row--selected", index === this.selectedIndex);
			element.setAttribute("aria-selected", String(index === this.selectedIndex));
			elements.push(element);
		}
		this.rowContainer.replaceChildren(...elements);
		const isRendered = this.selectedIndex >= start && this.selectedIndex < end;
		if (isRendered) this.element.setAttribute("aria-activedescendant", `${this.id}-${this.selectedIndex}`);
		else this.element.removeAttribute("aria-activedescendant");
	}

	private handleClick(event: MouseEvent): void {
		const target = event.target as HTMLElement;
		const index = Number(target.closest<HTMLElement>("[data-index]")?.dataset.index ?? -1);
		const row = this.rows[index];
		if (row === undefined) return;
		this.focus();
		this.selectedIndex = index;
		this.render();
		this.options.onActivate?.(row, index);
		if (event.detail === 2) this.options.onDoubleClick?.(row, target);
	}

	private handleKey(event: KeyboardEvent): void {
		if (event.metaKey || event.ctrlKey || event.altKey || this.rows.length === 0) return;
		const last = this.rows.length - 1;
		const page = Math.max(1, Math.floor(this.element.clientHeight / this.rowHeight));
		const current = this.selectedIndex;
		const moves: Record<string, () => number> = {
			ArrowDown: () => (current >= last ? 0 : current + 1),
			ArrowUp: () => (current <= 0 ? last : current - 1),
			PageDown: () => Math.min(last, Math.max(0, current) + page),
			PageUp: () => Math.max(0, current - page),
			Home: () => 0,
			End: () => last
		};
		const row = this.rows[current];
		const move = moves[event.key];
		if (move) {
			const next = move();
			this.select(next);
			this.options.onMove?.(this.rows[next]!);
		} else if (row !== undefined && event.key === "Enter") this.options.onActivate?.(row, current);
		else if (row === undefined || !this.options.onKey?.(event.key, row, current)) return;
		event.preventDefault();
	}

	private scheduleRender(): void {
		if (this.rafId) return;
		this.rafId = requestAnimationFrame(() => {
			this.rafId = 0;
			this.render();
		});
	}
}
