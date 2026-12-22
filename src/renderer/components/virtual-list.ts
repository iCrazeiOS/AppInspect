/**
 * Virtualized list of rows of any content, all of one height. For tables of plain text, see DataTable.
 */

interface VirtualListOptions<T> {
	rowHeight: number;
	renderRow: (row: T) => HTMLElement;
	/** Enter, or a click. */
	onActivate?: (row: T, index: number) => void;
	/** The second click of a double click, after both have activated the row. */
	onDoubleClick?: (row: T, target: HTMLElement) => void;
	/** Keys the list does not use itself, while a row is selected. */
	onKey?: (key: string, row: T, index: number) => boolean;
}

const BUFFER = 20;

let nextListId = 0;

export class VirtualList<T> {
	/** The scroll container. */
	readonly element: HTMLElement;
	private readonly spacer = document.createElement("div");
	private readonly rowContainer = document.createElement("div");
	private readonly id = `vl-${nextListId++}`;
	private rows: readonly T[] = [];
	private selectedIndex = -1;
	private rafId = 0;

	constructor(private readonly options: VirtualListOptions<T>) {
		this.element = document.createElement("div");
		this.element.className = "vl-scroll";
		this.element.tabIndex = 0;
		this.element.setAttribute("role", "tree");
		this.spacer.className = "vl-spacer";
		this.rowContainer.className = "vl-rows";
		this.rowContainer.setAttribute("role", "presentation");
		this.element.append(this.spacer, this.rowContainer);
		this.element.addEventListener("scroll", () => this.scheduleRender(), { passive: true });
		this.element.addEventListener("keydown", (event) => this.handleKey(event));
		this.element.addEventListener("click", (event) => this.handleClick(event));
		// Also covers a list filled while its tab was hidden, which has no height until shown
		new ResizeObserver(() => this.scheduleRender()).observe(this.element);
	}

	/** Replace the rows. The selection stays at its index unless the list goes back to the top. */
	setRows(rows: readonly T[], toTop: boolean): void {
		this.rows = rows;
		if (toTop) this.selectedIndex = -1;
		else this.selectedIndex = Math.min(this.selectedIndex, rows.length - 1);
		this.spacer.style.height = `${rows.length * this.options.rowHeight}px`;
		if (toTop) this.element.scrollTop = 0;
		this.render();
	}

	focus(): void {
		this.element.focus();
	}

	select(index: number): void {
		if (index < 0 || index >= this.rows.length) return;
		this.selectedIndex = index;
		const top = index * this.options.rowHeight;
		const bottom = top + this.options.rowHeight;
		if (top < this.element.scrollTop) this.element.scrollTop = top;
		else if (bottom > this.element.scrollTop + this.element.clientHeight) {
			this.element.scrollTop = bottom - this.element.clientHeight;
		}
		this.render();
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
		const page = Math.max(1, Math.floor(this.element.clientHeight / this.options.rowHeight));
		const current = this.selectedIndex;
		const moves: Record<string, () => number> = {
			ArrowDown: () => (current >= last ? 0 : current + 1),
			ArrowUp: () => (current <= 0 ? last : current - 1),
			PageDown: () => Math.min(last, current + page),
			PageUp: () => Math.max(0, current - page),
			Home: () => 0,
			End: () => last
		};
		const row = this.rows[current];
		if (moves[event.key]) this.select(moves[event.key]!());
		else if (row !== undefined && event.key === "Enter") this.options.onActivate?.(row, current);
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

	private render(): void {
		const { rowHeight, renderRow } = this.options;
		const start = Math.max(0, Math.floor(this.element.scrollTop / rowHeight) - BUFFER);
		const end = Math.min(this.rows.length, start + Math.ceil(this.element.clientHeight / rowHeight) + BUFFER * 2);
		this.rowContainer.style.transform = `translateY(${start * rowHeight}px)`;
		const elements: HTMLElement[] = [];
		for (let index = start; index < end; index++) {
			const element = renderRow(this.rows[index]!);
			element.classList.add("vl-row");
			element.style.height = `${rowHeight}px`;
			element.dataset.index = String(index);
			element.id = `${this.id}-${index}`;
			element.classList.toggle("vl-row--selected", index === this.selectedIndex);
			element.setAttribute("aria-selected", String(index === this.selectedIndex));
			elements.push(element);
		}
		this.rowContainer.replaceChildren(...elements);
		const isRendered = this.selectedIndex >= start && this.selectedIndex < end;
		if (isRendered) this.element.setAttribute("aria-activedescendant", `${this.id}-${this.selectedIndex}`);
		else this.element.removeAttribute("aria-activedescendant");
	}
}
