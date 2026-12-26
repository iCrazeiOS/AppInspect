/**
 * Panels side by side in one frame: a list on the left, what is selected in it
 * in the middle, and optionally an inspector on the right. Dragging the lines
 * between them resizes the outer panels, which keep their widths.
 */

import { el } from "../utils/dom";
import { loadWidths, saveWidths } from "../utils/layout-store";

/** Match the min-widths of the panels in lists.css. */
const MIN_SIDE = 240;
const MIN_MAIN = 300;

interface SplitViewOptions {
	/** localStorage key for the width of the list. */
	storageKey: string;
	/** localStorage key for the width of the inspector. */
	inspectorKey?: string;
}

export class SplitView {
	readonly element = el("div", "split");
	readonly side = el("div", "split-side");
	readonly main = el("div", "split-main");
	private readonly inspector = el("div", "split-inspector hidden");
	private readonly inspectorHandle: HTMLElement;

	constructor({ storageKey, inspectorKey }: SplitViewOptions) {
		this.element.append(this.side, this.buildHandle(this.side, storageKey, 1), this.main);
		this.inspectorHandle = this.buildHandle(this.inspector, inspectorKey, -1);
		this.inspectorHandle.classList.add("hidden");
		if (inspectorKey) this.element.append(this.inspectorHandle, this.inspector);

		// Keep room for the middle when the window gets smaller
		new ResizeObserver(() => {
			for (const panel of [this.side, this.inspector]) this.clamp(panel);
		}).observe(this.element);
	}

	/** Show an element in the inspector, or with null close it. */
	setInspector(content: HTMLElement | null): void {
		this.inspector.classList.toggle("hidden", content === null);
		this.inspectorHandle.classList.toggle("hidden", content === null);
		this.inspector.replaceChildren(...(content ? [content] : []));
		if (content) this.clamp(this.inspector);
	}

	/** Widest a panel can be with the other one as it is. */
	private maxWidth(panel: HTMLElement): number {
		const other = panel === this.side ? this.inspector : this.side;
		return Math.max(MIN_SIDE, this.element.clientWidth - other.offsetWidth - MIN_MAIN);
	}

	private clamp(panel: HTMLElement): void {
		const max = this.maxWidth(panel);
		if (panel.offsetWidth > max) panel.style.width = `${max}px`;
	}

	/** The line next to a panel. `direction` is that in which dragging it makes the panel wider. */
	private buildHandle(panel: HTMLElement, storageKey: string | undefined, direction: 1 | -1): HTMLElement {
		const handle = el("div", "split-handle");
		if (!storageKey) return handle;
		const saved = loadWidths(storageKey);
		if (saved?.width) panel.style.width = saved.width;

		handle.addEventListener("mousedown", (event) => {
			event.preventDefault();
			const startX = event.clientX;
			const startWidth = panel.offsetWidth;
			const max = this.maxWidth(panel);
			handle.classList.add("split-handle--active");

			const onMove = (move: MouseEvent): void => {
				const width = startWidth + (move.clientX - startX) * direction;
				panel.style.width = `${Math.max(MIN_SIDE, Math.min(max, width))}px`;
			};
			const onUp = (): void => {
				document.removeEventListener("mousemove", onMove);
				document.removeEventListener("mouseup", onUp);
				handle.classList.remove("split-handle--active");
				saveWidths(storageKey, { width: panel.style.width });
			};
			document.addEventListener("mousemove", onMove);
			document.addEventListener("mouseup", onUp);
		});
		return handle;
	}
}
