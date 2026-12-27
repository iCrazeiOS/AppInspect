/**
 * Collapsible JSON tree viewer with syntax coloring.
 */

import { getTabState, setTabState } from "../tab-state";
import { el } from "../utils/dom";
import { copyItems, showContextMenu } from "./context-menu";
import { caret } from "./elements";

/** Persistence handle so a tree's expanded nodes survive a re-render. */
interface JsonTreeState {
	sessionId: string;
	tabId: string;
	field?: string;
}

export class JsonTree {
	private root: HTMLElement | null = null;
	private data: unknown = null;
	private matcher: ((value: string) => boolean) | null = null;
	private matchCount = 0;
	private nodeCount = 0;
	private state: JsonTreeState | null;
	/** Per-node expansion overrides relative to the default expansion depth. */
	private overrides: Record<string, boolean> = {};

	private static MAX_AUTO_EXPAND_DEPTH = 2;

	constructor(state?: JsonTreeState) {
		this.state = state ?? null;
	}

	private overridesField(): string {
		return this.state?.field ? `${this.state.field}:expanded` : "expanded";
	}

	private persistOverrides(): void {
		if (!this.state) return;
		setTabState(this.state.sessionId, this.state.tabId, this.overridesField(), this.overrides);
	}

	mount(container: HTMLElement): void {
		this.root = el("div", "jt-root");
		container.appendChild(this.root);
	}

	setData(data: unknown): void {
		this.data = data;
		this.render();
	}

	/** Highlight keys and values that match (null clears); returns the number of matching nodes. */
	filter(matcher: ((value: string) => boolean) | null): number {
		this.matcher = matcher;
		this.render();
		return this.matchCount;
	}

	/** Number of nodes in the tree, excluding the root. */
	get totalNodes(): number {
		return this.nodeCount;
	}

	private render(): void {
		if (!this.root) return;
		this.overrides = this.state
			? (getTabState<Record<string, boolean>>(this.state.sessionId, this.state.tabId, this.overridesField()) ??
				{})
			: {};
		this.root.innerHTML = "";
		this.matchCount = 0;
		this.nodeCount = 0;
		if (this.data === undefined) return;
		this.root.appendChild(this.buildNode("root", this.data, 0, "root"));
	}

	private buildNode(key: string, value: unknown, depth: number, path: string): HTMLElement {
		const wrapper = el("div");
		wrapper.style.paddingLeft = `${depth * 16}px`;
		const line = el("div", "jt-line");
		const toggle = el("span", "jt-toggle");
		line.appendChild(toggle);
		wrapper.appendChild(line);
		let isMatch = false;

		/** Append a key or value, marked when it matches the search. */
		const append = (className: string, text: string, searched: string): void => {
			const element = el("span", className, text);
			if (this.matcher?.(searched)) {
				element.classList.add("match");
				isMatch = true;
			}
			line.appendChild(element);
		};

		if (key !== "root") {
			this.nodeCount++;
			append("jt-key", key, key);
			line.appendChild(el("span", "jt-colon", ": "));
		}

		if (value !== null && typeof value === "object") {
			line.appendChild(
				el("span", "note", Array.isArray(value) ? `Array(${value.length})` : `{${Object.keys(value).length}}`)
			);
			const isExpanded = this.overrides[path] ?? depth < JsonTree.MAX_AUTO_EXPAND_DEPTH;
			const children = el("div", isExpanded ? undefined : "hidden");
			// Object.entries gives an array's indexes as its keys
			for (const [childKey, child] of Object.entries(value)) {
				children.appendChild(this.buildNode(childKey, child, depth + 1, `${path}\u0000${childKey}`));
			}
			wrapper.appendChild(children);

			toggle.classList.add("jt-toggle--active");
			toggle.textContent = caret(isExpanded);
			toggle.addEventListener("click", () => {
				const isOpen = !children.classList.toggle("hidden");
				toggle.textContent = caret(isOpen);
				this.overrides[path] = isOpen;
				this.persistOverrides();
			});
		} else {
			append(`jt-${value == null ? "null" : typeof value}`, this.formatValue(value), String(value));
			line.addEventListener("contextmenu", (event) =>
				showContextMenu(event, copyItems(["value", String(value)]))
			);
		}

		if (isMatch) this.matchCount++;
		return wrapper;
	}

	private formatValue(value: unknown): string {
		return typeof value === "string" ? `"${value}"` : String(value);
	}
}
