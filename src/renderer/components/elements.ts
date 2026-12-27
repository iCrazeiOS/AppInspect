/** Builders for the small elements that every tab is made of. Styled in index.css. */

import { el } from "../utils/dom";
import { copyItems, showContextMenu } from "./context-menu";

/** Sets a colour; without one an element is grey, or the accent colour when active. */
export type Tone = "accent" | "green" | "red" | "yellow" | "orange" | "purple";

/** `base`, plus the class for a tone when there is one. */
export function toned(base: string, tone?: Tone): string {
	return tone ? `${base} tone-${tone}` : base;
}

export function buildButton(
	label: string,
	onClick: () => void,
	{ variant, title }: { variant?: "accent" | "block" | "icon"; title?: string } = {}
): HTMLButtonElement {
	const button = el("button", variant ? `btn btn--${variant}` : "btn", label);
	button.type = "button";
	if (title) button.title = title;
	button.addEventListener("click", onClick);
	return button;
}

export function buildCard(title: string, ...children: HTMLElement[]): HTMLElement {
	const card = el("section", "card");
	const body = el("div", "card-body");
	body.append(...children);
	card.append(el("h3", "card-title", title), body);
	return card;
}

/** A labelled value in a card. Right-click to copy the value. */
export function buildKV(label: string, value: string | HTMLElement): HTMLElement {
	const row = el("div", "kv");
	row.appendChild(el("span", "kv-label", label));
	if (typeof value === "string") {
		row.appendChild(el("span", "kv-value", value));
		if (value !== "N/A") {
			row.addEventListener("contextmenu", (event) => showContextMenu(event, copyItems(["value", value])));
		}
	} else {
		row.appendChild(value);
	}
	return row;
}

/** Values by their label, as rows of a card. Null leaves the row out. */
export function buildRows(rows: Record<string, string | HTMLElement | null>): HTMLElement[] {
	return Object.entries(rows).flatMap(([label, value]) => (value === null ? [] : [buildKV(label, value)]));
}

/** A status, e.g. "Encrypted". */
export function buildBadge(text: string, tone?: Tone): HTMLElement {
	return el("span", toned("badge", tone), text);
}

/** A name, e.g. a class or a flag. */
export function buildTag(text: string, tone?: Tone): HTMLElement {
	return el("span", toned("tag", tone), text);
}

export function buildTagList(...items: HTMLElement[]): HTMLElement {
	const list = el("div", "tag-list");
	list.append(...items);
	return list;
}

/** The figures at the top of a tab. */
export function buildStats(...stats: { value: string | number; label: string; title?: string }[]): HTMLElement {
	const root = el("div", "stats");
	for (const { value, label, title } of stats) {
		const stat = el("div", "stat");
		if (title) stat.title = title;
		stat.append(el("span", "stat-value", value.toLocaleString()), el("span", "stat-label", label));
		root.appendChild(stat);
	}
	return root;
}

/** A tick or a cross. Shows a dash when the check does not apply, or when `neutralNote` says failing it is fine. */
export function buildCheck(label: string, enabled: boolean | null, neutralNote?: string): HTMLElement {
	const isNeutral = enabled === null || (!enabled && neutralNote !== undefined);
	const row = el("div", "check");
	const mark = enabled ? "\u2713" : isNeutral ? "\u2013" : "\u2717";
	row.append(
		el("span", toned("check-mark", enabled ? "green" : isNeutral ? undefined : "red"), mark),
		el("span", undefined, enabled === null ? `${label}: N/A` : label)
	);
	if (isNeutral && neutralNote) row.title = neutralNote;
	return row;
}

export function buildHint(text: string): HTMLElement {
	return el("div", "hint", text);
}

export function buildLoading(text: string): HTMLElement {
	const root = el("div", "loading");
	root.append(el("div", "spinner"), el("div", "loading-text", text));
	return root;
}

/** Arrow of something that expands. */
export function caret(isOpen: boolean): string {
	return isOpen ? "\u25BE" : "\u25B8";
}

/** Buttons that switch between a few views. */
export class Segmented<T extends string> {
	readonly element = el("div", "segmented");
	private readonly buttons = new Map<T, HTMLButtonElement>();

	constructor(
		options: { value: T; label: string }[],
		private active: T,
		onChange: (value: T) => void
	) {
		for (const { value, label } of options) {
			const button = el("button", "segmented-btn", label);
			button.type = "button";
			button.addEventListener("click", () => {
				if (value === this.active) return;
				this.select(value);
				onChange(value);
			});
			this.buttons.set(value, button);
			this.element.appendChild(button);
		}
		this.select(active);
	}

	/** Mark a view as the active one, without reporting a change. */
	select(value: T): void {
		this.active = value;
		for (const [key, button] of this.buttons) {
			button.classList.toggle("segmented-btn--active", key === value);
			button.setAttribute("aria-pressed", String(key === value));
		}
	}
}

export interface FilterChip<T extends string> {
	value: T;
	label: string;
	tone?: Tone;
	/** Sets --tone to a colour that is not one of the tones. */
	className?: string;
	/** Shown before the label, in the chip's colour. */
	mark?: string;
	count?: number;
	title?: string;
}

/** Chips that filter a list. The owner keeps what is active, in `isActive`, and changes it in `onClick`. */
export class FilterChips<T extends string> {
	readonly element = el("div", "chips");
	private readonly buttons = new Map<T, HTMLButtonElement>();

	constructor(
		chips: FilterChip<T>[],
		private readonly isActive: (value: T) => boolean,
		private readonly onClick: (value: T) => void
	) {
		this.setChips(chips);
	}

	setChips(chips: FilterChip<T>[]): void {
		this.buttons.clear();
		this.element.replaceChildren(
			...chips.map(({ value, label, tone, className, mark, count, title }) => {
				const button = el("button", toned("chip", tone));
				if (className) button.classList.add(className);
				button.type = "button";
				if (title) button.title = title;
				if (mark) button.appendChild(el("span", "chip-mark", mark));
				button.append(label);
				if (count !== undefined) button.appendChild(el("span", "chip-count", count.toLocaleString()));
				button.addEventListener("click", () => {
					this.onClick(value);
					this.refresh();
				});
				this.buttons.set(value, button);
				return button;
			})
		);
		this.refresh();
	}

	/** Show which chips are active. */
	refresh(): void {
		for (const [value, button] of this.buttons) {
			button.classList.toggle("chip--active", this.isActive(value));
			button.setAttribute("aria-pressed", String(this.isActive(value)));
		}
	}

	setCounts(counts: Record<T, number>): void {
		for (const [value, button] of this.buttons) {
			button.querySelector(".chip-count")!.textContent = counts[value].toLocaleString();
		}
	}

	set disabled(disabled: boolean) {
		for (const button of this.buttons.values()) button.disabled = disabled;
	}
}
