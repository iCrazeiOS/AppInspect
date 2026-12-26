/**
 * Search bar component with regex toggle, debounced input,
 * inline regex error feedback, and result count display.
 */

import { compileSafeRegex, isPotentiallyUnsafeRegex } from "../../shared/safe-regex";
import { el } from "../utils/dom";

/** A small on/off button inside a search input. */
export function buildSearchToggle(label: string, title: string, onClick: () => void): HTMLButtonElement {
	const button = el("button", "sb-toggle", label);
	button.type = "button";
	button.title = title;
	button.addEventListener("click", onClick);
	return button;
}

export class SearchBar {
	private readonly root = el("div", "sb-root");
	private readonly inputWrap = el("div", "sb-input-wrap");
	private readonly input = el("input", "sb-input");
	private readonly caseBtn: HTMLButtonElement;
	private readonly regexBtn: HTMLButtonElement;
	private readonly errorEl = el("span", "sb-error");
	private readonly countEl = el("span");
	private timerId: ReturnType<typeof setTimeout> | null = null;
	private regexMode = false;
	private caseSensitive = false;

	/** Called when the user presses Escape in the search input. */
	onEscape?: () => void;

	private static DEBOUNCE_MS = 200;
	private static DEBOUNCE_REGEX_MS = 400;

	constructor(private readonly onFilter: (term: string, isRegex: boolean, caseSensitive: boolean) => void) {
		const { input } = this;
		input.type = "text";
		input.placeholder = "Search\u2026";
		input.spellcheck = false;
		input.addEventListener("input", () => this.handleInput());
		input.addEventListener("keydown", (e: KeyboardEvent) => {
			if (e.key === "Escape") {
				e.preventDefault();
				input.blur();
				this.onEscape?.();
			}
		});

		this.caseBtn = buildSearchToggle("Aa", "Toggle case sensitivity (on = faster)", () => {
			this.caseSensitive = !this.caseSensitive;
			this.emitFilter();
		});
		this.regexBtn = buildSearchToggle(".*", "Toggle regex mode", () => {
			this.regexMode = !this.regexMode;
			this.emitFilter();
		});
		this.inputWrap.append(el("span", "sb-icon", "\u{1F50D}"), input, this.caseBtn, this.regexBtn);

		const status = el("div", "sb-status");
		status.append(this.errorEl, this.countEl);
		this.root.append(this.inputWrap, status);
	}

	mount(container: HTMLElement): void {
		container.appendChild(this.root);
	}

	private handleInput(): void {
		if (this.timerId !== null) clearTimeout(this.timerId);
		const delay = this.regexMode ? SearchBar.DEBOUNCE_REGEX_MS : SearchBar.DEBOUNCE_MS;
		this.timerId = setTimeout(() => {
			this.timerId = null;
			this.emitFilter();
		}, delay);
	}

	private emitFilter(): void {
		this.caseBtn.classList.toggle("sb-toggle--active", this.caseSensitive);
		this.regexBtn.classList.toggle("sb-toggle--active", this.regexMode);

		const term = this.input.value;
		let error = "";
		if (this.regexMode && term) {
			if (isPotentiallyUnsafeRegex(term)) error = "Pattern too complex";
			else if (compileSafeRegex(term) === null) error = "Invalid regex";
		}
		this.inputWrap.classList.toggle("sb-input-wrap--invalid", error !== "");
		this.errorEl.textContent = error;
		if (!error) this.onFilter(term, this.regexMode, this.caseSensitive);
	}

	/** `unit` is the noun for `total`, e.g. "strings". */
	updateCount(shown: number, total: number, unit: string): void {
		const isEmpty = shown === 0 && total > 0;
		this.countEl.textContent = isEmpty
			? "No matches"
			: `Showing ${shown.toLocaleString()} of ${total.toLocaleString()} ${unit}`;
		this.countEl.classList.toggle("sb-error", isEmpty);
	}

	getValue(): string {
		return this.input.value;
	}

	/** Set the search term, regex mode, and case sensitivity programmatically (e.g. for state restore). */
	setValue(term: string, isRegex: boolean, caseSensitive = this.caseSensitive): void {
		this.input.value = term;
		this.regexMode = isRegex;
		this.caseSensitive = caseSensitive;
		// Emit filter immediately so the tab re-filters
		this.emitFilter();
	}

	/** Report the current search again, e.g. after what it applies to has changed. */
	refresh(): void {
		this.emitFilter();
	}

	/** Append a custom toggle button inside the input wrapper. */
	addToggle(button: HTMLButtonElement): void {
		this.inputWrap.appendChild(button);
	}

	/** Focus the search input element. */
	focus(): void {
		this.input.focus();
	}
}
