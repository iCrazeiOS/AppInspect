/**
 * Custom dropdown layered over a hidden native <select>. The select stays the
 * source of truth (value, disabled, change events) while an option's
 * `dataset.meta` shows a right-aligned label such as a size or count, and an
 * <optgroup> puts a heading above its options.
 */

import { el } from "../utils/dom";
import { truncateMiddle } from "../utils/truncate";
import { caret } from "./elements";

let openDropdown: Dropdown | null = null;

/** Close the open dropdown, if any, as when its tab is switched away from. */
export function closeDropdown(): void {
	openDropdown?.close();
}

export class Dropdown {
	readonly trigger: HTMLButtonElement;
	private readonly select: HTMLSelectElement;
	private readonly label = el("span", "dropdown-trigger-label");
	private menu: HTMLDivElement | null = null;
	private disabledState = false;

	constructor(
		select: HTMLSelectElement,
		/** Cut long labels short in the middle, for paths that differ in how they end. */
		private readonly cutsMiddle = false
	) {
		this.select = select;

		const trigger = el("button", "dropdown-trigger");
		trigger.type = "button";
		if (select.id) trigger.id = `${select.id}-trigger`;
		trigger.setAttribute("aria-haspopup", "listbox");
		trigger.setAttribute("aria-expanded", "false");
		const ariaLabel = select.getAttribute("aria-label");
		if (ariaLabel) trigger.setAttribute("aria-label", ariaLabel);
		this.disabledState = select.disabled;
		trigger.disabled = select.disabled;
		this.trigger = trigger;
		select.insertAdjacentElement("afterend", trigger);

		trigger.addEventListener("click", () => {
			if (this.menu) this.close();
			else this.open();
		});
		trigger.addEventListener("keydown", (e) => {
			if (e.key === "ArrowDown" || e.key === "ArrowUp") {
				e.preventDefault();
				e.stopPropagation();
				if (!this.menu) this.open();
			} else if (e.key === "Escape") {
				this.close(true);
			}
		});

		select.addEventListener("change", () => {
			this.close();
			this.render();
		});

		this.render();
		// Also runs when the trigger first gets a size, as when its tab is shown
		if (cutsMiddle) new ResizeObserver(() => this.fitLabel()).observe(trigger);
	}

	get value(): string {
		return this.select.value;
	}

	set value(value: string) {
		this.select.value = value;
		this.close();
		this.render();
	}

	set disabled(disabled: boolean) {
		this.disabledState = disabled;
		this.select.disabled = disabled;
		this.trigger.disabled = disabled;
		if (disabled) this.close();
	}

	/** Refresh the trigger after repopulating the backing select's options. */
	refresh(): void {
		this.close();
		this.render();
	}

	close(restoreFocus = false): void {
		if (!this.menu) return;
		const hadFocus = this.menu.contains(document.activeElement);
		this.menu.remove();
		this.menu = null;
		openDropdown = null;
		this.trigger.setAttribute("aria-expanded", "false");
		document.removeEventListener("mousedown", this.onDocumentMouseDown);
		window.removeEventListener("resize", this.onWindowResize);
		if (restoreFocus && hadFocus) this.trigger.focus({ preventScroll: true });
	}

	private fitLabel(): void {
		this.label.textContent = this.select.selectedOptions[0]?.textContent ?? "";
		if (this.cutsMiddle) truncateMiddle([this.label]);
	}

	private render(): void {
		const option = this.select.selectedOptions[0];
		this.trigger.replaceChildren();

		const caretEl = el("span", "menu-item-meta", caret(true));
		caretEl.setAttribute("aria-hidden", "true");
		const meta = option?.dataset.meta;
		this.trigger.append(this.label, ...(meta ? [el("span", "menu-item-meta", meta)] : []), caretEl);

		this.fitLabel();
		this.trigger.title = option ? [option.textContent, meta].filter(Boolean).join(" \u2014 ") : "";
	}

	private open(): void {
		if (this.disabledState || this.menu || this.select.options.length === 0) return;

		const menu = el("div", "menu");
		menu.setAttribute("role", "listbox");
		if (this.trigger.id) {
			menu.id = `${this.trigger.id}-menu`;
			this.trigger.setAttribute("aria-controls", menu.id);
		}

		for (const option of Array.from(this.select.options)) {
			const group = option.parentElement;
			if (group instanceof HTMLOptGroupElement && option === group.firstElementChild) {
				menu.appendChild(el("div", "menu-heading heading", group.label));
			}
			const item = el("button", "menu-item");
			item.type = "button";
			item.setAttribute("role", "option");
			const selected = option.value === this.select.value;
			item.setAttribute("aria-selected", String(selected));
			if (selected) item.classList.add("menu-item--selected");

			item.appendChild(el("span", "menu-item-label", option.textContent ?? ""));
			if (option.dataset.meta) item.appendChild(el("span", "menu-item-meta", option.dataset.meta));
			item.setAttribute("aria-label", option.textContent ?? "");
			item.title = [option.textContent, option.dataset.meta].filter(Boolean).join(" \u2014 ");

			item.addEventListener("click", () => {
				const value = option.value;
				const changed = value !== this.select.value;
				this.close(true);
				if (changed) {
					this.select.value = value;
					this.select.dispatchEvent(new Event("change", { bubbles: true }));
				}
			});
			menu.appendChild(item);
		}

		menu.addEventListener("keydown", (e) => this.onMenuKeyDown(e, menu));

		this.menu = menu;
		openDropdown = this;
		document.body.appendChild(menu);

		const rect = this.trigger.getBoundingClientRect();
		const spaceBelow = window.innerHeight - rect.bottom - 8;
		const spaceAbove = rect.top - 8;
		const placeAbove = spaceBelow < 200 && spaceAbove > spaceBelow;
		menu.style.left = `${rect.left}px`;
		menu.style.minWidth = `${rect.width}px`;
		menu.style.maxHeight = `${Math.max(120, Math.min(360, placeAbove ? spaceAbove : spaceBelow))}px`;
		if (placeAbove) menu.style.bottom = `${window.innerHeight - rect.top + 4}px`;
		else menu.style.top = `${rect.bottom + 4}px`;

		if (this.cutsMiddle) truncateMiddle(Array.from(menu.querySelectorAll<HTMLElement>(".menu-item-label")));

		this.trigger.setAttribute("aria-expanded", "true");
		document.addEventListener("mousedown", this.onDocumentMouseDown);
		window.addEventListener("resize", this.onWindowResize);

		const active =
			menu.querySelector<HTMLButtonElement>(".menu-item--selected") ??
			menu.querySelector<HTMLButtonElement>(".menu-item");
		active?.focus({ preventScroll: true });
		active?.scrollIntoView({ block: "nearest" });
	}

	private onMenuKeyDown(e: KeyboardEvent, menu: HTMLElement): void {
		const items = Array.from(menu.querySelectorAll<HTMLButtonElement>(".menu-item"));
		const current = items.indexOf(document.activeElement as HTMLButtonElement);
		if (e.key === "ArrowDown" || e.key === "ArrowUp") {
			e.preventDefault();
			e.stopPropagation();
			const delta = e.key === "ArrowDown" ? 1 : -1;
			items[Math.max(0, Math.min(items.length - 1, current + delta))]?.focus();
		} else if (e.key === "Home" || e.key === "End") {
			e.preventDefault();
			e.stopPropagation();
			items[e.key === "Home" ? 0 : items.length - 1]?.focus();
		} else if (e.key === "Escape") {
			e.preventDefault();
			e.stopPropagation();
			this.close(true);
		} else if (e.key === "Tab") {
			this.close(true);
		}
	}

	private readonly onDocumentMouseDown = (e: MouseEvent): void => {
		const target = e.target as Node;
		if (this.menu?.contains(target) || this.trigger.contains(target)) return;
		this.close();
	};

	private readonly onWindowResize = (): void => {
		this.close();
	};
}
