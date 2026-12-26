/**
 * Custom dropdown layered over a hidden native <select>. The select stays the
 * source of truth (value, disabled, change events) while an option's
 * `dataset.meta` shows a right-aligned label such as a size or count.
 */

export class Dropdown {
	readonly trigger: HTMLButtonElement;
	private readonly select: HTMLSelectElement;
	private menu: HTMLDivElement | null = null;
	private disabledState = false;

	constructor(select: HTMLSelectElement) {
		this.select = select;

		const trigger = document.createElement("button");
		trigger.type = "button";
		if (select.id) trigger.id = `${select.id}-trigger`;
		trigger.className = "dropdown-trigger";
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
		this.trigger.setAttribute("aria-expanded", "false");
		document.removeEventListener("mousedown", this.onDocumentMouseDown);
		window.removeEventListener("resize", this.onWindowResize);
		if (restoreFocus && hadFocus) this.trigger.focus({ preventScroll: true });
	}

	private render(): void {
		const option = this.select.selectedOptions[0];
		this.trigger.replaceChildren();

		const label = document.createElement("span");
		label.className = "dropdown-trigger-label";
		label.textContent = option?.textContent ?? "";
		this.trigger.appendChild(label);

		const meta = option?.dataset.meta;
		if (meta) {
			const metaEl = document.createElement("span");
			metaEl.className = "dropdown-trigger-meta";
			metaEl.textContent = meta;
			this.trigger.appendChild(metaEl);
		}

		const caret = document.createElement("span");
		caret.className = "dropdown-trigger-caret";
		caret.textContent = "\u25BE";
		caret.setAttribute("aria-hidden", "true");
		this.trigger.appendChild(caret);

		this.trigger.title = option ? [option.textContent, meta].filter(Boolean).join(" \u2014 ") : "";
	}

	private open(): void {
		if (this.disabledState || this.menu || this.select.options.length === 0) return;

		const menu = document.createElement("div");
		menu.className = "dropdown-menu";
		menu.setAttribute("role", "listbox");
		if (this.trigger.id) {
			menu.id = `${this.trigger.id}-menu`;
			this.trigger.setAttribute("aria-controls", menu.id);
		}

		for (const option of Array.from(this.select.options)) {
			const item = document.createElement("button");
			item.type = "button";
			item.className = "dropdown-item";
			item.setAttribute("role", "option");
			const selected = option.value === this.select.value;
			item.setAttribute("aria-selected", String(selected));
			if (selected) item.classList.add("dropdown-item--selected");

			const label = document.createElement("span");
			label.className = "dropdown-item-label";
			label.textContent = option.textContent ?? "";
			item.appendChild(label);
			if (option.dataset.meta) {
				const meta = document.createElement("span");
				meta.className = "dropdown-item-meta";
				meta.textContent = option.dataset.meta;
				item.appendChild(meta);
			}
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

		this.trigger.setAttribute("aria-expanded", "true");
		document.addEventListener("mousedown", this.onDocumentMouseDown);
		window.addEventListener("resize", this.onWindowResize);

		const active =
			menu.querySelector<HTMLButtonElement>(".dropdown-item--selected") ??
			menu.querySelector<HTMLButtonElement>(".dropdown-item");
		active?.focus({ preventScroll: true });
		active?.scrollIntoView({ block: "nearest" });
	}

	private onMenuKeyDown(e: KeyboardEvent, menu: HTMLElement): void {
		const items = Array.from(menu.querySelectorAll<HTMLButtonElement>(".dropdown-item"));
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
