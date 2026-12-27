/** Shared right-click context menu. */

import { copyText } from "../utils/clipboard";
import { el } from "../utils/dom";
import { lockScroll, unlockScroll } from "../utils/scroll-lock";

export interface ContextMenuItem {
	label: string;
	title?: string;
	action: () => void;
}

/** An item for each text to copy, leaving out those there is no text for: ["name", "foo"] becomes "Copy name". */
export function copyItems(...entries: [what: string, text: string | undefined][]): ContextMenuItem[] {
	return entries.flatMap(([what, text]) =>
		text ? [{ label: `Copy ${what}`, action: () => copyText(text, `Copied ${what}`) }] : []
	);
}

let activeMenu: HTMLElement | null = null;
let onActiveMenuClose: (() => void) | undefined;

function onMouseDown(e: MouseEvent): void {
	if (activeMenu && !activeMenu.contains(e.target as Node)) closeContextMenu();
}

function onKeyDown(e: KeyboardEvent): void {
	if (e.key !== "Escape") return;
	// Not also a dialog that it is in
	e.preventDefault();
	closeContextMenu();
}

export function closeContextMenu(): void {
	if (!activeMenu) return;
	activeMenu.remove();
	activeMenu = null;
	unlockScroll();
	document.removeEventListener("mousedown", onMouseDown);
	document.removeEventListener("keydown", onKeyDown);
	window.removeEventListener("blur", closeContextMenu);
	window.removeEventListener("resize", closeContextMenu);
	onActiveMenuClose?.();
	onActiveMenuClose = undefined;
}

export function showContextMenu(event: MouseEvent, items: ContextMenuItem[], onClose?: () => void): void {
	event.preventDefault();
	closeContextMenu();
	if (items.length === 0) return;

	const menu = el("div", "menu context-menu");
	for (const { label, title, action } of items) {
		const item = el("button", "menu-item");
		item.type = "button";
		item.appendChild(el("span", "menu-item-label", label));
		if (title) item.title = title;
		item.addEventListener("click", () => {
			closeContextMenu();
			action();
		});
		menu.appendChild(item);
	}
	// Nothing outside an open dialog can be seen or clicked
	((event.target as Element).closest("dialog") ?? document.body).appendChild(menu);
	menu.style.left = `${Math.max(4, Math.min(event.clientX, window.innerWidth - menu.offsetWidth - 4))}px`;
	menu.style.top = `${Math.max(4, Math.min(event.clientY, window.innerHeight - menu.offsetHeight - 4))}px`;
	activeMenu = menu;
	onActiveMenuClose = onClose;
	lockScroll();

	document.addEventListener("mousedown", onMouseDown);
	document.addEventListener("keydown", onKeyDown);
	window.addEventListener("blur", closeContextMenu);
	window.addEventListener("resize", closeContextMenu);
}
