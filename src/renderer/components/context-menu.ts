/** Shared right-click context menu for list and detail rows. */

import { lockScroll, unlockScroll } from "../utils/scroll-lock";

export interface ContextMenuItem {
	label: string;
	action: () => void;
}

const MENU_CLASS = "context-menu";
const ITEM_CLASS = "context-menu-item";

let activeMenu: HTMLElement | null = null;

function onMouseDown(e: MouseEvent): void {
	if (activeMenu && !activeMenu.contains(e.target as Node)) closeContextMenu();
}

function onKeyDown(e: KeyboardEvent): void {
	if (e.key === "Escape") closeContextMenu();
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
}

export function showContextMenu(event: MouseEvent, items: ContextMenuItem[]): void {
	event.preventDefault();
	closeContextMenu();
	if (items.length === 0) return;

	const menu = document.createElement("div");
	menu.className = MENU_CLASS;
	menu.style.left = `${event.clientX}px`;
	menu.style.top = `${event.clientY}px`;
	for (const item of items) {
		const menuItem = document.createElement("div");
		menuItem.className = ITEM_CLASS;
		menuItem.textContent = item.label;
		menuItem.addEventListener("click", () => {
			closeContextMenu();
			item.action();
		});
		menu.appendChild(menuItem);
	}
	document.body.appendChild(menu);
	activeMenu = menu;
	lockScroll();

	requestAnimationFrame(() => {
		if (!menu.isConnected) return;
		const rect = menu.getBoundingClientRect();
		if (rect.right > window.innerWidth) {
			menu.style.left = `${Math.max(4, window.innerWidth - rect.width - 4)}px`;
		}
		if (rect.bottom > window.innerHeight) {
			menu.style.top = `${Math.max(4, window.innerHeight - rect.height - 4)}px`;
		}
	});

	document.addEventListener("mousedown", onMouseDown);
	document.addEventListener("keydown", onKeyDown);
	window.addEventListener("blur", closeContextMenu);
	window.addEventListener("resize", closeContextMenu);
}
