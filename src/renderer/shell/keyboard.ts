/** Keyboard shortcuts, and moving through the sidebar with the arrow keys. */

import { activeFileTabId, getActiveFileTab, getOpenFileTabs } from "../file-tabs";
import { getSearchBar } from "../search-state";
import { archSelect, archSelector, binarySelect, binarySelector, chooseImagesButton } from "./binary-selectors";
import { $, sidebarFooter, tabButtons } from "./elements";
import { closeFileTab, openFile, switchFileTab } from "./open-files";
import { focusTabContent, focusWhenRendered, switchSectionTab } from "./section-tabs";

const btnExport = $<HTMLButtonElement>("#btn-export");

document.addEventListener("keydown", (e: KeyboardEvent) => {
	const mod = e.metaKey || e.ctrlKey;

	if (mod && e.key === "f") {
		e.preventDefault();
		const tab = getActiveFileTab();
		if (tab) {
			const bar = getSearchBar(tab.sessionId, tab.currentSectionTab);
			if (bar) bar.focus();
		}
	}

	if (mod && e.key === "w") {
		e.preventDefault();
		if (activeFileTabId) closeFileTab(activeFileTabId);
	}

	// Ctrl/Cmd+O: open file
	if (mod && e.key === "o") {
		e.preventDefault();
		openFile();
	}

	// Ctrl+Tab / Ctrl+Shift+Tab: cycle file tabs
	if (e.ctrlKey && e.key === "Tab") {
		e.preventDefault();
		cycleFileTab(e.shiftKey ? -1 : 1);
	}

	// Ctrl/Cmd+1-9: jump to file tab by position
	if (mod && !e.shiftKey && !e.altKey && e.key >= "1" && e.key <= "9") {
		e.preventDefault();
		jumpToFileTab(parseInt(e.key, 10) - 1);
	}

	// Alt+1-9: jump to section tab by position
	if (e.altKey && !e.ctrlKey && !e.metaKey && !e.shiftKey && e.key >= "1" && e.key <= "9") {
		e.preventDefault();
		jumpToSectionTab(parseInt(e.key, 10) - 1);
	}
});

// ── Tab cycling helpers ──

function cycleFileTab(direction: number): void {
	const tabs = getOpenFileTabs();
	if (tabs.length <= 1) return;
	const currentIdx = tabs.findIndex((t) => t.sessionId === activeFileTabId);
	let nextIdx = currentIdx + direction;
	if (nextIdx < 0) nextIdx = tabs.length - 1;
	if (nextIdx >= tabs.length) nextIdx = 0;
	const next = tabs[nextIdx];
	if (next) switchFileTab(next.sessionId);
}

function jumpToFileTab(index: number): void {
	const tabs = getOpenFileTabs();
	const tab = tabs[index];
	if (tab) switchFileTab(tab.sessionId);
}

function jumpToSectionTab(index: number): void {
	const visibleBtns = Array.from(tabButtons).filter((btn) => !btn.classList.contains("hidden"));
	const btn = visibleBtns[index];
	if (btn) {
		const tabId = btn.dataset.tab;
		if (tabId) switchSectionTab(tabId);
	}
}

// ── Sidebar keyboard navigation ──

/** Build ordered list of focusable sidebar elements (selectors, tabs, export). */
function getSidebarFocusables(): HTMLElement[] {
	const items: HTMLElement[] = [];
	if (!binarySelector.classList.contains("hidden")) items.push(binarySelect.trigger);
	if (!chooseImagesButton.classList.contains("hidden")) items.push(chooseImagesButton);
	if (!archSelector.classList.contains("hidden")) items.push(archSelect.trigger);
	tabButtons.forEach((btn) => {
		if (!btn.classList.contains("hidden")) items.push(btn);
	});
	if (!sidebarFooter.classList.contains("hidden")) items.push(btnExport);
	return items;
}

$<HTMLElement>("#sidebar").addEventListener("keydown", (e: KeyboardEvent) => {
	const target = e.target as HTMLElement;

	// Enter on a tab button → focus the tab's main content
	if (e.key === "Enter" && target.classList.contains("tab-btn")) {
		e.preventDefault();
		const tabId = (target as HTMLButtonElement).dataset.tab;
		if (!tabId) return;
		switchSectionTab(tabId);
		// Try focusing immediately (already-loaded tab); if still loading, focus when it renders
		requestAnimationFrame(() => {
			const loaded = getActiveFileTab()?.loadedSectionTabs.has(tabId);
			focusWhenRendered(focusTabContent(tabId) || loaded ? null : tabId);
		});
		return;
	}

	if (e.key !== "ArrowUp" && e.key !== "ArrowDown") return;

	// Don't intercept arrows on <select> — they need native dropdown behavior
	if (target.tagName === "SELECT") return;

	const items = getSidebarFocusables();
	const currentIdx = items.indexOf(target);
	if (currentIdx === -1) return;

	e.preventDefault();
	const nextIdx = e.key === "ArrowDown" ? Math.min(currentIdx + 1, items.length - 1) : Math.max(currentIdx - 1, 0);

	const next = items[nextIdx];
	if (next) {
		next.focus();
		// If it's a section tab button, also activate it
		if (next.classList.contains("tab-btn")) {
			const tabId = (next as HTMLButtonElement).dataset.tab;
			if (tabId) switchSectionTab(tabId);
		}
	}
});
