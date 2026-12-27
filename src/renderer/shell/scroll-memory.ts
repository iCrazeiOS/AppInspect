/** Remembers how far each section of each file is scrolled. */

import { type FileTabState, getActiveFileTab } from "../file-tabs";

// Panels are shared DOM across file tabs, so each (file tab, section tab)
// keeps its own scroll offsets and restores them when the tab is shown again.

/** Scrollable containers a tab may use. "" is the panel itself. */
const SCROLL_SELECTORS: string[] = ["", ".vl-scroll", ".detail", ".hv-content", ".fb-tree"];

function scrollerFor(panel: HTMLElement, selector: string): HTMLElement | null {
	return selector === "" ? panel : panel.querySelector<HTMLElement>(selector);
}

function captureScroll(panel: HTMLElement): Record<string, number> {
	const offsets: Record<string, number> = {};
	for (const selector of SCROLL_SELECTORS) {
		const scroller = scrollerFor(panel, selector);
		if (scroller && scroller.scrollTop > 0) offsets[selector] = scroller.scrollTop;
	}
	return offsets;
}

function applyScroll(panel: HTMLElement, offsets: Record<string, number> | undefined): void {
	for (const selector of SCROLL_SELECTORS) {
		const scroller = scrollerFor(panel, selector);
		if (scroller) scroller.scrollTop = offsets?.[selector] ?? 0;
	}
}

/** Record the active tab's current scroll before it is hidden or re-rendered. */
export function saveActiveScroll(): void {
	const tab = getActiveFileTab();
	if (!tab) return;
	const panel = document.getElementById(`tab-${tab.currentSectionTab}`);
	if (panel) tab.scrollOffsets.set(tab.currentSectionTab, captureScroll(panel));
}

/** Restore a section tab's stored scroll (0 for a not-yet-visited tab). */
export function restoreScroll(tab: FileTabState, tabId: string): void {
	const panel = document.getElementById(`tab-${tabId}`);
	if (panel) applyScroll(panel, tab.scrollOffsets.get(tabId));
}
