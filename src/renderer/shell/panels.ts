/** The section panels, which are shared by all open files. */

import { activeFileTabId, getFileTab, setActiveFileTabId } from "../file-tabs";
import { tabPanels } from "./elements";

/**
 * Rendered panel DOM parked per file tab, keyed by panel id. Switching tabs
 * moves the outgoing tab's DOM into a fragment and mounts the incoming tab's,
 * so returning to a tab never re-fetches or re-renders a section.
 */
const parkedPanels = new Map<string, Map<string, DocumentFragment>>();

/** Detach the active tab's rendered panels into its parked fragment. */
function parkPanels(sessionId: string): void {
	const parked = new Map<string, DocumentFragment>();
	tabPanels.forEach((panel) => {
		if (panel.childNodes.length === 0) return;
		const fragment = document.createDocumentFragment();
		while (panel.firstChild) fragment.appendChild(panel.firstChild);
		parked.set(panel.id, fragment);
	});
	if (parked.size > 0) parkedPanels.set(sessionId, parked);
	else parkedPanels.delete(sessionId);
	const tab = getFileTab(sessionId);
	if (tab) tab.parked = true;
}

/** Empty the shared panels (dropping any stale content) and mount a tab's parked DOM. */
function mountPanels(sessionId: string): void {
	const parked = parkedPanels.get(sessionId);
	parkedPanels.delete(sessionId);
	tabPanels.forEach((panel) => {
		panel.replaceChildren();
		const fragment = parked?.get(panel.id);
		if (fragment) panel.appendChild(fragment);
	});
	const tab = getFileTab(sessionId);
	if (tab) tab.parked = false;
}

/** Swap the shared panels over to another file tab, parking the outgoing tab's DOM. */
export function activatePanels(sessionId: string): void {
	if (activeFileTabId) parkPanels(activeFileTabId);
	mountPanels(sessionId);
	setActiveFileTabId(sessionId);
}

export function clearPanels(): void {
	tabPanels.forEach((panel) => {
		panel.replaceChildren();
	});
}

/** Drop what was rendered for a file that is not shown. */
export function discardParkedPanels(sessionId: string): void {
	parkedPanels.delete(sessionId);
}
