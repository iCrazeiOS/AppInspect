/** The scan for inline strings that goes on after a file is shown: its progress, and passing on what it finds. */

import type { DeferredProgressPayload, SectionName } from "../../shared/ipc-types";
import type { StringEntry } from "../../shared/types";
import { getActiveFileTab, getFileTab } from "../file-tabs";
import type { StringsView } from "../tabs/strings";
import { $ } from "./elements";

const deferredBanner = $<HTMLDivElement>("#deferred-banner");
const deferredBannerPhase = $<HTMLSpanElement>("#deferred-banner-phase");
const deferredBannerPercent = $<HTMLSpanElement>("#deferred-banner-percent");
const deferredBannerFill = $<HTMLDivElement>("#deferred-banner-fill");

interface DeferredState {
	phase: string;
	percent: number;
	done: boolean;
	sections: SectionName[];
}

const DEFERRED_SECTION_TABS = new Set(["overview", "strings", "security", "hooks"]);
const deferredStates = new Map<string, DeferredState>();
const stringsViews = new Map<string, StringsView>();
/** Updates that arrived while a Strings tab waits for its first snapshot, by file and string. */
const pendingStrings = new Map<string, Map<string, StringEntry>>();

export function updateDeferredBanner(): void {
	const tab = getActiveFileTab();
	const state = tab ? deferredStates.get(tab.sessionId) : undefined;
	const show =
		!!tab &&
		tab.appState === "content" &&
		!tab.switchingBinary &&
		!!state &&
		!state.done &&
		DEFERRED_SECTION_TABS.has(tab.currentSectionTab);
	deferredBanner.classList.toggle("hidden", !show);
	if (!show || !state) return;
	const percent = Math.max(0, Math.min(100, Math.round(state.percent)));
	deferredBannerPhase.textContent = state.phase;
	deferredBannerPercent.textContent = `${percent}%`;
	deferredBannerFill.style.width = `${percent}%`;
}

/** Start holding back string updates until the Strings tab has its first snapshot. */
export function beginStringsLoad(sessionId: string): void {
	stringsViews.delete(sessionId);
	pendingStrings.set(sessionId, new Map());
}

/** Show the Strings tab's first snapshot, then what was found while it was fetched. */
export function setStringsView(sessionId: string, view: StringsView): void {
	stringsViews.set(sessionId, view);
	const pending = pendingStrings.get(sessionId);
	if (pending && pending.size > 0) view.addEntries([...pending.values()]);
}

export function endStringsLoad(sessionId: string): void {
	pendingStrings.delete(sessionId);
}

function addStrings({ sessionId, strings }: DeferredProgressPayload): void {
	const pending = pendingStrings.get(sessionId);
	if (pending) for (const entry of strings) pending.set(entry.value, entry);
	else if (strings.length > 0) stringsViews.get(sessionId)?.addEntries(strings);
}

/** Take in an update of the scan. */
export function updateDeferredScan(data: DeferredProgressPayload): void {
	const { sessionId, phase, percent, done, sections, errors } = data;
	const result = getFileTab(sessionId)?.analysisResult;
	if (errors && result) result.errors = errors;
	deferredStates.set(sessionId, { phase, percent, done, sections });
	addStrings(data);
}

/** The sections to refresh now that a file's scan is done, or null while it is not. */
export function finishedScanSections(sessionId: string): SectionName[] | null {
	const state = deferredStates.get(sessionId);
	return state?.done ? state.sections : null;
}

/** Forget the strings shown for a file, whose binary changed. */
export function dropStringsView(sessionId: string): void {
	stringsViews.delete(sessionId);
}

export function clearDeferredScan(sessionId: string): void {
	deferredStates.delete(sessionId);
	stringsViews.delete(sessionId);
	pendingStrings.delete(sessionId);
}

/** Show how far an analysis has got on the spinners that are waiting for it. */
export function updateLoadingOverlays(phase: string, percent: number): void {
	const text = `${phase} ${Math.max(0, Math.min(100, Math.round(percent)))}%`;
	for (const id of ["binary-loading-overlay", "tab-loading-overlay"]) {
		const label = document.querySelector<HTMLElement>(`#${id} .loading-text`);
		if (label) label.textContent = text;
	}
}
