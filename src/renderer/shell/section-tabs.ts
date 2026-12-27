/** The sections of the open file: which are listed, switching between them, and loading their data. */

import { errorMessage } from "../../shared/error";
import type { AnalysisSummary, SectionData, SectionName } from "../../shared/ipc-types";
import { joinJson } from "../../shared/json";
import { buildEmptyState, buildLoading, closeDropdown } from "../components";
import { showToast } from "../components/toast";
import { activeFileTabId, type FileTabState, getActiveFileTab, getFileTab } from "../file-tabs";
import { takePendingTarget } from "../navigation";
import { refreshCompareFiles, renderCompare } from "../tabs/compare";
import { renderElectron } from "../tabs/electron";
import { renderFiles } from "../tabs/files";
import { renderHeaders } from "../tabs/headers";
import { renderHex } from "../tabs/hex";
import { renderHooks } from "../tabs/hooks";
import { renderLibraries } from "../tabs/libraries";
import { renderObjC } from "../tabs/objc";
import { renderOverview } from "../tabs/overview";
import { renderPlist } from "../tabs/plist";
import { renderSecurity } from "../tabs/security";
import { renderSigning } from "../tabs/signing";
import { renderSize } from "../tabs/size";
import { renderStrings } from "../tabs/strings";
import { renderSwift } from "../tabs/swift";
import { renderSymbols } from "../tabs/symbols";
import { updateBanners } from "./banners";
import {
	beginStringsLoad,
	endStringsLoad,
	finishedScanSections,
	setStringsView,
	updateDeferredBanner
} from "./deferred-scan";
import { tabButtons, tabContent, tabPanels } from "./elements";
import { restoreScroll, saveActiveScroll } from "./scroll-memory";

// ── Which sections are listed ──
const ALWAYS_SHOWN_TABS = new Set(["hex", "compare"]);

/** Whether a section is empty because it could not be read, rather than because there is nothing of the kind. */
function isUnreadable({ availableSections, errors }: AnalysisSummary, section: SectionName): boolean {
	return !availableSections[section] && errors.some(({ sections }) => sections.includes(section));
}

export function updateTabsForResult(result: AnalysisSummary): void {
	tabButtons.forEach((btn) => {
		const tabId = btn.dataset.tab;
		if (!tabId || ALWAYS_SHOWN_TABS.has(tabId)) return;
		const section = tabId as SectionName;
		btn.classList.toggle("hidden", !result.availableSections[section] && !isUnreadable(result, section));
	});
}

// ── Focus ──

/** Section tab whose main interactive element should be focused once it renders. */
let pendingContentFocus: string | null = null;

/** Focus a section's content as soon as it is there. Null to leave the focus alone. */
export function focusWhenRendered(tabId: string | null): void {
	pendingContentFocus = tabId;
}

/** Try to focus the primary interactive element in a tab panel. Returns true if found. */
export function focusTabContent(tabId: string): boolean {
	const panel = document.getElementById(`tab-${tabId}`);
	if (!panel) return false;

	const list = panel.querySelector<HTMLElement>(".vl-scroll");
	list?.focus();
	return list !== null;
}

// ── Section tab switching ──
export async function switchSectionTab(tabId: string): Promise<void> {
	closeDropdown();
	// A tab hidden by the current result (e.g. Electron for a native app)
	// would leave an empty panel, so fall back to the always-visible Overview.
	const requested = Array.from(tabButtons).find((btn) => btn.dataset.tab === tabId);
	if (requested?.classList.contains("hidden")) tabId = "overview";

	const tab = getActiveFileTab();
	const changed = !!tab && tab.currentSectionTab !== tabId;

	// Save the outgoing tab's scroll only when actually leaving it, so a
	// re-render for a different file can't clobber the incoming tab's state.
	if (changed) saveActiveScroll();
	if (tab) tab.currentSectionTab = tabId;

	tabButtons.forEach((btn) => {
		btn.classList.toggle("active", btn.dataset.tab === tabId);
	});

	tabPanels.forEach((panel) => {
		const isTarget = panel.id === `tab-${tabId}`;
		panel.classList.toggle("hidden", !isTarget);
	});

	// Dismissing the encryption warning only lasts until the section changes
	if (tab) tab.encryptionBannerDismissed = false;
	updateBanners();

	// Files may have been opened or closed since the tab was last shown
	if (tab && tabId === "compare") refreshCompareFiles(tab.sessionId);

	// Lazy-load tab data
	if (tab?.analysisResult && !tab.loadedSectionTabs.has(tabId)) {
		await loadTabData(tabId);
	} else {
		if (changed && tab) restoreScroll(tab, tabId);
		updateSectionTabLoading();
		updateDeferredBanner();
	}
}

// ── Loading indicator ──

/** How long a section may load before the spinner appears, so fast loads don't flash. */
const SECTION_LOAD_SPINNER_DELAY_MS = 150;

/** In-flight section loads, keyed by `sessionId:tabId`. */
const pendingTabLoads = new Set<string>();
let tabLoadTimer: ReturnType<typeof setTimeout> | null = null;

function tabLoadKey(sessionId: string, tabId: string): string {
	return `${sessionId}:${tabId}`;
}

function setSectionTabLoading(sessionId: string, tabId: string, loading: boolean): void {
	const key = tabLoadKey(sessionId, tabId);

	if (loading) {
		pendingTabLoads.add(key);
		if (tabLoadTimer === null) {
			tabLoadTimer = setTimeout(() => {
				tabLoadTimer = null;
				updateSectionTabLoading();
			}, SECTION_LOAD_SPINNER_DELAY_MS);
		}
		return;
	}

	pendingTabLoads.delete(key);
	if (pendingTabLoads.size === 0 && tabLoadTimer !== null) {
		clearTimeout(tabLoadTimer);
		tabLoadTimer = null;
	}
	updateSectionTabLoading();
}

/** Mount or remove the spinner depending on whether the active section tab is loading. */
export function updateSectionTabLoading(): void {
	const tab = getActiveFileTab();
	const loading = tab ? pendingTabLoads.has(tabLoadKey(tab.sessionId, tab.currentSectionTab)) : false;

	let overlay = document.getElementById("tab-loading-overlay");
	if (!loading) {
		overlay?.remove();
		return;
	}

	if (!overlay) {
		overlay = buildLoading("Loading\u2026");
		overlay.id = "tab-loading-overlay";
		overlay.classList.add("loading-overlay");
		tabContent.appendChild(overlay);
	}
}

// ── Loading ──

async function fetchSection(sessionId: string, section: SectionName): Promise<SectionData | null> {
	// Parsed here because the preload script could only pass on a copy of the object, which takes far longer
	const texts = await window.api.getSectionData(sessionId, section);
	return texts && joinJson<SectionData>(texts);
}

async function loadTabData(tabId: string): Promise<void> {
	const tab = getActiveFileTab();
	if (!tab) return;

	// Hex tab uses analysis result directly — no IPC round-trip needed
	if (tabId === "hex") {
		tab.loadedSectionTabs.add(tabId);
		const panel = document.getElementById("tab-hex");
		if (panel && tab.analysisResult) {
			renderHex(panel, { loadCommands: tab.analysisResult.headers.loadCommands }, tab.sessionId);
			restoreScroll(tab, tabId);
		}
		// Discard a target that could not be consumed (no data/panel).
		takePendingTarget(tab.sessionId, tabId);
		return;
	}

	// Compare fetches its own data once there is something to compare with
	if (tabId === "compare") {
		tab.loadedSectionTabs.add(tabId);
		const panel = document.getElementById("tab-compare");
		if (panel) {
			renderCompare(panel, tab.sessionId);
			restoreScroll(tab, tabId);
		}
		return;
	}

	// Drop any content left from a previous render so stale data (e.g. from
	// another file tab) can't be mistaken for this section while it loads.
	const panel = document.getElementById(`tab-${tabId}`);
	if (panel) panel.innerHTML = "";

	const section = tabId as SectionName;
	if (section === "strings") beginStringsLoad(tab.sessionId);

	setSectionTabLoading(tab.sessionId, tabId, true);
	try {
		const sectionData = await fetchSection(tab.sessionId, section);
		if (getFileTab(tab.sessionId) !== tab) return;

		// The user may have switched file tabs while the data was in flight. The
		// shared panel now belongs to another tab, so leave this section unmounted
		// (no loaded marker) and let it load again on the next visit.
		if (activeFileTabId === tab.sessionId) {
			tab.loadedSectionTabs.add(tabId);

			if (panel && sectionData != null) {
				renderSectionData(panel, sectionData, tab);
				restoreScroll(tab, tabId);
			}

			// Auto-focus content if Enter was pressed on the sidebar tab
			if (pendingContentFocus === tabId) {
				pendingContentFocus = null;
				focusTabContent(tabId);
			}
		}
	} catch (err) {
		if (getFileTab(tab.sessionId) !== tab) return;
		const message = errorMessage(err);
		showToast(`Failed to load ${tabId} tab: ${message}`, "error");
		console.error(`[AppInspect] Failed to load tab data for ${tabId}:`, err);
	} finally {
		if (section === "strings") endStringsLoad(tab.sessionId);
		setSectionTabLoading(tab.sessionId, tabId, false);
		updateDeferredBanner();
	}

	// A render that did not consume its pending target (missing data, failed
	// IPC, hidden panel) must not fire on the next incidental visit.
	takePendingTarget(tab.sessionId, tabId);
}

function renderSectionData(panel: HTMLElement, sectionData: SectionData, tab: FileTabState): void {
	if (tab.analysisResult && isUnreadable(tab.analysisResult, sectionData.section)) {
		// The banner above says why
		panel.replaceChildren(buildEmptyState({ icon: "\u26A0", message: "Nothing to show: this could not be read." }));
		return;
	}
	const sid = tab.sessionId;
	const binCount = tab.analysisResult?.overview?.ipa?.binaries?.length ?? 1;
	const currentBinary = tab.analysisResult?.overview?.ipa?.binaries?.[tab.currentBinaryIndex];
	switch (sectionData.section) {
		case "overview":
			renderOverview(panel, sectionData.data, sid);
			if (tab.analysisResult) tab.analysisResult.hooks = sectionData.data.hooks;
			break;
		case "libraries":
			renderLibraries(panel, sectionData.data, binCount, sid);
			break;
		case "headers":
			renderHeaders(panel, sectionData.data);
			break;
		case "strings":
			setStringsView(sid, renderStrings(panel, sectionData.data, binCount, sid));
			break;
		case "symbols":
			renderSymbols(panel, sectionData.data, binCount, sid);
			break;
		case "security":
			renderSecurity(panel, sectionData.data, sid, tab.analysisResult);
			break;
		case "files":
			renderFiles(panel, sectionData.data, sid);
			break;
		case "objc":
			renderObjC(panel, sectionData.data, binCount, sid);
			break;
		case "swift":
			renderSwift(panel, sectionData.data, sid, currentBinary, binCount);
			break;
		case "entitlements":
			renderSigning(panel, sectionData.data, sid);
			break;
		case "infoPlist":
			renderPlist(panel, sectionData.data, sid);
			break;
		case "hooks":
			renderHooks(panel, sectionData.data);
			break;
		case "electron":
			renderElectron(panel, sectionData.data, sid);
			break;
		case "size":
			renderSize(panel, sectionData.data, sid);
			break;
	}
}

/** Fetch a section again and swap it into its panel, keeping the active tab's scroll. */
async function reloadSectionTab(tab: FileTabState, tabId: string): Promise<void> {
	const panel = document.getElementById(`tab-${tabId}`);
	if (!panel) return;
	const result = tab.analysisResult;
	try {
		const sectionData = await fetchSection(tab.sessionId, tabId as SectionName);
		if (!sectionData || getFileTab(tab.sessionId) !== tab || tab.analysisResult !== result) return;
		const isCurrent = activeFileTabId === tab.sessionId && tab.currentSectionTab === tabId;
		if (isCurrent) saveActiveScroll();
		renderSectionData(panel, sectionData, tab);
		if (isCurrent) restoreScroll(tab, tabId);
	} catch (err) {
		console.error(`[AppInspect] Failed to refresh ${tabId} tab:`, err);
	}
}

/** Refresh sections affected by the deferred scan, or mark them to reload when next shown. */
async function refreshAfterDeferredDone(tab: FileTabState, sections: readonly SectionName[]): Promise<void> {
	if (tab.switchingBinary) return;
	for (const section of sections) {
		if (section !== "overview" && section !== "security" && section !== "hooks") continue;
		const tabId = section;
		if (!tab.loadedSectionTabs.has(tabId)) continue;
		if (activeFileTabId === tab.sessionId && tab.currentSectionTab === tabId) {
			await reloadSectionTab(tab, tabId);
		} else {
			tab.loadedSectionTabs.delete(tabId);
		}
	}
	updateDeferredBanner();
}

/** Refresh after a deferred scan that finished while the tab was not ready for it. */
export function refreshIfDeferredDone(tab: FileTabState): void {
	const sections = finishedScanSections(tab.sessionId);
	if (sections && tab.appState === "content") void refreshAfterDeferredDone(tab, sections);
}

tabButtons.forEach((btn) => {
	btn.addEventListener("click", () => {
		const tabId = btn.dataset.tab;
		if (tabId) switchSectionTab(tabId);
		btn.blur();
	});
});
