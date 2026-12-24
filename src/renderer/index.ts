// Renderer entry point
/// <reference path="./global.d.ts" />

import { CPU_SUBTYPE_X86_64_ALL, CPU_SUBTYPE_X86_ALL, CPU_TYPE_X86, CPU_TYPE_X86_64 } from "../shared/arch";
import {
	type AnalysisSummary,
	type DeferredProgressPayload,
	SECTION_NAMES,
	type SectionData,
	type SectionName
} from "../shared/ipc-types";
import type { BinaryInfo, StringEntry } from "../shared/types";
import { showToast } from "./components/toast";
import {
	addFileTab as addFileTabToBar,
	getAdjacentTabId,
	removeFileTab as removeFileTabFromBar,
	setActiveTab as setActiveTabInBar,
	setFileTabCallbacks,
	setTabLoading
} from "./file-tab-bar";
import type { FileTabState } from "./file-tabs";
// ── File tab state ──
import {
	activeFileTabId,
	createFileTab,
	getActiveFileTab,
	getFileTab,
	getOpenFileTabs,
	removeFileTab,
	setActiveFileTabId
} from "./file-tabs";
import {
	announce,
	clearPendingTargets,
	type NavigationTarget,
	registerNavigationHost,
	takePendingTarget
} from "./navigation";
// ── Search state ──
import { clearSearchStatesForSession, getSearchBar } from "./search-state";
import { clearTabStatesForSession } from "./tab-state";
import { cleanupCompareSession, refreshCompareFiles, renderCompare } from "./tabs/compare";
import { renderElectron } from "./tabs/electron";
import { renderEntitlements } from "./tabs/entitlements";
import { renderFiles } from "./tabs/files";
import { renderHeaders } from "./tabs/headers";
import { cleanupHexSession, renderHex } from "./tabs/hex";
import { renderHooks } from "./tabs/hooks";
import { cleanupLibrariesSession, renderLibraries } from "./tabs/libraries";
import { renderObjC } from "./tabs/objc";
import { renderOverview } from "./tabs/overview";
import { renderPlist } from "./tabs/plist";
import { renderSecurity } from "./tabs/security";
import { cleanupSizeSession, renderSize } from "./tabs/size";
import { renderStrings, type StringsView } from "./tabs/strings";
import { renderSwift } from "./tabs/swift";
import { renderSymbols } from "./tabs/symbols";
import { binaryTypeBadge } from "./utils/cross-binary-search";
import { isSectionExported, setSectionExported } from "./utils/export-selection";
import { formatCount, formatSize } from "./utils/format";
import { CPU_TYPE_NAMES, cpuSubtypeName } from "./utils/macho";

// ── Types ──
type AppState = "empty" | "loading" | "content" | "error";

// ── DOM references ──
const $ = <T extends HTMLElement>(sel: string): T => document.querySelector(sel) as T;

const dropOverlay = $<HTMLDivElement>("#drop-overlay");
const emptyState = $<HTMLDivElement>("#empty-state");
const loadingBar = $<HTMLDivElement>("#loading-bar");
const loadingBarFill = $<HTMLDivElement>("#loading-bar .loading-bar-fill");
const loadingScreen = $<HTMLDivElement>("#loading-screen");
const loadingScreenPhase = $<HTMLDivElement>("#loading-screen-phase");
const loadingScreenPercent = $<HTMLDivElement>("#loading-screen-percent");
const loadingScreenFill = $<HTMLDivElement>("#loading-screen-fill");
const titlebarStatus = $<HTMLSpanElement>("#titlebar-status");
const deferredBanner = $<HTMLDivElement>("#deferred-banner");
const deferredBannerPhase = $<HTMLSpanElement>("#deferred-banner-phase");
const deferredBannerPercent = $<HTMLSpanElement>("#deferred-banner-percent");
const deferredBannerFill = $<HTMLDivElement>("#deferred-banner-fill");
const tabContent = $<HTMLDivElement>("#tab-content");
const binarySelector = $<HTMLDivElement>("#binary-selector");
const binaryDropdown = $<HTMLSelectElement>("#binary-dropdown");
const archSelector = $<HTMLDivElement>("#arch-selector");
const archDropdown = $<HTMLSelectElement>("#arch-dropdown");
const sidebarFooter = $<HTMLDivElement>("#sidebar-footer");
const tabBtnInfoPlist = $<HTMLButtonElement>("#tab-btn-infoplist");
const tabBtnElectron = $<HTMLButtonElement>("#tab-btn-electron");
const tabBtnFiles = $<HTMLButtonElement>("#tab-btn-files");
const tabBtnHooks = $<HTMLButtonElement>("#tab-btn-hooks");
const btnExport = $<HTMLButtonElement>("#btn-export");
const exportMenu = $<HTMLDivElement>("#export-menu");
const exportSections = $<HTMLDivElement>("#export-sections");
const btnExportJson = $<HTMLButtonElement>("#btn-export-json");

const tabButtons = document.querySelectorAll<HTMLButtonElement>(".tab-btn");
const tabPanels = document.querySelectorAll<HTMLDivElement>(".tab-panel");

const btnSettings = $<HTMLButtonElement>("#btn-settings");
const settingsPanel = $<HTMLDivElement>("#settings-panel");
const optScanAllBinaries = $<HTMLInputElement>("#opt-scan-all-binaries");
const optMaxBundleSize = $<HTMLInputElement>("#opt-max-bundle-size");
const optMaxFileSize = $<HTMLInputElement>("#opt-max-file-size");
const cacheSize = $<HTMLSpanElement>("#cache-size");
const btnClearCache = $<HTMLButtonElement>("#btn-clear-cache");

// ── Keyboard shortcuts ──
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
		handleOpenIPA();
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

// ── Focus tab content ──

/** Section tab whose main interactive element should be focused once it renders. */
let pendingContentFocus: string | null = null;

/** Try to focus the primary interactive element in a tab panel. Returns true if found. */
function focusTabContent(tabId: string): boolean {
	const panel = document.getElementById(`tab-${tabId}`);
	if (!panel) return false;

	const dt = panel.querySelector<HTMLElement>(".dt-scroll");
	if (dt) {
		dt.focus();
		return true;
	}

	const list = panel.querySelector<HTMLElement>(".cls-scroll, .vl-scroll");
	if (list) {
		list.focus();
		return true;
	}

	return false;
}

// ── Sidebar keyboard navigation ──

/** Build ordered list of focusable sidebar elements (selectors, tabs, export). */
function getSidebarFocusables(): HTMLElement[] {
	const items: HTMLElement[] = [];
	if (!binarySelector.classList.contains("hidden")) items.push(binaryDropdown);
	if (!archSelector.classList.contains("hidden")) items.push(archDropdown);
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
			pendingContentFocus = focusTabContent(tabId) || loaded ? null : tabId;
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

// ── App state transitions ──
function setTabsDisabled(disabled: boolean): void {
	tabButtons.forEach((btn) => {
		btn.classList.toggle("tab-btn--disabled", disabled);
	});
}

function setGlobalState(state: AppState): void {
	emptyState.classList.toggle("hidden", state !== "empty");
	loadingBar.classList.toggle("hidden", state !== "loading");
	loadingScreen.classList.toggle("hidden", state !== "loading");
	tabContent.classList.toggle("hidden", state !== "content");
	setTabsDisabled(state !== "content");
	if (state !== "loading") {
		titlebarStatus.classList.add("hidden");
	}
}

function setLoadingPhase(phase: string, percent?: number): void {
	const rounded = percent != null ? Math.max(0, Math.min(100, Math.round(percent))) : null;
	titlebarStatus.textContent = rounded != null && rounded > 0 ? `${phase} (${rounded}%)` : phase;
	titlebarStatus.classList.remove("hidden");
	loadingScreenPhase.textContent = phase;
	loadingScreenPercent.textContent = rounded != null ? `${rounded}%` : "";
	if (rounded != null) {
		loadingScreenFill.style.width = `${rounded}%`;
		loadingBarFill.style.width = `${rounded}%`;
		loadingBarFill.classList.add("loading-bar-fill--determinate");
	} else {
		loadingScreenFill.style.width = "0%";
		loadingBarFill.style.width = "";
		loadingBarFill.classList.remove("loading-bar-fill--determinate");
	}
}

function showError(message: string): void {
	setGlobalState("empty");
	showToast(message, "error");
}

// ── Tab visibility based on the analysis result ──
function updateTabsForResult(result: AnalysisSummary): void {
	const sourceType = result.overview?.sourceType ?? "ipa";
	const isTweak =
		sourceType === "deb" || sourceType === "macho" || sourceType === "staticlib" || sourceType === "folder";
	tabBtnInfoPlist.classList.toggle("hidden", isTweak);
	tabBtnHooks.classList.toggle("hidden", !isTweak);
	tabBtnElectron.classList.toggle("hidden", result.electron == null);
	// A bare Mach-O has no bundle contents to browse.
	tabBtnFiles.classList.toggle("hidden", sourceType === "macho");
}

// ── Encryption warning banner ──
function checkEncryptionBanner(tab: FileTabState, result: AnalysisSummary): void {
	const encrypted =
		result.overview?.hardening?.encrypted === true ||
		(result.overview?.encryptionInfo?.cryptid != null && result.overview.encryptionInfo.cryptid !== 0);

	tab.isEncrypted = encrypted;
	tab.encryptionBannerDismissed = false;
	updateEncryptionBanner();
}

function updateEncryptionBanner(): void {
	const tab = getActiveFileTab();
	let banner = document.getElementById("encryption-banner");
	if (tab?.isEncrypted && !tab.encryptionBannerDismissed) {
		if (!banner) {
			banner = document.createElement("div");
			banner.id = "encryption-banner";
			banner.className = "encryption-banner";
			banner.innerHTML =
				'<span class="encryption-banner-icon">\u26A0</span>' +
				'<span class="encryption-banner-text">This binary is FairPlay encrypted. Strings, Objective-C classes and Swift metadata are unavailable because their data lives in the encrypted __TEXT region. Use a decrypted IPA for full analysis.</span>' +
				'<button class="encryption-banner-close">\u00D7</button>';
			const mainContent = document.getElementById("main-content");
			if (mainContent && tabContent) {
				mainContent.insertBefore(banner, tabContent);
			}
			banner.querySelector(".encryption-banner-close")!.addEventListener("click", () => {
				const activeTab = getActiveFileTab();
				if (activeTab) activeTab.encryptionBannerDismissed = true;
				updateEncryptionBanner();
			});
		}
		banner.classList.remove("hidden");
	} else if (banner) {
		banner.classList.add("hidden");
	}
}

// ── Tab scroll memory ──
//
// Panels are shared DOM across file tabs, so each (file tab, section tab)
// keeps its own scroll offsets and restores them when the tab is shown again.

/** Scrollable containers a tab may use. "" is the panel itself. */
const SCROLL_SELECTORS: string[] = [
	"",
	".dt-scroll",
	".cls-scroll",
	".cls-method-scroll",
	".cls-proto-list",
	".hv-content",
	".vl-scroll",
	// The file browser scrolls its tree internally, not the tab panel.
	".fb-tree"
];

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
function saveActiveScroll(): void {
	const tab = getActiveFileTab();
	if (!tab) return;
	const panel = document.getElementById(`tab-${tab.currentSectionTab}`);
	if (panel) tab.scrollOffsets.set(tab.currentSectionTab, captureScroll(panel));
}

/** Restore a section tab's stored scroll (0 for a not-yet-visited tab). */
function restoreScroll(tab: FileTabState, tabId: string): void {
	const panel = document.getElementById(`tab-${tabId}`);
	if (panel) applyScroll(panel, tab.scrollOffsets.get(tabId));
}

// ── Section tab switching ──
function switchSectionTab(tabId: string): void {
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

	// Re-show encryption banner on tab switch
	if (tab?.isEncrypted) {
		tab.encryptionBannerDismissed = false;
		updateEncryptionBanner();
	}

	// Files may have been opened or closed since the tab was last shown
	if (tab && tabId === "compare") refreshCompareFiles(tab.sessionId);

	// Lazy-load tab data
	if (tab?.analysisResult && !tab.loadedSectionTabs.has(tabId)) {
		loadTabData(tabId);
	} else {
		if (changed && tab) restoreScroll(tab, tabId);
		updateSectionTabLoading();
		updateDeferredBanner();
	}
}

/**
 * Cross-tab navigation host for Security finding references. Validates the
 * target tab against the current result, then forces a fresh render so the
 * destination renderer can consume its pending target.
 */
function handleNavigation(sessionId: string, target: NavigationTarget): void {
	// The click may come from a hidden/other file tab; make it active first.
	if (activeFileTabId !== sessionId) switchFileTab(sessionId);

	const tab = getFileTab(sessionId);
	if (!tab?.analysisResult) {
		takePendingTarget(sessionId, target.sectionTab);
		return;
	}

	// Respect tab visibility rules (Electron is hidden without result.electron).
	const btn = Array.from(tabButtons).find((b) => b.dataset.tab === target.sectionTab);
	if (!btn || btn.classList.contains("hidden")) {
		takePendingTarget(sessionId, target.sectionTab);
		announce("That view is not available for this file");
		return;
	}

	// switchSectionTab only restores scroll when the tab is already loaded, so
	// drop the loaded marker to guarantee a render that consumes the target.
	tab.loadedSectionTabs.delete(target.sectionTab);
	switchSectionTab(target.sectionTab);
}

registerNavigationHost(handleNavigation);

// ── Section tab loading indicator ──

/** How long a section may load before the spinner appears, so fast loads don't flash. */
const SECTION_LOAD_SPINNER_DELAY_MS = 150;

/** In-flight section loads, keyed by `sessionId:tabId`. */
const pendingTabLoads = new Set<string>();
let tabLoadTimer: ReturnType<typeof setTimeout> | null = null;

/** Latest analysis progress per file tab, so switching back restores it. */
const tabLoadProgress = new Map<string, { phase: string; percent: number }>();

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
function updateSectionTabLoading(): void {
	const tab = getActiveFileTab();
	const loading = tab ? pendingTabLoads.has(tabLoadKey(tab.sessionId, tab.currentSectionTab)) : false;

	let overlay = document.getElementById("tab-loading-overlay");
	if (!loading) {
		overlay?.remove();
		return;
	}

	if (!overlay) {
		overlay = document.createElement("div");
		overlay.id = "tab-loading-overlay";
		overlay.className = "tab-loading-overlay";
		overlay.innerHTML =
			'<div class="ld-root"><div class="ld-spinner"></div><div class="ld-phase">Loading\u2026</div></div>';
		tabContent.appendChild(overlay);
	}
}

// ── Deferred inline string scan ──

interface DeferredState {
	phase: string;
	percent: number;
	done: boolean;
	sections: SectionName[];
}

const DEFERRED_SECTION_TABS = new Set(["overview", "strings", "security", "hooks"]);
const deferredStates = new Map<string, DeferredState>();
const stringsViews = new Map<string, StringsView>();
/** Strings tabs waiting for their first snapshot; updates that arrive meanwhile are buffered. */
const loadingStrings = new Set<string>();
const pendingStringEntries = new Map<string, Map<string, StringEntry>>();

function sectionNameForTab(tabId: string): SectionName {
	// The sidebar uses the legacy "infoplist" id while the section name is "infoPlist"
	return tabId === "infoplist" ? "infoPlist" : (tabId as SectionName);
}

function updateDeferredBanner(): void {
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

function renderSectionData(panel: HTMLElement, sectionData: SectionData, tab: FileTabState): void {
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
			stringsViews.set(sid, renderStrings(panel, sectionData.data, binCount, sid));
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
			renderEntitlements(panel, sectionData.data, sid);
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
		default:
			break;
	}
}

function handleDeferredStrings(data: DeferredProgressPayload): void {
	if (data.strings.length === 0) return;
	if (loadingStrings.has(data.sessionId)) {
		let pending = pendingStringEntries.get(data.sessionId);
		if (!pending) {
			pending = new Map();
			pendingStringEntries.set(data.sessionId, pending);
		}
		for (const entry of data.strings) pending.set(entry.value, entry);
		return;
	}
	stringsViews.get(data.sessionId)?.addEntries(data.strings);
}

/** Fetch a section again and swap it into its panel, keeping the active tab's scroll. */
async function reloadSectionTab(tab: FileTabState, tabId: string): Promise<void> {
	const panel = document.getElementById(`tab-${tabId}`);
	if (!panel) return;
	const result = tab.analysisResult;
	try {
		const sectionData = await window.api.getSectionData(tab.sessionId, sectionNameForTab(tabId));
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

/** Re-run a deferred-completion refresh that arrived while a binary switch was in flight. */
function refreshIfDeferredDone(tab: FileTabState): void {
	const state = deferredStates.get(tab.sessionId);
	if (state?.done && tab.appState === "content") void refreshAfterDeferredDone(tab, state.sections);
}

function updateDeferredOverlays(data: DeferredProgressPayload): void {
	const tab = getActiveFileTab();
	if (!tab || tab.sessionId !== data.sessionId) return;
	const percent = Math.max(0, Math.min(100, Math.round(data.percent)));
	if (tab.switchingBinary) {
		const label = document.querySelector<HTMLElement>("#binary-loading-overlay .binary-loading-text");
		if (label) label.textContent = `${data.phase} ${percent}%`;
	}
	const overlayPhase = document.querySelector<HTMLElement>("#tab-loading-overlay .ld-phase");
	if (overlayPhase) overlayPhase.textContent = `${data.phase} ${percent}%`;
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

	const section = sectionNameForTab(tabId);
	if (section === "strings") {
		stringsViews.delete(tab.sessionId);
		loadingStrings.add(tab.sessionId);
		pendingStringEntries.set(tab.sessionId, new Map());
	}

	setSectionTabLoading(tab.sessionId, tabId, true);
	try {
		const sectionData = await window.api.getSectionData(tab.sessionId, section);

		// The user may have switched file tabs while the data was in flight. The
		// shared panel now belongs to another tab, so leave this section unmounted
		// (no loaded marker) and let it load again on the next visit.
		if (activeFileTabId === tab.sessionId) {
			tab.loadedSectionTabs.add(tabId);

			if (panel && sectionData != null) {
				renderSectionData(panel, sectionData, tab);
				if (section === "strings") {
					const pending = pendingStringEntries.get(tab.sessionId);
					if (pending && pending.size > 0) {
						stringsViews.get(tab.sessionId)?.addEntries([...pending.values()]);
					}
				}

				restoreScroll(tab, tabId);
			}

			// Auto-focus content if Enter was pressed on the sidebar tab
			if (pendingContentFocus === tabId) {
				pendingContentFocus = null;
				focusTabContent(tabId);
			}
		}
	} catch (err) {
		const message = err instanceof Error ? err.message : String(err);
		showToast(`Failed to load ${tabId} tab: ${message}`, "error");
		console.error(`[AppInspect] Failed to load tab data for ${tabId}:`, err);
	} finally {
		if (section === "strings") {
			loadingStrings.delete(tab.sessionId);
			pendingStringEntries.delete(tab.sessionId);
		}
		setSectionTabLoading(tab.sessionId, tabId, false);
		updateDeferredBanner();
	}

	// A render that did not consume its pending target (missing data, failed
	// IPC, hidden panel) must not fire on the next incidental visit.
	takePendingTarget(tab.sessionId, tabId);
}

tabButtons.forEach((btn) => {
	btn.addEventListener("click", () => {
		const tabId = btn.dataset.tab;
		if (tabId) switchSectionTab(tabId);
		btn.blur();
	});
});

// ── Binary selector ──

function populateBinarySelector(binaries: BinaryInfo[]): void {
	const tab = getActiveFileTab();
	binaryDropdown.innerHTML = "";

	if (!binaries || binaries.length <= 1) {
		binarySelector.classList.add("hidden");
		return;
	}

	for (let i = 0; i < binaries.length; i++) {
		const bin = binaries[i]!;
		const opt = document.createElement("option");
		opt.value = String(i);
		opt.textContent = `${bin.name}  [${binaryTypeBadge(bin.type)}]`;
		opt.dataset.binType = bin.type;
		binaryDropdown.appendChild(opt);
	}

	binaryDropdown.value = String(tab?.currentBinaryIndex ?? 0);
	binarySelector.classList.remove("hidden");
}

function clearAllTabContent(): void {
	saveActiveScroll();
	const tab = getActiveFileTab();
	if (tab) {
		tab.loadedSectionTabs.clear();
		stringsViews.delete(tab.sessionId);
	}
	tabPanels.forEach((panel) => {
		panel.innerHTML = "";
	});
}

/** Reflect the active file tab's in-flight binary/architecture switch in the shared selectors. */
function updateBinarySwitchLoading(): void {
	const tab = getActiveFileTab();
	const switching = tab?.switchingBinary === true;
	binaryDropdown.disabled = switching;
	archDropdown.disabled = switching;
	if (tab) {
		binaryDropdown.value = String(tab.currentBinaryIndex);
		archDropdown.value = String(tab.currentArchIndex);
	}

	let overlay = document.getElementById("binary-loading-overlay");
	if (switching) {
		if (!overlay) {
			overlay = document.createElement("div");
			overlay.id = "binary-loading-overlay";
			overlay.className = "binary-loading-overlay";
			overlay.innerHTML =
				'<div class="binary-loading-inner"><div class="ld-spinner"></div><span class="binary-loading-text">Switching binary...</span></div>';
			tabContent.appendChild(overlay);
		}
		overlay.classList.remove("hidden");
	} else if (overlay) {
		overlay.classList.add("hidden");
	}
}

function setBinarySwitching(tab: FileTabState, switching: boolean): void {
	tab.switchingBinary = switching;
	updateBinarySwitchLoading();
	updateDeferredBanner();
	if (!switching && getFileTab(tab.sessionId) === tab) refreshIfDeferredDone(tab);
}

/**
 * Show a re-analysed binary or architecture for a file tab. A tab the user has
 * since left drops its parked DOM instead, so its next visit renders afresh.
 */
async function applyBinaryResult(tab: FileTabState, result: AnalysisSummary): Promise<void> {
	// The tab was closed mid-switch (a reopened file gets a new tab with the same session id)
	if (getFileTab(tab.sessionId) !== tab) return;
	// The previous binary's hex viewer would otherwise linger until Hex is next rendered
	cleanupHexSession(tab.sessionId);
	tab.analysisResult = result;
	checkEncryptionBanner(tab, result);
	if (activeFileTabId !== tab.sessionId) {
		tab.loadedSectionTabs.clear();
		parkedPanels.delete(tab.sessionId);
		return;
	}

	clearAllTabContent();
	const fatArchs = result.overview?.fatArchs as FatArchInfo[] | undefined;
	if (fatArchs) populateArchSelector(fatArchs);
	else archSelector.classList.add("hidden");
	await loadTabData(tab.currentSectionTab);
}

async function handleBinaryChange(): Promise<void> {
	const tab = getActiveFileTab();
	if (!tab) return;

	const selectedIndex = parseInt(binaryDropdown.value, 10);
	if (Number.isNaN(selectedIndex) || selectedIndex === tab.currentBinaryIndex) return;

	const prevIndex = tab.currentBinaryIndex;
	const prevArchs = tab.analysisResult?.overview?.fatArchs as FatArchInfo[] | undefined;
	const prevArch = prevArchs?.[tab.currentArchIndex];
	tab.currentBinaryIndex = selectedIndex;
	setBinarySwitching(tab, true);

	// The session only moves to the new binary once its analysis succeeds.
	let switched = false;
	try {
		const result = await window.api.analyseBinary(tab.sessionId, selectedIndex);
		if (!result) throw new Error("Binary analysis returned no result");
		switched = true;
		const analysedIdx = analysedArchIndex(result);
		tab.currentArchIndex = analysedIdx;
		await applyBinaryResult(tab, result);

		// Stay on the previously selected architecture when the new binary has it
		const newArchs = result.overview?.fatArchs as FatArchInfo[] | undefined;
		const matchedIdx =
			prevArch && newArchs
				? newArchs.findIndex((a) => a.cputype === prevArch.cputype && a.cpusubtype === prevArch.cpusubtype)
				: -1;
		const arch = newArchs?.[matchedIdx];
		if (arch && matchedIdx !== analysedIdx && getFileTab(tab.sessionId) === tab) {
			const archResult = await window.api.analyseBinary(
				tab.sessionId,
				selectedIndex,
				arch.cputype,
				arch.cpusubtype
			);
			if (!archResult) throw new Error("Architecture analysis returned no result");
			tab.currentArchIndex = matchedIdx;
			await applyBinaryResult(tab, archResult);
		}
	} catch (err) {
		if (!switched) tab.currentBinaryIndex = prevIndex;
		if (getFileTab(tab.sessionId) !== tab) return;
		const message = err instanceof Error ? err.message : String(err);
		showToast(`Binary switch failed: ${message}`, "error");
		console.error("[AppInspect] Binary switch failed:", err);
	} finally {
		setBinarySwitching(tab, false);
	}
}

binaryDropdown.addEventListener("change", handleBinaryChange);

// ── Architecture selector ──

function cpuLabel(cputype: number, cpusubtype: number): string {
	const base = CPU_TYPE_NAMES[cputype] ?? `CPU(0x${cputype.toString(16)})`;
	const sub = cpusubtype & 0x00ffffff;
	if (sub === 0) return base;
	if (cputype === CPU_TYPE_X86 && sub === CPU_SUBTYPE_X86_ALL) return base;
	if (cputype === CPU_TYPE_X86_64 && sub === CPU_SUBTYPE_X86_64_ALL) return base;
	const name = cpuSubtypeName(cputype, cpusubtype);
	if (name) return name;
	return `${base} (sub ${sub})`;
}

interface FatArchInfo {
	cputype: number;
	cpusubtype: number;
	offset: number;
	size: number;
	align: number;
}

/**
 * Index of the fat slice the analysis parsed. With no architecture requested the
 * main process picks arm64 when present, which need not be the first slice.
 */
function analysedArchIndex(result: AnalysisSummary): number {
	const header = result.overview?.header;
	const archs = (result.overview?.fatArchs ?? []) as FatArchInfo[];
	if (!header) return 0;
	const index = archs.findIndex(
		(a) => a.cputype === header.cputype && (a.cpusubtype & 0x00ffffff) === (header.cpusubtype & 0x00ffffff)
	);
	return Math.max(0, index);
}

function populateArchSelector(fatArchs: FatArchInfo[]): void {
	const tab = getActiveFileTab();
	archDropdown.innerHTML = "";

	if (!fatArchs || fatArchs.length <= 1) {
		archSelector.classList.add("hidden");
		return;
	}

	for (let i = 0; i < fatArchs.length; i++) {
		const arch = fatArchs[i]!;
		const opt = document.createElement("option");
		opt.value = String(i);
		opt.textContent = `${cpuLabel(arch.cputype, arch.cpusubtype)}  (${formatSize(arch.size)})`;
		archDropdown.appendChild(opt);
	}

	archDropdown.value = String(tab?.currentArchIndex ?? 0);
	archSelector.classList.remove("hidden");
}

async function handleArchChange(): Promise<void> {
	const tab = getActiveFileTab();
	if (!tab) return;

	const idx = parseInt(archDropdown.value, 10);
	if (Number.isNaN(idx) || idx === tab.currentArchIndex) return;
	const arch = (tab.analysisResult?.overview?.fatArchs as FatArchInfo[] | undefined)?.[idx];
	if (!arch) return;

	const prevIdx = tab.currentArchIndex;
	tab.currentArchIndex = idx;
	setBinarySwitching(tab, true);

	try {
		const result = await window.api.analyseBinary(
			tab.sessionId,
			tab.currentBinaryIndex,
			arch.cputype,
			arch.cpusubtype
		);
		if (!result) throw new Error("Architecture analysis returned no result");
		await applyBinaryResult(tab, result);
	} catch (err) {
		tab.currentArchIndex = prevIdx;
		if (getFileTab(tab.sessionId) !== tab) return;
		const message = err instanceof Error ? err.message : String(err);
		showToast(`Architecture switch failed: ${message}`, "error");
	} finally {
		setBinarySwitching(tab, false);
	}
}

archDropdown.addEventListener("change", handleArchChange);

// ── File tab management ──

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
function activatePanels(sessionId: string | null): void {
	if (activeFileTabId) parkPanels(activeFileTabId);
	if (sessionId) mountPanels(sessionId);
	else
		tabPanels.forEach((panel) => {
			panel.replaceChildren();
		});
	setActiveFileTabId(sessionId);
}

/** Hide the selectors and the export button, which only apply to an analysed file. */
function hideFileControls(): void {
	binarySelector.classList.add("hidden");
	archSelector.classList.add("hidden");
	updateExportVisibility(false);
}

function switchFileTab(sessionId: string): void {
	if (sessionId === activeFileTabId) return;

	// Preserve the outgoing file tab's scroll and rendered DOM.
	saveActiveScroll();
	activatePanels(sessionId);
	setActiveTabInBar(sessionId);

	const tab = getFileTab(sessionId);
	if (!tab) return;

	if (tab.appState === "loading") {
		setGlobalState("loading");
		const progress = tabLoadProgress.get(sessionId);
		setLoadingPhase(progress?.phase ?? "Starting analysis...", progress?.percent ?? 0);
		hideFileControls();
	} else if (tab.appState === "content" && tab.analysisResult) {
		setGlobalState("content");

		// Restore selectors
		if (tab.analysisResult.overview?.ipa?.binaries) {
			populateBinarySelector(tab.analysisResult.overview.ipa.binaries);
		} else {
			binarySelector.classList.add("hidden");
		}
		if (tab.analysisResult.overview?.fatArchs) {
			populateArchSelector(tab.analysisResult.overview.fatArchs as FatArchInfo[]);
		} else {
			archSelector.classList.add("hidden");
		}

		// Restore tab visibility
		updateTabsForResult(tab.analysisResult);
		updateExportVisibility(true);

		// Rendered sections came back with the tab's parked DOM; only a section
		// that has never been rendered needs loading.
		switchSectionTab(tab.currentSectionTab);
		if (tab.loadedSectionTabs.has(tab.currentSectionTab)) {
			restoreScroll(tab, tab.currentSectionTab);
		}
	} else {
		setGlobalState("empty");
		hideFileControls();
	}

	// Drop anything left over from the outgoing tab: its spinners and encryption warning.
	updateSectionTabLoading();
	updateBinarySwitchLoading();
	updateEncryptionBanner();
	updateDeferredBanner();
}

function closeFileTab(sessionId: string): void {
	const adjacent = getAdjacentTabId(sessionId);

	// Clean up
	window.api.closeSession(sessionId);
	removeFileTab(sessionId);
	removeFileTabFromBar(sessionId);
	clearSearchStatesForSession(sessionId);
	clearTabStatesForSession(sessionId);
	clearPendingTargets(sessionId);
	cleanupLibrariesSession(sessionId);
	cleanupSizeSession(sessionId);
	cleanupHexSession(sessionId);
	cleanupCompareSession(sessionId);
	parkedPanels.delete(sessionId);
	deferredStates.delete(sessionId);
	stringsViews.delete(sessionId);
	loadingStrings.delete(sessionId);
	pendingStringEntries.delete(sessionId);
	tabLoadProgress.delete(sessionId);

	if (activeFileTabId === null || activeFileTabId === sessionId) {
		if (adjacent) {
			switchFileTab(adjacent);
		} else {
			setActiveFileTabId(null);
			setActiveTabInBar(null);
			tabPanels.forEach((panel) => {
				panel.replaceChildren();
			});
			hideFileControls();
			setGlobalState("empty");
			updateEncryptionBanner();
			updateBinarySwitchLoading();
		}
	} else {
		refreshCompareFiles(activeFileTabId);
	}
}

// Wire up file tab bar callbacks
setFileTabCallbacks(switchFileTab, closeFileTab);

// Handle menu events from app menu
window.api.onCloseActiveTab(() => {
	if (activeFileTabId) closeFileTab(activeFileTabId);
});
window.api.onOpenFile(() => handleOpenIPA());
window.api.onOpenFolder(() => handleOpenFolder());

// ── Analysis ──
async function startAnalysis(filePath: string): Promise<void> {
	let tab = getFileTab(filePath);
	if (tab && tab.appState !== "error") {
		// Already open, just switch to it
		switchFileTab(filePath);
		return;
	}
	deferredStates.delete(filePath);

	if (tab) {
		// The last attempt failed: try again in the same tab
		tab.appState = "loading";
	} else {
		const fileName = filePath.split(/[\\/]/).pop() ?? filePath;
		tab = createFileTab(filePath, fileName);
		addFileTabToBar(filePath, fileName);
	}
	saveActiveScroll();
	activatePanels(filePath);
	setActiveTabInBar(filePath);
	setTabLoading(filePath, true);
	// Drop anything left over from the outgoing tab: its spinners and encryption warning.
	updateSectionTabLoading();
	updateBinarySwitchLoading();
	updateEncryptionBanner();

	setGlobalState("loading");
	setLoadingPhase("Starting analysis...", 0);
	tabLoadProgress.set(filePath, { phase: "Starting analysis...", percent: 0 });

	hideFileControls();

	try {
		const response = await window.api.analyseFile(filePath);
		if (!response) {
			tab.appState = "error";
			tabLoadProgress.delete(filePath);
			setTabLoading(filePath, false);
			if (activeFileTabId === filePath) setGlobalState("empty");
			return;
		}
		const result = response.result;
		tab.analysisResult = result;
		tab.appState = "content";
		tabLoadProgress.delete(filePath);
		setTabLoading(filePath, false);

		tab.currentArchIndex = analysedArchIndex(result);
		checkEncryptionBanner(tab, result);

		// Only update UI if this tab is still active
		if (activeFileTabId === filePath) {
			setGlobalState("content");

			if (result.overview?.ipa?.binaries) {
				populateBinarySelector(result.overview.ipa.binaries);
			}
			if (result.overview?.fatArchs) {
				populateArchSelector(result.overview.fatArchs as FatArchInfo[]);
			}

			const overviewPanel = document.getElementById("tab-overview");
			if (overviewPanel) {
				renderOverview(
					overviewPanel,
					{
						...result.overview,
						hooks: result.hooks,
						electron: result.electron
					},
					tab.sessionId
				);
				tab.loadedSectionTabs.add("overview");
				restoreScroll(tab, "overview");
			}

			updateTabsForResult(result);
			updateExportVisibility(true);
			switchSectionTab("overview");
			updateDeferredBanner();
			const deferred = deferredStates.get(filePath);
			if (deferred?.done && tab.analysisResult) {
				void refreshAfterDeferredDone(tab, deferred.sections);
			}
		}
		if (activeFileTabId && activeFileTabId !== filePath) refreshCompareFiles(activeFileTabId);
	} catch (err) {
		const message = err instanceof Error ? err.message : String(err);
		tab.appState = "error";
		tabLoadProgress.delete(filePath);
		setTabLoading(filePath, false);
		if (activeFileTabId === filePath) showError(message);
		console.error("[AppInspect] Analysis failed:", err);
	}
}

// ── Open file button ──
async function handleOpenIPA(): Promise<void> {
	try {
		const filePath = await window.api.openFilePicker();
		if (filePath) {
			await startAnalysis(filePath);
		}
	} catch (err) {
		const message = err instanceof Error ? err.message : String(err);
		showToast(`File picker error: ${message}`, "error");
		console.error("[AppInspect] File picker error:", err);
	}
}

async function handleOpenFolder(): Promise<void> {
	try {
		const folderPath = await window.api.openFolderPicker();
		if (folderPath) {
			await startAnalysis(folderPath);
		}
	} catch (err) {
		const message = err instanceof Error ? err.message : String(err);
		showToast(`Folder picker error: ${message}`, "error");
		console.error("[AppInspect] Folder picker error:", err);
	}
}

$<HTMLButtonElement>("#btn-open-ipa").addEventListener("click", handleOpenIPA);
$<HTMLButtonElement>("#btn-open-ipa-empty").addEventListener("click", handleOpenIPA);
$<HTMLButtonElement>("#btn-open-folder").addEventListener("click", handleOpenFolder);
$<HTMLButtonElement>("#btn-open-folder-empty").addEventListener("click", handleOpenFolder);
$<HTMLButtonElement>("#file-tab-add").addEventListener("click", (e) => {
	if (e.shiftKey) void handleOpenFolder();
	else void handleOpenIPA();
});

// ── Drag and drop ──
let dragCounter = 0;

document.addEventListener("dragenter", (e: DragEvent) => {
	e.preventDefault();
	e.stopPropagation();
	dragCounter++;
	if (dragCounter === 1) {
		dropOverlay.classList.remove("hidden");
	}
});

document.addEventListener("dragover", (e: DragEvent) => {
	e.preventDefault();
	e.stopPropagation();
});

document.addEventListener("dragleave", (e: DragEvent) => {
	e.preventDefault();
	e.stopPropagation();
	dragCounter--;
	if (dragCounter <= 0) {
		dragCounter = 0;
		dropOverlay.classList.add("hidden");
	}
});

document.addEventListener("drop", async (e: DragEvent) => {
	e.preventDefault();
	e.stopPropagation();
	dragCounter = 0;
	dropOverlay.classList.add("hidden");

	const files = e.dataTransfer?.files;
	if (!files || files.length === 0) return;

	const file = files[0]!;
	const filePath = window.api.getPathForFile(file);

	if (!filePath) {
		showToast("No file path available from drop", "warning");
		return;
	}

	const supported = await window.api.isSupportedFile(filePath);
	if (!supported) {
		showToast(
			"Unsupported file type. Supported: IPA, .app, .xcframework, DEB, dylib, Mach-O, static library (.a), folder",
			"warning"
		);
		return;
	}

	startAnalysis(filePath);
});

// ── IPC listeners ──
window.api.onProgress((data) => {
	const tab = getFileTab(data.sessionId);
	if (tab?.appState === "loading") {
		tabLoadProgress.set(data.sessionId, { phase: data.phase, percent: data.percent });
	}
	setTabLoading(data.sessionId, true);
	if (data.sessionId === activeFileTabId) {
		setLoadingPhase(data.phase, data.percent);
		const activeTab = getActiveFileTab();
		const percent = Math.max(0, Math.min(100, Math.round(data.percent)));
		if (activeTab?.switchingBinary) {
			const label = document.querySelector<HTMLElement>("#binary-loading-overlay .binary-loading-text");
			if (label) label.textContent = `${data.phase} ${percent}%`;
		}
		const overlayPhase = document.querySelector<HTMLElement>("#tab-loading-overlay .ld-phase");
		if (overlayPhase) overlayPhase.textContent = `${data.phase} ${percent}%`;
	}
});

window.api.onDeferredProgress((data) => {
	if (!getFileTab(data.sessionId)) return;
	deferredStates.set(data.sessionId, {
		phase: data.phase,
		percent: data.percent,
		done: data.done,
		sections: data.sections
	});
	handleDeferredStrings(data);
	if (data.done) {
		const tab = getFileTab(data.sessionId);
		if (tab) void refreshAfterDeferredDone(tab, data.sections);
	}
	updateDeferredBanner();
	updateDeferredOverlays(data);
});

window.api.onComplete((data) => {
	refreshCacheSizeIfOpen();
	setTabLoading(data.sessionId, false);
	if (data.sessionId === activeFileTabId) {
		titlebarStatus.classList.add("hidden");
	}
});

window.api.onError((data) => {
	refreshCacheSizeIfOpen();
	setTabLoading(data.sessionId, false);
	if (data.sessionId === activeFileTabId) {
		showToast(data.message, "error");
	}
});

// ── JSON Export ──

function updateExportVisibility(visible: boolean): void {
	exportMenu.hidePopover();
	sidebarFooter.classList.toggle("hidden", !visible);
}

/** Sections of the open file that can be exported, in sidebar order. Hex and Compare have no section. */
function getExportableSections(): { section: SectionName; label: string }[] {
	return Array.from(tabButtons).flatMap((btn) => {
		const section = SECTION_NAMES.find((name) => name.toLowerCase() === btn.dataset.tab);
		return section && !btn.classList.contains("hidden") ? [{ section, label: btn.textContent!.trim() }] : [];
	});
}

function getSelectedSections(): SectionName[] {
	return getExportableSections()
		.map(({ section }) => section)
		.filter(isSectionExported);
}

exportMenu.addEventListener("beforetoggle", (e) => {
	if (e.newState !== "open") return;
	exportSections.replaceChildren(
		...getExportableSections().map(({ section, label }) => {
			const option = document.createElement("label");
			option.className = "settings-option";
			const checkbox = document.createElement("input");
			checkbox.type = "checkbox";
			checkbox.checked = isSectionExported(section);
			checkbox.addEventListener("change", () => {
				setSectionExported(section, checkbox.checked);
				btnExportJson.disabled = getSelectedSections().length === 0;
			});
			option.append(checkbox, label);
			return option;
		})
	);
	btnExportJson.disabled = getSelectedSections().length === 0;
});

btnExportJson.addEventListener("click", async () => {
	const tab = getActiveFileTab();
	if (!tab) return;
	const sections = getSelectedSections();
	exportMenu.hidePopover();
	try {
		const result = await window.api.exportJSON(tab.sessionId, sections);
		if (result.success) {
			showToast(`Exported to ${result.path}`, "success");
		}
	} catch (err) {
		console.error("[AppInspect] Export failed:", err);
		showToast("Export failed", "error");
	}
});

// ── Global error handlers ──
window.onerror = (msg) => {
	showToast(String(msg), "error");
};

window.onunhandledrejection = (e: PromiseRejectionEvent) => {
	showToast(e.reason?.message || "Unexpected error", "error");
};

// ── Settings ──
btnSettings.addEventListener("click", () => {
	const isHidden = settingsPanel.classList.contains("hidden");
	settingsPanel.classList.toggle("hidden", !isHidden);
	btnSettings.classList.toggle("btn-settings--active", isHidden);
	if (isHidden) refreshCacheSize();
});

async function refreshCacheSize(): Promise<void> {
	try {
		const { totalBytes, entryCount, clearableEntries, keptInUse, keptRecentTemp } = await window.api.getCacheInfo();
		cacheSize.textContent = `${formatSize(totalBytes)} · ${formatCount(entryCount, "entry", "entries")}`;
		btnClearCache.disabled = clearableEntries === 0;
		btnClearCache.title =
			clearableEntries > 0
				? ""
				: entryCount === 0
					? "Cache is empty"
					: keptRecentTemp > 0
						? `Nothing to clear: ${formatCount(keptRecentTemp, "extraction", "extractions")} still in progress`
						: `Nothing to clear: ${formatCount(keptInUse, "entry", "entries")} used by open files`;
	} catch {
		cacheSize.textContent = "Unavailable";
		btnClearCache.disabled = true;
	}
}

function refreshCacheSizeIfOpen(): void {
	if (!settingsPanel.classList.contains("hidden")) refreshCacheSize();
}

btnClearCache.addEventListener("click", async () => {
	btnClearCache.disabled = true;
	try {
		const result = await window.api.clearCache();
		if (result.cleared) {
			const kept =
				result.keptInUse > 0 ? ` (${formatCount(result.keptInUse, "entry", "entries")} in use kept)` : "";
			showToast(
				`Cleared ${formatSize(result.removedBytes)} from ${formatCount(result.removedEntries, "entry", "entries")}${kept}`,
				"success"
			);
		} else if (result.entryCount === 0 && result.failed === 0) {
			showToast("Cache is already empty", "info");
		}
		if (result.failed > 0)
			showToast(`Failed to remove ${formatCount(result.failed, "cache entry", "cache entries")}`, "warning");
	} catch (err) {
		showToast(err instanceof Error ? err.message : "Failed to clear cache", "error");
	} finally {
		await refreshCacheSize();
	}
});

optScanAllBinaries.addEventListener("change", async () => {
	try {
		const current = await window.api.getSettings();
		current.scanAllBinaries = optScanAllBinaries.checked;
		await window.api.setSettings(current);
	} catch (err) {
		console.error("[AppInspect] Failed to save settings:", err);
	}
});

async function saveNumberSetting(key: "maxBundleSizeMB" | "maxFileSizeMB", el: HTMLInputElement): Promise<void> {
	const val = parseInt(el.value, 10);
	if (Number.isNaN(val) || val < 1) return;
	try {
		const current = await window.api.getSettings();
		current[key] = val;
		await window.api.setSettings(current);
	} catch (err) {
		console.error("[AppInspect] Failed to save settings:", err);
	}
}

optMaxBundleSize.addEventListener("change", () => saveNumberSetting("maxBundleSizeMB", optMaxBundleSize));
optMaxFileSize.addEventListener("change", () => saveNumberSetting("maxFileSizeMB", optMaxFileSize));

// Load settings on startup
(async () => {
	try {
		const settings = await window.api.getSettings();
		optScanAllBinaries.checked = settings.scanAllBinaries;
		optMaxBundleSize.value = String(settings.maxBundleSizeMB);
		optMaxFileSize.value = String(settings.maxFileSizeMB);
	} catch {
		// Settings not available yet — use defaults
	}
})();

// ── Init ──
setGlobalState("empty");
switchSectionTab("overview");
