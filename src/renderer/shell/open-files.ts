/** The open files: analysing, switching between and closing them. */

import { errorMessage } from "../../shared/error";
import { closeDropdown } from "../components";
import { showToast } from "../components/toast";
import {
	addFileTab as addFileTabToBar,
	getAdjacentTabId,
	removeFileTab as removeFileTabFromBar,
	setActiveTab as setActiveTabInBar,
	setFileTabCallbacks,
	setTabLoading
} from "../file-tab-bar";
import {
	activeFileTabId,
	createFileTab,
	getActiveFileTab,
	getFileTab,
	removeFileTab,
	setActiveFileTabId
} from "../file-tabs";
import {
	announce,
	clearPendingTargets,
	type NavigationTarget,
	registerNavigationHost,
	takePendingTarget
} from "../navigation";
import { clearSearchStatesForSession } from "../search-state";
import { clearTabStatesForSession } from "../tab-state";
import { cleanupCompareSession, refreshCompareFiles } from "../tabs/compare";
import { cleanupHexSession } from "../tabs/hex";
import { cleanupLibrariesSession } from "../tabs/libraries";
import { renderOverview } from "../tabs/overview";
import { cleanupSizeSession } from "../tabs/size";
import { setGlobalState, setLoadingPhase, showError } from "./app-state";
import { checkEncryptionBanner, updateBanners } from "./banners";
import {
	analysedArchIndex,
	chooseImagesButton,
	hideSelectors,
	showSelectors,
	updateBinarySwitchLoading
} from "./binary-selectors";
import { clearDeferredScan, updateDeferredBanner } from "./deferred-scan";
import { $, tabButtons } from "./elements";
import { updateExportVisibility } from "./export-menu";
import { chooseImages, closeImagePicker } from "./image-picker";
import { activatePanels, clearPanels, discardParkedPanels } from "./panels";
import { restoreScroll, saveActiveScroll } from "./scroll-memory";
import { refreshIfDeferredDone, switchSectionTab, updateSectionTabLoading, updateTabsForResult } from "./section-tabs";

/** Latest analysis progress per file tab, so switching back restores it. */
const tabLoadProgress = new Map<string, { phase: string; percent: number }>();

/** Keep the progress of a file that is still loading, to show when its tab is. */
export function noteLoadProgress(sessionId: string, phase: string, percent: number): void {
	if (getFileTab(sessionId)?.appState === "loading") tabLoadProgress.set(sessionId, { phase, percent });
}

/** Hide the selectors and the export button, which only apply to an analysed file. */
function hideFileControls(): void {
	hideSelectors();
	updateExportVisibility(false);
}

export function switchFileTab(sessionId: string): void {
	if (sessionId === activeFileTabId) return;
	closeDropdown();

	// Preserve the outgoing file tab's scroll and rendered DOM.
	saveActiveScroll();
	activatePanels(sessionId);
	setActiveTabInBar(sessionId);

	const tab = getFileTab(sessionId);
	if (!tab) return;

	if (tab.appState === "loading") {
		setGlobalState("loading");
		const progress = tabLoadProgress.get(sessionId);
		setLoadingPhase(progress?.phase ?? "Starting analysis\u2026", progress?.percent ?? 0);
		hideFileControls();
	} else if (tab.appState === "content" && tab.analysisResult) {
		setGlobalState("content");

		showSelectors(tab.analysisResult);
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
	updateBanners();
	updateDeferredBanner();
}

export function closeFileTab(sessionId: string): void {
	const adjacent = getAdjacentTabId(sessionId);
	closeImagePicker();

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
	discardParkedPanels(sessionId);
	clearDeferredScan(sessionId);
	tabLoadProgress.delete(sessionId);

	if (activeFileTabId === null || activeFileTabId === sessionId) {
		if (adjacent) {
			switchFileTab(adjacent);
		} else {
			setActiveFileTabId(null);
			setActiveTabInBar(null);
			clearPanels();
			hideFileControls();
			setGlobalState("empty");
			updateBanners();
			updateBinarySwitchLoading();
		}
	} else {
		refreshCompareFiles(activeFileTabId);
	}
}

setFileTabCallbacks(switchFileTab, closeFileTab);

// Handle menu events from app menu
window.api.onCloseActiveTab(() => {
	if (activeFileTabId) closeFileTab(activeFileTabId);
});
window.api.onOpenFile(() => openFile());
window.api.onOpenFolder(() => openFolder());

// ── Analysis ──

/** Open a file, or go to its tab. For a dyld_shared_cache it asks which `images` to open, when not given. */
export async function startAnalysis(filePath: string, images?: string[]): Promise<void> {
	let tab = getFileTab(filePath);
	if (tab && tab.appState !== "error") {
		// Already open, just switch to it
		switchFileTab(filePath);
		return;
	}
	clearDeferredScan(filePath);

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
	updateBanners();

	setGlobalState("loading");
	setLoadingPhase("Starting analysis\u2026", 0);
	tabLoadProgress.set(filePath, { phase: "Starting analysis\u2026", percent: 0 });

	hideFileControls();

	// It may be closed at any time, and the same file opened again in another tab
	const isClosed = () => getFileTab(filePath) !== tab;
	try {
		const available = images ? null : await window.api.listCacheImages(filePath);
		if (isClosed()) return;
		if (available) {
			const chosen = await chooseImages(tab.displayName, available);
			if (isClosed()) return;
			if (!chosen) {
				closeFileTab(filePath);
				return;
			}
			images = chosen;
		}
		const response = await window.api.analyseFile(filePath, images);
		if (isClosed()) return;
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

			showSelectors(result);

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
			refreshIfDeferredDone(tab);
		}
		if (activeFileTabId && activeFileTabId !== filePath) refreshCompareFiles(activeFileTabId);
	} catch (err) {
		if (isClosed()) return;
		const message = errorMessage(err);
		tab.appState = "error";
		tabLoadProgress.delete(filePath);
		setTabLoading(filePath, false);
		if (activeFileTabId === filePath) showError(message);
		console.error("[AppInspect] Analysis failed:", err);
	}
}

// ── Choosing what to open ──

/** Open other images of the active dyld_shared_cache in place of those it shows. */
async function changeImages(): Promise<void> {
	const tab = getActiveFileTab();
	const ipa = tab?.analysisResult?.overview.ipa;
	if (!tab || !ipa) return;
	const { sessionId } = tab;
	const available = await window.api.listCacheImages(sessionId);
	if (!available) {
		showToast("The dyld_shared_cache could not be read again", "error");
		return;
	}
	// Each is in the cache folder at its install path
	const current = ipa.binaries.map(({ path }) => path.slice(ipa.bundlePath.length).replaceAll("\\", "/"));
	const chosen = await chooseImages(tab.displayName, available, current);
	if (!chosen || getFileTab(sessionId) !== tab) return;
	closeFileTab(sessionId);
	await startAnalysis(sessionId, chosen);
}

chooseImagesButton.addEventListener("click", changeImages);

export async function openFile(): Promise<void> {
	try {
		const filePath = await window.api.openFilePicker();
		if (filePath) {
			await startAnalysis(filePath);
		}
	} catch (err) {
		const message = errorMessage(err);
		showToast(`File picker error: ${message}`, "error");
		console.error("[AppInspect] File picker error:", err);
	}
}

async function openFolder(): Promise<void> {
	try {
		const folderPath = await window.api.openFolderPicker();
		if (folderPath) {
			await startAnalysis(folderPath);
		}
	} catch (err) {
		const message = errorMessage(err);
		showToast(`Folder picker error: ${message}`, "error");
		console.error("[AppInspect] Folder picker error:", err);
	}
}

$<HTMLButtonElement>("#btn-open-ipa").addEventListener("click", openFile);
$<HTMLButtonElement>("#btn-open-ipa-empty").addEventListener("click", openFile);
$<HTMLButtonElement>("#btn-open-folder").addEventListener("click", openFolder);
$<HTMLButtonElement>("#btn-open-folder-empty").addEventListener("click", openFolder);
$<HTMLButtonElement>("#file-tab-add").addEventListener("click", (e) => {
	if (e.shiftKey) void openFolder();
	else void openFile();
});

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
