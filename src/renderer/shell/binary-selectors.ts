/** The sidebar's choice of binary and architecture. */

import { CPU_SUBTYPE_X86_64_ALL, CPU_SUBTYPE_X86_ALL, CPU_TYPE_X86, CPU_TYPE_X86_64 } from "../../shared/arch";
import { errorMessage } from "../../shared/error";
import type { AnalysisSummary } from "../../shared/ipc-types";
import type { AnalysisResult, FatArch } from "../../shared/types";
import { buildLoading, Dropdown } from "../components";
import { showToast } from "../components/toast";
import { activeFileTabId, type FileTabState, getActiveFileTab, getFileTab } from "../file-tabs";
import { cleanupHexSession } from "../tabs/hex";
import { cleanupLibrariesSession } from "../tabs/libraries";
import { binaryLabel, formatSize } from "../utils/format";
import { CPU_TYPE_NAMES, cpuSubtypeName } from "../utils/macho";
import { checkEncryptionBanner } from "./banners";
import { dropStringsView, updateDeferredBanner } from "./deferred-scan";
import { $, tabContent } from "./elements";
import { clearPanels, discardParkedPanels } from "./panels";
import { saveActiveScroll } from "./scroll-memory";
import { refreshIfDeferredDone, switchSectionTab, updateTabsForResult } from "./section-tabs";

export const binarySelector = $<HTMLDivElement>("#binary-selector");
const binaryDropdown = $<HTMLSelectElement>("#binary-dropdown");
export const binarySelect = new Dropdown(binaryDropdown);
export const archSelector = $<HTMLDivElement>("#arch-selector");
/** Only for a dyld_shared_cache. */
export const chooseImagesButton = $<HTMLButtonElement>("#btn-choose-images");
const archDropdown = $<HTMLSelectElement>("#arch-dropdown");
export const archSelect = new Dropdown(archDropdown);

/** Offer the binaries and architectures of the active file. */
export function showSelectors({ overview }: AnalysisSummary): void {
	populateBinarySelector(overview);
	populateArchSelector(overview.fatArchs);
	chooseImagesButton.classList.toggle("hidden", overview.sourceType !== "dyldcache");
}

export function hideSelectors(): void {
	binarySelector.classList.add("hidden");
	archSelector.classList.add("hidden");
	chooseImagesButton.classList.add("hidden");
	binarySelect.close();
	archSelect.close();
}

// ── Binary selector ──

function populateBinarySelector({ ipa: { binaries }, sourceType }: AnalysisResult["overview"]): void {
	const tab = getActiveFileTab();
	binaryDropdown.innerHTML = "";

	if (binaries.length <= 1) {
		binarySelect.refresh();
		binarySelector.classList.add("hidden");
		return;
	}

	for (let i = 0; i < binaries.length; i++) {
		const bin = binaries[i]!;
		const opt = document.createElement("option");
		opt.value = String(i);
		// Those of a dyld_shared_cache are all of one type
		opt.textContent = sourceType === "dyldcache" ? bin.name : binaryLabel(bin.name, bin.type);
		opt.dataset.meta = formatSize(bin.size);
		binaryDropdown.appendChild(opt);
	}

	binarySelect.value = String(tab?.currentBinaryIndex ?? 0);
	binarySelector.classList.remove("hidden");
}

/** Reflect the active file tab's in-flight binary/architecture switch in the shared selectors. */
export function updateBinarySwitchLoading(): void {
	const tab = getActiveFileTab();
	const switching = tab?.switchingBinary === true;
	binarySelect.disabled = switching;
	archSelect.disabled = switching;
	if (tab) {
		binarySelect.value = String(tab.currentBinaryIndex);
		archSelect.value = String(tab.currentArchIndex);
	}

	document.getElementById("binary-loading-overlay")?.remove();
	if (!switching) return;
	const overlay = buildLoading("Switching binary\u2026");
	overlay.id = "binary-loading-overlay";
	overlay.classList.add("loading-overlay", "loading-overlay--dim");
	tabContent.appendChild(overlay);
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
		discardParkedPanels(tab.sessionId);
		return;
	}

	saveActiveScroll();
	tab.loadedSectionTabs.clear();
	dropStringsView(tab.sessionId);
	clearPanels();
	updateTabsForResult(result);
	populateArchSelector(result.overview.fatArchs);
	await switchSectionTab(tab.currentSectionTab);
}

async function handleBinaryChange(): Promise<void> {
	const tab = getActiveFileTab();
	if (!tab) return;

	const selectedIndex = parseInt(binaryDropdown.value, 10);
	if (Number.isNaN(selectedIndex) || selectedIndex === tab.currentBinaryIndex) return;

	const prevIndex = tab.currentBinaryIndex;
	tab.currentBinaryIndex = selectedIndex;
	setBinarySwitching(tab, true);

	// The session only moves to the new binary once its analysis succeeds.
	let switched = false;
	try {
		const result = await window.api.analyseBinary(tab.sessionId, selectedIndex);
		if (!result) throw new Error("Binary analysis returned no result");
		switched = true;
		tab.currentArchIndex = analysedArchIndex(result);
		await applyBinaryResult(tab, result);
	} catch (err) {
		if (!switched) tab.currentBinaryIndex = prevIndex;
		if (getFileTab(tab.sessionId) !== tab) return;
		const message = errorMessage(err);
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

/**
 * Index of the fat slice the analysis parsed. With no architecture requested the
 * main process picks arm64 when present, which need not be the first slice.
 */
export function analysedArchIndex(result: AnalysisSummary): number {
	const { header, fatArchs } = result.overview;
	const index = fatArchs.findIndex(
		(a) => a.cputype === header.cputype && (a.cpusubtype & 0x00ffffff) === (header.cpusubtype & 0x00ffffff)
	);
	return Math.max(0, index);
}

function populateArchSelector(fatArchs: FatArch[]): void {
	const tab = getActiveFileTab();
	archDropdown.innerHTML = "";

	if (fatArchs.length <= 1) {
		archSelect.refresh();
		archSelector.classList.add("hidden");
		return;
	}

	for (let i = 0; i < fatArchs.length; i++) {
		const arch = fatArchs[i]!;
		const opt = document.createElement("option");
		opt.value = String(i);
		opt.textContent = cpuLabel(arch.cputype, arch.cpusubtype);
		opt.dataset.meta = formatSize(arch.size);
		archDropdown.appendChild(opt);
	}

	archSelect.value = String(tab?.currentArchIndex ?? 0);
	archSelector.classList.remove("hidden");
}

async function handleArchChange(): Promise<void> {
	const tab = getActiveFileTab();
	if (!tab) return;

	const idx = parseInt(archDropdown.value, 10);
	if (Number.isNaN(idx) || idx === tab.currentArchIndex) return;
	const arch = tab.analysisResult?.overview.fatArchs[idx];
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
		// The graph follows the architecture, but not the binary
		cleanupLibrariesSession(tab.sessionId);
		await applyBinaryResult(tab, result);
	} catch (err) {
		tab.currentArchIndex = prevIdx;
		if (getFileTab(tab.sessionId) !== tab) return;
		const message = errorMessage(err);
		showToast(`Architecture switch failed: ${message}`, "error");
	} finally {
		setBinarySwitching(tab, false);
	}
}

archDropdown.addEventListener("change", handleArchChange);
