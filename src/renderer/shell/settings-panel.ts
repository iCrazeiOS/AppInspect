/** The options at the top of the sidebar. */

import { showToast } from "../components/toast";
import { formatCount, formatSize } from "../utils/format";
import { $ } from "./elements";

const btnSettings = $<HTMLButtonElement>("#btn-settings");
const settingsPanel = $<HTMLDivElement>("#settings-panel");
const optScanAllBinaries = $<HTMLInputElement>("#opt-scan-all-binaries");
const optMaxBundleSize = $<HTMLInputElement>("#opt-max-bundle-size");
const optMaxFileSize = $<HTMLInputElement>("#opt-max-file-size");
const cacheSize = $<HTMLSpanElement>("#cache-size");
const btnClearCache = $<HTMLButtonElement>("#btn-clear-cache");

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

export function refreshCacheSizeIfOpen(): void {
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
