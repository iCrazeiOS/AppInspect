// Renderer entry point
/// <reference path="./global.d.ts" />

import { showToast } from "./components/toast";
import { setTabLoading } from "./file-tab-bar";
import { activeFileTabId, getActiveFileTab, getFileTab } from "./file-tabs";
import { setGlobalState, setLoadingPhase, titlebarStatus } from "./shell/app-state";
import { updateBanners } from "./shell/banners";
import { updateDeferredBanner, updateDeferredScan, updateLoadingOverlays } from "./shell/deferred-scan";
import "./shell/drag-drop";
import "./shell/keyboard";
import { noteLoadProgress } from "./shell/open-files";
import { refreshIfDeferredDone, switchSectionTab } from "./shell/section-tabs";
import { refreshCacheSizeIfOpen } from "./shell/settings-panel";

// ── IPC listeners ──
window.api.onProgress(({ sessionId, phase, percent }) => {
	noteLoadProgress(sessionId, phase, percent);
	setTabLoading(sessionId, true);
	if (sessionId !== activeFileTabId) return;
	setLoadingPhase(phase, percent);
	updateLoadingOverlays(phase, percent);
});

window.api.onDeferredProgress((data) => {
	const tab = getFileTab(data.sessionId);
	if (!tab) return;
	updateDeferredScan(data);
	refreshIfDeferredDone(tab);
	updateDeferredBanner();
	updateBanners();
	if (tab === getActiveFileTab()) updateLoadingOverlays(data.phase, data.percent);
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

// ── Global error handlers ──
window.onerror = (msg) => {
	showToast(String(msg), "error");
};

window.onunhandledrejection = (e: PromiseRejectionEvent) => {
	showToast(e.reason?.message || "Unexpected error", "error");
};

// ── Init ──
setGlobalState("empty");
switchSectionTab("overview");
