/** What fills the window: the start screen, the loading screen or a file. */

import { showToast } from "../components/toast";
import { $, tabButtons, tabContent } from "./elements";

type AppState = "empty" | "loading" | "content";

const emptyState = $<HTMLDivElement>("#empty-state");
const loadingBar = $<HTMLDivElement>("#loading-bar");
const loadingBarFill = $<HTMLDivElement>("#loading-bar-fill");
const loadingScreen = $<HTMLDivElement>("#loading-screen");
const loadingScreenPhase = $<HTMLDivElement>("#loading-screen-phase");
const loadingScreenPercent = $<HTMLDivElement>("#loading-screen-percent");
const loadingScreenFill = $<HTMLDivElement>("#loading-screen-fill");
export const titlebarStatus = $<HTMLSpanElement>("#titlebar-status");

function setTabsDisabled(disabled: boolean): void {
	tabButtons.forEach((btn) => {
		btn.classList.toggle("tab-btn--disabled", disabled);
	});
}

export function setGlobalState(state: AppState): void {
	emptyState.classList.toggle("hidden", state !== "empty");
	loadingBar.classList.toggle("hidden", state !== "loading");
	loadingScreen.classList.toggle("hidden", state !== "loading");
	tabContent.classList.toggle("hidden", state !== "content");
	setTabsDisabled(state !== "content");
	if (state !== "loading") {
		titlebarStatus.classList.add("hidden");
	}
}

export function setLoadingPhase(phase: string, percent?: number): void {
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

export function showError(message: string): void {
	setGlobalState("empty");
	showToast(message, "error");
}
