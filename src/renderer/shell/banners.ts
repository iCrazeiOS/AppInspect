/** Warnings about the active file, above its tabs: that a binary is encrypted, and what could not be read. */

import type { AnalysisSummary } from "../../shared/ipc-types";
import { type FileTabState, getActiveFileTab } from "../file-tabs";
import { el } from "../utils/dom";
import { tabContent } from "./elements";

export function checkEncryptionBanner(tab: FileTabState, result: AnalysisSummary): void {
	const encrypted =
		result.overview?.hardening?.encrypted === true ||
		(result.overview?.encryptionInfo?.cryptid != null && result.overview.encryptionInfo.cryptid !== 0);

	tab.isEncrypted = encrypted;
	tab.encryptionBannerDismissed = false;
	updateBanners();
}

/** Show the warnings that apply to the active file and the section it shows. */
export function updateBanners(): void {
	updateEncryptionBanner();
	updateFailureBanner();
}

/** Says what the shown section is missing, so that it does not look as if the file had nothing of the kind. */
function updateFailureBanner(): void {
	document.getElementById("failure-banner")?.remove();
	const tab = getActiveFileTab();
	const failures = (tab?.analysisResult?.errors ?? []).filter(({ sections }) =>
		sections.some((section) => section === tab!.currentSectionTab)
	);
	if (failures.length === 0) return;
	const banner = el("div", "warning-banner");
	banner.id = "failure-banner";
	const list = el("div");
	for (const { message, detail } of failures) {
		const line = el("div", undefined, `${message}. `);
		line.appendChild(el("span", "note", detail));
		list.appendChild(line);
	}
	banner.append(el("span", undefined, "\u26A0"), list);
	tabContent.before(banner);
}

function updateEncryptionBanner(): void {
	const tab = getActiveFileTab();
	let banner = document.getElementById("encryption-banner");
	if (tab?.isEncrypted && !tab.encryptionBannerDismissed) {
		if (!banner) {
			banner = document.createElement("div");
			banner.id = "encryption-banner";
			banner.className = "warning-banner";
			banner.innerHTML =
				"<span>\u26A0</span>" +
				"<span>This binary is FairPlay encrypted. Strings, Objective-C classes and Swift metadata are unavailable because their data lives in the encrypted __TEXT region. Use a decrypted IPA for full analysis.</span>" +
				'<button class="close-btn spacer" title="Dismiss">\u00D7</button>';
			const mainContent = document.getElementById("main-content");
			if (mainContent && tabContent) {
				mainContent.insertBefore(banner, tabContent);
			}
			banner.querySelector(".close-btn")!.addEventListener("click", () => {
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
