/** The warning that a binary is encrypted. */

import type { AnalysisSummary } from "../../shared/ipc-types";
import { type FileTabState, getActiveFileTab } from "../file-tabs";
import { tabContent } from "./elements";

export function checkEncryptionBanner(tab: FileTabState, result: AnalysisSummary): void {
	const encrypted =
		result.overview?.hardening?.encrypted === true ||
		(result.overview?.encryptionInfo?.cryptid != null && result.overview.encryptionInfo.cryptid !== 0);

	tab.isEncrypted = encrypted;
	tab.encryptionBannerDismissed = false;
	updateEncryptionBanner();
}

export function updateEncryptionBanner(): void {
	const tab = getActiveFileTab();
	let banner = document.getElementById("encryption-banner");
	if (tab?.isEncrypted && !tab.encryptionBannerDismissed) {
		if (!banner) {
			banner = document.createElement("div");
			banner.id = "encryption-banner";
			banner.className = "encryption-banner";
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
