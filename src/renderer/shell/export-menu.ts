/** The Export button of the sidebar, and its menu of sections. */

import { SECTION_NAMES, type SectionName } from "../../shared/ipc-types";
import { showToast } from "../components/toast";
import { getActiveFileTab } from "../file-tabs";
import { isSectionExported, setSectionExported } from "../utils/export-selection";
import { $, sidebarFooter, tabButtons } from "./elements";

const exportMenu = $<HTMLDivElement>("#export-menu");
const exportSections = $<HTMLDivElement>("#export-sections");
const btnExportJson = $<HTMLButtonElement>("#btn-export-json");

export function updateExportVisibility(visible: boolean): void {
	exportMenu.hidePopover();
	sidebarFooter.classList.toggle("hidden", !visible);
}

/** Sections of the open file that can be exported, in sidebar order. Hex and Compare have no section. */
function getExportableSections(): { section: SectionName; label: string }[] {
	return Array.from(tabButtons).flatMap((btn) => {
		const section = SECTION_NAMES.find((name) => name === btn.dataset.tab);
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
