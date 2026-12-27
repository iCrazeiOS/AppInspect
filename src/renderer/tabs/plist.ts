/**
 * Info.plist tab: key-facts summary + full collapsible JSON tree with search.
 */

import type { PlistValue } from "../../shared/types";
import {
	buildCard,
	buildEmptyState,
	buildKV,
	buildTag,
	buildTagList,
	copyItems,
	JsonTree,
	SearchBar,
	showContextMenu
} from "../components";
import { getSearchState, registerSearchBar, saveSearchState } from "../search-state";
import { el } from "../utils/dom";
import { plural } from "../utils/format";
import { compileSearchMatcher } from "../utils/search-matcher";

interface PlistFact {
	label: string;
	value: string;
}

interface PlistChipGroup {
	label: string;
	items: string[];
	/** Tooltips, by item. */
	titles?: string[];
	/** Settings that weaken security. */
	isWarning?: boolean;
}

interface PlistSummary {
	facts: PlistFact[];
	chips: PlistChipGroup[];
}

const DEVICE_FAMILIES: Record<number, string> = {
	1: "iPhone",
	2: "iPad",
	3: "Apple TV",
	6: "Apple Watch",
	7: "Vision Pro"
};

function asStringArray(value: unknown): string[] {
	return Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : [];
}

/** "UIInterfaceOrientationLandscapeLeft" -> "Landscape Left". */
function humaniseOrientation(raw: string): string {
	return raw.replace(/^UIInterfaceOrientation/, "").replace(/([a-z])([A-Z])/g, "$1 $2");
}

/** "NSAllowsLocalNetworking" -> "Allows Local Networking". */
function humaniseKey(raw: string): string {
	return raw.replace(/^NS/, "").replace(/([a-z])([A-Z])/g, "$1 $2");
}

/** Build the at-a-glance facts and chip groups for an Info.plist. */
function buildSummary(plist: Record<string, unknown>): PlistSummary {
	const facts: PlistFact[] = [];
	const chips: PlistChipGroup[] = [];

	const fact = (label: string, value: unknown): void => {
		if (typeof value === "string" && value) facts.push({ label, value });
	};

	fact("Bundle ID", plist.CFBundleIdentifier);
	fact("Display name", plist.CFBundleDisplayName ?? plist.CFBundleName);
	fact("Version", plist.CFBundleShortVersionString);
	fact("Build", plist.CFBundleVersion);
	fact("Executable", plist.CFBundleExecutable);
	fact("Minimum OS", plist.MinimumOSVersion ?? plist.LSMinimumSystemVersion);
	fact("SDK", plist.DTSDKName);
	fact("Platform", plist.DTPlatformName);

	const families: string[] = [];
	const deviceFamily = Array.isArray(plist.UIDeviceFamily) ? plist.UIDeviceFamily : [];
	for (const raw of deviceFamily) {
		const name = DEVICE_FAMILIES[Number(raw)];
		if (name) families.push(name);
	}
	if (families.length > 0) facts.push({ label: "Device family", value: families.join(", ") });

	fact("Category", plist.LSApplicationCategoryType);

	const requires = asStringArray(plist.UIRequiredDeviceCapabilities);
	if (requires.length > 0) facts.push({ label: "Requires", value: requires.join(", ") });

	const platforms = asStringArray(plist.CFBundleSupportedPlatforms);
	if (platforms.length > 0) {
		facts.push({ label: "Supported platforms", value: platforms.join(", ") });
	}

	fact("Primary language", plist.CFBundleDevelopmentRegion);

	const urlSchemes: string[] = [];
	for (const entry of Array.isArray(plist.CFBundleURLTypes) ? plist.CFBundleURLTypes : []) {
		urlSchemes.push(...asStringArray((entry as Record<string, unknown>)?.CFBundleURLSchemes));
	}
	if (urlSchemes.length > 0) chips.push({ label: "URL schemes", items: urlSchemes });

	const backgroundModes = asStringArray(plist.UIBackgroundModes);
	if (backgroundModes.length > 0) {
		chips.push({ label: "Background modes", items: backgroundModes });
	}

	const privacyItems: string[] = [];
	const privacyTitles: string[] = [];
	for (const [key, value] of Object.entries(plist)) {
		if (key.startsWith("NS") && key.endsWith("UsageDescription") && typeof value === "string") {
			privacyItems.push(humaniseKey(key.replace(/UsageDescription$/, "")));
			privacyTitles.push(value);
		}
	}
	if (privacyItems.length > 0) {
		chips.push({ label: "Privacy strings", items: privacyItems, titles: privacyTitles });
	}

	const ats = plist.NSAppTransportSecurity as Record<string, unknown> | undefined;
	if (ats) {
		const atsItems: string[] = [];
		if (ats.NSAllowsArbitraryLoads === true) atsItems.push("Allows Arbitrary Loads");
		const domains = ats.NSExceptionDomains as Record<string, unknown> | undefined;
		if (domains) atsItems.push(...Object.keys(domains));
		if (ats.NSAllowsArbitraryLoadsInWebContent === true) {
			atsItems.push("Allows Arbitrary Loads In Web Content");
		}
		if (ats.NSAllowsLocalNetworking === true) atsItems.push("Allows Local Networking");
		if (atsItems.length > 0) {
			chips.push({ label: "ATS", items: atsItems, isWarning: true });
		}
	}

	const orientations: Array<[string, unknown]> = [
		["Orientations", plist.UISupportedInterfaceOrientations],
		["Orientations (iPad)", plist["UISupportedInterfaceOrientations~ipad"]]
	];
	for (const [label, raw] of orientations) {
		const decoded = asStringArray(raw).map(humaniseOrientation);
		if (decoded.length > 0 && decoded.length <= 6) chips.push({ label, items: decoded });
	}

	const documentTypes = new Set<string>();
	const docTypeEntries = Array.isArray(plist.CFBundleDocumentTypes) ? plist.CFBundleDocumentTypes : [];
	for (const entry of docTypeEntries) {
		const name = (entry as Record<string, unknown>)?.CFBundleTypeName;
		if (typeof name === "string" && name) documentTypes.add(name);
	}
	if (documentTypes.size > 0) {
		chips.push({ label: "Document types", items: [...documentTypes] });
	}

	return { facts, chips };
}

export function renderPlist(container: HTMLElement, plist: Record<string, PlistValue>, sessionId: string = ""): void {
	container.innerHTML = "";

	if (Object.keys(plist).length === 0) {
		container.appendChild(buildEmptyState({ icon: "\u2699", message: "No Info.plist data available." }));
		return;
	}

	const wrapper = el("div", "tab-view");
	container.appendChild(wrapper);

	const { facts, chips } = buildSummary(plist);
	const cards = el("div", "card-grid");
	if (facts.length > 0) {
		const rows = facts.map(({ label, value }) => buildKV(label, value));
		if (rows.length > 1) {
			const half = Math.ceil(rows.length / 2);
			const columns = el("div", "pl-bundle-columns");
			for (const columnRows of [rows.slice(0, half), rows.slice(half)]) {
				const column = el("div", "pl-bundle-column");
				column.append(...columnRows);
				columns.appendChild(column);
			}
			const layout = el("div", "pl-bundle");
			layout.appendChild(columns);
			cards.appendChild(buildCard("Bundle", layout));
		} else {
			cards.appendChild(buildCard("Bundle", ...rows));
		}
	}
	if (chips.length > 0) {
		const groups = chips.map(({ label, items, titles, isWarning }) => {
			const tags = items.map((text, index) => {
				const tag = buildTag(text, isWarning ? "yellow" : "accent");
				if (titles) tag.title = titles[index]!;
				tag.addEventListener("contextmenu", (event) => showContextMenu(event, copyItems(["value", text])));
				return tag;
			});
			return buildKV(label, buildTagList(...tags));
		});
		cards.appendChild(buildCard("Capabilities", ...groups));
	}
	if (cards.childElementCount > 0) wrapper.appendChild(cards);

	const tree = new JsonTree({ sessionId, tabId: "infoPlist" });
	const searchBar = new SearchBar((term, isRegex, caseSensitive) => {
		saveSearchState(sessionId, "infoPlist", term, isRegex, caseSensitive);
		const matches = compileSearchMatcher(term, isRegex, caseSensitive);
		const matchCount = tree.filter(matches);
		showCount(matches ? matchCount : tree.totalNodes);
	});
	const showCount = (shown: number): void =>
		searchBar.updateCount(shown, tree.totalNodes, plural(tree.totalNodes, "entry", "entries"));

	searchBar.mount(wrapper);
	registerSearchBar(sessionId, "infoPlist", searchBar);
	tree.mount(wrapper);
	tree.setData(plist);
	showCount(tree.totalNodes);

	const savedState = getSearchState(sessionId, "infoPlist");
	if (savedState?.term || savedState?.caseSensitive) {
		searchBar.setValue(savedState.term, savedState.isRegex, savedState.caseSensitive);
	}
}
