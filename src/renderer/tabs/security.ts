/**
 * Security Scan tab renderer.
 */

import type { SecuritySectionData } from "../../shared/ipc-types";
import type { AnalysisResult, BinaryHardening, SecurityFinding } from "../../shared/types";
import {
	buildBadge,
	buildCard,
	buildCheck,
	buildHint,
	buildTag,
	copyItems,
	FilterChips,
	SearchBar,
	showContextMenu,
	type Tone,
	toned
} from "../components";
import { type NavigationTarget, navigateTo } from "../navigation";
import { getSearchState, registerSearchBar, saveSearchState } from "../search-state";
import { getTabState, setTabState } from "../tab-state";
import { el } from "../utils/dom";
import { plural } from "../utils/format";
import { compileSearchMatcher } from "../utils/search-matcher";
import {
	evidenceSymbols,
	resolveFindingTargets,
	resolveHardeningTarget,
	type SecurityReferenceContext
} from "../utils/security-references";

// ── Constants ──

type Severity = SecurityFinding["severity"];

/** Most severe first. */
const SEVERITIES: Severity[] = ["critical", "warning", "info"];

const SEVERITY_STYLES: Record<Severity, { label: string; tone: Tone }> = {
	critical: { label: "Critical", tone: "red" },
	warning: { label: "Warning", tone: "yellow" },
	info: { label: "Info", tone: "accent" }
};

const HARDENING_LABELS: { key: keyof BinaryHardening; label: string }[] = [
	{ key: "pie", label: "PIE" },
	{ key: "arc", label: "ARC" },
	{ key: "stackCanaries", label: "Stack canaries" },
	{ key: "encrypted", label: "Encryption" },
	{ key: "stripped", label: "Stripped" }
];

const EVIDENCE_COLLAPSED_LEN = 200;

const TAB_LABELS: Record<string, string> = {
	strings: "Strings",
	hex: "Hex",
	symbols: "Symbols",
	files: "Files",
	electron: "Electron",
	entitlements: "Entitlements",
	overview: "Overview"
};

function openLabel({ sectionTab }: NavigationTarget): string {
	return `Open in ${TAB_LABELS[sectionTab] ?? sectionTab}`;
}

/**
 * Render one finding reference. Navigable references are real buttons so
 * Enter/Space work and a click navigates. Every reference copies from its
 * context menu.
 */
function buildReference(
	sessionId: string,
	label: string,
	text: string,
	target: NavigationTarget | null,
	copy: string
): HTMLElement {
	const row = el("div", "tag-list");
	if (label) row.appendChild(el("span", "note", label));
	const copyMenu = (event: MouseEvent): void => showContextMenu(event, copyItems(["reference", copy]));

	if (!target) {
		const tag = buildTag(text);
		tag.addEventListener("contextmenu", copyMenu);
		row.appendChild(tag);
		return row;
	}

	const link = el("button", toned("tag", "accent"), text);
	link.type = "button";
	link.title = openLabel(target);
	// A button click fires for Enter/Space too, so keyboard users navigate.
	link.addEventListener("click", () => navigateTo(sessionId, target));
	link.addEventListener("contextmenu", copyMenu);
	row.appendChild(link);
	return row;
}

/** A finding's evidence: expandable if long, copyable from its context menu. */
function buildEvidence(evidence: string): HTMLElement {
	const root = el("div", "sec-evidence mono");
	const collapsed = `${evidence.slice(0, EVIDENCE_COLLAPSED_LEN)}\u2026`;
	const isLong = evidence.length > EVIDENCE_COLLAPSED_LEN;
	const text = el("span", undefined, isLong ? collapsed : evidence);
	text.addEventListener("contextmenu", (event) => showContextMenu(event, copyItems(["evidence", evidence])));
	root.appendChild(text);

	if (isLong) {
		let isExpanded = false;
		const toggle = el("button", "sec-evidence-toggle link", "Show more");
		toggle.type = "button";
		toggle.addEventListener("click", () => {
			isExpanded = !isExpanded;
			text.textContent = isExpanded ? evidence : collapsed;
			toggle.textContent = isExpanded ? "Show less" : "Show more";
		});
		root.appendChild(toggle);
	}
	return root;
}

function buildFinding(finding: SecurityFinding, sessionId: string, refCtx: SecurityReferenceContext): HTMLElement {
	const { severity, category, vendor, message, evidence, functionName, source, location } = finding;
	const card = el("div", "card sec-finding");
	const targets = resolveFindingTargets(finding, refCtx);
	const addReference = (label: string, text: string, target: NavigationTarget | null | undefined, copy = text) =>
		card.appendChild(buildReference(sessionId, label, text, target ?? null, copy));

	const top = el("div", "tag-list");
	top.append(buildBadge(SEVERITY_STYLES[severity].label, SEVERITY_STYLES[severity].tone), buildTag(category));
	if (vendor) top.appendChild(buildBadge("Vendor"));
	card.append(top, el("div", "sec-message", message));

	const symbols = evidenceSymbols(finding);
	if (symbols.length > 0) {
		const list = el("div", "tag-list");
		for (const name of symbols) {
			// Another binary's symbols are not in the Symbols tab
			const target: NavigationTarget | null = source ? null : { sectionTab: "symbols", kind: "symbol", name };
			list.append(buildReference(sessionId, "", name, target, name));
		}
		card.appendChild(list);
	} else if (evidence) {
		card.appendChild(buildEvidence(evidence));
		// Electron fuses are navigable from the evidence too, but the evidence
		// text itself copies from its context menu.
		if (targets.evidence) addReference("", openLabel(targets.evidence), targets.evidence, evidence);
	}
	if (functionName) addReference("Referenced in:", functionName, targets.functionName);
	if (source) addReference("Source:", source, targets.source);
	if (location) {
		addReference(
			"Location:",
			targets.location ? location.replace(/^offset=/i, "") : location,
			targets.location,
			location
		);
	}

	// Binary hardening findings live in the Overview card.
	const hardeningTarget = resolveHardeningTarget(finding);
	if (hardeningTarget) addReference("", openLabel(hardeningTarget), hardeningTarget, message);
	return card;
}

// ── Render ──

export function renderSecurity(
	container: HTMLElement,
	{ findings, hardening }: SecuritySectionData["data"],
	sessionId: string = "",
	result?: Pick<AnalysisResult, "overview" | "electron"> | null
): void {
	container.innerHTML = "";

	const refCtx: SecurityReferenceContext = {
		binaries: result?.overview?.ipa?.binaries?.map(({ name, type }) => ({ name, type })) ?? [],
		hasElectron: result?.electron != null,
		fuseNames: result?.electron?.fuses?.map((fuse) => fuse.name) ?? []
	};

	const activeSeverities = new Set(getTabState<Severity[]>(sessionId, "security", "filters") ?? SEVERITIES);
	let matches: ((value: string) => boolean) | null = null;

	const checks = el("div", "sec-checks");
	checks.append(...HARDENING_LABELS.map(({ key, label }) => buildCheck(label, hardening[key])));

	const searchBar = new SearchBar((term, isRegex, caseSensitive) => {
		matches = compileSearchMatcher(term, isRegex, caseSensitive);
		saveSearchState(sessionId, "security", term, isRegex, caseSensitive);
		renderFindings();
	});

	const chips = new FilterChips(
		SEVERITIES.map((severity) => ({
			value: severity,
			...SEVERITY_STYLES[severity],
			count: findings.filter((finding) => finding.severity === severity).length
		})),
		(severity) => activeSeverities.has(severity),
		(severity) => {
			if (!activeSeverities.delete(severity)) activeSeverities.add(severity);
			setTabState(sessionId, "security", "filters", [...activeSeverities]);
			renderFindings();
		}
	);

	const list = el("div", "tab-view");

	const wrapper = el("div", "tab-view");
	wrapper.appendChild(buildCard("Binary hardening", checks));
	searchBar.mount(wrapper);
	registerSearchBar(sessionId, "security", searchBar);
	wrapper.append(chips.element, list);
	container.appendChild(wrapper);

	function renderFindings(): void {
		const shown = SEVERITIES.filter((severity) => activeSeverities.has(severity))
			.flatMap((severity) => findings.filter((finding) => finding.severity === severity))
			.filter(
				({ message, category, evidence, location, functionName, source }) =>
					!matches ||
					[message, category, evidence, location, functionName, source].some(
						(text) => text && matches?.(text)
					)
			);
		searchBar.updateCount(shown.length, findings.length, plural(findings.length, "finding"));
		list.replaceChildren(
			...(shown.length > 0
				? shown.map((finding) => buildFinding(finding, sessionId, refCtx))
				: [buildHint(findings.length === 0 ? "No security findings." : "Nothing matches the current filters.")])
		);
	}

	const saved = getSearchState(sessionId, "security");
	if (saved?.term || saved?.caseSensitive) searchBar.setValue(saved.term, saved.isRegex, saved.caseSensitive);
	else renderFindings();
}
