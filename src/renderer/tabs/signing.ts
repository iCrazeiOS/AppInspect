/**
 * Signing tab: how the binary is signed, and its entitlements with the dangerous ones highlighted.
 */

import type { EntitlementsSectionData } from "../../shared/ipc-types";
import type { SigningInfo } from "../../shared/types";
import {
	buildBadge,
	buildButton,
	buildCard,
	buildEmptyState,
	buildHint,
	buildRows,
	JsonTree,
	Segmented,
	type Tone
} from "../components";
import { copyText } from "../utils/clipboard";
import { el } from "../utils/dom";
import { highlightSource } from "../utils/source-highlight";

/** Prefixes of entitlements that are flagged as dangerous. */
const DANGEROUS_PREFIXES = ["com.apple.private.", "platform-application"];

/** Entitlements that are flagged as potentially risky. */
const RISKY_KEYS = ["get-task-allow", "com.apple.security.cs.disable-library-validation"];

function flagTone(key: string): Tone | null {
	if (DANGEROUS_PREFIXES.some((prefix) => key.startsWith(prefix))) return "red";
	return RISKY_KEYS.includes(key) ? "orange" : null;
}

/** The date alone: when in the day a profile expires makes no difference. */
function buildExpiry(expires: string): string | HTMLElement {
	const date = expires.slice(0, 10);
	return Date.parse(expires) < Date.now() ? buildBadge(`Expired ${date}`, "red") : date;
}

function buildSigningCard({ type, signer, hardenedRuntime, profile }: SigningInfo): HTMLElement {
	const rows = buildRows({
		"Signing type": type === "Unsigned" ? buildBadge(type, "yellow") : type,
		"Signed by": signer ?? null,
		"Hardened runtime":
			hardenedRuntime === undefined
				? null
				: buildBadge(hardenedRuntime ? "Enabled" : "Not enabled", hardenedRuntime ? "green" : "yellow"),
		"Provisioning profile": profile?.type ?? null,
		"Profile expires": profile?.expires ? buildExpiry(profile.expires) : null,
		"Devices in profile": profile?.deviceCount === undefined ? null : String(profile.deviceCount)
	});
	return buildCard("Code signature", ...rows);
}

export function renderSigning(
	container: HTMLElement,
	{ entries, raw, signing }: EntitlementsSectionData["data"],
	sessionId: string
): void {
	const keys = Object.keys(entries);
	const wrapper = el("div", "tab-view");
	container.replaceChildren(wrapper);
	if (signing) wrapper.appendChild(buildSigningCard(signing));

	if (keys.length === 0 && !raw) {
		wrapper.appendChild(buildHint("This binary has no entitlements."));
		return;
	}

	const body = el("div", "tab-view");

	function renderRaw(xml: string): void {
		const code = el("pre", "code ent-raw");
		const highlighted = highlightSource(xml, "xml");
		if (highlighted !== null) code.innerHTML = highlighted;
		else code.textContent = xml;
		body.replaceChildren(code);
	}

	function renderParsed(): void {
		if (keys.length === 0) {
			body.replaceChildren(
				buildEmptyState({ icon: "\u{1F512}", message: "The entitlements XML contained no keys." })
			);
			return;
		}
		body.replaceChildren();

		const flagged = keys.flatMap((key) => {
			const tone = flagTone(key);
			if (!tone) return [];
			const badge = buildBadge(key, tone);
			badge.title = tone === "red" ? "Private / dangerous entitlement" : "Potentially risky entitlement";
			return [badge];
		});
		if (flagged.length > 0) {
			const list = el("div", "tag-list");
			list.append(...flagged);
			body.appendChild(buildCard("Flagged entitlements", list));
		}

		const tree = new JsonTree({ sessionId, tabId: "entitlements", field: "entitlements" });
		tree.mount(body);
		tree.setData(entries);
	}

	if (raw) {
		// With nothing parsed but the raw blob present, open on that.
		const initial = keys.length > 0 ? "parsed" : "raw";
		const views = new Segmented(
			[
				{ value: "parsed", label: "Parsed" },
				{ value: "raw", label: "Raw XML" }
			],
			initial,
			(view) => (view === "raw" ? renderRaw(raw) : renderParsed())
		);
		const copy = buildButton("Copy XML", () => copyText(raw, "Copied entitlements XML"), {
			title: "Copy the raw entitlements XML to the clipboard"
		});
		copy.classList.add("spacer");
		const toolbar = el("div", "toolbar");
		toolbar.append(views.element, copy);
		wrapper.appendChild(toolbar);
	}
	wrapper.appendChild(body);

	if (keys.length === 0 && raw) renderRaw(raw);
	else renderParsed();
}
