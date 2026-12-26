/**
 * Entitlements tab: key-value display with dangerous entitlement highlighting.
 */

import { buildBadge, buildButton, buildCard, buildEmptyState, JsonTree, Segmented, type Tone } from "../components";
import { announce, takePendingTarget } from "../navigation";
import { copyText } from "../utils/clipboard";
import { el } from "../utils/dom";
import { compileSearchMatcher } from "../utils/search-matcher";
import { highlightSource } from "../utils/source-highlight";

/** Prefixes of entitlements that are flagged as dangerous. */
const DANGEROUS_PREFIXES = ["com.apple.private.", "platform-application"];

/** Entitlements that are flagged as potentially risky. */
const RISKY_KEYS = ["get-task-allow", "com.apple.security.cs.disable-library-validation"];

function flagTone(key: string): Tone | null {
	if (DANGEROUS_PREFIXES.some((prefix) => key.startsWith(prefix))) return "red";
	return RISKY_KEYS.includes(key) ? "orange" : null;
}

export function renderEntitlements(
	container: HTMLElement,
	data: { entries?: Record<string, unknown> | null; raw?: string | null } | null,
	sessionId: string = ""
): void {
	container.innerHTML = "";

	const entries = data?.entries ?? {};
	const raw = data?.raw || null;
	const keys = Object.keys(entries);

	if (keys.length === 0 && !raw) {
		container.appendChild(buildEmptyState({ icon: "\u{1F512}", message: "No entitlements found in this binary." }));
		return;
	}

	const wrapper = el("div", "tab-view");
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

		// Reserved consumer: no producer emits entitlement findings yet.
		const target = takePendingTarget(sessionId, "entitlements");
		if (target?.kind === "entitlement") {
			tree.filter(compileSearchMatcher(target.key, false, false));
			requestAnimationFrame(() => {
				body.querySelector<HTMLElement>(".match")?.scrollIntoView({ block: "center" });
				announce("Opened entitlement");
			});
		}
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
	container.appendChild(wrapper);

	if (keys.length === 0 && raw) renderRaw(raw);
	else renderParsed();
}
