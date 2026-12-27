/**
 * Hooks tab: displays detected hook information for jailbreak tweaks.
 * Shows hook framework, target bundles, and hooked classes.
 */

import type { HookInfo } from "../../shared/types";
import { buildBadge, buildCard, buildEmptyState, buildKV, buildTag, buildTagList, type Tone } from "../components";
import { el } from "../utils/dom";
import { countTitle } from "../utils/format";

export function renderHooks(container: HTMLElement, hooks: HookInfo | null): void {
	container.innerHTML = "";

	if (
		!hooks ||
		(!hooks.frameworks?.length &&
			!hooks.hookedClasses?.length &&
			!hooks.targetBundles?.length &&
			!hooks.hookSymbols?.length)
	) {
		container.appendChild(buildEmptyState({ icon: "\u{1F517}", message: "No hooks detected in this binary." }));
		return;
	}

	const buildTags = (names: string[], tone: Tone) => buildTagList(...names.map((name) => buildTag(name, tone)));
	const hookSymbols = [...new Set(hooks.hookSymbols)];

	const summary: HTMLElement[] = [];
	if (hooks.frameworks.length > 0) {
		summary.push(
			buildKV("Framework", buildTagList(...hooks.frameworks.map((framework) => buildBadge(framework, "purple"))))
		);
	}
	if (hooks.targetBundles.length > 0) {
		summary.push(buildKV("Target bundles", buildTags(hooks.targetBundles, "green")));
	}
	summary.push(el("p", "note", "Hook details may be inaccurate. Accurate resolution requires disassembly."));

	const wrapper = el("div", "tab-view");
	wrapper.appendChild(buildCard("Hook summary", ...summary));
	if (hooks.hookedClasses.length > 0) {
		wrapper.appendChild(
			buildCard(
				countTitle(hooks.hookedClasses.length, "Hooked class", "Hooked classes"),
				buildTags(hooks.hookedClasses, "purple")
			)
		);
	}
	if (hookSymbols.length > 0) {
		wrapper.appendChild(buildCard(countTitle(hookSymbols.length, "Hook symbol"), buildTags(hookSymbols, "purple")));
	}
	container.appendChild(wrapper);
}
