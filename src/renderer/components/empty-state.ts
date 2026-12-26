/** Message in place of a tab's content, with an icon and an optional button. */

import { el } from "../utils/dom";
import { buildButton } from "./elements";

export function buildEmptyState({
	icon,
	message,
	action
}: {
	icon: string;
	message: string;
	action?: { label: string; onClick: () => void };
}): HTMLElement {
	const root = el("div", "empty");
	root.append(el("div", "empty-icon", icon), el("p", "empty-message", message));
	if (action) root.appendChild(buildButton(action.label, action.onClick, { variant: "accent" }));
	return root;
}
