/**
 * Toast notification component
 *
 * Slide-in from top-right, auto-dismiss after 5 seconds, closeable with X button.
 * Supports stacking multiple toasts vertically.
 */

import { el } from "../utils/dom";
import { type Tone, toned } from "./elements";

type ToastType = "error" | "warning" | "info" | "success";

const TOAST_STYLES: Record<ToastType, { icon: string; tone: Tone }> = {
	error: { icon: "\u2716", tone: "red" },
	warning: { icon: "\u26A0", tone: "yellow" },
	info: { icon: "\u2139", tone: "accent" },
	success: { icon: "\u2714", tone: "green" }
};

const VISIBLE_MS = 5000;
const SLIDE_MS = 300;

let container: HTMLElement | null = null;

export function showToast(message: string, type: ToastType = "error"): void {
	if (!container) {
		container = el("div", "toast-container");
		document.body.appendChild(container);
	}

	const { icon, tone } = TOAST_STYLES[type];
	const toast = el("div", toned("toast", tone));
	const close = el("button", "close-btn", "\u00D7");
	toast.append(el("span", undefined, icon), el("span", "toast-message", message), close);

	const dismiss = (): void => {
		clearTimeout(timer);
		toast.classList.remove("toast--visible");
		setTimeout(() => toast.remove(), SLIDE_MS);
	};
	const timer = setTimeout(dismiss, VISIBLE_MS);
	close.addEventListener("click", dismiss);

	container.appendChild(toast);
	requestAnimationFrame(() => toast.classList.add("toast--visible"));
}
