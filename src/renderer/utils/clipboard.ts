/** Standard copy-to-clipboard helper with toast feedback. */

import { showToast } from "../components/toast";

export function copyText(text: string, label = "Copied to clipboard"): void {
	navigator.clipboard
		.writeText(text)
		.then(() => showToast(label, "info"))
		.catch(() => showToast("Copy failed", "error"));
}
