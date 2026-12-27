/** Opening a file by dropping it on the window. */

import { showToast } from "../components/toast";
import { $ } from "./elements";
import { startAnalysis } from "./open-files";

const dropOverlay = $<HTMLDivElement>("#drop-overlay");
let dragCounter = 0;

document.addEventListener("dragenter", (e: DragEvent) => {
	e.preventDefault();
	e.stopPropagation();
	dragCounter++;
	if (dragCounter === 1) {
		dropOverlay.classList.remove("hidden");
	}
});

document.addEventListener("dragover", (e: DragEvent) => {
	e.preventDefault();
	e.stopPropagation();
});

document.addEventListener("dragleave", (e: DragEvent) => {
	e.preventDefault();
	e.stopPropagation();
	dragCounter--;
	if (dragCounter <= 0) {
		dragCounter = 0;
		dropOverlay.classList.add("hidden");
	}
});

document.addEventListener("drop", async (e: DragEvent) => {
	e.preventDefault();
	e.stopPropagation();
	dragCounter = 0;
	dropOverlay.classList.add("hidden");

	const files = e.dataTransfer?.files;
	if (!files || files.length === 0) return;

	const file = files[0]!;
	const filePath = window.api.getPathForFile(file);

	if (!filePath) {
		showToast("No file path available from drop", "warning");
		return;
	}

	const supported = await window.api.isSupportedFile(filePath);
	if (!supported) {
		showToast(
			"Unsupported file type. Supported: IPA, .app, .xcframework, DEB, dylib, Mach-O, static library (.a), dyld_shared_cache, folder",
			"warning"
		);
		return;
	}

	startAnalysis(filePath);
});
