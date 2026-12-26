/**
 * Files tab: directory tree view of extracted bundle contents.
 * Thin adapter over the shared FileBrowser; this module only supplies the
 * summary strip, file-type badges and filesystem-specific actions.
 */

import type { FileEntry } from "../../shared/types";
import { buildStats, copyItems, FileBrowser, selectFile } from "../components";
import { announce, takePendingTarget } from "../navigation";
import { getSearchState, saveSearchState } from "../search-state";
import { el } from "../utils/dom";
import type { FileBadge } from "../utils/file-browser";
import { treeTotals } from "../utils/file-browser";
import { formatSize, plural } from "../utils/format";
import { collectTreePaths, matchTreePath } from "../utils/security-references";

function classifyFile(entry: FileEntry): FileBadge[] {
	const name = entry.name;
	const path = entry.path;

	if (entry.isDirectory && name.endsWith(".framework")) {
		return [{ tone: "purple", title: "Framework" }];
	}
	if (name.endsWith(".plist")) return [{ tone: "green", title: "Property list" }];
	if (name.endsWith(".mobileprovision")) {
		return [{ tone: "orange", title: "Provisioning profile" }];
	}

	// Mach-O heuristic: no extension in .app root or inside Frameworks/
	if (!entry.isDirectory && !name.includes(".")) {
		const normalised = path.replaceAll("\\", "/");
		if (/\.app\/[^/]*$/.test(normalised) || /Frameworks\//.test(normalised)) {
			return [{ tone: "accent", title: "Mach-O binary" }];
		}
	}

	return [];
}

function folderLabel(platform: string): string {
	if (platform === "darwin") return "Show in Finder";
	if (platform === "linux") return "Show in File Manager";
	return "Show in Explorer";
}

export function renderFiles(container: HTMLElement, entries: FileEntry[], sessionId: string = ""): void {
	container.innerHTML = "";

	const { count, totalSize } = treeTotals(entries);

	const wrapper = el("div", "tab-view tab-view--fill");
	wrapper.appendChild(
		buildStats(
			{ value: count, label: plural(count, "File") },
			{ value: formatSize(totalSize), label: "Total size" }
		)
	);

	// Strip the shared extraction-root prefix so the temp cache path never
	// pollutes search results.
	const first = entries[0];
	const rootPrefix = first ? first.path.slice(0, first.path.length - first.name.length) : "";
	const searchPath = (entry: FileEntry): string => {
		const path = rootPrefix && entry.path.startsWith(rootPrefix) ? entry.path.slice(rootPrefix.length) : entry.path;
		return path.replaceAll("\\", "/");
	};

	// Fetch once and await per menu, so the first right-click already has the
	// platform-specific folder label.
	const platform = window.api.getPlatform();

	// ── Cross-tab jump from a Security finding ──
	// FileBrowser reads `selected`/`expanded` at mount, so seed tab state first.
	const target = takePendingTarget(sessionId, "files");
	if (target?.kind === "file") {
		const resolved = matchTreePath(collectTreePaths(entries), target.path);
		if (resolved) {
			selectFile(sessionId, "files", resolved);
		} else {
			// Fall back to filtering the tree by the file's base name.
			const name = target.path.split("/").pop() ?? target.path;
			saveSearchState(sessionId, "files", name, false, getSearchState(sessionId, "files")?.caseSensitive);
			announce("File not found; filtered the tree instead");
		}
	}

	const browser = new FileBrowser<FileEntry>({
		entries,
		sessionId,
		stateKey: "files",
		widthKey: "files-tree",
		readPreview: (path, maxBytes, includeImage) =>
			window.api.readFilePreview(sessionId, path, maxBytes, includeImage),
		searchPath,
		badges: classifyFile,
		contextMenu: async (entry) => {
			const p = await platform;
			const items = [
				...copyItems(["path", entry.path], ["name", entry.name]),
				{
					label: folderLabel(p),
					action: () => window.api.showItemInFolder(entry.path)
				}
			];
			if (!entry.isDirectory) {
				items.push({ label: "Open file", action: () => window.api.openFile(entry.path) });
			}
			return items;
		},
		onOpen: (entry) => window.api.openFile(entry.path),
		emptyMessage: "No files."
	});
	browser.mount(wrapper);
	container.appendChild(wrapper);

	if (target?.kind === "file") requestAnimationFrame(() => browser.revealSelection());
}
