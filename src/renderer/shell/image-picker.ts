/** Asks which images of a dyld_shared_cache to open. */

import { formatCount } from "../../shared/format";
import { buildButton, DataTable, SearchBar } from "../components";
import { el } from "../utils/dom";
import { compileSearchMatcher } from "../utils/search-matcher";

let openDialog: HTMLDialogElement | null = null;

/** Close the dialog as if it was cancelled, when it is open. */
export function closeImagePicker(): void {
	openDialog?.close();
}

/** Resolves to the install paths chosen, or null when cancelled. `current` are chosen from the start. */
export function chooseImages(
	fileName: string,
	images: readonly string[],
	current: readonly string[] = []
): Promise<string[] | null> {
	closeImagePicker();
	const chosen = new Set(images.filter((image) => current.includes(image)));
	const listed = [...chosen, ...images.filter((image) => !chosen.has(image))];
	const dialog = el("dialog", "image-picker");
	dialog.setAttribute("aria-label", "Choose images to open");
	openDialog = dialog;

	const table = new DataTable({
		isWide: true,
		checks: {
			isChecked: (row) => chosen.has(String(row.path)),
			onToggle: ({ path }) => {
				if (!chosen.delete(String(path))) chosen.add(String(path));
				updateOpenButton();
			}
		}
	});
	table.setView({
		columns: [
			{ key: "name", label: "Name", width: "240px" },
			{ key: "path", label: "Path" }
		],
		storageKey: "cols:images",
		rows: listed.map((path) => ({ name: path.slice(path.lastIndexOf("/") + 1), path }))
	});

	const searchBar = new SearchBar((term, isRegex, caseSensitive) => {
		const matches = compileSearchMatcher(term, isRegex, caseSensitive);
		table.setFilter((row) => !matches || matches(String(row.path)));
		searchBar.updateCount(table.filteredCount, table.totalCount, "images");
	});
	searchBar.onEscape = () => dialog.close();

	const openButton = buildButton("Open", () => dialog.close("open"), { variant: "accent" });
	const updateOpenButton = () => {
		openButton.disabled = chosen.size === 0;
		openButton.textContent = chosen.size === 0 ? "Open" : `Open ${formatCount(chosen.size, "image")}`;
	};
	const actions = el("div", "toolbar");
	const cancelButton = buildButton("Cancel", () => dialog.close());
	cancelButton.classList.add("spacer");
	actions.append(cancelButton, openButton);

	dialog.append(
		el("h2", "", "Choose images to open"),
		el("p", "note", `${fileName} holds many libraries, called images. Each one you choose opens as a binary.`)
	);
	searchBar.mount(dialog);
	dialog.append(table.element, actions);
	document.body.appendChild(dialog);
	updateOpenButton();

	return new Promise((resolve) => {
		dialog.addEventListener("close", () => {
			if (openDialog === dialog) openDialog = null;
			dialog.remove();
			resolve(dialog.returnValue === "open" ? images.filter((image) => chosen.has(image)) : null);
		});
		dialog.showModal();
		searchBar.refresh();
		searchBar.focus();
	});
}
