/** Asks which images of a dyld_shared_cache to open. */

import { formatCount } from "../../shared/format";
import { compileSafeRegex } from "../../shared/safe-regex";
import { buildButton, SearchBar, VirtualList } from "../components";
import { el } from "../utils/dom";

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

	const toggle = (image: string) => {
		if (!chosen.delete(image)) chosen.add(image);
		list.render();
		updateOpenButton();
	};
	const list = new VirtualList<string>({
		role: "listbox",
		renderRow: (image) => {
			const row = el("div", "image-picker-row");
			const checkbox = el("input");
			checkbox.type = "checkbox";
			checkbox.tabIndex = -1;
			checkbox.checked = chosen.has(image);
			row.setAttribute("aria-checked", String(checkbox.checked));
			row.title = image;
			row.append(checkbox, el("span", "mono", image));
			return row;
		},
		onActivate: toggle,
		onKey: (key, image) => {
			if (key !== " ") return false;
			toggle(image);
			return true;
		}
	});
	list.element.setAttribute("aria-multiselectable", "true");

	const searchBar = new SearchBar((term, isRegex, isCaseSensitive) => {
		const regex = isRegex && term ? compileSafeRegex(term, isCaseSensitive ? "" : "i") : null;
		const text = isCaseSensitive ? term : term.toLowerCase();
		const isMatch = (image: string) =>
			regex ? regex.test(image) : (isCaseSensitive ? image : image.toLowerCase()).includes(text);
		const matches = listed.filter(isMatch);
		list.setRows(matches, true);
		searchBar.updateCount(matches.length, listed.length, "images");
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
	dialog.append(list.element, actions);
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
