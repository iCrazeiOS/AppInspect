/** Cuts text short in the middle, where CSS only can at the end: paths often differ in how they start and end. */

const ELLIPSIS = "\u2026";

/** `text`, or as much of its start and end as fits in `width`. */
export function fitMiddle(text: string, width: number, measure: (text: string) => number): string {
	if (measure(text) <= width) return text;
	const chars = Array.from(text);
	const keep = (count: number) =>
		chars.slice(0, Math.floor(count / 2)).join("") +
		ELLIPSIS +
		chars.slice(chars.length - Math.ceil(count / 2)).join("");
	let low = 0;
	let high = chars.length - 1;
	while (low < high) {
		const count = Math.ceil((low + high) / 2);
		if (measure(keep(count)) <= width) low = count;
		else high = count - 1;
	}
	return keep(low);
}

let canvas: CanvasRenderingContext2D | null = null;

/** Cut labels that share a font to the width they have. They have to show their full text and be on screen. */
export function truncateMiddle(labels: readonly HTMLElement[]): void {
	// Read every width before changing any text, so that the page is laid out once
	const cut = labels
		.filter((label) => label.scrollWidth > label.clientWidth && label.clientWidth > 0)
		.map((label) => ({ label, width: label.clientWidth }));
	if (cut.length === 0) return;
	canvas ??= document.createElement("canvas").getContext("2d")!;
	const context = canvas;
	context.font = getComputedStyle(cut[0]!.label).font;
	for (const { label, width } of cut) {
		label.textContent = fitMiddle(label.textContent!, width, (text) => context.measureText(text).width);
	}
}
