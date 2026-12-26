/** Shared DOM element creation helper. */
export function el<K extends keyof HTMLElementTagNameMap>(
	tag: K,
	className?: string,
	text?: string
): HTMLElementTagNameMap[K] {
	const e = document.createElement(tag);
	if (className) e.className = className;
	if (text !== undefined) e.textContent = text;
	return e;
}

/** Scroll to an element reached from another tab and briefly highlight it. */
export function revealJump(element: HTMLElement): void {
	element.scrollIntoView({ block: "center" });
	element.classList.add("jump");
	setTimeout(() => element.classList.remove("jump"), 1600);
}
