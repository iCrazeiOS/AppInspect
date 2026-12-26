/** Blocks wheel, touch, and keyboard scrolling while a transient menu is open. */

const SCROLL_KEYS = new Set(["PageUp", "PageDown", "ArrowUp", "ArrowDown", "Home", "End", " "]);

let lockCount = 0;

function onWheel(event: WheelEvent): void {
	event.preventDefault();
}

function onTouchMove(event: TouchEvent): void {
	event.preventDefault();
}

function onKeyDown(event: KeyboardEvent): void {
	if (!SCROLL_KEYS.has(event.key)) return;
	const target = event.target;
	if (
		target instanceof HTMLElement &&
		(target.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName))
	) {
		return;
	}
	event.preventDefault();
}

export function lockScroll(): void {
	if (lockCount++ > 0) return;
	window.addEventListener("wheel", onWheel, { passive: false });
	window.addEventListener("touchmove", onTouchMove, { passive: false });
	window.addEventListener("keydown", onKeyDown);
}

export function unlockScroll(): void {
	if (lockCount === 0) return;
	lockCount--;
	if (lockCount > 0) return;
	window.removeEventListener("wheel", onWheel);
	window.removeEventListener("touchmove", onTouchMove);
	window.removeEventListener("keydown", onKeyDown);
}
