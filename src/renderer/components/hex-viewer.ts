/**
 * Hex viewer component — displays raw binary data as hex + ASCII dump
 * with virtual scrolling, offset navigation, and hex/text search.
 */

import { el } from "../utils/dom";
import { formatSize } from "../utils/format";
import { Dropdown } from "./dropdown";
import { buildButton } from "./elements";
import { buildSearchToggle } from "./search-bar";

export interface HexRegion {
	label: string;
	offset: number;
	size: number;
}

interface HexViewerOptions {
	sessionId: string;
	/** File offset of the region (segment fileoff or section offset) */
	regionOffset: number;
	/** Size of the region in bytes */
	regionSize: number;
	/** Named sub-regions, to show which one is scrolled to */
	regions?: HexRegion[];
	/** Regions to pick from */
	allRegions: HexRegion[];
	/** Index in allRegions of the region shown */
	currentRegionIndex: number;
	/** Called when the user picks a different region */
	onRegionChange: (index: number) => void;
}

const DEFAULT_BYTES_PER_ROW = 16;
const ROW_HEIGHT = 20;
const CHUNK_SIZE = 65536; // 64 KB per IPC fetch
const BUFFER_ROWS = 30; // extra rows rendered above/below viewport
const MAX_SPACER_PX = 30_000_000; // browsers cap scrollHeight around 33M
const SELECTION_FADE_MS = 2750; // also in hex.css

// Row width in `ch` units for a given bytesPerRow:
//   offset(9) + hex(N*3) + gaps(floor((N-1)/8)*1.5) + ascii_margin(2) + ascii(N) + padding(~4)
function rowWidthCh(n: number): number {
	const gaps = Math.floor((n - 1) / 8) * 1.5;
	return 9 + n * 3 + gaps + 2 + n + 4;
}

function hexOffset(n: number): string {
	return n.toString(16).toUpperCase().padStart(8, "0");
}

function hexByte(b: number): string {
	return b.toString(16).toUpperCase().padStart(2, "0");
}

function isPrintable(b: number): boolean {
	return b >= 0x20 && b <= 0x7e;
}

/** Parse a hex search string like "CF FA ED FE" into byte array, or an error string. */
function parseHexPattern(input: string): number[] | string {
	const cleaned = input.replace(/\s+/g, "");
	if (cleaned.length === 0) return "Enter hex bytes";
	if (!/^[0-9a-fA-F]+$/.test(cleaned)) return "Non-hex character";
	if (cleaned.length % 2 !== 0) return "Must enter full bytes";
	const bytes: number[] = [];
	for (let i = 0; i < cleaned.length; i += 2) {
		bytes.push(parseInt(cleaned.substring(i, i + 2), 16));
	}
	return bytes;
}

/** Convert a text string to byte array (UTF-8) */
function textToBytes(input: string): number[] {
	return Array.from(new TextEncoder().encode(input));
}

export class HexViewer {
	private root: HTMLElement | null = null;
	private scrollContainer: HTMLElement | null = null;
	private spacer: HTMLElement | null = null;
	private rowContainer: HTMLElement | null = null;
	private headerWrap: HTMLElement | null = null;
	private matchInfoEl: HTMLElement | null = null;
	private matchNavBtns: HTMLButtonElement[] = [];
	private readonly searchInput = el("input", "sb-input mono");
	/** Names the segment or section that is scrolled to. */
	private readonly positionEl = el("span", "note mono");
	private regionDropdown: Dropdown | null = null;
	private opts: HexViewerOptions;

	private bytesPerRow = DEFAULT_BYTES_PER_ROW;
	private totalRows: number;
	private spacerHeight = 0; // actual pixel height of spacer (may be scaled)
	private rafId = 0;
	private boundOnScroll: () => void;
	private resizeObserver: ResizeObserver | null = null;
	private boundOnWheel: (e: WheelEvent) => void;
	private resizeRaf = 0;

	// Data cache: chunkIndex -> byte array
	private chunks = new Map<number, number[]>();
	private pendingChunks = new Set<number>();

	// Display state
	private offsetMode: "hex" | "dec" = "hex";

	// Search state
	private searchMode: "hex" | "text" = "hex";
	private caseSensitive = true;
	private matches: number[] = [];
	private currentMatchIndex = -1;
	private matchPositions = new Set<number>(); // byte positions within region to highlight
	private patternLength = 0;
	private searchDebounceTimer: ReturnType<typeof setTimeout> | null = null;
	/** Region-relative byte range selected at a cross-tab navigation target. */
	private selection: { start: number; end: number } | null = null;
	private selectionTimer: ReturnType<typeof setTimeout> | null = null;
	/** Incremented per search so a slow response can't overwrite a newer one. */
	private searchSeq = 0;

	// Track rendered range to avoid unnecessary re-renders
	private renderedStart = -1;
	private renderedEnd = -1;

	constructor(opts: HexViewerOptions) {
		this.opts = opts;
		this.totalRows = Math.ceil(opts.regionSize / DEFAULT_BYTES_PER_ROW);
		this.boundOnScroll = this.onScroll.bind(this);
		this.boundOnWheel = this.onWheel.bind(this);
	}

	mount(container: HTMLElement): void {
		this.root = el("div", "fill");
		const frame = el("div", "hv-frame");

		// Header wrap — rebuilt when bytesPerRow changes
		this.headerWrap = el("div");
		this.headerWrap.appendChild(this.buildHeader());

		// Virtual scroll container
		this.scrollContainer = el("div", "hv-content");
		this.spacer = el("div");
		this.updateSpacerHeight();
		this.rowContainer = el("div", "hv-rows");
		this.scrollContainer.appendChild(this.spacer);
		this.scrollContainer.appendChild(this.rowContainer);
		this.scrollContainer.addEventListener("scroll", this.boundOnScroll);
		this.scrollContainer.addEventListener("wheel", this.boundOnWheel, { passive: false });
		frame.append(this.headerWrap, this.scrollContainer);
		this.root.append(this.buildToolbar(), this.buildSearchBar(), frame);
		container.replaceChildren(this.root);

		// Measure available width and pick optimal bytes per row
		this.measureAndResize();
		// Also fires when a parked viewer is reattached, so it re-measures on show
		this.resizeObserver = new ResizeObserver(() => this.onResize());
		this.resizeObserver.observe(this.scrollContainer);

		// Initial render
		this.renderVisibleRows();
	}

	unmount(): void {
		if (this.searchDebounceTimer) clearTimeout(this.searchDebounceTimer);
		if (this.selectionTimer) clearTimeout(this.selectionTimer);
		this.selectionTimer = null;
		if (this.rafId) cancelAnimationFrame(this.rafId);
		if (this.resizeRaf) cancelAnimationFrame(this.resizeRaf);
		this.regionDropdown?.close();
		this.resizeObserver?.disconnect();
		this.resizeObserver = null;
		this.scrollContainer?.removeEventListener("scroll", this.boundOnScroll);
		this.scrollContainer?.removeEventListener("wheel", this.boundOnWheel);
		if (this.root) {
			this.root.remove();
			this.root = null;
		}
		this.scrollContainer = null;
		this.spacer = null;
		this.rowContainer = null;
		this.headerWrap = null;
		this.matchInfoEl = null;
		this.selection = null;
		this.chunks.clear();
		this.pendingChunks.clear();
	}

	/** Focus the search input and select its text. */
	focusSearch(): void {
		this.searchInput.focus();
		this.searchInput.select();
	}

	// ── Scroll scaling ──

	/** Compute and apply the spacer height, capping at MAX_SPACER_PX for large regions. */
	private updateSpacerHeight(): void {
		const natural = this.totalRows * ROW_HEIGHT;
		this.spacerHeight = Math.min(natural, MAX_SPACER_PX);
		if (this.spacer) this.spacer.style.height = `${this.spacerHeight}px`;
	}

	/** Map scrollTop → first visible row, accounting for scaling. */
	private scrollTopToRow(scrollTop: number): number {
		const natural = this.totalRows * ROW_HEIGHT;
		if (natural <= MAX_SPACER_PX) {
			return Math.floor(scrollTop / ROW_HEIGHT);
		}
		// Scaled: scrollTop / spacerHeight gives a 0..1 fraction
		const frac = this.spacerHeight > 0 ? scrollTop / this.spacerHeight : 0;
		return Math.floor(frac * this.totalRows);
	}

	/** Map a row index → pixel position within the spacer. */
	private rowToScrollTop(row: number): number {
		const natural = this.totalRows * ROW_HEIGHT;
		if (natural <= MAX_SPACER_PX) {
			return row * ROW_HEIGHT;
		}
		const frac = this.totalRows > 0 ? row / this.totalRows : 0;
		return Math.floor(frac * this.spacerHeight);
	}

	// ── Dynamic width ──

	private onResize(): void {
		if (this.resizeRaf) cancelAnimationFrame(this.resizeRaf);
		this.resizeRaf = requestAnimationFrame(() => this.measureAndResize());
	}

	/** Measure container width in ch units and pick the best bytesPerRow. */
	private measureAndResize(): void {
		// A parked (detached) viewer has no width; keep its layout until it is shown again.
		if (!this.scrollContainer?.isConnected) return;

		// Measure 1ch in pixels using a probe element
		const probe = document.createElement("span");
		probe.style.cssText =
			"position:absolute;visibility:hidden;font-family:'SF Mono','Cascadia Code','Consolas',monospace;font-size:12px;";
		probe.textContent = "0";
		this.scrollContainer.appendChild(probe);
		const chPx = probe.offsetWidth || 7.2;
		probe.remove();

		const availableWidth = this.scrollContainer.clientWidth;
		const availableCh = availableWidth / chPx;

		// Pick largest multiple of 8 that fits (16, 24, or 32)
		let best = DEFAULT_BYTES_PER_ROW;
		for (const candidate of [32, 24, 16]) {
			if (rowWidthCh(candidate) <= availableCh) {
				best = candidate;
				break;
			}
		}

		if (best === this.bytesPerRow) return;

		// Top byte in view, read before the row count (and any scroll scaling) changes
		const topByte = this.scrollTopToRow(this.scrollContainer.scrollTop) * this.bytesPerRow;
		this.bytesPerRow = best;
		this.totalRows = Math.ceil(this.opts.regionSize / this.bytesPerRow);

		this.updateSpacerHeight();

		// Rebuild column header
		if (this.headerWrap) {
			this.headerWrap.innerHTML = "";
			this.headerWrap.appendChild(this.buildHeader());
		}

		// Adjust scroll position to keep roughly the same data in view
		this.scrollContainer.scrollTop = this.rowToScrollTop(Math.floor(topByte / this.bytesPerRow));

		this.forceRerender();
	}

	// ── Toolbar ──

	private buildToolbar(): HTMLElement {
		const { allRegions, currentRegionIndex, onRegionChange } = this.opts;

		const region = el("div", "hv-region");
		const select = el("select");
		select.hidden = true;
		select.setAttribute("aria-label", "Segment or section to show");
		for (const [index, { label, offset, size }] of allRegions.entries()) {
			const option = el("option", undefined, label);
			option.value = String(index);
			option.dataset.meta = `${formatSize(size)} @ 0x${offset.toString(16).toUpperCase()}`;
			select.appendChild(option);
		}
		select.value = String(currentRegionIndex);
		select.addEventListener("change", () => onRegionChange(Number(select.value)));
		region.appendChild(select);
		this.regionDropdown = new Dropdown(select);

		const gotoInput = el("input", "input mono spacer");
		gotoInput.type = "text";
		gotoInput.placeholder = "Go to 0x560 or 1376\u2026";
		gotoInput.setAttribute("aria-label", "Go to offset");
		gotoInput.spellcheck = false;
		gotoInput.addEventListener("keydown", (e) => {
			if (e.key === "Enter") {
				const raw = gotoInput.value.trim();
				const offset = raw.startsWith("0x") || raw.startsWith("0X") ? parseInt(raw, 16) : parseInt(raw, 10);
				// Rows are labelled with file offsets, so the input takes one too.
				if (!Number.isNaN(offset)) this.goToOffset(offset - this.opts.regionOffset);
			}
		});

		const toolbar = el("div", "toolbar");
		toolbar.append(region, this.positionEl, gotoInput);
		return toolbar;
	}

	// ── Column header ──

	private buildHeader(): HTMLElement {
		const header = el("div", "hv-row hv-header-row");
		const modeLabel = this.offsetMode === "hex" ? "(H)" : "(D)";
		const offsetLabel = el("span", "hv-offset hv-offset-toggle", `Offset ${modeLabel}`);
		offsetLabel.title = "Click to toggle hex/decimal offsets";
		offsetLabel.addEventListener("click", () => {
			this.offsetMode = this.offsetMode === "hex" ? "dec" : "hex";
			// Rebuild header and re-render rows
			if (this.headerWrap) {
				this.headerWrap.innerHTML = "";
				this.headerWrap.appendChild(this.buildHeader());
			}
			this.forceRerender();
		});
		header.appendChild(offsetLabel);
		const hexH = el("span", "hv-hex");
		for (let i = 0; i < this.bytesPerRow; i++) {
			if (i > 0 && i % 8 === 0) hexH.appendChild(el("span", "hv-hex-gap", " "));
			hexH.appendChild(el("span", "hv-hex-byte hv-hex-header-byte", hexByte(i)));
		}
		header.appendChild(hexH);
		header.appendChild(el("span", "hv-ascii", "ASCII"));
		return header;
	}

	// ── Search bar ──

	private buildSearchBar(): HTMLElement {
		const bar = el("div", "toolbar");

		const input = this.searchInput;
		input.type = "text";
		input.placeholder = "Search hex bytes (e.g. CF FA ED FE)";
		input.spellcheck = false;
		input.addEventListener("input", () => {
			if (this.searchMode === "hex") {
				const pos = input.selectionStart ?? input.value.length;
				const before = input.value;
				const stripped = before.replace(/[^0-9a-fA-F]/g, "");
				if (stripped !== before) {
					const removed = before.length - stripped.length;
					input.value = stripped;
					input.selectionStart = input.selectionEnd = Math.max(0, pos - removed);
				}
			}
			if (this.searchDebounceTimer) clearTimeout(this.searchDebounceTimer);
			this.searchDebounceTimer = setTimeout(() => this.executeSearch(input.value), 300);
		});
		input.addEventListener("keydown", (e) => {
			if (e.key === "Enter") {
				if (e.shiftKey) this.goToMatch(this.currentMatchIndex - 1);
				else this.goToMatch(this.currentMatchIndex + 1);
			}
		});

		const modeBtn = buildSearchToggle("Hex", "Toggle hex/text search mode", () => {
			this.searchMode = this.searchMode === "hex" ? "text" : "hex";
			modeBtn.textContent = this.searchMode === "hex" ? "Hex" : "Text";
			caseBtn.hidden = this.searchMode === "hex";
			input.placeholder =
				this.searchMode === "hex" ? "Search hex bytes (e.g. CF FA ED FE)" : "Search text (e.g. dyld)";
			if (input.value.trim()) this.executeSearch(input.value);
		});
		modeBtn.classList.add("sb-toggle--active");

		// Case sensitivity toggle (only shown in text mode)
		const caseBtn = buildSearchToggle("Aa", "Toggle case sensitivity", () => {
			this.caseSensitive = !this.caseSensitive;
			caseBtn.classList.toggle("sb-toggle--active", this.caseSensitive);
			if (input.value.trim()) this.executeSearch(input.value);
		});
		caseBtn.classList.add("sb-toggle--active");
		caseBtn.hidden = true;

		const inputWrap = el("div", "sb-input-wrap");
		inputWrap.append(el("span", "sb-icon", "\u{1F50D}"), input, caseBtn, modeBtn);
		bar.appendChild(inputWrap);

		const buildNav = (label: string, title: string, step: 1 | -1): HTMLButtonElement => {
			const nav = buildButton(label, () => this.goToMatch(this.currentMatchIndex + step), {
				variant: "icon",
				title
			});
			nav.disabled = true;
			this.matchNavBtns.push(nav);
			return nav;
		};
		bar.appendChild(buildNav("\u2039", "Previous match (Shift+Enter)", -1));

		this.matchInfoEl = el("span", "hv-match-count note");
		this.matchInfoEl.title = "Click to jump to result #";
		this.matchInfoEl.addEventListener("click", () => {
			if (this.matches.length === 0) return;
			const jumpInput = el("input", "input hv-match-jump");
			jumpInput.type = "text";
			jumpInput.value = String(this.currentMatchIndex + 1);
			jumpInput.addEventListener("keydown", (e) => {
				if (e.key === "Enter") {
					const n = parseInt(jumpInput.value, 10);
					if (!Number.isNaN(n)) {
						const clamped = Math.max(1, Math.min(n, this.matches.length));
						this.goToMatch(clamped - 1);
					}
					this.updateMatchInfo();
				} else if (e.key === "Escape") {
					this.updateMatchInfo();
				}
			});
			jumpInput.addEventListener("blur", () => this.updateMatchInfo());
			this.matchInfoEl!.textContent = "";
			this.matchInfoEl!.appendChild(jumpInput);
			jumpInput.select();
			jumpInput.focus();
		});
		bar.appendChild(this.matchInfoEl);

		bar.appendChild(buildNav("\u203A", "Next match (Enter)", 1));
		return bar;
	}

	// ── Search logic ──

	private async executeSearch(query: string): Promise<void> {
		const seq = ++this.searchSeq;
		const trimmed = query.trim();
		if (!trimmed) {
			this.matches = [];
			this.currentMatchIndex = -1;
			this.patternLength = 0;
			this.matchPositions.clear();

			this.updateMatchInfo();
			this.forceRerender();
			return;
		}

		let pattern: number[] | null;
		if (this.searchMode === "hex") {
			const parsed = parseHexPattern(trimmed);
			if (typeof parsed === "string") {
				this.matches = [];
				this.currentMatchIndex = -1;
				this.patternLength = 0;
				this.matchPositions.clear();
				this.updateMatchInfo(parsed);
				return;
			}
			pattern = parsed;
		} else {
			pattern = textToBytes(trimmed);
			if (pattern.length === 0) return;
		}

		this.patternLength = pattern.length;

		const caseInsensitive = !this.caseSensitive && this.searchMode === "text";
		const result = await window.api.searchHex(
			this.opts.sessionId,
			this.opts.regionOffset,
			this.opts.regionSize,
			pattern,
			caseInsensitive
		);
		if (seq !== this.searchSeq) return;

		if (!result) {
			this.matches = [];
			this.currentMatchIndex = -1;
			this.matchPositions.clear();
			this.updateMatchInfo();
			return;
		}

		this.matches = result.matches;
		this.currentMatchIndex = this.matches.length > 0 ? 0 : -1;

		// Build position set for highlighting
		this.matchPositions.clear();
		for (const off of this.matches) {
			const rel = off - this.opts.regionOffset;
			for (let i = 0; i < this.patternLength; i++) {
				this.matchPositions.add(rel + i);
			}
		}
		this.updateMatchInfo();
		if (this.currentMatchIndex >= 0) {
			this.goToMatch(0);
		} else {
			this.forceRerender();
		}
	}

	private goToMatch(index: number): void {
		if (this.matches.length === 0) return;
		if (index < 0) index = this.matches.length - 1;
		if (index >= this.matches.length) index = 0;
		this.currentMatchIndex = index;
		this.updateMatchInfo();

		const matchOffset = this.matches[index]!;
		const relOffset = matchOffset - this.opts.regionOffset;
		const targetRow = Math.floor(relOffset / this.bytesPerRow);
		this.scrollToRow(targetRow);
		// Force re-render so highlights appear even if scroll position didn't change
		this.forceRerender();
	}

	// ── Virtual scrolling ──

	private isScaled(): boolean {
		return this.totalRows * ROW_HEIGHT > MAX_SPACER_PX;
	}

	private onWheel(e: WheelEvent): void {
		if (!this.isScaled() || !this.scrollContainer) return;
		// When scaled, override native scroll to move rows proportional to delta
		e.preventDefault();
		const delta = e.deltaMode === WheelEvent.DOM_DELTA_LINE ? e.deltaY * ROW_HEIGHT : e.deltaY;
		const rows = Math.sign(delta) * Math.max(1, Math.round(Math.abs(delta) / ROW_HEIGHT));
		const currentRow = this.scrollTopToRow(this.scrollContainer.scrollTop);
		const targetRow = Math.max(0, Math.min(this.totalRows - 1, currentRow + rows));
		this.scrollContainer.scrollTop = this.rowToScrollTop(targetRow);
	}

	private onScroll(): void {
		if (this.rafId) cancelAnimationFrame(this.rafId);
		this.rafId = requestAnimationFrame(() => this.renderVisibleRows());
	}

	private renderVisibleRows(): void {
		const sc = this.scrollContainer;
		const rc = this.rowContainer;
		if (!sc || !rc) return;

		const scrollTop = sc.scrollTop;
		const viewHeight = sc.clientHeight;

		const firstVisible = this.scrollTopToRow(scrollTop);
		const visibleCount = Math.ceil(viewHeight / ROW_HEIGHT);

		const start = Math.max(0, firstVisible - BUFFER_ROWS);
		const end = Math.min(this.totalRows, firstVisible + visibleCount + BUFFER_ROWS);

		this.updatePosition();

		// Skip re-render if the visible window hasn't changed
		if (start === this.renderedStart && end === this.renderedEnd) return;
		this.renderedStart = start;
		this.renderedEnd = end;

		// Ensure data for visible rows is loaded
		this.ensureChunksLoaded(start, end);

		// Position so firstVisible aligns with scrollTop regardless of scaling
		rc.style.top = `${scrollTop - (firstVisible - start) * ROW_HEIGHT}px`;
		rc.innerHTML = "";

		for (let row = start; row < end; row++) {
			const byteOffset = row * this.bytesPerRow;
			const remaining = this.opts.regionSize - byteOffset;
			if (remaining <= 0) break;
			const rowLen = Math.min(this.bytesPerRow, remaining);
			const bytes = this.getBytesAt(byteOffset, rowLen);
			const fileOffset = this.opts.regionOffset + byteOffset;
			rc.appendChild(this.buildRow(fileOffset, bytes, byteOffset));
		}
	}

	private buildRow(fileOffset: number, bytes: (number | undefined)[], regionByteOffset: number): HTMLElement {
		const row = el("div", "hv-row");
		row.style.height = `${ROW_HEIGHT}px`;

		// Offset column
		const offsetText =
			this.offsetMode === "hex" ? `0x${hexOffset(fileOffset)}` : String(fileOffset).padStart(10, "0");
		row.appendChild(el("span", "hv-offset", offsetText));

		// Hex column
		const hexCol = el("span", "hv-hex");
		for (let i = 0; i < this.bytesPerRow; i++) {
			if (i > 0 && i % 8 === 0) {
				let cls = "hv-hex-gap";
				if (this.isSelected(regionByteOffset + i - 1) && this.isSelected(regionByteOffset + i)) {
					cls += " hv-byte--selected";
				}
				hexCol.appendChild(el("span", cls, " "));
			}
			if (i < bytes.length) {
				const b = bytes[i];
				const isSelected = this.isSelected(regionByteOffset + i);
				if (b === undefined) {
					let cls = "hv-hex-byte hv-byte--loading";
					if (isSelected) cls += " hv-byte--selected";
					hexCol.appendChild(el("span", cls, ".."));
				} else {
					const isMatch = this.matchPositions.has(regionByteOffset + i);
					const isNull = b === 0;
					let cls = "hv-hex-byte";
					if (isMatch) cls += " hv-byte--match";
					else if (isNull) cls += " hv-byte--null";
					if (isSelected) cls += " hv-byte--selected";
					hexCol.appendChild(el("span", cls, hexByte(b)));
				}
			} else {
				hexCol.appendChild(el("span", "hv-hex-byte", "  "));
			}
		}
		row.appendChild(hexCol);

		// ASCII column
		const asciiCol = el("span", "hv-ascii");
		for (let i = 0; i < bytes.length; i++) {
			const b = bytes[i];
			const isSelected = this.isSelected(regionByteOffset + i);
			if (b === undefined) {
				let cls = "hv-ascii-char hv-ascii--nonprint";
				if (isSelected) cls += " hv-byte--selected";
				asciiCol.appendChild(el("span", cls, "."));
			} else {
				const ch = isPrintable(b) ? String.fromCharCode(b) : ".";
				const isMatch = this.matchPositions.has(regionByteOffset + i);
				let cls = "hv-ascii-char";
				if (isMatch) cls += " hv-byte--match";
				else if (!isPrintable(b)) cls += " hv-ascii--nonprint";
				if (isSelected) cls += " hv-byte--selected";
				asciiCol.appendChild(el("span", cls, ch));
			}
		}
		row.appendChild(asciiCol);

		return row;
	}

	// ── Data loading ──

	private getBytesAt(regionOffset: number, length: number): (number | undefined)[] {
		const result: (number | undefined)[] = [];
		for (let i = 0; i < length; i++) {
			const absOffset = regionOffset + i;
			const chunkIdx = Math.floor(absOffset / CHUNK_SIZE);
			const chunk = this.chunks.get(chunkIdx);
			if (chunk) {
				const inChunk = absOffset - chunkIdx * CHUNK_SIZE;
				result.push(chunk[inChunk]);
			} else {
				result.push(undefined);
			}
		}
		return result;
	}

	private ensureChunksLoaded(startRow: number, endRow: number): void {
		const startByte = startRow * this.bytesPerRow;
		const endByte = Math.min(endRow * this.bytesPerRow, this.opts.regionSize);
		const firstChunk = Math.floor(startByte / CHUNK_SIZE);
		const lastChunk = Math.floor(Math.max(0, endByte - 1) / CHUNK_SIZE);

		for (let ci = firstChunk; ci <= lastChunk; ci++) {
			if (!this.chunks.has(ci) && !this.pendingChunks.has(ci)) {
				this.loadChunk(ci);
			}
		}
	}

	private async loadChunk(chunkIndex: number): Promise<void> {
		this.pendingChunks.add(chunkIndex);

		const offset = this.opts.regionOffset + chunkIndex * CHUNK_SIZE;
		const length = Math.min(CHUNK_SIZE, this.opts.regionSize - chunkIndex * CHUNK_SIZE);
		if (length <= 0) {
			this.pendingChunks.delete(chunkIndex);
			return;
		}

		try {
			const result = await window.api.readHex(this.opts.sessionId, offset, length);
			if (result && result.data.length > 0) {
				this.chunks.set(chunkIndex, result.data);

				// Re-render so the loaded data appears
				this.forceRerender();
			}
		} finally {
			// A failed read can be retried on the next render
			this.pendingChunks.delete(chunkIndex);
		}
	}

	// ── Navigation ──

	/** Scroll the region so the given region-relative byte is centred, selecting bytes when given a length. */
	goToOffset(regionRelativeOffset: number, selectLength = 0): void {
		if (this.opts.regionSize <= 0) return;
		const start = Math.max(0, Math.min(regionRelativeOffset, this.opts.regionSize - 1));
		if (this.selectionTimer) clearTimeout(this.selectionTimer);
		this.selectionTimer = null;
		this.selection = selectLength > 0 ? { start, end: Math.min(this.opts.regionSize, start + selectLength) } : null;
		if (this.selection) {
			this.selectionTimer = setTimeout(() => {
				this.selection = null;
				this.selectionTimer = null;
				this.forceRerender();
			}, SELECTION_FADE_MS);
		}
		const row = Math.floor(start / this.bytesPerRow);
		this.scrollToRow(row);
		this.forceRerender();
	}

	private isSelected(regionOffset: number): boolean {
		return this.selection !== null && regionOffset >= this.selection.start && regionOffset < this.selection.end;
	}

	private scrollToRow(row: number): void {
		if (!this.scrollContainer) return;
		const viewHeight = this.scrollContainer.clientHeight;
		const visibleRows = Math.ceil(viewHeight / ROW_HEIGHT);
		// Center in row-space, then convert to scroll position
		const topRow = Math.max(0, row - Math.floor(visibleRows / 2));
		this.scrollContainer.scrollTop = this.rowToScrollTop(topRow);
	}

	private forceRerender(): void {
		this.renderedStart = -1;
		this.renderedEnd = -1;
		this.renderVisibleRows();
	}

	// ── Helpers ──

	/** Name the first segment or section in view, when the region shown is made of several. */
	private updatePosition(): void {
		if (!this.scrollContainer) return;
		const firstRow = this.scrollTopToRow(this.scrollContainer.scrollTop);
		const offset = this.opts.regionOffset + firstRow * this.bytesPerRow;
		const current = this.opts.regions?.find((r) => offset >= r.offset && offset < r.offset + r.size);
		this.positionEl.textContent = current?.label ?? "";
	}

	private updateMatchInfo(error?: string): void {
		if (!this.matchInfoEl) return;
		const hasMatches = this.matches.length > 0;
		for (const btn of this.matchNavBtns) btn.disabled = !hasMatches;
		this.matchInfoEl.classList.toggle("sb-error", error !== undefined);
		this.matchInfoEl.classList.toggle("hv-match-count--active", hasMatches);
		if (error) this.matchInfoEl.textContent = error;
		else if (hasMatches) this.matchInfoEl.textContent = `${this.currentMatchIndex + 1} / ${this.matches.length}`;
		else this.matchInfoEl.textContent = this.searchInput.value.trim() ? "No matches" : "";
	}
}
