/**
 * Swift small-string extraction
 *
 * Swift stores strings of up to 15 UTF-8 code units inline in the 16-byte
 * `String` value (tag byte 15: `(tag & 0xb0) === 0xa0`, count in the low nibble).
 * arm64_32 has a 12-byte `String` holding up to 10: eight code units, a zero byte,
 * the tag, then the last two. These values never appear in `__cstring`, `__swift5_reflstr` or the other
 * sections the regular string extractor reads, so they are scanned separately:
 *
 * 1. Constant data in `__const` and `__data` sections.
 * 2. Instruction immediates in `__TEXT.__text` (ARM64 MOVZ/MOVN/MOVK pairs,
 *    x86_64 movabs / mov imm32 pairs, arm64_32 triples or literal-pool loads).
 *
 * Decoding is best-effort and strict: the tag, zero padding, valid UTF-8 and a
 * nonzero count are all required. The module does not deduplicate; callers merge
 * the hits into their own value map.
 */

import { vmaddrToFileOffset } from "./address";
import type { Section64, Segment64 } from "./load-commands";
import { CPU_TYPE_ARM64, CPU_TYPE_ARM64_32, CPU_TYPE_X86_64 } from "./macho";
import { decodeADRP } from "./xrefs";

export const SMALL_STRING_SOURCE = "__swift_small";
export const SMALL_STRING_CODE_SOURCE = "__swift_small_code";

const SIZE = 16;
const SIZE_32 = 12;
const MAX_COUNT_32 = 10;
const TAG_MASK = 0xb0;
const TAG_VALUE = 0xa0;
const utf8 = new TextDecoder("utf-8", { fatal: true });

export interface SmallStringHit {
	value: string;
	/** File offset of the value (data) or its first materialising
	 *  instruction (code). */
	offset: number;
	source: string;
}

/** Decode a 64-bit small string at `offset`. Returns null when the bytes are
 *  not a valid small-string value. */
export function decodeSmallString64(bytes: Uint8Array, offset: number): string | null {
	if (offset < 0 || offset + SIZE > bytes.length) return null;
	const tag = bytes[offset + 15]!;
	if ((tag & TAG_MASK) !== TAG_VALUE) return null;
	const count = tag & 0x0f;
	if (count < 1) return null;
	for (let i = count; i < SIZE - 1; i++) {
		if (bytes[offset + i] !== 0) return null;
	}
	return decodeCodeUnits(bytes.subarray(offset, offset + count));
}

/** Decode an arm64_32 small string at `offset`, as `decodeSmallString64` does. */
export function decodeSmallString32(bytes: Uint8Array, offset: number): string | null {
	if (offset < 0 || offset + SIZE_32 > bytes.length) return null;
	const tag = bytes[offset + 9]!;
	if (bytes[offset + 8] !== 0 || (tag & TAG_MASK) !== TAG_VALUE) return null;
	const count = tag & 0x0f;
	if (count < 1 || count > MAX_COUNT_32) return null;
	const codeUnits = new Uint8Array(MAX_COUNT_32);
	codeUnits.set(bytes.subarray(offset, offset + 8));
	codeUnits.set(bytes.subarray(offset + 10, offset + SIZE_32), 8);
	if (codeUnits.subarray(count).some((b) => b !== 0)) return null;
	return decodeCodeUnits(codeUnits.subarray(0, count));
}

function decodeCodeUnits(codeUnits: Uint8Array): string | null {
	let value: string;
	try {
		value = utf8.decode(codeUnits);
	} catch {
		return null;
	}
	// The decoder strips a leading BOM, so a BOM-only payload decodes to ""
	if (value.length === 0 || value.includes("\0")) return null;
	return value;
}

/** Scan constant sections and code immediates. */
export function scanSwiftSmallStrings(
	buffer: ArrayBuffer,
	segments: Segment64[],
	cputype: number,
	is64Bit: boolean
): SmallStringHit[] {
	const isArm64_32 = cputype === CPU_TYPE_ARM64_32;
	if (!is64Bit && !isArm64_32) return [];
	const bytes = new Uint8Array(buffer);
	const hits: SmallStringHit[] = [];

	scanConstantSections(bytes, segments, isArm64_32, hits);

	const text = findTextSection(segments);
	if (text) {
		const start = vmaddrToFileOffset(text.addr, segments) ?? text.offset;
		const end = Math.min(start + Number(text.size), bytes.length);
		if (start >= 0 && start < end) {
			const view = new DataView(buffer);
			if (cputype === CPU_TYPE_ARM64) {
				scanArm64(view, start, end, hits);
			} else if (isArm64_32) {
				scanArm64_32Immediates(view, start, end, hits);
				scanArm64_32Registers(view, start, end, text.addr, segments, hits);
			} else if (cputype === CPU_TYPE_X86_64) {
				scanX86_64(view, bytes, start, end, hits);
			}
		}
	}

	return hits;
}

function findTextSection(segments: Segment64[]): Section64 | null {
	for (const seg of segments) {
		if (seg.segname.trim() !== "__TEXT") continue;
		for (const sect of seg.sections) {
			if (sect.sectname.trim() === "__text") return sect;
		}
	}
	return null;
}

function scanConstantSections(
	bytes: Uint8Array,
	segments: Segment64[],
	isArm64_32: boolean,
	hits: SmallStringHit[]
): void {
	const valueSize = isArm64_32 ? SIZE_32 : SIZE;
	const alignment = isArm64_32 ? 4 : 8;
	const decode = isArm64_32 ? decodeSmallString32 : decodeSmallString64;
	for (const seg of segments) {
		for (const sect of seg.sections) {
			const sectname = sect.sectname.trim();
			if (sectname !== "__const" && sectname !== "__data") continue;
			const size = Number(sect.size);
			if (size < valueSize) continue;
			const start = vmaddrToFileOffset(sect.addr, segments) ?? sect.offset;
			const end = Math.min(start + size, bytes.length);
			for (let off = start; off + valueSize <= end; off += alignment) {
				const value = decode(bytes, off);
				if (value !== null) {
					hits.push({ value, offset: off, source: SMALL_STRING_SOURCE });
				}
			}
		}
	}
}

// ── ARM64 immediate scanner ──────────────────────────────────────────

const WIDE_MOVN = 1;
const WIDE_MOVZ = 2;
const WIDE_MOVK = 3;
const WIDE_MASK = 0x7f800000;

interface RegState {
	value: bigint;
	firstOff: number;
}

interface Word {
	reg: number;
	value: bigint;
	firstOff: number;
	endOff: number;
}

function wideMoveKind(insn: number): number {
	switch (insn & WIDE_MASK) {
		case 0x12800000:
			return WIDE_MOVN;
		case 0x52800000:
			return WIDE_MOVZ;
		case 0x72800000:
			return WIDE_MOVK;
		default:
			return 0;
	}
}

/** BL, RET and unconditional B end the current basic block. */
function endsArm64Block(insn: number): boolean {
	return insn === 0xd65f03c0 || (insn & 0x7c000000) === 0x14000000;
}

/** Registers built from wide-move immediates, in code order; null marks the end of a basic block. */
function* arm64Words(view: DataView, start: number, end: number): Generator<Word | null> {
	const regs = new Map<number, RegState>();

	for (let off = start; off + 4 <= end; off += 4) {
		const insn = view.getUint32(off, true);

		if (endsArm64Block(insn)) {
			regs.clear();
			yield null;
			continue;
		}

		const kind = wideMoveKind(insn);
		if (kind === 0) continue;

		const rd = insn & 31;
		const hw = (insn >>> 21) & 3;
		const imm = (insn >>> 5) & 0xffff;
		const shift = hw * 16;
		const sf = (insn >>> 31) & 1;
		const widthMask = sf ? 0xffffffffffffffffn : 0xffffffffn;
		const shifted = (BigInt(imm) << BigInt(shift)) & widthMask;

		let state: RegState;
		if (kind === WIDE_MOVZ) {
			state = { value: shifted, firstOff: off };
		} else if (kind === WIDE_MOVN) {
			state = { value: ~shifted & widthMask, firstOff: off };
		} else {
			const existing = regs.get(rd);
			state = existing
				? {
						value: (existing.value & ~(0xffffn << BigInt(shift))) | shifted,
						firstOff: existing.firstOff
					}
				: { value: shifted, firstOff: off };
		}
		regs.set(rd, state);

		// Keep accumulating while the next instruction extends the same register.
		if (off + 8 <= end) {
			const next = view.getUint32(off + 4, true);
			if (wideMoveKind(next) !== 0 && (next & 31) === rd) continue;
		}

		regs.delete(rd);
		yield { reg: rd, value: state.value, firstOff: state.firstOff, endOff: off };
	}
}

function scanArm64(view: DataView, start: number, end: number, hits: SmallStringHit[]): void {
	const scratch = new Uint8Array(SIZE);
	let prev: Word | null = null;

	for (const word of arm64Words(view, start, end)) {
		if (prev && word && word.firstOff - prev.endOff <= 8) {
			const value = pairValue(prev.value, word.value, scratch);
			if (value !== null) {
				hits.push({
					value,
					offset: prev.firstOff,
					source: SMALL_STRING_CODE_SOURCE
				});
			}
		}
		prev = word;
	}
}

// ── arm64_32 scanners ────────────────────────────────────────────────

/** How many instructions can separate a literal-pool load from the tag word that completes it. */
const LITERAL_WINDOW = 8;

/** How far after an immediate to look for an instruction that recombines it. */
const RECOMBINE_WINDOW = 24;

/** CSEL Wd, Wn, Wm, cond */
function isCsel(insn: number): boolean {
	return (insn & 0xffe00c00) >>> 0 === 0x1a800000;
}

/** ADD Wd, Wn, #imm */
function isAddImmediate(insn: number): boolean {
	return (insn & 0xff800000) >>> 0 === 0x11000000;
}

/** Try the three words of a value; the last one holds the tag. */
function tripleValue(first: bigint, second: bigint, tag: bigint, scratch: Uint8Array): string | null {
	writeWord(scratch, 0, first, 4);
	writeWord(scratch, 4, second, 4);
	writeWord(scratch, 8, tag, 4);
	return decodeSmallString32(scratch, 0);
}

/**
 * Try three adjacent immediates as a value. Code order is preferred, then its reverse if
 * the registers are consecutive; any other order counts only when exactly one decodes.
 */
function immediatesValue(a: Word, b: Word, c: Word, scratch: Uint8Array): string | null {
	const decode = (first: Word, second: Word, tag: Word): string | null =>
		tripleValue(first.value, second.value, tag.value, scratch);
	const inOrder = decode(a, b, c);
	if (inOrder !== null) return inOrder;
	const reversed = decode(c, b, a);
	const step = b.reg - a.reg;
	if (reversed !== null && Math.abs(step) === 1 && c.reg - b.reg === step) return reversed;
	const values = [reversed, decode(b, a, c), decode(b, c, a), decode(a, c, b), decode(c, a, b)].filter(
		(value) => value !== null
	);
	return values.length === 1 ? values[0]! : null;
}

/**
 * Whether an immediate is an input of a CSEL or ADD: its neighbours may then belong to
 * another value, so adjacency means nothing.
 */
function isRecombined(view: DataView, word: Word, end: number): boolean {
	const last = Math.min(end - 4, word.endOff + RECOMBINE_WINDOW * 4);
	for (let off = word.endOff + 4; off <= last; off += 4) {
		const insn = view.getUint32(off, true);
		if (endsArm64Block(insn)) return false;
		const rn = (insn >>> 5) & 31;
		if (isCsel(insn) && (rn === word.reg || ((insn >>> 16) & 31) === word.reg)) return true;
		if (isAddImmediate(insn) && rn === word.reg) return true;
		if ((wideMoveKind(insn) !== 0 || isCsel(insn)) && (insn & 31) === word.reg) return false;
	}
	return false;
}

/** Values whose three words are adjacent immediates. */
function scanArm64_32Immediates(view: DataView, start: number, end: number, hits: SmallStringHit[]): void {
	const scratch = new Uint8Array(SIZE_32);
	let first: Word | null = null;
	let second: Word | null = null;

	for (const word of arm64Words(view, start, end)) {
		if (!word || (second && word.firstOff - second.endOff > 8)) {
			first = null;
			second = null;
		}
		if (first && second && word) {
			const value = immediatesValue(first, second, word, scratch);
			if (value !== null && ![first, second, word].some((w) => isRecombined(view, w, end))) {
				hits.push({ value, offset: first.firstOff, source: SMALL_STRING_CODE_SOURCE });
				first = null;
				second = null;
				continue;
			}
		}
		first = second;
		second = word;
	}
}

/** What a register is known to hold: one value, or the two a CSEL picks from on `condition`. */
interface Known {
	values: [bigint] | [bigint, bigint];
	condition?: number;
	offset: number;
}

/**
 * Follow constants through registers to find the values that adjacent immediates miss:
 *
 * - The three words in consecutive argument or return registers, including two values
 *   selected between by CSEL.
 * - The first two words loaded from a literal pool (ADRP + LDR Dt/Qt), with the tag word
 *   built or stored shortly after.
 */
function scanArm64_32Registers(
	view: DataView,
	start: number,
	end: number,
	textAddr: bigint,
	segments: Segment64[],
	hits: SmallStringHit[]
): void {
	const scratch = new Uint8Array(SIZE_32);
	const pages = new Map<number, bigint>();
	const known = new Map<number, Known>();
	let literal: { value: bigint; offset: number } | null = null;

	const push = (value: string | null, offset: number): void => {
		if (value !== null) hits.push({ value, offset, source: SMALL_STRING_CODE_SOURCE });
	};

	const tryArguments = (): void => {
		for (let reg = 0; reg < 6; reg++) {
			const words = [known.get(reg), known.get(reg + 1), known.get(reg + 2)];
			const [a, b, c] = words;
			if (!a || !b || !c) continue;
			const conditions = new Set(words.flatMap((w) => w?.condition ?? []));
			if (conditions.size > 1) continue;
			for (let i = 0; i <= conditions.size; i++) {
				const at = (w: Known): bigint => w.values[i] ?? w.values[0];
				push(tripleValue(at(a), at(b), at(c), scratch), a.offset);
			}
		}
	};

	const tryTag = (reg: number, off: number): void => {
		const tag = known.get(reg);
		if (!literal || tag?.values.length !== 1 || off - literal.offset > LITERAL_WINDOW * 4) return;
		const value = tripleValue(literal.value, literal.value >> 32n, tag.values[0], scratch);
		if (value === null) return;
		push(value, literal.offset);
		literal = null;
	};

	for (let off = start; off + 4 <= end; off += 4) {
		const insn = view.getUint32(off, true);
		const rd = insn & 31;
		const rn = (insn >>> 5) & 31;
		const imm12 = (insn >>> 10) & 0xfff;

		if (endsArm64Block(insn)) {
			tryArguments();
			literal = null;
			// Callee-saved registers keep their values across a BL
			const isCall = insn >>> 26 === 0x25;
			for (const reg of known.keys()) if (!isCall || reg < 19) known.delete(reg);
			continue;
		}
		if ((insn & 0x1c000000) === 0x14000000) continue; // conditional branches write no register

		// Loads and stores
		if ((insn & 0x0a000000) === 0x08000000) {
			const opcode = (insn & 0xffc00000) >>> 0;
			if (opcode === 0xfd400000 || opcode === 0x3dc00000) {
				// LDR Dt holds the two words; LDR Qt can hold them in its upper half
				const page = pages.get(rn);
				const loadOffset = opcode === 0xfd400000 ? imm12 * 8 : imm12 * 16 + 8;
				const fileOffset = page === undefined ? null : vmaddrToFileOffset(page + BigInt(loadOffset), segments);
				literal =
					fileOffset !== null && fileOffset + 8 <= view.byteLength
						? { value: view.getBigUint64(fileOffset, true), offset: off }
						: null;
			} else if (opcode === 0xb9000000 || (insn & 0xffe00c00) >>> 0 === 0xb8000000) {
				tryTag(rd, off); // STR/STUR Wt
			} else if (opcode === 0x29000000) {
				tryTag(rd, off); // STP Wt1, Wt2
				tryTag((insn >>> 10) & 31, off);
			} else if ((insn & 0x04000000) === 0) {
				known.delete(rd);
				if ((insn & 0x3a000000) === 0x28000000) known.delete((insn >>> 10) & 31); // LDP
			}
			continue;
		}

		const adrp = decodeADRP(insn, textAddr + BigInt(off - start));
		if (adrp) pages.set(adrp.rd, adrp.target);

		const result = adrp ? null : constantResult(insn, off, known);
		if (result) {
			known.set(rd, result);
			tryTag(rd, off);
		} else {
			known.delete(rd);
		}
	}
}

/** The value an instruction leaves in its destination register, when it follows from constants. */
function constantResult(insn: number, off: number, known: Map<number, Known>): Known | null {
	const read = (reg: number): Known | undefined => (reg === 31 ? { values: [0n], offset: off } : known.get(reg));
	const rm = (insn >>> 16) & 31;

	const kind = wideMoveKind(insn);
	if (kind !== 0) {
		const shift = BigInt(((insn >>> 21) & 3) * 16);
		const imm = BigInt((insn >>> 5) & 0xffff) << shift;
		if (kind === WIDE_MOVZ) return { values: [imm], offset: off };
		if (kind === WIDE_MOVN) return { values: [~imm & 0xffffffffn], offset: off };
		const base = known.get(insn & 31);
		if (base?.values.length !== 1) return null;
		return { values: [(base.values[0] & ~(0xffffn << shift)) | imm], offset: base.offset };
	}
	if (isAddImmediate(insn)) {
		const base = known.get((insn >>> 5) & 31);
		if (base?.values.length !== 1) return null;
		const imm = ((insn >>> 10) & 0xfff) << ((insn >>> 22) & 1 ? 12 : 0);
		return { values: [(base.values[0] + BigInt(imm)) & 0xffffffffn], offset: off };
	}
	// MOV Rd, Rm
	if ((insn & 0x7fe0ffe0) === 0x2a0003e0) return read(rm) ?? null;
	if (isCsel(insn)) {
		const whenTrue = read((insn >>> 5) & 31);
		const whenFalse = read(rm);
		if (whenTrue?.values.length !== 1 || whenFalse?.values.length !== 1) return null;
		return {
			values: [whenTrue.values[0], whenFalse.values[0]],
			condition: (insn >>> 12) & 15,
			offset: Math.min(whenTrue.offset, whenFalse.offset)
		};
	}
	return null;
}

// ── x86_64 immediate scanner ─────────────────────────────────────────

const X86_PAIR_WINDOW = 16;

function scanX86_64(view: DataView, bytes: Uint8Array, start: number, end: number, hits: SmallStringHit[]): void {
	const scratch = new Uint8Array(SIZE);
	let prev: Word | null = null;

	let off = start;
	while (off < end) {
		// 48 B8+rd imm64 — movabs r64, imm64
		if (off + 10 <= end && bytes[off] === 0x48 && (bytes[off + 1]! & 0xf8) === 0xb8) {
			const word: Word = {
				reg: bytes[off + 1]! & 7,
				value: view.getBigUint64(off + 2, true),
				firstOff: off,
				endOff: off + 9
			};
			prev = emitX86Pair(prev, word, scratch, hits);
			off += 10;
			continue;
		}

		// B8+rd imm32 — mov r32, imm32 (zero-extends)
		if (off + 5 <= end && (bytes[off]! & 0xf8) === 0xb8) {
			const word: Word = {
				reg: bytes[off]! & 7,
				value: BigInt(view.getUint32(off + 1, true)),
				firstOff: off,
				endOff: off + 4
			};
			prev = emitX86Pair(prev, word, scratch, hits);
			off += 5;
			continue;
		}

		const b = bytes[off]!;
		let controlFlow = b === 0xe8 || b === 0xe9 || b === 0xc3 || b === 0xeb;
		if (b === 0xff && off + 1 < end) {
			const reg = (bytes[off + 1]! >>> 3) & 7;
			if (reg === 2 || reg === 4) {
				controlFlow = true;
				off += 2;
				prev = null;
				continue;
			}
		}
		if (controlFlow) prev = null;
		off++;
	}
}

function emitX86Pair(prev: Word | null, word: Word, scratch: Uint8Array, hits: SmallStringHit[]): Word {
	if (prev && word.firstOff - prev.endOff <= X86_PAIR_WINDOW) {
		const value = pairValue(prev.value, word.value, scratch);
		if (value !== null) {
			hits.push({ value, offset: prev.firstOff, source: SMALL_STRING_CODE_SOURCE });
		}
	}
	return word;
}

// ── Pair validation ──────────────────────────────────────────────────

function writeWord(out: Uint8Array, offset: number, value: bigint, size = 8): void {
	for (let i = 0; i < size; i++) {
		out[offset + i] = Number((value >> BigInt(i * 8)) & 0xffn);
	}
}

/**
 * Try both word orders and accept the pair only when exactly one decodes as a
 * small string. Register allocation may materialise the tag half first.
 */
function pairValue(low: bigint, high: bigint, scratch: Uint8Array): string | null {
	writeWord(scratch, 0, low);
	writeWord(scratch, 8, high);
	const direct = decodeSmallString64(scratch, 0);

	writeWord(scratch, 0, high);
	writeWord(scratch, 8, low);
	const reversed = decodeSmallString64(scratch, 0);

	if (direct !== null && reversed !== null) return null;
	return direct ?? reversed;
}
