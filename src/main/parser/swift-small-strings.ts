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
import { ARM64_ARGUMENTS, ARM64_FRAME, arm64Step, bitmaskImmediate, isArm64CalleeSaved } from "./arm64-constants";
import { ConstantTracker, type Known, type TrackerOptions } from "./constant-tracker";
import type { Section64, Segment64 } from "./load-commands";
import { CPU_TYPE_ARM64_32, CPU_TYPE_X86_64 } from "./macho";
import { isX86CalleeSaved, X86_64_ARGUMENTS, X86_64_FRAME, X86_64_RESULTS, x86_64Step } from "./x86-64-constants";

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
	is64Bit: boolean,
	functionStarts: readonly bigint[] = []
): SmallStringHit[] {
	const isArm64_32 = cputype === CPU_TYPE_ARM64_32;
	if (!is64Bit && !isArm64_32) return [];
	const bytes = new Uint8Array(buffer);
	const hits: SmallStringHit[] = [];

	scanConstantSections(bytes, segments, isArm64_32, hits);

	const text = findTextSection(segments);
	if (text && (functionStarts.length === 0 || hasSwiftSections(segments))) {
		const start = vmaddrToFileOffset(text.addr, segments) ?? text.offset;
		const end = Math.min(start + Number(text.size), bytes.length);
		if (start >= 0 && start < end) {
			const view = new DataView(buffer);
			scanCode(view, bytes, start, end, text.addr, segments, cputype, functionStarts, hits);
		}
	}

	return hits;
}

/** Whether the binary has any Swift metadata sections, so inline strings are possible. */
function hasSwiftSections(segments: Segment64[]): boolean {
	for (const seg of segments) {
		for (const sect of seg.sections) {
			if (sect.sectname.trim().startsWith("__swift")) return true;
		}
	}
	return false;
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

// ── Code scanner ─────────────────────────────────────────────────────

/** Follow the constants in the code and report the small strings it uses. */
function scanCode(
	view: DataView,
	bytes: Uint8Array,
	start: number,
	end: number,
	textAddr: bigint,
	segments: Segment64[],
	cputype: number,
	functionStarts: readonly bigint[],
	hits: SmallStringHit[]
): void {
	const isArm64_32 = cputype === CPU_TYPE_ARM64_32;
	const isX86 = cputype === CPU_TYPE_X86_64;
	const wordSize = isArm64_32 ? 4 : 8;
	const scratch = new Uint8Array(isArm64_32 ? SIZE_32 : SIZE);
	const scratchView = new DataView(scratch.buffer);
	const decode = isArm64_32 ? decodeSmallString32 : decodeSmallString64;
	const seen = new Set<string>();

	const readWords = (at: number | null, size: number, offset: number): Known[] | null => {
		if (at === null || at < 0 || at + size > view.byteLength) return null;
		return Array.from({ length: size / wordSize }, (_, i) => ({
			constant: isArm64_32 ? BigInt(view.getUint32(at + i * 4, true)) : view.getBigUint64(at + i * 8, true),
			offset
		}));
	};
	const isTagByte = (byte: bigint): boolean => (Number(byte & 0xffn) & TAG_MASK) === TAG_VALUE;
	const tagMask = isArm64_32 ? BigInt(TAG_MASK) << 8n : BigInt(TAG_MASK) << 56n;
	const tagValue = isArm64_32 ? BigInt(TAG_VALUE) << 8n : BigInt(TAG_VALUE) << 56n;
	// For 64-bit words the tag test is two top-byte ranges (0xa0-0xaf, 0xe0-0xef),
	// which compares without allocating a BigInt on every offer.
	const tagLow1 = 0xa0n << 56n;
	const tagHigh1 = 0xb0n << 56n;
	const tagLow2 = 0xe0n << 56n;
	const tagHigh2 = 0xf0n << 56n;
	const isTag = isArm64_32
		? (word: bigint): boolean => (word & tagMask) === tagValue
		: (word: bigint): boolean => (word >= tagLow1 && word < tagHigh1) || (word >= tagLow2 && word < tagHigh2);
	const mappedStarts =
		functionStarts.length > 0 ? functionStarts.map((addr) => start + Number(addr - textAddr)) : undefined;
	const options: TrackerOptions = {
		argumentRegisters: isX86 ? X86_64_ARGUMENTS : ARM64_ARGUMENTS,
		resultRegisters: isX86 ? X86_64_RESULTS : ARM64_ARGUMENTS,
		frameRegisters: isX86 ? X86_64_FRAME : ARM64_FRAME,
		functionStarts: mappedStarts,
		minimumConstant: isArm64_32 ? 0n : 0x100n,
		minimumTag: isArm64_32 ? 0xa0n : 0xa000000000000000n,
		isCalleeSaved: isX86 ? isX86CalleeSaved : isArm64CalleeSaved,
		isAligned: !isX86,
		tagBits: isArm64_32 ? 0xff00n : 0xffn << 56n,
		wordSize,
		wordCount: isArm64_32 ? 3 : 2,
		isTag,
		// The arm64_32 tag is also built or stored on its own
		mayBuildTag: isArm64_32 ? (value) => (value & tagMask) === tagValue || isTagByte(value) : isTag,
		onWords: (words, offset) => {
			if (wordSize === 8) {
				scratchView.setBigUint64(0, words[0]!, true);
				scratchView.setBigUint64(8, words[1]!, true);
			} else {
				scratchView.setUint32(0, Number(words[0]!), true);
				scratchView.setUint32(4, Number(words[1]!), true);
				scratchView.setUint32(8, Number(words[2]!), true);
			}
			const value = decode(scratch, 0);
			if (value === null || seen.has(`${offset}:${value}`)) return;
			seen.add(`${offset}:${value}`);
			hits.push({ value, offset, source: SMALL_STRING_CODE_SOURCE });
		}
	};
	const insnWords =
		isX86 || (start & 3) !== 0 || bytes.byteOffset !== 0
			? undefined
			: new Int32Array(bytes.buffer, 0, Math.floor(bytes.byteLength / 4));
	const step = isX86
		? x86_64Step(view, bytes, readWords)
		: arm64Step(
				view,
				wordSize,
				textAddr - BigInt(start),
				(vmaddr, size, offset) => readWords(vmaddrToFileOffset(vmaddr, segments), size, offset),
				insnWords
			);
	const tracker = new ConstantTracker(options, step, start, end);
	const ranges =
		!isX86 && !isArm64_32 && mappedStarts !== undefined
			? candidateRanges(view, insnWords, start, end, mappedStarts)
			: undefined;
	if (ranges) tracker.runRanges(ranges);
	else tracker.run();
}

/** 64-bit ARM64 functions that can put tag-like bits into a register. */
function mayProduceTag(insn: number): boolean {
	// MOVZ/MOVK writing the top 16 bits, and any 64-bit MOVN (which sets the top bits)
	if ((insn & 0x1f800000) === 0x12800000) {
		const moveKind = insn & 0x7f800000;
		if (moveKind === 0x12800000) return insn >>> 31 !== 0;
		if (moveKind === 0x52800000 || moveKind === 0x72800000) {
			return ((insn >>> 21) & 3) === 3 && ((insn >>> 5) & 0xffff) !== 0;
		}
	}
	// ORR/EOR with a logical immediate that touches the top byte
	if ((insn & 0x1f800000) === 0x12000000 && insn >>> 31) {
		const operation = (insn >>> 29) & 3;
		if ((operation === 1 || operation === 2) && (bitmaskImmediate(insn) & 0xff00000000000000n) !== 0n) return true;
	}
	// UBFM used as a left shift
	if ((insn & 0x7f800000) === 0x53000000 && insn >>> 31) {
		const immr = (insn >>> 16) & 63;
		const imms = (insn >>> 10) & 63;
		if (imms !== 63 && immr === imms + 1) return true;
	}
	// ORR/ADD shifted register, which can move lower bits into the top byte
	if ((insn & 0x7fe00000) === 0x2a000000 || (insn & 0x7fe00000) === 0x0b000000) {
		if (insn >>> 31 && ((insn >>> 10) & 63) !== 0) return true;
	}
	// Vector load from a constant page
	if ((insn & 0x3a000000) === 0x38000000 && ((insn >>> 26) & 1) === 1 && ((insn >>> 24) & 1) === 1) {
		const opc = (insn >>> 22) & 3;
		if ((opc & 1) === 1 && (opc >= 2 || 1 << (insn >>> 30) >= 8)) return true;
	}
	return false;
}

/** The flow the ARM64 decoder gives an instruction, without applying it. */
function arm64Flow(insn: number): "next" | "call" | "return" | "jump" | "branch" | "table" | "stop" {
	if ((insn & 0x1c000000) !== 0x14000000) return "next";
	if ((insn & 0x7c000000) === 0x14000000) return insn >>> 31 ? "call" : "jump";
	if (insn >>> 25 === 0x6b) {
		const kind = (insn >>> 21) & 7;
		return kind === 1 ? "call" : kind === 2 ? "return" : "table";
	}
	if (insn >>> 24 === 0x54 || (insn & 0x7e000000) === 0x34000000) return "branch";
	if ((insn & 0x7e000000) === 0x36000000) return "branch";
	if (insn >>> 21 === 0x6a1) return "stop";
	return "next";
}

/** Function ranges that can take part in a hit, directly or through a call or branch into another one. */
function candidateRanges(
	view: DataView,
	insnWords: Int32Array | undefined,
	start: number,
	end: number,
	starts: readonly number[]
): { start: number; end: number }[] | undefined {
	const rangeStarts: number[] = [start];
	let last = start;
	let index = 0;
	while (index < starts.length && starts[index]! <= start) index++;
	for (; index < starts.length && starts[index]! < end; index++) {
		const functionStart = starts[index]!;
		if (functionStart < last || ((functionStart - start) & 3) !== 0) return undefined;
		if (functionStart > last) {
			rangeStarts.push(functionStart);
			last = functionStart;
		}
	}
	const count = rangeStarts.length;
	const read = insnWords
		? (offset: number) => insnWords[offset >>> 2]!
		: (offset: number) => view.getInt32(offset, true);
	const rangeOf = (offset: number): number => {
		let lo = 0;
		let hi = count - 1;
		while (lo < hi) {
			const mid = (lo + hi + 1) >> 1;
			if (rangeStarts[mid]! <= offset) lo = mid;
			else hi = mid - 1;
		}
		return lo;
	};
	const prefixCache = (end - start) / 4 <= 8_000_000 ? new Int8Array(Math.ceil((end - start) / 4)) : undefined;
	const prefixMap = prefixCache === undefined ? new Map<number, boolean>() : undefined;
	const prefixHasProducer = (target: number): boolean => {
		if (target < start || target >= end || ((target - start) & 3) !== 0) return false;
		const index = (target - start) >>> 2;
		if (prefixCache !== undefined) {
			const cached = prefixCache[index]!;
			if (cached !== 0) return cached === 2;
		} else {
			const cached = prefixMap!.get(target);
			if (cached !== undefined) return cached;
		}
		let offset = target;
		let has = false;
		for (let i = 0; i < 16 && offset >= start && offset < end; i++) {
			const insn = read(offset);
			if (mayProduceTag(insn)) {
				has = true;
				break;
			}
			const flow = arm64Flow(insn);
			offset += 4;
			if (flow !== "next") break;
		}
		if (prefixCache !== undefined) prefixCache[index] = has ? 2 : 1;
		else prefixMap!.set(target, has);
		return has;
	};
	const seed = new Uint8Array(count);
	const head = new Int32Array(count).fill(-1);
	const edgeSources: number[] = [];
	const edgeNext: number[] = [];
	for (let rangeIndex = 0; rangeIndex < count; rangeIndex++) {
		const rangeStart = rangeStarts[rangeIndex]!;
		const rangeEnd = rangeIndex + 1 < count ? rangeStarts[rangeIndex + 1]! : end;
		for (let offset = rangeStart; offset + 4 <= rangeEnd; offset += 4) {
			const insn = read(offset);
			if (mayProduceTag(insn)) {
				seed[rangeIndex] = 1;
				break;
			}
			if ((insn & 0x1c000000) !== 0x14000000) continue;
			let target: number;
			if ((insn & 0x7c000000) === 0x14000000) {
				target = offset + ((insn << 6) >> 6) * 4;
				if (target < start || target >= end) continue;
				if (insn >>> 31 && !prefixHasProducer(target)) continue;
			} else if (insn >>> 24 === 0x54 || (insn & 0x7e000000) === 0x34000000) {
				target = offset + ((insn << 8) >> 13) * 4;
				if (target < start || target >= end) continue;
			} else if ((insn & 0x7e000000) === 0x36000000) {
				target = offset + ((insn << 13) >> 18) * 4;
				if (target < start || target >= end) continue;
			} else continue;
			const targetRange = rangeOf(target);
			if (targetRange !== rangeIndex) {
				edgeSources.push(rangeIndex);
				edgeNext.push(head[targetRange]!);
				head[targetRange] = edgeSources.length - 1;
			}
		}
	}
	const stack: number[] = [];
	for (let i = 0; i < count; i++) if (seed[i]) stack.push(i);
	while (stack.length > 0) {
		const to = stack.pop()!;
		for (let edge = head[to]!; edge !== -1; edge = edgeNext[edge]!) {
			const from = edgeSources[edge]!;
			if (seed[from]) continue;
			seed[from] = 1;
			stack.push(from);
		}
	}
	const ranges: { start: number; end: number }[] = [];
	for (let i = 0; i < count; i++) {
		if (!seed[i]) continue;
		ranges.push({ start: rangeStarts[i]!, end: i + 1 < count ? rangeStarts[i + 1]! : end });
	}
	return ranges;
}
