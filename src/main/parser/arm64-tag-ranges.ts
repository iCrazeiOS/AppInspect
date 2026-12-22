/** Finds the arm64 functions worth following: most never build the tag of a small string. */

import { bitmaskImmediate } from "./arm64-constants";
import type { Flow } from "./constant-tracker";

/** Whether an instruction can put a tag into the top byte of a 64-bit register. */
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
function arm64Flow(insn: number): Flow {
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
export function candidateRanges(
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
