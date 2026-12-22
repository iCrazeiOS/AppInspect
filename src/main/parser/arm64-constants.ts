/** Decodes arm64 and arm64_32 instructions for the constant tracker. */

import {
	ADDRESS,
	type Constant,
	type ConstantTracker,
	combineConstants,
	type Known,
	mapConstant,
	type Step
} from "./constant-tracker";

/** x0-x7 carry arguments and results. */
export const ARM64_ARGUMENTS = [0, 1, 2, 3, 4, 5, 6, 7];
/** The frame pointer and stack pointer. */
export const ARM64_FRAME = [29, 31];
export const isArm64CalleeSaved = (register: number): boolean => register >= 19 && register <= 28;

const ZERO_OR_SP = 31;
const [EQUAL, NOT_EQUAL] = [0, 1] as const;

/** A source register, where 31 is the zero register. */
function read(tracker: ConstantTracker, register: number, offset: number): Known | undefined {
	return register === ZERO_OR_SP ? { constant: 0n, offset } : tracker.get(register);
}

/**
 * @param wordSize   Bytes per word the tracker looks for
 * @param textDelta  Virtual address minus file offset of the code
 * @param readWords  Reads the constant words of a literal pool entry, or null outside constant data
 */
export function arm64Step(
	view: DataView,
	wordSize: 4 | 8,
	textDelta: bigint,
	readWords: (vmaddr: bigint, size: number, offset: number) => Known[] | null,
	words?: Int32Array
): Step {
	const pages: (bigint | undefined)[] = [];
	const byteLength = view.byteLength;
	const deltaLow = Number(((textDelta % 4096n) + 4096n) % 4096n);
	let cachedPage = Number.NaN;
	let cachedPageBase = 0n;

	return (tracker, offset) => {
		const next = offset + 4;
		if (next > byteLength) return next;
		const insn = words === undefined ? view.getInt32(offset, true) : words[offset >>> 2]!;

		// Branches
		if ((insn & 0x1c000000) === 0x14000000) {
			const isImmediate = (insn & 0x7c000000) === 0x14000000;
			if (isImmediate) {
				tracker.flow = insn >>> 31 ? "call" : "jump";
				tracker.target = offset + ((insn << 6) >> 6) * 4;
			} else if (insn >>> 25 === 0x6b) {
				const kind = (insn >>> 21) & 7;
				tracker.flow = kind === 1 ? "call" : kind === 2 ? "return" : "table";
				tracker.target = -1;
			} else if (insn >>> 24 === 0x54 || (insn & 0x7e000000) === 0x34000000) {
				tracker.flow = "branch"; // B.cond, CBZ, CBNZ
				tracker.target = offset + ((insn << 8) >> 13) * 4;
				const isCompare = insn >>> 24 !== 0x54;
				if (isCompare) {
					const rd = insn & 31;
					if (rd !== ZERO_OR_SP)
						tracker.zeroTest = { register: rd, isZeroAtTarget: (insn & 0x01000000) === 0 };
				}
			} else if ((insn & 0x7e000000) === 0x36000000) {
				tracker.flow = "branch"; // TBZ, TBNZ
				tracker.target = offset + ((insn << 13) >> 18) * 4;
			} else if (insn >>> 21 === 0x6a1) {
				tracker.flow = "stop"; // BRK
			}
			return next;
		}

		if ((insn & 0x0a000000) === 0x08000000) {
			const rt = insn & 31;
			let rn = (insn >>> 5) & 31;
			const isVector = (insn & 0x04000000) !== 0;

			// LDP/STP, whose modes other than signed offset write the base back
			if ((insn & 0x3a000000) === 0x28000000) {
				const rt2 = (insn >>> 10) & 31;
				const size = isVector ? 4 << (insn >>> 30) : insn >>> 31 ? 8 : 4;
				const mode = (insn >>> 23) & 3;
				if (((insn >>> 22) & 1) === 1) {
					if (isVector) {
						tracker.setVector(rt, undefined);
						tracker.setVector(rt2, undefined);
					} else {
						if (rt !== ZERO_OR_SP) tracker.clear(rt);
						if (rt2 !== ZERO_OR_SP) tracker.clear(rt2);
					}
				} else if (mode !== 3 && mode !== 1) {
					const firstKnown = isVector ? tracker.getVector(rt) : read(tracker, rt, offset);
					const secondKnown = isVector ? tracker.getVector(rt2) : read(tracker, rt2, offset);
					const held = firstKnown ?? secondKnown;
					if (tracker.isStoreRelevant(rn, held)) {
						const displacement = ((insn << 10) >> 25) * size;
						const first = Array.isArray(firstKnown) ? firstKnown : tracker.split(firstKnown, size);
						const second = Array.isArray(secondKnown) ? secondKnown : tracker.split(secondKnown, size);
						tracker.store(rn, displacement, Math.min(size, wordSize), [...first, ...second]);
					}
				}
				if (mode === 1 || mode === 3) tracker.clear(rn);
				return next;
			}

			// LDR/STR with an immediate offset
			if ((insn & 0x3a000000) === 0x38000000) {
				const opc = (insn >>> 22) & 3;
				const isScaled = (insn & 0x01000000) !== 0;
				if (!isVector && isScaled) {
					// The common unsigned immediate form
					const size = 1 << (insn >>> 30);
					const displacement = ((insn >>> 10) & 0xfff) * size;
					if (opc === 0) {
						const held = read(tracker, rt, offset);
						if (tracker.isStoreRelevant(rn, held)) {
							tracker.store(rn, displacement, Math.min(size, wordSize), tracker.split(held, size));
						}
					} else if (opc === 1) {
						if (rt !== ZERO_OR_SP) tracker.loadInto(rt, rn, displacement, size);
					} else if (rt !== ZERO_OR_SP) {
						tracker.clear(rt);
					}
					return next;
				}
				const isRegisterOffset = !isScaled && (insn & 0x00200000) !== 0;
				const mode = (insn >>> 10) & 3;
				const size = isVector && opc >= 2 ? 16 : 1 << (insn >>> 30);
				let displacement = isScaled ? ((insn >>> 10) & 0xfff) * size : (insn << 11) >> 23;
				if (isRegisterOffset) {
					const shift = (insn >>> 12) & 1 ? Math.log2(size) : 0;
					tracker.index(ADDRESS, rn, (insn >>> 16) & 31, shift, 0);
					rn = ADDRESS;
					displacement = 0;
				}
				const isOffset = isScaled || isRegisterOffset || mode === 0;
				const isStore = isVector ? (opc & 1) === 0 : opc === 0;
				if (!isStore) {
					const page = isScaled && isVector && size >= 8 ? pages[rn] : undefined;
					if (isVector) {
						tracker.setVector(
							rt,
							page === undefined
								? undefined
								: (readWords(page + BigInt(displacement), size, offset) ?? undefined)
						);
					} else if (rt !== ZERO_OR_SP) {
						if (opc === 1 && isOffset) tracker.loadInto(rt, rn, displacement, size);
						else tracker.clear(rt);
					}
				} else if (isOffset) {
					const held = isVector ? tracker.getVector(rt) : read(tracker, rt, offset);
					if (tracker.isStoreRelevant(rn, held)) {
						const pieces = Array.isArray(held) ? held : tracker.split(held, size);
						tracker.store(rn, displacement, Math.min(size, wordSize), pieces);
					}
				}
				if (!isScaled && !isRegisterOffset && (mode & 1) === 1) tracker.clear(rn);
				return next;
			}
			if (isVector) tracker.setVector(rt, undefined);
			else if (rt !== ZERO_OR_SP) tracker.clear(rt);
		}

		const rd = insn & 31;
		const rn = (insn >>> 5) & 31;
		const rm = (insn >>> 16) & 31;

		// SIMD and floating point; some forms write a general register
		if ((insn & 0x0e000000) === 0x0e000000) {
			tracker.setVector(rd, undefined);
			// Conversions, FMOV, UMOV and SMOV
			if ((insn & 0x5f20fc00) === 0x1e200000 || (insn & 0x5f20fc00) === 0x1e000000) tracker.clear(rd);
			else if ((insn & 0xbfe0ec00) >>> 0 === 0x0e002c00) tracker.clear(rd);
			if ((insn & 0x5f203c00) === 0x1e202000 || (insn & 0x5f200c00) === 0x1e200400)
				tracker.setFlags(insn, rn, rm);
			return next;
		}

		// Instructions that set the flags: ADDS, SUBS and ANDS, with an immediate then with a register
		if ((insn & 0x3f000000) === 0x31000000 || (insn & 0x7f800000) === 0x72000000) {
			// SUBS shows the register to equal the immediate when the result is zero
			const isCompare = (insn & 0x7fc00000) === 0x71000000;
			tracker.setFlags(insn, rn, -1, isCompare ? (insn >>> 10) & 0xfff : undefined);
		} else if ((insn & 0x3f000000) === 0x2b000000 || (insn & 0x7f000000) === 0x6a000000) {
			tracker.setFlags(insn, rn, rm);
		}

		const width = insn >>> 31 ? 64 : 32;

		// CMP and CCMP with a register
		const isCcmp = (insn & 0x7fe00c10) === 0x7a400000;
		if (isCcmp || (insn & 0x7fe0fc1f) === 0x6b00001f) {
			tracker.setFlags(insn, rn, rm);
			const constant = rm === ZERO_OR_SP ? undefined : (tracker.get(rm) ?? tracker.get(rn));
			if (constant) tracker.compare(constant);
			return next;
		}

		// Only ADD and SUB with an immediate, not setting the flags, write the stack pointer
		if (rd === ZERO_OR_SP && (insn & 0x3f000000) !== 0x11000000) return next;

		if ((insn & 0x9f000000) === ADRP_MASK) {
			const page = Math.floor((offset + deltaLow) / 4096);
			if (page !== cachedPage) {
				cachedPage = page;
				cachedPageBase = (BigInt(offset) + textDelta) & ~0xfffn;
			}
			let imm21 = ((insn >>> 5) & 0x7ffff) * 4 + ((insn >>> 29) & 3);
			if (imm21 & 0x100000) imm21 |= ~0x1fffff;
			pages[rd] = cachedPageBase + BigInt(imm21 * 4096);
			tracker.clear(rd);
			return next;
		}
		pages[rd] = undefined;

		// CSEL, and CSINC, which adds one to the second register
		if ((insn & 0x7fe00800) === 0x1a800000) {
			const increment = (insn >>> 10) & 1 ? 1n : 0n;
			const other = read(tracker, rm, offset);
			let whenFalse: Known | undefined;
			if (other) {
				const constant =
					typeof other.constant === "bigint"
						? BigInt.asUintN(width, other.constant + increment)
						: mapConstant(other.constant, (v) => BigInt.asUintN(width, v + increment));
				whenFalse = { constant, offset: other.offset };
			}
			const condition = (insn >>> 12) & 15;
			let whenTrue = read(tracker, rn, offset);
			if (condition === EQUAL) whenTrue ??= tracker.equalTo(rn, offset);
			else if (condition === NOT_EQUAL && increment === 0n) whenFalse ??= tracker.equalTo(rm, offset);
			tracker.select(rd, condition, whenTrue, whenFalse);
			return next;
		}

		if ((insn & 0x1f800000) === 0x12800000) {
			const moveKind = insn & 0x7f800000;
			if (moveKind === 0x52800000 || moveKind === 0x12800000 || moveKind === 0x72800000) {
				const lane = (insn >>> 21) & 3;
				const width16 = (insn >>> 5) & 0xffff;
				if (moveKind === 0x52800000) {
					const imm = lane === 0 ? SMALL_BIG[width16]! : SMALL_BIG[width16]! << BIG_SHIFTS[lane * 16]!;
					tracker.set(rd, { constant: imm, offset });
				} else if (moveKind === 0x12800000) {
					const imm = lane === 0 ? SMALL_BIG[width16]! : SMALL_BIG[width16]! << BIG_SHIFTS[lane * 16]!;
					tracker.set(rd, { constant: BigInt.asUintN(width, ~imm), offset });
				} else {
					const old = tracker.get(rd);
					if (!old) {
						tracker.clear(rd);
					} else {
						const imm = lane === 0 ? SMALL_BIG[width16]! : SMALL_BIG[width16]! << BIG_SHIFTS[lane * 16]!;
						const constant =
							typeof old.constant === "bigint"
								? (old.constant & MOVK_KEEP[lane]!) | imm
								: mapConstant(old.constant, (v) => (v & MOVK_KEEP[lane]!) | imm);
						tracker.set(rd, { constant, offset: old.offset });
					}
				}
				return next;
			}
		}

		if ((insn & 0x3f800000) === 0x11000000) {
			// ADD and SUB with an immediate, where 31 is the stack pointer
			const imm = ((insn >>> 10) & 0xfff) << ((insn >>> 22) & 1 ? 12 : 0);
			const delta = (insn & 0x40000000) !== 0 ? -imm : imm;
			const source = rn === ZERO_OR_SP ? undefined : tracker.get(rn);
			if (source)
				tracker.copyConstant(rd, rn, delta, deriveConstant(source.constant, width, delta), source.offset);
			else tracker.copyUnknown(rd, rn, delta);
		} else if ((insn & 0x7fe0ffe0) === 0x2a0003e0) {
			// MOV, an ORR with the zero register
			if (rm === ZERO_OR_SP) {
				tracker.set(rd, { constant: 0n, offset });
			} else {
				const source = tracker.get(rm);
				if (source) tracker.copyConstant(rd, rm, 0, identityConstant(source.constant, width), source.offset);
				else tracker.copyUnknown(rd, rm, 0);
			}
		} else if ((insn & 0x7fe00000) === 0x2a000000 || (insn & 0x7fe00000) === 0x0b000000) {
			// ORR and ADD with a register, optionally shifted left
			const isAdd = (insn & 0x7fe00000) === 0x0b000000;
			const left = read(tracker, rn, offset);
			const right = read(tracker, rm, offset);
			const shift = (insn >>> 10) & 63;
			const known = combineKnown(left, right, width, isAdd, shift);
			if (isAdd) tracker.index(rd, rn, rm, shift, 0, known);
			else tracker.set(rd, known);
		} else if ((insn & 0x1f800000) === 0x12000000) {
			// AND, ORR, EOR and ANDS with an immediate
			const mask = bitmaskImmediate(insn);
			const operation = (insn >>> 29) & 3;
			tracker.set(rd, deriveLogical(read(tracker, rn, offset), width, operation, mask));
		} else if ((insn & 0x7f800000) === 0x53000000) {
			// UBFM as LSR #immr, or as LSL #n when it is #-n, #(width - 1 - n)
			const immr = (insn >>> 16) & 63;
			const imms = (insn >>> 10) & 63;
			const isRight = imms === width - 1;
			const shift = isRight ? immr : width - immr;
			const isShift = isRight || immr === imms + 1;
			tracker.set(rd, isShift ? deriveShift(tracker.get(rn), width, isRight, shift) : undefined);
		} else {
			tracker.clear(rd);
		}
		return next;
	};
}

const TWO_64 = 1n << 64n;
const ADRP_MASK = 0x90000000 | 0;
/** Keep-masks for MOVK: clears the 16-bit lane being replaced. */
const MOVK_KEEP = [0xffffffffffff0000n, 0xffffffff0000ffffn, 0xffff0000ffffffffn, 0x0000ffffffffffffn] as const;
const SMALL_BIG = Array.from({ length: 65536 }, (_, i) => BigInt(i));
const BIG_SHIFTS = Array.from({ length: 64 }, (_, i) => BigInt(i));
const BITMASK_CACHE: (bigint | undefined)[] = new Array(8192);

function deriveConstant(source: Constant, width: number, delta: number): Constant {
	if (typeof source === "bigint") {
		if (width === 64 && delta === 0 && source >= 0n && source < TWO_64) return source;
		return BigInt.asUintN(width, source + BigInt(delta));
	}
	const d = BigInt(delta);
	return mapConstant(source, (v) => BigInt.asUintN(width, v + d));
}

function identityConstant(source: Constant, width: number): Constant {
	if (typeof source === "bigint") {
		if (width === 64 && source >= 0n && source < TWO_64) return source;
		return BigInt.asUintN(width, source);
	}
	return mapConstant(source, (v) => BigInt.asUintN(width, v));
}

function combineKnown(
	left: Known | undefined,
	right: Known | undefined,
	width: number,
	isAdd: boolean,
	shift: number
): Known | undefined {
	if (!left || !right) return undefined;
	if (typeof left.constant === "bigint" && typeof right.constant === "bigint") {
		const shifted = shift === 0 ? right.constant : right.constant << BIG_SHIFTS[shift]!;
		const constant = BigInt.asUintN(width, isAdd ? left.constant + shifted : left.constant | shifted);
		return { constant, offset: left.offset };
	}
	const shiftBig = BIG_SHIFTS[shift]!;
	const combine = (a: bigint, b: bigint) => BigInt.asUintN(width, isAdd ? a + (b << shiftBig) : a | (b << shiftBig));
	const constant = combineConstants(left.constant, right.constant, combine);
	return constant === undefined ? undefined : { constant, offset: left.offset };
}

function deriveLogical(source: Known | undefined, width: number, operation: number, mask: bigint): Known | undefined {
	if (!source) return undefined;
	if (typeof source.constant === "bigint") {
		const value = source.constant;
		const constant = BigInt.asUintN(
			width,
			operation === 1 ? value | mask : operation === 2 ? value ^ mask : value & mask
		);
		return { constant, offset: source.offset };
	}
	const apply = (v: bigint) =>
		BigInt.asUintN(width, operation === 1 ? v | mask : operation === 2 ? v ^ mask : v & mask);
	return { constant: mapConstant(source.constant, apply), offset: source.offset };
}

function deriveShift(source: Known | undefined, width: number, isRight: boolean, shift: number): Known | undefined {
	if (!source) return undefined;
	const shiftBig = BIG_SHIFTS[shift]!;
	if (typeof source.constant === "bigint") {
		const constant = BigInt.asUintN(width, isRight ? source.constant >> shiftBig : source.constant << shiftBig);
		return { constant, offset: source.offset };
	}
	const apply = (v: bigint) => BigInt.asUintN(width, isRight ? v >> shiftBig : v << shiftBig);
	return { constant: mapConstant(source.constant, apply), offset: source.offset };
}

/** The repeating pattern a logical instruction encodes: a run of ones, rotated right, in elements of 2 to 64 bits. */
export function bitmaskImmediate(insn: number): bigint {
	const imms = (insn >>> 10) & 63;
	const immr = (insn >>> 16) & 63;
	const key = imms | (immr << 6) | (((insn >>> 22) & 1) << 12);
	const cached = BITMASK_CACHE[key];
	if (cached !== undefined) return cached;
	const length = 31 - Math.clz32((((insn >>> 22) & 1) << 6) | (~imms & 63));
	let mask = 0n;
	if (length >= 1) {
		const size = 1 << length;
		const ones = (1n << BigInt((imms & (size - 1)) + 1)) - 1n;
		const rotation = BigInt(immr & (size - 1));
		const element = BigInt.asUintN(size, (ones >> rotation) | (ones << (BigInt(size) - rotation)));
		for (let at = 0; at < 64; at += size) mask |= element << BigInt(at);
	}
	BITMASK_CACHE[key] = mask;
	return mask;
}
