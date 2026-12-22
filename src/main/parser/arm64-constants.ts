/** Decodes arm64 and arm64_32 instructions for the constant tracker. */

import {
	ADDRESS,
	type ConstantTracker,
	combineConstants,
	type Known,
	mapConstant,
	type Step
} from "./constant-tracker";
import { decodeADRP } from "./xrefs";

/** x0-x7 carry arguments and results. */
export const ARM64_ARGUMENTS = [0, 1, 2, 3, 4, 5, 6, 7];
/** The frame pointer and stack pointer. */
export const ARM64_FRAME = [29, 31];
export const isArm64CalleeSaved = (register: number): boolean => register >= 19 && register <= 28;

const ZERO_OR_SP = 31;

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
	readWords: (vmaddr: bigint, size: number, offset: number) => Known[] | null
): Step {
	const pages: (bigint | undefined)[] = [];

	const loadOrStore = (tracker: ConstantTracker, insn: number, offset: number): void => {
		const rt = insn & 31;
		let rn = (insn >>> 5) & 31;
		const isVector = (insn & 0x04000000) !== 0;
		const held = (register: number): Known | Known[] | undefined =>
			isVector ? tracker.getVector(register) : read(tracker, register, offset);
		const pieces = (register: number, size: number): (Known | undefined)[] => {
			const known = held(register);
			return Array.isArray(known) ? known : tracker.split(known, size);
		};
		const forget = (register: number): void => {
			if (isVector) tracker.setVector(register, undefined);
			else if (register !== ZERO_OR_SP) tracker.set(register, undefined);
		};

		// LDP/STP, whose modes other than signed offset write the base back
		if ((insn & 0x3a000000) === 0x28000000) {
			const rt2 = (insn >>> 10) & 31;
			const size = isVector ? 4 << (insn >>> 30) : insn >>> 31 ? 8 : 4;
			const mode = (insn >>> 23) & 3;
			if (((insn >>> 22) & 1) === 1) {
				forget(rt);
				forget(rt2);
			} else if (mode !== 3 && mode !== 1 && tracker.isStoreRelevant(rn, held(rt) ?? held(rt2))) {
				const displacement = ((insn << 10) >> 25) * size;
				tracker.store(rn, displacement, Math.min(size, wordSize), [...pieces(rt, size), ...pieces(rt2, size)]);
			}
			if (mode === 1 || mode === 3) tracker.set(rn, undefined);
			return;
		}

		// LDR/STR with an immediate offset
		if ((insn & 0x3a000000) === 0x38000000) {
			const opc = (insn >>> 22) & 3;
			const isScaled = (insn & 0x01000000) !== 0;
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
				const loaded = tracker.load(rn, displacement, size);
				forget(rt);
				if (page !== undefined) {
					tracker.setVector(rt, readWords(page + BigInt(displacement), size, offset) ?? undefined);
				} else if (!isVector && opc === 1 && rt !== ZERO_OR_SP && isOffset) {
					tracker.set(rt, loaded);
				}
			} else if (isOffset && tracker.isStoreRelevant(rn, held(rt))) {
				tracker.store(rn, displacement, Math.min(size, wordSize), pieces(rt, size));
			}
			if (!isScaled && !isRegisterOffset && (mode & 1) === 1) tracker.set(rn, undefined);
			return;
		}
		forget(rt);
	};

	return (tracker, offset) => {
		const next = offset + 4;
		if (next > view.byteLength) return next;
		const insn = view.getInt32(offset, true);
		const rd = insn & 31;
		const rn = (insn >>> 5) & 31;
		const rm = (insn >>> 16) & 31;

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
				if (isCompare && rd !== ZERO_OR_SP)
					tracker.zeroTest = { register: rd, isZeroAtTarget: (insn & 0x01000000) === 0 };
			} else if ((insn & 0x7e000000) === 0x36000000) {
				tracker.flow = "branch"; // TBZ, TBNZ
				tracker.target = offset + ((insn << 13) >> 18) * 4;
			} else if (insn >>> 21 === 0x6a1) {
				tracker.flow = "stop"; // BRK
			}
			return next;
		}

		if ((insn & 0x0a000000) === 0x08000000) {
			loadOrStore(tracker, insn, offset);
			return next;
		}

		// SIMD and floating point; some forms write a general register
		if ((insn & 0x0e000000) === 0x0e000000) {
			tracker.setVector(rd, undefined);
			// Conversions, FMOV, UMOV and SMOV
			if ((insn & 0x5f20fc00) === 0x1e200000 || (insn & 0x5f20fc00) === 0x1e000000) tracker.set(rd, undefined);
			else if ((insn & 0xbfe0ec00) >>> 0 === 0x0e002c00) tracker.set(rd, undefined);
			if ((insn & 0x5f203c00) === 0x1e202000 || (insn & 0x5f200c00) === 0x1e200400)
				tracker.setFlags(insn, rn, rm);
			return next;
		}

		// Instructions that set the flags: ADDS, SUBS and ANDS, with an immediate then with a register
		if ((insn & 0x3f000000) === 0x31000000 || (insn & 0x7f800000) === 0x72000000) {
			tracker.setFlags(insn, rn);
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

		if ((insn & 0x9f000000) >>> 0 === 0x90000000) {
			pages[rd] = decodeADRP(insn, BigInt(offset) + textDelta)?.target;
			tracker.set(rd, undefined);
			return next;
		}
		pages[rd] = undefined;

		// CSEL, and CSINC, which adds one to the second register
		if ((insn & 0x7fe00800) === 0x1a800000) {
			const increment = BigInt((insn >>> 10) & 1);
			const other = read(tracker, rm, offset);
			const whenFalse = other && {
				constant: mapConstant(other.constant, (v) => BigInt.asUintN(width, v + increment)),
				offset: other.offset
			};
			tracker.select(rd, (insn >>> 12) & 15, read(tracker, rn, offset), whenFalse);
			return next;
		}

		const moveKind = insn & 0x7f800000;
		if (moveKind === 0x52800000 || moveKind === 0x12800000 || moveKind === 0x72800000) {
			const shift = BigInt(((insn >>> 21) & 3) * 16);
			const imm = BigInt((insn >>> 5) & 0xffff) << shift;
			const old = tracker.get(rd);
			if (moveKind === 0x52800000) tracker.set(rd, { constant: imm, offset });
			else if (moveKind === 0x12800000) tracker.set(rd, { constant: BigInt.asUintN(width, ~imm), offset });
			else {
				const constant = old && mapConstant(old.constant, (v) => (v & ~(0xffffn << shift)) | imm);
				tracker.set(rd, constant === undefined ? undefined : { constant, offset: old!.offset });
			}
			return next;
		}

		/** Set the destination to a value computed from `source`. */
		const derive = (source: Known | undefined, fn: (value: bigint) => bigint): Known | undefined =>
			source && {
				constant: mapConstant(source.constant, (v) => BigInt.asUintN(width, fn(v))),
				offset: source.offset
			};

		if ((insn & 0x3f800000) === 0x11000000) {
			// ADD and SUB with an immediate, where 31 is the stack pointer
			const imm = ((insn >>> 10) & 0xfff) << ((insn >>> 22) & 1 ? 12 : 0);
			const delta = (insn & 0x40000000) !== 0 ? -imm : imm;
			const source = rn === ZERO_OR_SP ? undefined : tracker.get(rn);
			tracker.copy(
				rd,
				rn,
				delta,
				derive(source, (v) => v + BigInt(delta))
			);
		} else if ((insn & 0x7fe0ffe0) === 0x2a0003e0) {
			// MOV, an ORR with the zero register
			const source = derive(read(tracker, rm, offset), (v) => v);
			if (rm === ZERO_OR_SP) tracker.set(rd, source);
			else tracker.copy(rd, rm, 0, source);
		} else if ((insn & 0x7fe00000) === 0x2a000000 || (insn & 0x7fe00000) === 0x0b000000) {
			// ORR and ADD with a register, optionally shifted left
			const isAdd = (insn & 0x7fe00000) === 0x0b000000;
			const left = read(tracker, rn, offset);
			const right = read(tracker, rm, offset);
			const shift = BigInt((insn >>> 10) & 63);
			const constant =
				left &&
				right &&
				combineConstants(left.constant, right.constant, (a, b) =>
					BigInt.asUintN(width, isAdd ? a + (b << shift) : a | (b << shift))
				);
			const known = constant === undefined ? undefined : { constant, offset: left!.offset };
			if (isAdd) tracker.index(rd, rn, rm, Number(shift), 0, known);
			else tracker.set(rd, known);
		} else if ((insn & 0x1f800000) === 0x12000000) {
			// AND, ORR, EOR and ANDS with an immediate
			const mask = bitmaskImmediate(insn);
			const operation = (insn >>> 29) & 3;
			tracker.set(
				rd,
				derive(read(tracker, rn, offset), (v) =>
					operation === 1 ? v | mask : operation === 2 ? v ^ mask : v & mask
				)
			);
		} else if ((insn & 0x7f800000) === 0x53000000) {
			// UBFM as LSR #immr, or as LSL #n when it is #-n, #(width - 1 - n)
			const immr = (insn >>> 16) & 63;
			const imms = (insn >>> 10) & 63;
			const isRight = imms === width - 1;
			const shift = BigInt(isRight ? immr : width - immr);
			const isShift = isRight || immr === imms + 1;
			tracker.set(rd, isShift ? derive(tracker.get(rn), (v) => (isRight ? v >> shift : v << shift)) : undefined);
		} else {
			tracker.set(rd, undefined);
		}
		return next;
	};
}

/** The repeating pattern a logical instruction encodes: a run of ones, rotated right, in elements of 2 to 64 bits. */
function bitmaskImmediate(insn: number): bigint {
	const imms = (insn >>> 10) & 63;
	const immr = (insn >>> 16) & 63;
	const length = 31 - Math.clz32((((insn >>> 22) & 1) << 6) | (~imms & 63));
	if (length < 1) return 0n;
	const size = 1 << length;
	const ones = (1n << BigInt((imms & (size - 1)) + 1)) - 1n;
	const rotation = BigInt(immr & (size - 1));
	const element = BigInt.asUintN(size, (ones >> rotation) | (ones << (BigInt(size) - rotation)));
	let mask = 0n;
	for (let at = 0; at < 64; at += size) mask |= element << BigInt(at);
	return mask;
}
