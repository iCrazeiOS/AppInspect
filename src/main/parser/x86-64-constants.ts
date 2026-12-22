/** Decodes x86_64 instructions for the constant tracker. */

import { type ConstantTracker, type Flow, type Known, mapConstant, type Step } from "./constant-tracker";

const [RAX, RCX, RDX, RBX, RSI, RDI, R8, R9, R12, R15] = [0, 1, 2, 3, 6, 7, 8, 9, 12, 15] as const;

export const X86_64_ARGUMENTS = [RDI, RSI, RDX, RCX, R8, R9];
export const X86_64_RESULTS = [RAX, RDX, RCX, R8];
export const isX86CalleeSaved = (register: number): boolean => register === RBX || (register >= R12 && register <= R15);

/** Stands for the base of RIP-relative addresses, whose displacement is then a file offset. */
const RIP = 16;

/** Second byte of two-byte opcodes that have no ModR/M byte. */
function hasNoModRm(op: number): boolean {
	return (
		(op >= 0x05 && op <= 0x0b) ||
		(op >= 0x30 && op <= 0x37) ||
		op === 0x77 ||
		(op >= 0x80 && op <= 0x8f) ||
		(op >= 0xa0 && op <= 0xa2) ||
		(op >= 0xa8 && op <= 0xaa) ||
		(op >= 0xc8 && op <= 0xcf)
	);
}

/** Two-byte opcodes followed by an 8-bit immediate. */
function hasByteImmediate(op: number): boolean {
	return (op >= 0x70 && op <= 0x73) || [0xa4, 0xac, 0xba, 0xc2, 0xc4, 0xc5, 0xc6].includes(op);
}

interface Operand {
	/** The register, when the operand is one. */
	register?: number;
	/** The address, when it is a base register (or RIP) and displacement. */
	base?: number;
	displacement: number;
	end: number;
}

/**
 * @param readWords  Reads the constant words at a file offset, or null outside the file
 */
export function x86_64Step(
	view: DataView,
	bytes: Uint8Array,
	readWords: (at: number, size: number, offset: number) => Known[] | null
): Step {
	/** Decode the operand a ModR/M byte at `at` describes. `trailing` is the size of the immediate after it. */
	const readOperand = (at: number, rex: number, trailing: number): Operand => {
		const modRm = bytes[at]!;
		const mod = modRm >>> 6;
		let base = modRm & 7;
		let end = at + 1;
		if (mod === 3) return { register: base | ((rex & 1) << 3), displacement: 0, end };
		let hasIndex = false;
		if (base === 4) {
			const sib = bytes[end++]!;
			base = sib & 7;
			hasIndex = ((sib >>> 3) & 7) !== 4 || (rex & 2) !== 0;
			if (mod === 0 && base === 5) return { displacement: 0, end: end + 4 };
		} else if (mod === 0 && base === 5) {
			end += 4;
			return { base: RIP, displacement: end + trailing + view.getInt32(end - 4, true), end };
		}
		let displacement = 0;
		if (mod === 1) {
			displacement = view.getInt8(end);
			end += 1;
		} else if (mod === 2) {
			displacement = view.getInt32(end, true);
			end += 4;
		}
		return { base: hasIndex ? undefined : base | ((rex & 1) << 3), displacement, end };
	};

	const truncate = (known: Known | undefined, size: number): Known | undefined =>
		known && size < 8
			? { constant: mapConstant(known.constant, (v) => BigInt.asUintN(size * 8, v)), offset: known.offset }
			: known;

	const regField = (at: number, rex: number): number => ((bytes[at]! >>> 3) & 7) | ((rex & 4) << 1);

	const store = (tracker: ConstantTracker, operand: Operand, known: Known | undefined, size: number): void => {
		if (operand.base !== undefined && tracker.isStoreRelevant(operand.base, known)) {
			tracker.store(operand.base, operand.displacement, size, tracker.split(known, size));
		}
	};

	const write = (tracker: ConstantTracker, operand: Operand, known: Known | undefined, size: number): void => {
		if (operand.register !== undefined) tracker.set(operand.register, truncate(known, size));
		else store(tracker, operand, known, size);
	};

	/** Forget both operands of an instruction that writes one of them, in either register file. */
	const forget = (tracker: ConstantTracker, reg: number, operand: Operand): void => {
		tracker.set(reg, undefined);
		tracker.setVector(reg, undefined);
		if (operand.register !== undefined) tracker.set(operand.register, undefined);
	};

	/** Apply a branch whose displacement of `length` bytes is at `at`. */
	const branch = (tracker: ConstantTracker, flow: Flow, at: number, length: 1 | 4): number => {
		tracker.flow = flow;
		tracker.target = at + length + (length === 1 ? view.getInt8(at) : view.getInt32(at, true));
		return at + length;
	};

	return (tracker, offset) => {
		// The longest instruction is 15 bytes, but malformed ones can read on
		if (offset + 32 > bytes.length) {
			tracker.flow = "stop";
			return bytes.length;
		}
		let at = offset;
		let prefix = 0;
		let isOperand16 = false;
		for (; ; at++) {
			const b = bytes[at]!;
			if (b === 0x66) isOperand16 = true;
			else if (b === 0xf2 || b === 0xf3) prefix = b;
			else if (b !== 0x2e && b !== 0x36 && b !== 0x3e && b !== 0x26 && b !== 0x64 && b !== 0x65) break;
			if (at - offset > 12) {
				tracker.flow = "stop";
				return at + 1;
			}
		}
		const rex = (bytes[at]! & 0xf0) === 0x40 ? bytes[at++]! : 0;
		const is64 = (rex & 8) !== 0;
		const size = is64 ? 8 : isOperand16 ? 2 : 4;
		const op = bytes[at++]!;
		const fullImmediate = isOperand16 ? 2 : 4;

		// VEX and EVEX (0x62)
		if (op === 0xc5 || op === 0xc4 || op === 0x62) {
			const map = op === 0xc5 ? 1 : bytes[at]! & (op === 0x62 ? 7 : 31);
			at += op === 0xc5 ? 1 : op === 0xc4 ? 2 : 3;
			const vexOp = bytes[at++]!;
			if (map === 1 && vexOp === 0x77) return at;
			const trailing = map === 3 || (map === 1 && hasByteImmediate(vexOp)) ? 1 : 0;
			const reg = regField(at, rex);
			const operand = readOperand(at, rex, trailing);
			forget(tracker, reg, operand);
			return operand.end + trailing;
		}

		if (op === 0x0f) {
			const op2 = bytes[at++]!;
			if (op2 === 0x38 || op2 === 0x3a) {
				at++;
				const trailing = op2 === 0x3a ? 1 : 0;
				const reg = regField(at, rex);
				const operand = readOperand(at, rex, trailing);
				forget(tracker, reg, operand);
				return operand.end + trailing;
			}
			if (op2 >= 0x80 && op2 <= 0x8f) return branch(tracker, "branch", at, 4);
			if (op2 === 0x0b) tracker.flow = "stop"; // UD2
			if (hasNoModRm(op2)) {
				for (const register of [RAX, RBX, RCX, RDX]) tracker.set(register, undefined);
				return at;
			}
			const trailing = hasByteImmediate(op2) ? 1 : 0;
			const reg = regField(at, rex);
			const operand = readOperand(at, rex, trailing);
			const end = operand.end + trailing;

			if (op2 >= 0x40 && op2 <= 0x4f) {
				const source = operand.register === undefined ? undefined : tracker.get(operand.register);
				tracker.select(reg, op2 & 15, truncate(source, size), truncate(tracker.get(reg), size));
				return end;
			}
			// MOVUPS, MOVAPS, MOVDQA and MOVDQU
			const isScalar = prefix !== 0 && op2 <= 0x11;
			if ((op2 === 0x10 || op2 === 0x28 || op2 === 0x6f) && !isScalar) {
				const words = operand.base === RIP ? readWords(operand.displacement, 16, offset) : null;
				const copied = operand.register === undefined ? undefined : tracker.getVector(operand.register);
				tracker.setVector(reg, words ?? copied);
				return end;
			}
			if ((op2 === 0x11 || op2 === 0x29 || op2 === 0x7f) && !isScalar) {
				const words = tracker.getVector(reg);
				if (operand.base !== undefined && tracker.isStoreRelevant(operand.base, words)) {
					tracker.store(operand.base, operand.displacement, 8, words ?? tracker.split(undefined, 16));
				}
				return end;
			}
			if (op2 === 0x1f || op2 === 0x18) return end; // NOP, PREFETCH
			forget(tracker, reg, operand);
			store(tracker, operand, undefined, size);
			const isMove = op2 === 0xb6 || op2 === 0xb7 || op2 === 0xbe || op2 === 0xbf || (op2 & 0xf0) === 0x90;
			if (!isMove) tracker.setFlags(offset);
			return end;
		}

		// ADD, OR, ADC, SBB, AND, SUB, XOR and CMP
		if (op < 0x40 && (op & 7) < 6) {
			const isCompare = op >= 0x38;
			const form = op & 7;
			if (form >= 4) {
				tracker.setFlags(offset);
				if (!isCompare) tracker.set(RAX, undefined);
				return at + (form === 4 ? 1 : fullImmediate);
			}
			const reg = regField(at, rex);
			const operand = readOperand(at, rex, 0);
			const rm = operand.register;
			const isXor = op >= 0x30 && op < 0x38;
			tracker.setFlags(view.getUint32(offset, true), reg, rm ?? RIP);
			if (rm === undefined) tracker.setFlags(offset);
			if (isXor && rm === reg) {
				tracker.set(reg, { constant: 0n, offset });
				return operand.end;
			}
			// An inlined == compares with CMP, or with XOR and a later OR
			if ((isCompare || isXor) && size === 8) {
				const constant = (rm === undefined ? undefined : tracker.get(rm)) ?? tracker.get(reg);
				if (constant) tracker.compare(constant);
			}
			if (!isCompare) {
				if (form >= 2) tracker.set(reg, undefined);
				else write(tracker, operand, undefined, size);
			}
			return operand.end;
		}

		switch (op) {
			case 0xe8:
				return branch(tracker, "call", at, 4);
			case 0xe9:
				return branch(tracker, "jump", at, 4);
			case 0xeb:
				return branch(tracker, "jump", at, 1);
			case 0xc3:
				tracker.flow = "return";
				return at;
			case 0xc2:
				tracker.flow = "return";
				return at + 2;
			case 0xcc:
			case 0xf4:
				tracker.flow = "stop";
				return at;
			case 0x89: {
				const known = truncate(tracker.get(regField(at, rex)), size);
				const operand = readOperand(at, rex, 0);
				write(tracker, operand, known, size);
				return operand.end;
			}
			case 0x8b: {
				const reg = regField(at, rex);
				const operand = readOperand(at, rex, 0);
				tracker.set(
					reg,
					truncate(operand.register === undefined ? undefined : tracker.get(operand.register), size)
				);
				return operand.end;
			}
			case 0x88: {
				const operand = readOperand(at, rex, 0);
				if (operand.register !== undefined) tracker.set(operand.register, undefined);
				else store(tracker, operand, undefined, 1);
				return operand.end;
			}
			case 0x8d: {
				const reg = regField(at, rex);
				const operand = readOperand(at, rex, 0);
				const base = operand.base === undefined || operand.base === RIP ? undefined : tracker.get(operand.base);
				const delta = BigInt(operand.displacement);
				tracker.set(
					reg,
					base && { constant: mapConstant(base.constant, (v) => BigInt.asUintN(size * 8, v + delta)), offset }
				);
				return operand.end;
			}
			case 0xc6:
			case 0xc7: {
				const immediateSize = op === 0xc6 ? 1 : fullImmediate;
				const operand = readOperand(at, rex, immediateSize);
				if (op === 0xc6 || isOperand16) {
					if (operand.register !== undefined) tracker.set(operand.register, undefined);
					else store(tracker, operand, undefined, op === 0xc6 ? 1 : 2);
				} else {
					const constant = BigInt.asUintN(size * 8, BigInt(view.getInt32(operand.end, true)));
					write(tracker, operand, { constant, offset }, size);
				}
				return operand.end + immediateSize;
			}
			case 0x80:
			case 0x81:
			case 0x83: {
				const immediateSize = op === 0x81 ? fullImmediate : 1;
				const operation = (bytes[at]! >>> 3) & 7;
				const operand = readOperand(at, rex, immediateSize);
				if (operand.register === undefined) {
					tracker.setFlags(offset);
					if (operation !== 7) store(tracker, operand, undefined, size);
				} else {
					const comparison =
						view.getUint32(operand.end - 3, true) * 256 + bytes[operand.end + immediateSize - 1]!;
					tracker.setFlags(comparison, operand.register);
					const isAdd = operation === 0;
					const old =
						(isAdd || operation === 5) && op !== 0x80 && !isOperand16
							? tracker.get(operand.register)
							: undefined;
					const imm = BigInt(
						immediateSize === 1 ? view.getInt8(operand.end) : view.getInt32(operand.end, true)
					);
					const result = old && {
						constant: mapConstant(old.constant, (v) => BigInt.asUintN(size * 8, isAdd ? v + imm : v - imm)),
						offset
					};
					if (operation !== 7) tracker.set(operand.register, result);
				}
				return operand.end + immediateSize;
			}
			case 0x84:
			case 0x85: {
				const operand = readOperand(at, rex, 0);
				if (operand.register === undefined) tracker.setFlags(offset);
				else tracker.setFlags(op * 256 + bytes[at]!, regField(at, rex), operand.register);
				return operand.end;
			}
			case 0xa8:
			case 0xa9:
				tracker.setFlags(offset);
				return at + (op === 0xa8 ? 1 : fullImmediate);
			case 0xf6:
			case 0xf7: {
				const operation = (bytes[at]! >>> 3) & 7;
				const immediateSize = operation > 1 ? 0 : op === 0xf6 ? 1 : fullImmediate;
				const operand = readOperand(at, rex, immediateSize);
				if (operation <= 1) {
					// TEST with an immediate, often repeated to select more words
					const immediate = immediateSize === 1 ? bytes[operand.end]! : view.getUint16(operand.end, true);
					if (operand.register === undefined) tracker.setFlags(offset);
					else tracker.setFlags(op * 65536 + immediate, operand.register);
				} else {
					tracker.setFlags(offset);
					if (operation >= 4) for (const register of [RAX, RDX]) tracker.set(register, undefined);
					else write(tracker, operand, undefined, size);
				}
				return operand.end + immediateSize;
			}
			case 0xff: {
				const operation = (bytes[at]! >>> 3) & 7;
				const operand = readOperand(at, rex, 0);
				tracker.target = -1;
				if (operation === 2) tracker.flow = "call";
				else if (operation === 4) tracker.flow = "jump";
				else if (operation < 2) {
					tracker.setFlags(offset);
					write(tracker, operand, undefined, size);
				}
				return operand.end;
			}
		}

		if (op >= 0x50 && op <= 0x57) return at; // PUSH
		if (op >= 0x58 && op <= 0x5f) {
			tracker.set((op & 7) | ((rex & 1) << 3), undefined); // POP
			return at;
		}
		if (op >= 0x70 && op <= 0x7f) return branch(tracker, "branch", at, 1);
		if (op >= 0xe0 && op <= 0xe3) return branch(tracker, "branch", at, 1);
		if (op >= 0xb0 && op <= 0xb7) {
			tracker.set((op & 7) | ((rex & 1) << 3), undefined);
			return at + 1;
		}
		if (op >= 0xb8 && op <= 0xbf) {
			const constant = is64
				? view.getBigUint64(at, true)
				: BigInt(isOperand16 ? view.getUint16(at, true) : view.getUint32(at, true));
			tracker.set((op & 7) | ((rex & 1) << 3), isOperand16 ? undefined : { constant, offset });
			return at + (is64 ? 8 : fullImmediate);
		}
		if (op >= 0xa0 && op <= 0xa3) {
			if (op < 0xa2) tracker.set(RAX, undefined);
			return at + 8;
		}

		// Remaining forms with a ModR/M byte write one of their operands
		const immediateSize = op === 0x69 ? fullImmediate : op === 0x6b || op === 0xc0 || op === 0xc1 ? 1 : 0;
		const hasModRm =
			immediateSize > 0 ||
			op === 0x63 ||
			(op >= 0x86 && op <= 0x8f) ||
			(op >= 0xd0 && op <= 0xdf && (op & 12) !== 4) ||
			op === 0xfe;
		if (hasModRm) {
			const reg = regField(at, rex);
			const operand = readOperand(at, rex, immediateSize);
			if (op !== 0x8c && op !== 0x8e && op !== 0x8f && op !== 0x63) tracker.setFlags(offset);
			tracker.set(reg, undefined);
			if (operand.register !== undefined) tracker.set(operand.register, undefined);
			else if (op !== 0x63 && op !== 0x69 && op !== 0x6b) store(tracker, operand, undefined, size);
			return operand.end + immediateSize;
		}
		if (op === 0x68) return at + fullImmediate;
		if (op === 0x6a) return at + 1;
		for (const register of [RAX, RCX, RDX, RSI, RDI]) tracker.set(register, undefined);
		return at;
	};
}
