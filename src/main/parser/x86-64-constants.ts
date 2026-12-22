/** Decodes x86_64 instructions for the constant tracker. */

import {
	ADDRESS,
	type Constant,
	type ConstantTracker,
	combineConstants,
	type Flow,
	type Known,
	mapConstant,
	type Step
} from "./constant-tracker";

const [RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8, R9, R12, R15] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 12, 15] as const;

export const X86_64_ARGUMENTS = [RDI, RSI, RDX, RCX, R8, R9];
export const X86_64_RESULTS = [RAX, RDX, RCX, R8];
export const X86_64_FRAME = [RSP, RBP];
export const isX86CalleeSaved = (register: number): boolean => register === RBX || (register >= R12 && register <= R15);

/** Operations as numbered in ModR/M, for those worth following. */
const [ADD, OR, AND, SUB, XOR, COMPARE] = [0, 1, 4, 5, 6, 7] as const;
const OPERATIONS: Partial<Record<number, (a: bigint, b: bigint) => bigint>> = {
	[ADD]: (a, b) => a + b,
	[OR]: (a, b) => a | b,
	[AND]: (a, b) => a & b,
	[SUB]: (a, b) => a - b,
	[XOR]: (a, b) => a ^ b
};

const ALL_BITS = 0xffffffffffffffffn;

/** Identifies TEST register, 1, however it is encoded. */
const LOW_BIT_TEST = -1;
const CONDITION_EQUAL = 4;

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

/** Whether a two-byte opcode only writes vector registers. */
function isVectorOnly(op: number): boolean {
	if ([0x2c, 0x2d, 0x50, 0x7e, 0xc5, 0xd7].includes(op)) return false;
	return (
		(op >= 0x10 && op <= 0x17) ||
		(op >= 0x28 && op <= 0x2f) ||
		(op >= 0x51 && op <= 0x7f) ||
		op >= 0xd0 ||
		op === 0xc2 ||
		op === 0xc4 ||
		op === 0xc6
	);
}

interface Operand {
	/** The register, when the operand is one. */
	register?: number;
	/** The address: a base register or RIP, sometimes an index register, and a displacement. */
	base?: number;
	index?: number;
	shift?: number;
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
		let index: number | undefined;
		let shift = 0;
		if (base === 4) {
			const sib = bytes[end++]!;
			base = sib & 7;
			const indexField = ((sib >>> 3) & 7) | ((rex & 2) << 2);
			if (indexField !== 4) index = indexField;
			shift = sib >>> 6;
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
		return { base: base | ((rex & 1) << 3), index, shift, displacement, end };
	};

	const truncate = (known: Known | undefined, size: number): Known | undefined =>
		known && size < 8
			? { constant: mapConstant(known.constant, (v) => BigInt.asUintN(size * 8, v)), offset: known.offset }
			: known;

	const regField = (at: number, rex: number): number => ((bytes[at]! >>> 3) & 7) | ((rex & 4) << 1);

	const store = (tracker: ConstantTracker, operand: Operand, known: Known | undefined, size: number): void => {
		const address = addressOf(tracker, operand);
		if (address !== undefined && tracker.isStoreRelevant(address, known)) {
			tracker.store(address, operand.displacement, size, tracker.split(known, size));
		}
	};

	const write = (tracker: ConstantTracker, operand: Operand, known: Known | undefined, size: number): void => {
		if (operand.register !== undefined) tracker.set(operand.register, truncate(known, size));
		else store(tracker, operand, known, size);
	};

	const known = (constant: Constant | undefined, offset: number): Known | undefined =>
		constant === undefined ? undefined : { constant, offset };

	/** Move `source` into `register`, keeping track of the address it holds. */
	const move = (tracker: ConstantTracker, register: number, source: number, size: number): void => {
		tracker.copy(register, source, 0, truncate(tracker.get(source), size));
	};

	/** Apply `register = register <operation> value`, where the operation is numbered as in ModR/M. */
	const applyOperation = (
		tracker: ConstantTracker,
		operation: number,
		register: number,
		value: Constant | undefined,
		size: number,
		offset: number
	): void => {
		const old = tracker.get(register);
		const compute = OPERATIONS[operation];
		if (operation === AND && typeof value === "bigint" && !old) {
			// Masking a partly known register can leave only known bits
			const partial = tracker.getPartial(register) ?? (value === 1n ? lowBit(tracker, register) : undefined);
			const isCovered = partial !== undefined && (value & ~partial.mask) === 0n;
			tracker.set(
				register,
				isCovered
					? known(
							mapConstant(partial.constant, (v) => v & value),
							offset
						)
					: undefined
			);
			return;
		}
		const constant =
			old && value !== undefined && compute && size >= 4
				? combineConstants(old.constant, value, (a, b) => BigInt.asUintN(size * 8, compute(a, b)))
				: undefined;
		const isPointer = size === 8 && (operation === ADD || operation === SUB) && typeof value === "bigint";
		if (isPointer) {
			const delta = Number(BigInt.asIntN(64, value));
			tracker.copy(register, register, operation === ADD ? delta : -delta, known(constant, offset));
		} else {
			tracker.set(register, known(constant, offset));
		}
	};

	/** The lowest bit of a register, as the outcome of testing it. */
	const lowBit = (tracker: ConstantTracker, register: number): { constant: Constant; mask: bigint } => ({
		constant: tracker.chooseBy(LOW_BIT_TEST, register, CONDITION_EQUAL, 0n, 1n),
		mask: 1n
	});

	/** Set a 64-bit register of which the bits in `mask` are known. */
	const setKnownBits = (
		tracker: ConstantTracker,
		register: number,
		constant: Constant,
		mask: bigint,
		offset: number
	): void => {
		if (mask === ALL_BITS) tracker.set(register, { constant, offset });
		else tracker.setPartial(register, { constant, mask });
	};

	/** Forget both operands of an instruction that writes one of them, in either register file. */
	const forget = (tracker: ConstantTracker, reg: number, operand: Operand): void => {
		tracker.clear(reg);
		tracker.setVector(reg, undefined);
		if (operand.register !== undefined) tracker.clear(operand.register);
	};

	/** The register that addresses an operand in memory, computing it when there is an index. */
	const addressOf = (tracker: ConstantTracker, { base, index, shift }: Operand): number | undefined => {
		if (base === undefined || index === undefined) return base;
		tracker.index(ADDRESS, base, index, shift ?? 0, 0);
		return ADDRESS;
	};

	/** Apply a branch whose displacement of `length` bytes is at `at`. */
	const branch = (tracker: ConstantTracker, flow: Flow, at: number, length: 1 | 4): number => {
		tracker.flow = flow;
		tracker.target = at + length + (length === 1 ? view.getInt8(at) : view.getInt32(at, true));
		return at + length;
	};

	let pushed: { value: bigint; end: number } | undefined;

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
				tracker.clear(RAX);
				tracker.clear(RBX);
				tracker.clear(RCX);
				tracker.clear(RDX);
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
				const address = addressOf(tracker, operand);
				if (address !== undefined && tracker.isStoreRelevant(address, words)) {
					tracker.store(address, operand.displacement, 8, words ?? tracker.split(undefined, 16));
				}
				return end;
			}
			if (op2 === 0x1f || op2 === 0x18) return end; // NOP, PREFETCH
			const isLowByte = operand.register !== undefined && (rex !== 0 || operand.register < 4);
			if (op2 >= 0x90 && op2 <= 0x9f && isLowByte) {
				// SETcc writes the low byte and leaves the rest
				const register = operand.register!;
				const old = tracker.get(register);
				const outcome = tracker.choose(op2 & 15, 1n, 0n);
				if (old) {
					const constant = combineConstants(old.constant, outcome, (a, b) => (a & ~0xffn) | b);
					tracker.set(register, known(constant, offset));
				} else {
					tracker.setPartial(register, { constant: outcome, mask: 0xffn });
				}
				return end;
			}
			if (op2 === 0xb6 && isLowByte) {
				// MOVZX from a byte
				const source = operand.register!;
				const full = tracker.get(source);
				const partial = tracker.getPartial(source);
				if (full)
					tracker.set(
						reg,
						known(
							mapConstant(full.constant, (v) => v & 0xffn),
							full.offset
						)
					);
				else if (partial?.mask === 0xffn) tracker.set(reg, known(partial.constant, offset));
				else tracker.setPartial(reg, partial ?? lowBit(tracker, source));
				return end;
			}
			if (isVectorOnly(op2)) {
				tracker.setVector(reg, undefined);
				if (op2 === 0x2e || op2 === 0x2f) tracker.setFlags(offset); // UCOMISS and COMISS
				if (operand.register !== undefined) tracker.setVector(operand.register, undefined);
				else store(tracker, operand, undefined, 16);
				return end;
			}
			forget(tracker, reg, operand);
			store(tracker, operand, undefined, size);
			const isMove = op2 === 0xb6 || op2 === 0xb7 || op2 === 0xbe || op2 === 0xbf || (op2 & 0xf0) === 0x90;
			if (!isMove) tracker.setFlags(offset);
			return end;
		}

		// ADD, OR, ADC, SBB, AND, SUB, XOR and CMP
		if (op < 0x40 && (op & 7) < 6) {
			const operation = op >>> 3;
			const form = op & 7;
			if (form >= 4) {
				// With RAX and an immediate
				tracker.setFlags(offset);
				const end = at + (form === 4 ? 1 : fullImmediate);
				if (operation !== COMPARE) {
					const value = form === 5 && !isOperand16 ? BigInt(view.getInt32(at, true)) : undefined;
					applyOperation(tracker, operation, RAX, value, form === 4 ? 1 : size, offset);
				}
				return end;
			}
			const reg = regField(at, rex);
			const operand = readOperand(at, rex, 0);
			const rm = operand.register;
			const width = (form & 1) === 0 ? 1 : size;
			if (rm === undefined) tracker.setFlags(offset);
			else tracker.setFlags(view.getUint32(offset, true), reg, rm);
			if (operation === XOR && rm === reg) {
				tracker.set(reg, { constant: 0n, offset });
				return operand.end;
			}
			// An inlined == compares with CMP, or with XOR and a later OR
			if ((operation === COMPARE || operation === XOR) && width === 8) {
				const constant = (rm === undefined ? undefined : tracker.get(rm)) ?? tracker.get(reg);
				if (constant) tracker.compare(constant);
			}
			if (operation !== COMPARE) {
				const isLoad = form >= 2;
				const source = isLoad ? rm : reg;
				const value = source === undefined ? undefined : tracker.get(source)?.constant;
				const destination = isLoad ? reg : rm;
				const isSum = operation === ADD && width === 8 && source !== undefined && destination !== undefined;
				if (destination === undefined) store(tracker, operand, undefined, width);
				else if (isSum && value === undefined) tracker.index(destination, destination, source, 0, 0);
				else if (operation === OR && width === 8 && value === undefined && source !== undefined) {
					// Bits the constant sets are known whatever the other register holds
					const partial = tracker.getPartial(source);
					const old = tracker.get(destination)?.constant;
					if (partial && typeof old === "bigint") {
						const combined = mapConstant(partial.constant, (v) => (v & partial.mask) | old);
						setKnownBits(tracker, destination, combined, partial.mask | old, offset);
					} else {
						tracker.clear(destination);
					}
				} else applyOperation(tracker, operation, destination, value, width, offset);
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
				const reg = regField(at, rex);
				const operand = readOperand(at, rex, 0);
				if (operand.register !== undefined) move(tracker, operand.register, reg, size);
				else store(tracker, operand, tracker.get(reg), size);
				return operand.end;
			}
			case 0x8b: {
				const reg = regField(at, rex);
				const operand = readOperand(at, rex, 0);
				if (operand.register !== undefined) {
					move(tracker, reg, operand.register, size);
				} else {
					const address = addressOf(tracker, operand);
					tracker.set(
						reg,
						address === undefined ? undefined : tracker.load(address, operand.displacement, size)
					);
				}
				return operand.end;
			}
			case 0x88: {
				const operand = readOperand(at, rex, 0);
				if (operand.register !== undefined) tracker.clear(operand.register);
				else store(tracker, operand, undefined, 1);
				return operand.end;
			}
			case 0x8d: {
				const reg = regField(at, rex);
				const { base, index, shift, displacement, end } = readOperand(at, rex, 0);
				if (base === undefined || base === RIP || size !== 8) {
					tracker.clear(reg);
				} else if (index !== undefined) {
					const left = tracker.get(base);
					const right = tracker.get(index);
					const scale = BigInt(shift ?? 0);
					const sum =
						left &&
						right &&
						combineConstants(left.constant, right.constant, (a, b) =>
							BigInt.asUintN(64, a + (b << scale) + BigInt(displacement))
						);
					tracker.index(reg, base, index, shift ?? 0, displacement, known(sum, offset));
				} else {
					const old = tracker.get(base);
					const value = old && mapConstant(old.constant, (v) => BigInt.asUintN(64, v + BigInt(displacement)));
					tracker.copy(reg, base, displacement, known(value, offset));
				}
				return end;
			}
			case 0xc6:
			case 0xc7: {
				const immediateSize = op === 0xc6 ? 1 : fullImmediate;
				const operand = readOperand(at, rex, immediateSize);
				if (op === 0xc6 || isOperand16) {
					if (operand.register !== undefined) tracker.clear(operand.register);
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
				const width = op === 0x80 ? 1 : size;
				const end = operand.end + immediateSize;
				if (operand.register === undefined) {
					tracker.setFlags(offset);
					const address = operation === COMPARE ? undefined : addressOf(tracker, operand);
					if (address !== undefined) {
						const old = operation === ADD ? tracker.load(address, operand.displacement, width) : undefined;
						const imm = immediateSize === 1 ? view.getInt8(operand.end) : view.getInt32(operand.end, true);
						const sum = old && mapConstant(old.constant, (v) => BigInt.asUintN(64, v + BigInt(imm)));
						store(tracker, operand, known(sum, offset), width);
					}
				} else {
					tracker.setFlags(view.getUint32(end - 4, true) * 256 + op, operand.register);
					const value =
						immediateSize === 1
							? BigInt(view.getInt8(operand.end))
							: immediateSize === 4
								? BigInt(view.getInt32(operand.end, true))
								: undefined;
					if (operation !== COMPARE)
						applyOperation(tracker, operation, operand.register, value, width, offset);
				}
				return end;
			}
			case 0xc1: {
				const operation = (bytes[at]! >>> 3) & 7;
				const operand = readOperand(at, rex, 1);
				const register = operand.register;
				tracker.setFlags(offset);
				if (register === undefined) {
					store(tracker, operand, undefined, size);
				} else if (operation === 4 && is64 && !tracker.get(register) && bytes[operand.end]! >= 56) {
					// A condition moved into the tag
					const { constant, mask } = tracker.getPartial(register) ?? lowBit(tracker, register);
					const shift = BigInt(bytes[operand.end]! & 63);
					const shiftedMask = BigInt.asUintN(64, (mask << shift) | ((1n << shift) - 1n));
					const shifted = mapConstant(constant, (v) => BigInt.asUintN(64, v << shift));
					setKnownBits(tracker, register, shifted, shiftedMask, offset);
				} else {
					const shift = BigInt(bytes[operand.end]! & (is64 ? 63 : 31));
					const old = operation === 4 || operation === 5 ? tracker.get(register) : undefined;
					const constant =
						old &&
						mapConstant(old.constant, (v) =>
							operation === 4 ? BigInt.asUintN(size * 8, v << shift) : v >> shift
						);
					tracker.set(register, known(constant, offset));
				}
				return operand.end + 1;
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
				if (bytes[at] === 1 && (op === 0xa8 || view.getInt32(at, true) === 1))
					tracker.setFlags(LOW_BIT_TEST, RAX);
				else tracker.setFlags(offset);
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
					else tracker.setFlags(immediate === 1 ? LOW_BIT_TEST : op * 65536 + immediate, operand.register);
				} else if (operation === 2 && operand.register !== undefined) {
					// NOT, which leaves the flags alone
					const old = tracker.get(operand.register);
					const partial = tracker.getPartial(operand.register) ?? lowBit(tracker, operand.register);
					if (old && op === 0xf7) {
						tracker.set(
							operand.register,
							known(
								mapConstant(old.constant, (v) => BigInt.asUintN(size * 8, ~v)),
								offset
							)
						);
					} else {
						const constant = mapConstant(partial.constant, (v) => ~v & partial.mask);
						tracker.setPartial(operand.register, old ? undefined : { constant, mask: partial.mask });
					}
				} else {
					tracker.setFlags(offset);
					if (operation >= 4) {
						tracker.clear(RAX);
						tracker.clear(RDX);
					} else write(tracker, operand, undefined, size);
				}
				return operand.end + immediateSize;
			}
			case 0xff: {
				const operation = (bytes[at]! >>> 3) & 7;
				const operand = readOperand(at, rex, 0);
				tracker.target = -1;
				if (operation === 2) tracker.flow = "call";
				else if (operation === 4) tracker.flow = "table";
				else if (operation < 2) {
					// INC and DEC
					tracker.setFlags(offset);
					const value = operation === 0 ? 1n : -1n;
					if (operand.register === undefined) store(tracker, operand, undefined, size);
					else applyOperation(tracker, ADD, operand.register, value, size, offset);
				}
				return operand.end;
			}
		}

		if (op >= 0x50 && op <= 0x57) return at; // PUSH
		if (op >= 0x58 && op <= 0x5f) {
			// POP; directly after a PUSH of an immediate, a short way to load one
			const isPushed = pushed !== undefined && pushed.end === offset;
			tracker.set((op & 7) | ((rex & 1) << 3), isPushed ? { constant: pushed!.value, offset } : undefined);
			return at;
		}
		if (op >= 0x70 && op <= 0x7f) return branch(tracker, "branch", at, 1);
		if (op >= 0xe0 && op <= 0xe3) return branch(tracker, "branch", at, 1);
		if (op >= 0xb0 && op <= 0xb7) {
			tracker.clear((op & 7) | ((rex & 1) << 3));
			return at + 1;
		}
		if (op >= 0xb8 && op <= 0xbf) {
			const constant = is64
				? view.getBigUint64(at, true)
				: BigInt(isOperand16 ? view.getUint16(at, true) : view.getUint32(at, true));
			if (isOperand16) tracker.clear((op & 7) | ((rex & 1) << 3));
			else tracker.set((op & 7) | ((rex & 1) << 3), { constant, offset });
			return at + (is64 ? 8 : fullImmediate);
		}
		if (op >= 0xa0 && op <= 0xa3) {
			if (op < 0xa2) tracker.clear(RAX);
			return at + 8;
		}

		// Remaining forms with a ModR/M byte write one of their operands
		const immediateSize = op === 0x69 ? fullImmediate : op === 0x6b || op === 0xc0 ? 1 : 0;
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
			tracker.clear(reg);
			if (operand.register !== undefined) tracker.clear(operand.register);
			else if (op !== 0x63 && op !== 0x69 && op !== 0x6b) store(tracker, operand, undefined, size);
			return operand.end + immediateSize;
		}
		if (op === 0x68) return at + fullImmediate;
		if (op === 0x6a) {
			pushed = { value: BigInt.asUintN(64, BigInt(view.getInt8(at))), end: at + 1 };
			return at + 1;
		}
		tracker.clear(RAX);
		tracker.clear(RCX);
		tracker.clear(RDX);
		tracker.clear(RSI);
		tracker.clear(RDI);
		return at;
	};
}
