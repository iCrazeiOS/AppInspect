/**
 * Follows constants through registers and memory along straight-line code.
 *
 * A multi-word value such as a Swift small string is built one word at a time, and the
 * compiler freely interleaves the words of different values. Two words belong together
 * only where the code uses them together: in consecutive argument or return registers,
 * in adjacent memory slots, or in back-to-back comparisons. The architecture decoders
 * feed instructions in; the tracker offers each group of words used that way to `onWords`.
 */

/** A constant, or the two a conditional select picks from. An unknown side is undefined. */
type Constant = bigint | Select;

interface Select {
	/** Identifies the condition, so words selected by the same one are paired up. */
	condition: string;
	whenTrue: Constant | undefined;
	whenFalse: Constant | undefined;
}

export interface Known {
	constant: Constant;
	/** File offset of the instruction that produced it. */
	offset: number;
}

interface Slot {
	known: Known;
	size: number;
}

export interface TrackerOptions {
	/** Registers that carry consecutive argument words, and result words, in order. */
	argumentRegisters: readonly number[];
	resultRegisters: readonly number[];
	isCalleeSaved: (register: number) => boolean;
	/** Bytes per word of the values looked for, and how many words they have. */
	wordSize: 4 | 8;
	wordCount: number;
	/** Cheap test for the word that marks a value; nothing is offered without one. */
	isTag: (word: bigint) => boolean;
	/** Whether a register could hold a tag or the piece of one it is assembled from. */
	mayBuildTag: (value: bigint) => boolean;
	onWords: (words: bigint[], offset: number) => void;
}

/** How an instruction leaves the straight line. */
export type Flow = "next" | "call" | "return" | "jump" | "branch" | "stop";

/** Applies the instruction at `offset` to the tracker and returns the offset of the next one. */
export type Step = (tracker: ConstantTracker, offset: number) => number;

/** Instructions to follow past a taken branch: enough to reach the use of values set before it. */
const BRANCH_LOOKAHEAD = 24;

/** Enough for either architecture. */
const REGISTER_COUNT = 32;

/** Longest function followed as if it were inline: the optimiser moves shared instructions into tiny ones. */
const MAX_INLINE_LENGTH = 16;

/** Selects nest once per case of a switch; deeper ones are dropped. */
const MAX_SELECT_DEPTH = 8;

export class ConstantTracker {
	/** Set by the decoder for the instruction just applied. */
	flow: Flow = "next";
	target = 0;

	private registers = new Array<Known | undefined>(REGISTER_COUNT).fill(undefined);
	private vectors = new Array<Known[] | undefined>(REGISTER_COUNT).fill(undefined);
	/** Stored constants by base register and displacement. */
	private slots = new Map<number, Map<number, Slot>>();
	/** Identifies the comparison that last set the flags. */
	private flags = { comparison: 0, first: 0, second: 0 };
	/** Counts writes, and records which one last set each register. */
	private writes = 0;
	private writtenAt = new Array<number>(REGISTER_COUNT).fill(0);
	private lastCall = 0;
	private compared: Known[] = [];
	/** State a branch arrives with at code ahead that nothing falls through to. */
	private arrivals = new Map<number, ConstantTracker>();
	/** Whether there is anything to forget. */
	private isDirty = false;
	/** Whether any register holds a constant other than a small number. */
	private hasConstants = false;
	/** Whether a tag may be held, i.e. whether anything could be offered. */
	private active = false;

	constructor(
		private readonly options: TrackerOptions,
		private readonly step: Step,
		/** Range of the code. */
		private readonly start: number,
		private readonly end: number,
		/** End of each function short enough to follow as if inline, by start; null for the others. */
		private readonly inlineEnds = new Map<number, number | null>()
	) {}

	get(register: number): Known | undefined {
		return this.registers[register];
	}

	set(register: number, known: Known | undefined): void {
		this.registers[register] = known;
		this.writtenAt[register] = ++this.writes;
		if (this.slots.size > 0) this.slots.delete(register);
		if (!known) return;
		this.isDirty = true;
		if (!this.hasConstants) this.hasConstants = anyValue(known.constant, isLarge);
		if (!this.active) this.active = this.holdsTagPart(known.constant);
	}

	setVector(register: number, words: Known[] | undefined): void {
		this.vectors[register] = words;
		if (words) this.isDirty = true;
		if (words?.some((w) => this.holdsTagPart(w.constant))) this.active = true;
	}

	getVector(register: number): Known[] | undefined {
		return this.vectors[register];
	}

	/**
	 * Record what set the flags. Repeating the same comparison of unchanged registers gives
	 * the same outcome, so values selected by either still pair up.
	 */
	setFlags(comparison: number, first = -1, second = -1): void {
		this.flags.comparison = comparison;
		this.flags.first = this.lastWrite(first);
		this.flags.second = this.lastWrite(second);
	}

	/** When `register` last changed, which a call may also have done. */
	private lastWrite(register: number): number {
		const written = this.writtenAt[register] ?? 0;
		return this.options.isCalleeSaved(register) ? written : Math.max(written, this.lastCall);
	}

	/** Set `register` to `whenTrue` or `whenFalse`; an odd `condition` is the inverse of the even one before it. */
	select(register: number, condition: number, whenTrue: Known | undefined, whenFalse: Known | undefined): void {
		const known = whenTrue ?? whenFalse;
		const inverted = (condition & 1) === 1;
		const { comparison, first, second } = this.flags;
		const constant: Select = {
			condition: `${comparison},${first},${second}:${condition >> 1}`,
			whenTrue: (inverted ? whenFalse : whenTrue)?.constant,
			whenFalse: (inverted ? whenTrue : whenFalse)?.constant
		};
		this.set(
			register,
			known && depth(constant) <= MAX_SELECT_DEPTH ? { constant, offset: known.offset } : undefined
		);
	}

	/** Whether storing `known` at `base` matters: it is a constant, or overwrites one. */
	isStoreRelevant(base: number, known: unknown): boolean {
		return known !== undefined || this.slots.has(base);
	}

	/** Record a store of consecutive pieces of `size` bytes, and offer the values it completes. */
	store(base: number, displacement: number, size: number, pieces: (Known | undefined)[]): void {
		let slots = this.slots.get(base);
		if (!slots) {
			slots = new Map();
			this.slots.set(base, slots);
		}
		pieces.forEach((known, i) => {
			if (known) slots.set(displacement + i * size, { known, size });
			else slots.delete(displacement + i * size);
		});

		const { wordSize, wordCount } = this.options;
		if (!this.active) return;
		const valueSize = wordSize * wordCount;
		for (let at = displacement + size - valueSize; at < displacement + pieces.length * size; at += size) {
			const words = Array.from({ length: wordCount }, (_, i) => readSlots(slots, at + i * wordSize, wordSize));
			// Words that made up a value must not combine with whatever overwrites part of it
			if (this.offer(words)) for (let i = 0; i < valueSize; i++) slots.delete(at + i);
		}
	}

	/** Record a comparison with a constant: an inlined `==` compares a value's words one after another. */
	compare(known: Known): void {
		this.compared = [...this.compared.slice(1 - this.options.wordCount), known];
		if (this.offer(this.compared) || this.offer([...this.compared].reverse())) this.compared = [];
	}

	/** Split the low `size` bytes of a register into words, or one piece if it is smaller than a word. */
	split(known: Known | undefined, size: number): (Known | undefined)[] {
		const pieceSize = Math.min(this.options.wordSize, size);
		const pieces: (Known | undefined)[] = [];
		for (let at = 0; at < size; at += pieceSize) {
			const shift = BigInt(at * 8);
			pieces.push(
				known && {
					constant: mapConstant(known.constant, (v) => BigInt.asUintN(pieceSize * 8, v >> shift)),
					offset: known.offset
				}
			);
		}
		return pieces;
	}

	/**
	 * Apply every instruction. Both sides of a branch are followed, but code after an
	 * unconditional one starts afresh, so words always meet on a path that can run.
	 */
	run(): void {
		for (let offset = this.start; offset < this.end; ) {
			const next = this.apply(offset);
			const { flow } = this;
			if (flow === "jump" || flow === "branch") this.follow(next);
			if (flow === "call") this.clobber();
			else if (flow !== "next" && flow !== "branch") this.reset();
			if (this.arrivals.size > 0) this.arrive(next);
			offset = next;
		}
	}

	/** Apply the instruction at `offset`. A call to a tiny function applies that function's instead. */
	private apply(offset: number): number {
		this.flow = "next";
		const next = this.step(this, offset);
		const flow = this.flow as Flow; // the decoder may have changed it
		if (flow === "call" && this.isInline(this.target)) {
			this.applyInline(this.target);
		} else if (flow === "call" || (flow === "jump" && !this.isInRange(this.target))) {
			this.offerRegisters(this.options.argumentRegisters);
		} else if (flow === "return") {
			this.offerRegisters(this.options.resultRegisters, this.options.wordCount);
		}
		return next;
	}

	private isInRange(offset: number): boolean {
		return offset >= this.start && offset < this.end;
	}

	/** Whether the function at `start` is a few straight-line instructions, ending in a return or tail call. */
	private isInline(start: number): boolean {
		const cached = this.inlineEnds.get(start);
		if (cached !== undefined) return cached !== null;
		const probe = new ConstantTracker(this.options, this.step, this.start, this.end);
		let offset = start;
		let end: number | null = null;
		for (let i = 0; i < MAX_INLINE_LENGTH && this.isInRange(offset); i++) {
			offset = this.step(probe, offset);
			if (probe.flow === "return" || probe.flow === "jump") end = offset;
			if (probe.flow !== "next") break;
		}
		this.inlineEnds.set(start, end);
		return end !== null;
	}

	private applyInline(start: number): void {
		const end = this.inlineEnds.get(start)!;
		for (let offset = start; offset < end; ) {
			this.flow = "next";
			offset = this.step(this, offset);
		}
		if ((this.flow as Flow) === "jump") {
			this.offerRegisters(this.options.argumentRegisters); // a tail call returns to the caller like any other call
			this.flow = "call";
		} else {
			this.flow = "next";
		}
	}

	/** Follow a branch: apply the code it leads to, and keep the state for when `run` gets there. */
	private follow(next: number): void {
		if (!this.hasConstants || !this.isInRange(this.target)) return;
		if (this.target > next && !this.arrivals.has(this.target)) this.arrivals.set(this.target, this.fork());
		if (!this.active && !this.isInline(this.target)) return;
		const ahead = this.fork();
		let offset = this.target;
		for (let i = 0; i < BRANCH_LOOKAHEAD && this.isInRange(offset); i++) {
			offset = ahead.apply(offset);
			if (ahead.flow === "call") ahead.clobber();
			else if (ahead.flow === "jump") offset = ahead.target;
			else if (ahead.flow !== "next" && ahead.flow !== "branch") return;
		}
	}

	private fork(): ConstantTracker {
		const fork = new ConstantTracker(this.options, this.step, this.start, this.end, this.inlineEnds);
		fork.adopt(this);
		return fork;
	}

	private adopt(other: ConstantTracker): void {
		this.registers = [...other.registers];
		this.vectors = [...other.vectors];
		this.slots = new Map([...other.slots].map(([base, slots]) => [base, new Map(slots)]));
		this.compared = other.compared;
		this.flags = { ...other.flags };
		this.writes = other.writes;
		this.writtenAt = [...other.writtenAt];
		this.lastCall = other.lastCall;
		this.active = other.active;
		this.isDirty = other.isDirty;
		this.hasConstants = other.hasConstants;
	}

	/** Continue at `offset` with the state of a branch that leads there, unless the code before falls through. */
	private arrive(offset: number): void {
		const arrival = this.arrivals.get(offset);
		if (!arrival) return;
		this.arrivals.delete(offset);
		if (this.flow !== "next" && this.flow !== "branch" && this.flow !== "call") this.adopt(arrival);
	}

	/** Offer the values that start at every `step`th register. */
	private offerRegisters(order: readonly number[], step = 1): void {
		if (!this.active) return;
		const { wordCount } = this.options;
		for (let i = 0; i + wordCount <= order.length; i += step) {
			this.offer(order.slice(i, i + wordCount).map((register) => this.wordOf(register)));
		}
	}

	private wordOf(register: number): Known | undefined {
		const known = this.registers[register];
		return this.options.wordSize === 8 ? known : this.split(known, 4)[0];
	}

	/** Offer the words on every path that selects them; returns whether there were any. */
	private offer(words: (Known | undefined)[]): boolean {
		if (words.length < this.options.wordCount || words.some((w) => !w)) return false;
		const known = words as Known[];
		const constants = known.map((w) => w.constant);
		if (!anyValue(constants.at(-1), this.options.isTag)) return false;

		// Words selected by unrelated conditions could pair up in ways that never run
		const conditions = constants.map((c) => conditionsOf(c)).sort((a, b) => b.size - a.size);
		if (conditions.some((set) => [...set].some((c) => !conditions[0]!.has(c)))) return false;

		const offset = Math.min(...known.map((w) => w.offset));
		for (const path of paths(constants)) this.options.onWords(path, offset);
		return true;
	}

	private holdsTagPart(constant: Constant | undefined): boolean {
		return anyValue(constant, this.options.mayBuildTag);
	}

	/** Forget what a call may change. */
	private clobber(): void {
		this.lastCall = ++this.writes;
		if (!this.isDirty) return;
		const saved = [...this.registers];
		this.reset();
		for (let register = 0; register < REGISTER_COUNT; register++) {
			const known = saved[register];
			if (known && this.options.isCalleeSaved(register)) this.set(register, known);
		}
	}

	private reset(): void {
		if (!this.isDirty) return;
		this.registers.fill(undefined);
		this.vectors.fill(undefined);
		if (this.slots.size > 0) this.slots.clear();
		if (this.compared.length > 0) this.compared = [];
		this.active = false;
		this.hasConstants = false;
		this.isDirty = false;
	}
}

/** The word stored at `at`, joined from smaller pieces if need be. */
function readSlots(slots: Map<number, Slot>, at: number, wordSize: number): Known | undefined {
	let word: Known | undefined;
	for (let i = 0; i < wordSize; ) {
		const slot = slots.get(at + i);
		if (!slot || i + slot.size > wordSize) return undefined;
		if (!word) {
			word = slot.known;
		} else {
			const shift = BigInt(i * 8);
			const constant = combineConstants(word.constant, slot.known.constant, (low, high) => low | (high << shift));
			if (constant === undefined) return undefined;
			word = { constant, offset: word.offset };
		}
		i += slot.size;
	}
	return word;
}

/** Apply `fn` to the values two constants have on each path. */
export function combineConstants(a: Constant, b: Constant, fn: (a: bigint, b: bigint) => bigint): Constant | undefined {
	if (typeof a === "bigint") return mapConstant(b, (value) => fn(a, value));
	const side = (outcome: boolean): Constant | undefined => {
		const [left, right] = [resolve(a, a.condition, outcome), resolve(b, a.condition, outcome)];
		return left === undefined || right === undefined ? undefined : combineConstants(left, right, fn);
	};
	return { condition: a.condition, whenTrue: side(true), whenFalse: side(false) };
}

/** Apply `fn` to every value a constant can take. */
export function mapConstant(constant: Constant, fn: (value: bigint) => bigint): Constant {
	if (typeof constant === "bigint") return fn(constant);
	const { condition, whenTrue, whenFalse } = constant;
	return {
		condition,
		whenTrue: whenTrue === undefined ? undefined : mapConstant(whenTrue, fn),
		whenFalse: whenFalse === undefined ? undefined : mapConstant(whenFalse, fn)
	};
}

function anyValue(constant: Constant | undefined, test: (value: bigint) => boolean): boolean {
	if (constant === undefined) return false;
	if (typeof constant === "bigint") return test(constant);
	return anyValue(constant.whenTrue, test) || anyValue(constant.whenFalse, test);
}

/** Small numbers are everywhere and seldom text, so they are not worth following a branch for. */
function isLarge(value: bigint): boolean {
	return value > 0xffn;
}

function depth(constant: Constant | undefined): number {
	if (constant === undefined || typeof constant === "bigint") return 0;
	return 1 + Math.max(depth(constant.whenTrue), depth(constant.whenFalse));
}

function conditionsOf(constant: Constant | undefined, into = new Set<string>()): Set<string> {
	if (constant === undefined || typeof constant === "bigint") return into;
	into.add(constant.condition);
	conditionsOf(constant.whenTrue, into);
	return conditionsOf(constant.whenFalse, into);
}

/** The words on each path through their selects, resolving a shared condition the same way in all. */
function* paths(constants: (Constant | undefined)[]): Generator<bigint[]> {
	if (constants.some((c) => c === undefined)) return;
	const select = constants.find((c): c is Select => typeof c === "object");
	if (!select) {
		yield constants as bigint[];
		return;
	}
	yield* paths(constants.map((c) => resolve(c, select.condition, true)));
	yield* paths(constants.map((c) => resolve(c, select.condition, false)));
}

function resolve(constant: Constant | undefined, condition: string, outcome: boolean): Constant | undefined {
	if (constant === undefined || typeof constant === "bigint") return constant;
	if (constant.condition === condition) {
		return resolve(outcome ? constant.whenTrue : constant.whenFalse, condition, outcome);
	}
	return {
		condition: constant.condition,
		whenTrue: resolve(constant.whenTrue, condition, outcome),
		whenFalse: resolve(constant.whenFalse, condition, outcome)
	};
}
