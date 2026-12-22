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
export type Constant = bigint | Select;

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
	/** What a register held when this was split off to be stored. */
	source?: Known;
	/** Already stored as part of a value or selected from, so if it is still in a register it is probably left over. */
	isUsed?: boolean;
}

/** What set the flags: an instruction, and what the registers it read held. */
interface Comparison {
	id: number;
	first: number;
	firstOffset: number;
	second: number;
	secondOffset: number;
}

/** A register of which only some bits are known. */
interface Partial {
	constant: Constant;
	mask: bigint;
}

interface Slot {
	known: Known;
	size: number;
	/** Part of a value already seen or written before a call, so not to be joined with later stores. */
	isSettled?: boolean;
	/** Clobber generation the slot was written in. */
	epoch: number;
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
	/** Branches are only followed when some constant is at least this: small numbers are everywhere. */
	minimumConstant: bigint;
	/** Registers that address the stack frame, whose contents a call leaves alone. */
	frameRegisters: readonly number[];
	/** Sorted offsets at which functions start, when known. */
	functionStarts?: readonly number[];
}

/** How an instruction leaves the straight line. */
export type Flow = "next" | "call" | "return" | "jump" | "branch" | "table" | "stop";

/** Applies the instruction at `offset` to the tracker and returns the offset of the next one. */
export type Step = (tracker: ConstantTracker, offset: number) => number;

/** Instructions to follow past a taken branch: enough to reach the use of values set before it. */
const BRANCH_LOOKAHEAD = 24;

/** Enough for either architecture. */
const REGISTER_COUNT = 33;

/** Pseudo-register for an address computed within one instruction. */
export const ADDRESS = 32;

/** Register state to start from; copied before use. */
const NONE = new Array<undefined>(REGISTER_COUNT).fill(undefined);
const ZEROS = new Array<number>(REGISTER_COUNT).fill(0);
const INITIAL_ORIGINS = ZEROS.map((_, register) => -register - 1);

/** Longest function followed as if it were inline: the optimiser moves shared instructions into tiny ones. */
const MAX_INLINE_LENGTH = 16;

/** Largest piece a store is split into. */
const MAX_SLOT_SIZE = 8;

/** Branch targets to remember at a time. */
const MAX_ARRIVALS = 1000;

/** Selects nest once per case of a switch; deeper ones are dropped. */
const MAX_SELECT_DEPTH = 8;

/** Flows after which the next instruction runs too. */
function fallsThrough(flow: Flow): boolean {
	return flow === "next" || flow === "call" || flow === "branch";
}

export class ConstantTracker {
	/** Set by the decoder for the instruction just applied. */
	flow: Flow = "next";
	target = 0;
	/** Register a branch tested against zero, and whether it is zero where the branch leads or where it does not. */
	zeroTest: { register: number; isZeroAtTarget: boolean } | undefined;

	private registers: (Known | undefined)[] = NONE;
	private vectors: (Known[] | undefined)[] = NONE;
	/**
	 * Address each register holds, as an unknown origin plus a displacement, so stores
	 * through copies of a pointer land in the same place.
	 */
	private origins = INITIAL_ORIGINS;
	private displacements = ZEROS;
	/** Origins of the sums of two registers. */
	private sums = new Map<string, number>();
	/** Registers of which only the bits in `mask` are known. */
	private partials = new Map<number, Partial>();
	/** Stored constants by origin and displacement. */
	private slots = new Map<number, Map<number, Slot>>();
	/** Identifies the comparison that last set the flags. */
	private flags: Comparison = { id: 0, first: 0, firstOffset: 0, second: 0, secondOffset: 0 };
	/** Counts register writes, to give each new value an origin. */
	private writes = 0;
	private compared: Known[] = [];
	/** State a branch arrives with at code ahead that nothing falls through to. */
	private arrivals = new Map<number, ConstantTracker>();
	/** State at the last jump table of the current function, whose cases follow it. */
	private table: ConstantTracker | undefined;
	/** Whether there is anything to forget. */
	private isDirty = false;
	private epoch = 0;
	private slotsBorrowed = false;
	private slotsInnerShared = false;
	private readonly callerSaved: readonly number[];
	private readonly preserved: readonly number[];
	/** Whether any register holds a constant worth following a branch for. */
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
		private readonly inlineEnds = new Map<number, number | null>(),
		/** Tracker to copy the state of. */
		source?: ConstantTracker
	) {
		if (source) {
			this.callerSaved = source.callerSaved;
			this.preserved = source.preserved;
			this.adopt(source);
		} else {
			const registerSets = REGISTER_SETS.get(options) ?? buildRegisterSets(options);
			REGISTER_SETS.set(options, registerSets);
			this.callerSaved = registerSets.callerSaved;
			this.preserved = registerSets.preserved;
			this.restart();
		}
	}

	get(register: number): Known | undefined {
		return this.registers[register];
	}

	set(register: number, known: Known | undefined): void {
		this.registers[register] = known;
		this.origins[register] = ++this.writes;
		this.displacements[register] = 0;
		if (this.partials.size > 0) this.partials.delete(register);
		if (!known) return;
		this.isDirty = true;
		const constant = known.constant;
		if (!this.hasConstants) {
			if (typeof constant === "bigint") this.hasConstants = constant >= this.options.minimumConstant;
			else this.hasConstants = anyValue(constant, (v) => v >= this.options.minimumConstant);
		}
		if (!this.active) {
			if (typeof constant === "bigint") this.active = this.options.mayBuildTag(constant);
			else this.active = this.holdsTagPart(constant);
		}
	}

	/** Set `register` to `known`, which is the value of `source` plus `delta`. */
	copy(register: number, source: number, delta: number, known: Known | undefined): void {
		const origin = this.origins[source]!;
		const displacement = this.displacements[source]! + delta;
		this.set(register, known && { ...known, isUsed: false });
		this.origins[register] = origin;
		this.displacements[register] = displacement;
		this.isDirty = true;
	}

	/** Set `register` to the address `base` + (`index` << `shift`) + `delta`, or to its value when `known`. */
	index(register: number, base: number, index: number, shift: number, delta: number, known?: Known): void {
		// The same sum always has the same origin, which only matters once there is something to store
		if (!this.hasConstants) {
			this.set(register, known);
			return;
		}
		const sum = `${this.origins[base]},${this.origins[index]},${this.displacements[index]},${shift}`;
		const displacement = this.displacements[base]! + delta;
		const origin = this.sums.get(sum) ?? ++this.writes;
		this.sums.set(sum, origin);
		this.set(register, known);
		this.origins[register] = origin;
		this.displacements[register] = displacement;
		this.isDirty = true;
	}

	getPartial(register: number): Partial | undefined {
		return this.partials.get(register);
	}

	setPartial(register: number, partial: Partial | undefined): void {
		this.set(register, undefined);
		if (!partial) return;
		this.partials.set(register, partial);
		this.isDirty = true;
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
	setFlags(id: number, first = -1, second = -1): void {
		const { flags, origins, displacements } = this;
		flags.id = id;
		flags.first = first < 0 ? 0 : origins[first]!;
		flags.firstOffset = first < 0 ? 0 : displacements[first]!;
		flags.second = second < 0 ? 0 : origins[second]!;
		flags.secondOffset = second < 0 ? 0 : displacements[second]!;
	}

	/** Set `register` to `whenTrue` or `whenFalse`; see `choose`. */
	select(register: number, condition: number, whenTrue: Known | undefined, whenFalse: Known | undefined): void {
		const known = whenTrue ?? whenFalse;
		for (const input of [whenTrue, whenFalse]) if (input) input.isUsed = true;
		const constant = this.choose(condition, whenTrue?.constant, whenFalse?.constant);
		this.set(
			register,
			known && depth(constant) <= MAX_SELECT_DEPTH ? { constant, offset: known.offset } : undefined
		);
	}

	/** One of two constants by a condition on the flags; an odd `condition` is the inverse of the even one before it. */
	choose(condition: number, whenTrue: Constant | undefined, whenFalse: Constant | undefined): Constant {
		const inverted = (condition & 1) === 1;
		return {
			condition: `${Object.values(this.flags).join()}:${condition >> 1}`,
			whenTrue: inverted ? whenFalse : whenTrue,
			whenFalse: inverted ? whenTrue : whenFalse
		};
	}

	/** As `choose`, by the flags `comparison` of `register` would set. */
	chooseBy(
		comparison: number,
		register: number,
		condition: number,
		whenTrue: Constant,
		whenFalse: Constant
	): Constant {
		const flags = { ...this.flags };
		this.setFlags(comparison, register);
		const constant = this.choose(condition, whenTrue, whenFalse);
		this.flags = flags;
		return constant;
	}

	/** Whether storing `known` at `base` matters: it is a constant, or overwrites one. */
	isStoreRelevant(base: number, known: unknown): boolean {
		return known !== undefined || this.slots.has(this.origins[base]!);
	}

	/** Make the outer slot map writable, cloning it if it is shared. */
	private ownOuterSlots(): Map<number, Map<number, Slot>> {
		if (this.slotsBorrowed) {
			this.slots = new Map(this.slots);
			this.slotsBorrowed = false;
		}
		return this.slots;
	}

	/** Make the slot maps writable, cloning borrowed maps. */
	private ownWritableSlots(): Map<number, Map<number, Slot>> {
		let slots = this.ownOuterSlots();
		if (this.slotsInnerShared) {
			const copy = new Map<number, Map<number, Slot>>();
			for (const [origin, inner] of slots) copy.set(origin, new Map(inner));
			this.slots = slots = copy;
			this.slotsInnerShared = false;
		}
		return slots;
	}

	/** Record a store of consecutive pieces of `size` bytes, and offer the values it completes. */
	store(base: number, offset: number, size: number, pieces: (Known | undefined)[]): void {
		const displacement = this.displacements[base]! + offset;
		const allSlots = this.ownWritableSlots();
		let slots = allSlots.get(this.origins[base]!);
		if (!slots) {
			slots = new Map();
			allSlots.set(this.origins[base]!, slots);
		}
		if (slots.size > 0) {
			for (let at = displacement + 1 - MAX_SLOT_SIZE; at < displacement + pieces.length * size; at++) {
				if (at + (slots.get(at)?.size ?? 0) > displacement) slots.delete(at);
			}
		}
		pieces.forEach((known, i) => {
			if (known) slots.set(displacement + i * size, { known, size, epoch: this.epoch });
		});

		const { wordSize, wordCount } = this.options;
		if (!this.active) return;
		const valueSize = wordSize * wordCount;
		for (let at = displacement + size - valueSize; at < displacement + pieces.length * size; at += size) {
			const words = Array.from({ length: wordCount }, (_, i) =>
				readSlots(slots, at + i * wordSize, wordSize, this.epoch)
			);
			if (this.offer(words)) {
				for (let i = 0; i < valueSize; i++) {
					const slot = slots.get(at + i);
					if (!slot) continue;
					if (!slot.isSettled) slots.set(at + i, { ...slot, isSettled: true });
					if (slot.known.source) slot.known.source.isUsed = true;
				}
			}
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
					offset: known.offset,
					source: known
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
		const starts = this.options.functionStarts;
		let startIndex = 0;
		if (starts) {
			while (startIndex < starts.length && starts[startIndex]! < this.start) startIndex++;
		}
		for (let offset = this.start; offset < this.end; ) {
			const next = this.apply(offset);
			const flow = this.flow;
			if (starts) {
				while (startIndex < starts.length && starts[startIndex]! < next) startIndex++;
			}
			const isFunctionStart = starts !== undefined && starts[startIndex] === next;
			const { zeroTest } = this;
			if (flow === "jump" || flow === "branch") this.follow(next);
			// Without function starts, the end of the cases of a jump table is unknown
			else if (flow === "table" && starts) this.table = this.fork();
			if (zeroTest && !zeroTest.isZeroAtTarget) this.setZero(zeroTest.register, next);
			if (isFunctionStart) {
				this.table = undefined;
				if (this.arrivals.size > 0) this.arrivals.clear();
			}
			if (flow === "call") this.clobber();
			const falls = fallsThrough(flow);
			if (isFunctionStart || !falls) this.reset();
			if (!falls) this.arrive(next);
			offset = next;
		}
	}

	/** Apply the instruction at `offset`. A call to a tiny function applies that function's instead. */
	private apply(offset: number): number {
		this.flow = "next";
		this.zeroTest = undefined;
		const next = this.step(this, offset);
		const flow = this.flow as Flow; // the decoder may have changed it
		if (flow === "call" && this.isInline(this.target)) {
			this.applyInline(this.target);
		} else if (flow === "call" || flow === "table" || (flow === "jump" && !this.isInRange(this.target))) {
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
		if (!this.isInRange(start)) {
			this.inlineEnds.set(start, null);
			return false;
		}
		let probe = INLINE_PROBES.get(this.inlineEnds);
		if (probe) {
			probe.restart();
			probe.flow = "next";
			probe.target = 0;
			probe.zeroTest = undefined;
			probe.table = undefined;
			if (probe.arrivals.size > 0) probe.arrivals.clear();
			probe.writes = 0;
			probe.flags.id = 0;
			probe.flags.first = 0;
			probe.flags.firstOffset = 0;
			probe.flags.second = 0;
			probe.flags.secondOffset = 0;
		} else {
			probe = new ConstantTracker(this.options, this.step, this.start, this.end);
			INLINE_PROBES.set(this.inlineEnds, probe);
		}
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
		if (!this.hasConstants && !this.zeroTest?.isZeroAtTarget) return;
		if (!this.isInRange(this.target)) return;
		if (this.arrivals.size >= MAX_ARRIVALS) this.arrivals.clear(); // mostly passed already
		const isNew = this.target > next && !this.arrivals.has(this.target);
		const isWorthApplying = this.active || this.isInline(this.target);
		if (!isNew && !isWorthApplying) return;
		const ahead = this.fork();
		if (this.zeroTest?.isZeroAtTarget) ahead.setZero(this.zeroTest.register, this.target);
		if (isNew) this.arrivals.set(this.target, isWorthApplying ? ahead.fork() : ahead);
		if (!isWorthApplying) return;
		let offset = this.target;
		for (let i = 0; i < BRANCH_LOOKAHEAD && this.isInRange(offset); i++) {
			offset = ahead.apply(offset);
			if (ahead.flow === "call") ahead.clobber();
			else if (ahead.flow === "jump") offset = ahead.target;
			else if (ahead.flow !== "next" && ahead.flow !== "branch") return;
		}
	}

	/** Record that `register`, and any copy of it, is zero. */
	private setZero(register: number, offset: number): void {
		const origin = this.origins[register];
		const displacement = this.displacements[register];
		for (let copy = 0; copy < REGISTER_COUNT; copy++) {
			if (this.origins[copy] !== origin || this.displacements[copy] !== displacement) continue;
			this.registers[copy] = { constant: 0n, offset };
			this.isDirty = true;
		}
	}

	private fork(): ConstantTracker {
		return new ConstantTracker(this.options, this.step, this.start, this.end, this.inlineEnds, this);
	}

	private adopt(other: ConstantTracker): void {
		this.registers = other.registers.slice();
		this.vectors = other.vectors.slice();
		if (other.slots.size === 0) {
			if (this.slotsBorrowed) this.slots = new Map();
			else if (this.slots.size > 0) this.slots.clear();
			this.slotsBorrowed = false;
			this.slotsInnerShared = false;
		} else {
			this.slots = other.slots;
			other.slotsBorrowed = true;
			other.slotsInnerShared = true;
			this.slotsBorrowed = true;
			this.slotsInnerShared = true;
		}
		this.origins = other.origins.slice();
		this.displacements = other.displacements.slice();
		if (other.partials.size === 0) {
			if (this.partials.size > 0) this.partials.clear();
		} else this.partials = new Map(other.partials);
		if (other.sums.size > 0) this.sums = new Map(other.sums);
		this.compared = other.compared;
		const flags = this.flags;
		const otherFlags = other.flags;
		flags.id = otherFlags.id;
		flags.first = otherFlags.first;
		flags.firstOffset = otherFlags.firstOffset;
		flags.second = otherFlags.second;
		flags.secondOffset = otherFlags.secondOffset;
		this.writes = other.writes;
		this.active = other.active;
		this.isDirty = other.isDirty;
		this.hasConstants = other.hasConstants;
		this.epoch = other.epoch;
	}

	/** Continue at `offset`, which nothing falls through to, with the state of a branch or jump table that leads there. */
	private arrive(offset: number): void {
		const arrival = this.arrivals.get(offset) ?? this.table;
		this.arrivals.delete(offset);
		if (arrival) this.adopt(arrival);
	}

	/** Offer the values that start at every `step`th register. */
	private offerRegisters(order: readonly number[], step = 1): void {
		if (!this.active) return;
		const { wordCount } = this.options;
		for (let i = 0; i + wordCount <= order.length; i += step) {
			const registers = order.slice(i, i + wordCount);
			if (registers.some((register) => this.registers[register]?.isUsed)) continue;
			this.offer(registers.map((register) => this.wordOf(register)));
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
		const last = constants[constants.length - 1];
		if (last === undefined) return false;
		if (typeof last === "bigint") {
			if (!this.options.isTag(last)) return false;
		} else if (!anyValue(last, this.options.isTag)) return false;

		// Words selected by unrelated conditions could pair up in ways that never run
		const conditions = constants.map((c) => conditionsOf(c)).sort((a, b) => b.size - a.size);
		if (conditions.some((set) => [...set].some((c) => !conditions[0]!.has(c)))) return false;

		const offset = Math.min(...known.map((w) => w.offset));
		for (const path of paths(constants)) this.options.onWords(path, offset);
		return true;
	}

	private holdsTagPart(constant: Constant | undefined): boolean {
		if (constant === undefined) return false;
		if (typeof constant === "bigint") return this.options.mayBuildTag(constant);
		return anyValue(constant, this.options.mayBuildTag);
	}

	/** Forget what a call may change. */
	private clobber(): void {
		if (!this.isDirty) return;
		const { isCalleeSaved, frameRegisters } = this.options;
		const registers = this.registers;
		const origins = this.origins;
		const displacements = this.displacements;
		const vectors = this.vectors;
		let writes = this.writes;
		for (const register of this.callerSaved) {
			registers[register] = undefined;
			origins[register] = ++writes;
			displacements[register] = 0;
			vectors[register] = undefined;
		}
		this.writes = writes;
		if (this.partials.size > 0) {
			for (const register of this.partials.keys()) if (!isCalleeSaved(register)) this.partials.delete(register);
		}
		if (this.slots.size > 0) {
			const slotMap = this.ownOuterSlots();
			const frameOrigins = frameRegisters.map((register) => origins[register]);
			for (const origin of slotMap.keys()) {
				let keep = false;
				for (let i = 0; i < frameOrigins.length; i++) {
					if (frameOrigins[i] === origin) {
						keep = true;
						break;
					}
				}
				// Still readable, but no longer half of a value being written
				if (!keep) slotMap.delete(origin);
			}
			this.epoch++;
		}
		this.compared = [];
		if (this.active) {
			let active = false;
			for (const register of this.preserved) {
				const known = registers[register];
				if (known && this.holdsTagPart(known.constant)) {
					active = true;
					break;
				}
			}
			this.active = active;
		}
	}

	/** The constant last stored at an address, if `size` is a whole word. */
	load(base: number, offset: number, size: number): Known | undefined {
		const slots = this.slots.get(this.origins[base]!);
		if (!slots || size < this.options.wordSize) return undefined;
		return readSlots(slots, this.displacements[base]! + offset, size, undefined);
	}

	private reset(): void {
		if (this.isDirty) this.restart();
	}

	private restart(): void {
		if (this.registers === NONE) {
			this.registers = NONE.slice();
			this.vectors = NONE.slice();
			this.origins = INITIAL_ORIGINS.slice();
			this.displacements = ZEROS.slice();
		} else {
			this.registers.fill(undefined);
			this.vectors.fill(undefined);
			const origins = this.origins;
			for (let register = 0; register < REGISTER_COUNT; register++) origins[register] = -register - 1;
			this.displacements.fill(0);
		}
		if (this.slotsBorrowed) {
			this.slots = new Map();
			this.slotsBorrowed = false;
			this.slotsInnerShared = false;
		} else if (this.slots.size > 0) {
			this.slots.clear();
			this.slotsInnerShared = false;
		}
		if (this.partials.size > 0) this.partials.clear();
		if (this.sums.size > 0) this.sums.clear();
		this.compared = [];
		this.active = false;
		this.hasConstants = false;
		this.isDirty = false;
		this.epoch = 0;
	}
}

interface RegisterSets {
	callerSaved: readonly number[];
	preserved: readonly number[];
}

const REGISTER_SETS = new WeakMap<TrackerOptions, RegisterSets>();
const INLINE_PROBES = new WeakMap<Map<number, number | null>, ConstantTracker>();

function buildRegisterSets(options: TrackerOptions): RegisterSets {
	const { isCalleeSaved, frameRegisters } = options;
	const callerSaved: number[] = [];
	const preserved: number[] = [];
	for (let register = 0; register < REGISTER_COUNT; register++) {
		if (!isCalleeSaved(register) && !frameRegisters.includes(register)) callerSaved.push(register);
		else preserved.push(register);
	}
	return { callerSaved, preserved };
}

/** The word stored at `at`, joined from smaller pieces if need be. */
function readSlots(
	slots: Map<number, Slot>,
	at: number,
	wordSize: number,
	epoch: number | undefined
): Known | undefined {
	let word: Known | undefined;
	for (let i = 0; i < wordSize; ) {
		const slot = slots.get(at + i);
		if (!slot || i + slot.size > wordSize || (epoch !== undefined && (slot.isSettled || slot.epoch !== epoch)))
			return undefined;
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
