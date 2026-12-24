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
	/** The number the first register was compared with, if it was one. */
	immediate?: number;
	/** Cached string form of the fields above, invalidated when the flags change. */
	prefix?: string;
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
	/** Whether every instruction takes four bytes, so that no two share an aligned word. */
	isAligned: boolean;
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
	/** Smallest value that could satisfy `isTag`; skips the call for ordinary small constants. */
	minimumTag?: bigint;
	/** The bits of a value's last word that hold its tag. */
	tagBits: bigint;
	/** Registers that address the stack frame, whose contents a call leaves alone. */
	frameRegisters: readonly number[];
	/** Sorted offsets at which functions start, when known. */
	functionStarts?: readonly number[];
}

/** How an instruction leaves the straight line. */
export type Flow = "next" | "call" | "return" | "jump" | "branch" | "table" | "stop";

/** Applies the instruction at `offset` to the tracker and returns the offset of the next one. */
export type Step = (tracker: ConstantTracker, offset: number) => number;

/** Controls cooperative yielding during `runAsync` and `runRangesAsync`. */
export interface AsyncRunControl {
	/** Whether enough time has passed to yield. Checked periodically; cheap. */
	shouldPause: () => boolean;
	/** Yield to the event loop. */
	pause: () => Promise<void>;
	/** Return true to stop early; the run then reports false. */
	shouldStop?: () => boolean;
	/** Reports work completed so far as a fraction from 0 to 1. */
	onProgress?: (fraction: number) => void;
}

/** How many instructions to apply between pause checks. */
const PAUSE_CHECK_MASK = 0x3ff;

/** Instructions to follow past a taken branch: enough to reach the use of values set before it. */
const BRANCH_LOOKAHEAD = 24;

/** Enough for either architecture. */
const REGISTER_COUNT = 33;

/** Pseudo-register for an address computed within one instruction. */
export const ADDRESS = 32;

/** Register state to start from; copied before use. */
const NONE = new Array<undefined>(REGISTER_COUNT).fill(undefined);
const ZEROS = new Int32Array(REGISTER_COUNT);
const INITIAL_ORIGINS = Int32Array.from({ length: REGISTER_COUNT }, (_, register) => -register - 1);
/** Shared empty slot map; trackers mark it borrowed so any write clones it first. */
const EMPTY_SLOTS = new Map<number, Map<number, Slot>>();
/** Shared empty comparison list; `compare` replaces it rather than mutating it. */
const EMPTY_COMPARED: Known[] = [];

const BYTE_SHIFTS = Array.from({ length: 32 }, (_, i) => BigInt(i * 8));

/** Instructions within which code jumped to must build a tag for text built before the jump. */
const TAG_LOOKAHEAD = 4;

/** Longest function followed as if it were inline: the optimiser moves shared instructions into tiny ones. */
const MAX_INLINE_LENGTH = 16;

/** Largest piece a store is split into. */
const MAX_SLOT_SIZE = 8;

/** Branch targets to remember at a time. */
const MAX_ARRIVALS = 1000;

/** Selects nest once per case of a switch; deeper ones are dropped. */
const MAX_SELECT_DEPTH = 8;

/** Largest instruction count for which inline ends are kept in a flat lookup array. */
const MAX_INLINE_TABLE_INSTRUCTIONS = 8_000_000;

/** Cached inline ends and probe tracker, shared by a tracker and its forks. */
class InlineCache {
	/** End offset + 1 per instruction index: 0 unknown, -1 not inline, otherwise the end offset + 1. */
	readonly ends: Int32Array | null;
	readonly map: Map<number, number | null> | null;
	probe: ConstantTracker | null = null;
	/** Whether the code at an offset soon builds a tag. */
	readonly tagStarts = new Map<number, boolean>();

	constructor(start: number, end: number, isAligned: boolean) {
		const count = Math.max(0, Math.ceil((end - start) / 4));
		if (isAligned && count > 0 && count <= MAX_INLINE_TABLE_INSTRUCTIONS) {
			this.ends = new Int32Array(count);
			this.map = null;
		} else {
			this.ends = null;
			this.map = new Map();
		}
	}
}

export class ConstantTracker {
	/** Set by the decoder for the instruction just applied. */
	flow: Flow = "next";
	target = 0;
	/** Register a branch tested against zero, and whether it is zero where the branch leads or where it does not. */
	zeroTest: { register: number; isZeroAtTarget: boolean } | undefined;

	private registers: (Known | undefined)[] = NONE;
	private vectors: (Known[] | undefined)[] | undefined;
	/**
	 * Address each register holds, as an unknown origin plus a displacement, so stores
	 * through copies of a pointer land in the same place.
	 */
	private origins: Int32Array = INITIAL_ORIGINS;
	private displacements: Int32Array = ZEROS;
	/** Origins of the sums of two registers. */
	private sums: Map<string, number> | undefined;
	private sumsShared = false;
	/** Registers of which only the bits in `mask` are known. */
	private partials: Map<number, Partial> | undefined;
	/** Stored constants by origin and displacement. */
	private slots!: Map<number, Map<number, Slot>>;
	/** Identifies the comparison that last set the flags. */
	private flags: Comparison = { id: 0, first: 0, firstOffset: 0, second: 0, secondOffset: 0 };
	/** Counts register writes, to give each new value an origin. */
	private writes = 0;
	private compared!: Known[];
	/** State a branch arrives with at code ahead that nothing falls through to. */
	private arrivals!: Map<number, ConstantTracker>;
	/** State at the last jump table of the current function, whose cases follow it. */
	private table: ConstantTracker | undefined;
	/** Whether there is anything to forget. */
	private isDirty = false;
	private epoch = 0;
	private slotsBorrowed = false;
	/** Whether inner slot maps may belong to a fork too; those in `ownedSlots` do not. */
	private slotsInnerShared = false;
	private ownedSlots: Set<Map<number, Slot>> | undefined;
	private readonly callerSaved: readonly number[];
	private readonly preserved: readonly number[];
	private readonly inlineEnds: InlineCache;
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
		/** Cached inline ends shared by the tracker and its forks. */
		inlineEnds?: InlineCache,
		/** Tracker to copy the state of. */
		source?: ConstantTracker
	) {
		if (source) {
			this.callerSaved = source.callerSaved;
			this.preserved = source.preserved;
			this.inlineEnds = inlineEnds ?? source.inlineEnds;
			this.adopt(source);
		} else {
			this.inlineEnds = inlineEnds ?? new InlineCache(start, end, options.isAligned);
			const registerSets = REGISTER_SETS.get(options) ?? buildRegisterSets(options);
			REGISTER_SETS.set(options, registerSets);
			this.callerSaved = registerSets.callerSaved;
			this.preserved = registerSets.preserved;
			this.arrivals = new Map();
			this.restart();
		}
	}

	get(register: number): Known | undefined {
		return this.registers[register];
	}

	set(register: number, known: Known | undefined): void {
		if (known === undefined) {
			this.clear(register);
			return;
		}
		this.registers[register] = known;
		this.origins[register] = ++this.writes;
		this.displacements[register] = 0;
		if (this.partials !== undefined) this.partials.delete(register);
		this.isDirty = true;
		this.notice(known.constant);
	}

	/** Record what holding `constant` makes possible. */
	private notice(constant: Constant): void {
		if (this.hasConstants && this.active) return;
		const { minimumConstant, minimumTag, mayBuildTag } = this.options;
		if (typeof constant === "bigint") {
			this.hasConstants ||= constant >= minimumConstant;
			this.active ||= (minimumTag === undefined || constant >= minimumTag) && mayBuildTag(constant);
		} else {
			this.hasConstants ||= anyValue(constant, (v) => v >= minimumConstant);
			this.active ||= anyValue(constant, mayBuildTag);
		}
	}

	clear(register: number): void {
		this.registers[register] = undefined;
		this.origins[register] = ++this.writes;
		this.displacements[register] = 0;
		if (this.partials !== undefined) this.partials.delete(register);
	}

	/** Equivalent to clearing `register` and then setting it, as a load does. */
	replace(register: number, known: Known | undefined): void {
		this.writes++;
		this.set(register, known);
	}

	/** Set `register` to `known`, which is the value of `source` plus `delta`. */
	copy(register: number, source: number, delta: number, known: Known | undefined): void {
		if (known) this.copyConstant(register, source, delta, known.constant, known.offset, known.source);
		else this.copyUnknown(register, source, delta);
	}

	/** Set `register` to a derived constant (or unknown), with the origin of `source`. */
	copyConstant(
		register: number,
		source: number,
		delta: number,
		constant: Constant | undefined,
		offset: number,
		storedFrom?: Known
	): void {
		this.copyUnknown(register, source, delta);
		if (constant === undefined) return;
		this.registers[register] = { constant, offset, source: storedFrom, isUsed: false };
		this.notice(constant);
	}

	/** Set `register` to an unknown value with the origin of `source`. */
	copyUnknown(register: number, source: number, delta: number): void {
		const origin = this.origins[source]!;
		const displacement = this.displacements[source]! + delta;
		this.writes++;
		this.registers[register] = undefined;
		this.origins[register] = origin;
		this.displacements[register] = displacement;
		if (this.partials !== undefined) this.partials.delete(register);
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
		let sums = this.sums;
		if (sums === undefined) {
			sums = new Map();
			this.sums = sums;
			this.sumsShared = false;
		} else if (this.sumsShared) {
			sums = new Map(sums);
			this.sums = sums;
			this.sumsShared = false;
		}
		const origin = sums.get(sum) ?? ++this.writes;
		sums.set(sum, origin);
		this.set(register, known);
		this.origins[register] = origin;
		this.displacements[register] = displacement;
		this.isDirty = true;
	}

	getPartial(register: number): Partial | undefined {
		return this.partials?.get(register);
	}

	setPartial(register: number, partial: Partial | undefined): void {
		this.set(register, undefined);
		if (!partial) return;
		if (this.partials === undefined) this.partials = new Map();
		this.partials.set(register, partial);
		this.isDirty = true;
	}

	setVector(register: number, words: Known[] | undefined): void {
		if (words === undefined) {
			if (this.vectors !== undefined) this.vectors[register] = undefined;
			return;
		}
		if (this.vectors === undefined) this.vectors = NONE.slice();
		this.vectors[register] = words;
		this.isDirty = true;
		if (words.some((w) => this.holdsTagPart(w.constant))) this.active = true;
	}

	getVector(register: number): Known[] | undefined {
		return this.vectors?.[register];
	}

	/**
	 * Record what set the flags. Repeating the same comparison of unchanged registers gives
	 * the same outcome, so values selected by either still pair up.
	 */
	setFlags(id: number, first = -1, second = -1, immediate?: number): void {
		const { flags, origins, displacements } = this;
		flags.id = id;
		flags.immediate = immediate;
		flags.first = first < 0 ? 0 : origins[first]!;
		flags.firstOffset = first < 0 ? 0 : displacements[first]!;
		flags.second = second < 0 ? 0 : origins[second]!;
		flags.secondOffset = second < 0 ? 0 : displacements[second]!;
		flags.prefix = undefined;
	}

	/** What `register` holds if the last comparison found it equal to a number. */
	equalTo(register: number, offset: number): Known | undefined {
		const { immediate, first, firstOffset } = this.flags;
		if (immediate === undefined) return undefined;
		const isCompared = this.origins[register] === first && this.displacements[register] === firstOffset;
		return isCompared ? { constant: BigInt(immediate), offset } : undefined;
	}

	/** Set `register` to `whenTrue` or `whenFalse`; see `choose`. */
	select(register: number, condition: number, whenTrue: Known | undefined, whenFalse: Known | undefined): void {
		const known = whenTrue ?? whenFalse;
		if (!known) {
			this.clear(register);
			return;
		}
		if (whenTrue) whenTrue.isUsed = true;
		if (whenFalse) whenFalse.isUsed = true;
		const constant = this.choose(condition, whenTrue?.constant, whenFalse?.constant);
		this.set(register, depth(constant) <= MAX_SELECT_DEPTH ? { constant, offset: known.offset } : undefined);
	}

	/** One of two constants by a condition on the flags; an odd `condition` is the inverse of the even one before it. */
	choose(condition: number, whenTrue: Constant | undefined, whenFalse: Constant | undefined): Constant {
		const inverted = (condition & 1) === 1;
		const { flags } = this;
		let prefix = flags.prefix;
		if (prefix === undefined) {
			prefix = `${flags.id},${flags.first},${flags.firstOffset},${flags.second},${flags.secondOffset}`;
			flags.prefix = prefix;
		}
		return {
			condition: `${prefix}:${condition >> 1}`,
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
		if (known !== undefined) return true;
		const slots = this.slots;
		return slots !== EMPTY_SLOTS && slots.has(this.origins[base]!);
	}

	/** Make the outer slot map writable, cloning it if it is shared. */
	private ownOuterSlots(): Map<number, Map<number, Slot>> {
		if (this.slotsBorrowed) {
			this.slots = new Map(this.slots);
			this.slotsBorrowed = false;
		}
		return this.slots;
	}

	/** The slots at `origin`, writable: created if there are none, cloned if a fork shares them. */
	private ownWritableSlots(origin: number): Map<number, Slot> {
		const allSlots = this.ownOuterSlots();
		let slots = allSlots.get(origin);
		if (slots && (!this.slotsInnerShared || this.ownedSlots?.has(slots))) return slots;
		slots = new Map(slots);
		allSlots.set(origin, slots);
		if (this.slotsInnerShared) {
			this.ownedSlots ??= new Set();
			this.ownedSlots.add(slots);
		}
		return slots;
	}

	/** Record a store of consecutive pieces of `size` bytes, and offer the values it completes. */
	store(base: number, offset: number, size: number, pieces: (Known | undefined)[]): void {
		const displacement = this.displacements[base]! + offset;
		const slots = this.ownWritableSlots(this.origins[base]!);
		const total = pieces.length * size;
		if (slots.size > 0) {
			const minAt = displacement + 1 - MAX_SLOT_SIZE;
			const maxAt = displacement + total;
			if (slots.size > maxAt - minAt) {
				for (let at = minAt; at < maxAt; at++) {
					const slot = slots.get(at);
					if (slot !== undefined && at + slot.size > displacement) slots.delete(at);
				}
			} else {
				for (const [at, slot] of slots) {
					if (at >= minAt && at < maxAt && at + slot.size > displacement) slots.delete(at);
				}
			}
		}
		for (let i = 0; i < pieces.length; i++) {
			const known = pieces[i];
			if (known) slots.set(displacement + i * size, { known, size, epoch: this.epoch });
		}

		const { wordSize, wordCount } = this.options;
		if (!this.active) return;
		const valueSize = wordSize * wordCount;
		for (let at = displacement + size - valueSize; at < displacement + total; at += size) {
			const words: (Known | undefined)[] = new Array(wordCount);
			for (let i = 0; i < wordCount; i++) {
				words[i] = readSlots(slots, at + i * wordSize, wordSize, this.epoch);
			}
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
		const next = [...this.compared.slice(1 - this.options.wordCount), known];
		const isValue = this.offer(next) || this.offer([...next].reverse());
		this.compared = isValue ? EMPTY_COMPARED : next;
	}

	/** Split the low `size` bytes of a register into words, or one piece if it is smaller than a word. */
	split(known: Known | undefined, size: number): (Known | undefined)[] {
		const pieceSize = Math.min(this.options.wordSize, size);
		const bits = pieceSize * 8;
		const pieces: (Known | undefined)[] = [];
		for (let at = 0; at < size; at += pieceSize) {
			const shift = BYTE_SHIFTS[at]!;
			pieces.push(
				known && {
					constant: mapConstant(known.constant, (v) => BigInt.asUintN(bits, v >> shift)),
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
		this.runRange(this.start, this.end, 0);
	}

	/**
	 * Apply the instructions in each range, starting every range from the clean state a
	 * function starts with. Used to scan only the ranges that can produce a value.
	 */
	runRanges(ranges: readonly { start: number; end: number }[]): void {
		let startIndex = 0;
		for (let i = 0; i < ranges.length; i++) {
			const range = ranges[i]!;
			if (i > 0) {
				this.flow = "next";
				this.zeroTest = undefined;
				this.table = undefined;
				if (this.arrivals.size > 0) this.arrivals.clear();
				this.reset();
			}
			startIndex = this.runRange(range.start, range.end, startIndex);
		}
	}

	private runRange(from: number, to: number, startIndex: number): number {
		const starts = this.options.functionStarts;
		if (starts) {
			while (startIndex < starts.length && starts[startIndex]! < from) startIndex++;
		}
		const hasStarts = starts !== undefined;
		let nextStart = starts?.[startIndex] ?? Number.POSITIVE_INFINITY;
		const step = this.step;
		for (let offset = from; offset < to; ) {
			const next = step(this, offset);
			if (this.flow === "next" && this.zeroTest === undefined && next < nextStart) {
				offset = next;
				continue;
			}
			if (this.flow !== "next") this.offerAtFlow();
			const flow = this.flow as Flow;
			if (hasStarts) {
				while (nextStart < next) {
					startIndex++;
					nextStart = starts![startIndex] ?? Number.POSITIVE_INFINITY;
				}
			}
			const isFunctionStart = nextStart === next;
			const zeroTest = this.zeroTest as { register: number; isZeroAtTarget: boolean } | undefined;
			if (flow === "jump" || flow === "branch") this.follow(next);
			// Without function starts, the end of the cases of a jump table is unknown
			else if (flow === "table" && hasStarts) this.table = this.fork();
			if (zeroTest && !zeroTest.isZeroAtTarget) this.setZero(zeroTest.register, next);
			if (isFunctionStart) {
				this.table = undefined;
				if (this.arrivals.size > 0) this.arrivals.clear();
			}
			if (flow === "call") this.clobber();
			const falls = flow === "next" || flow === "call" || flow === "branch";
			if (isFunctionStart || !falls) this.reset();
			if (!falls) this.arrive(next);
			if (flow !== "next") this.flow = "next";
			if (zeroTest !== undefined) this.zeroTest = undefined;
			offset = next;
		}
		return startIndex;
	}

	/** Like `run`, yielding to the event loop as `control` asks. Returns false when stopped early. */
	async runAsync(control: AsyncRunControl): Promise<boolean> {
		const total = Math.max(1, this.end - this.start);
		const next = await this.runRangeAsync(this.start, this.end, 0, control, (offset) => {
			control.onProgress?.(Math.max(0, Math.min(1, (offset - this.start) / total)));
		});
		if (next === null) return false;
		control.onProgress?.(1);
		return true;
	}

	/** Like `runRanges`, yielding to the event loop as `control` asks. Returns false when stopped early. */
	async runRangesAsync(
		ranges: readonly { start: number; end: number }[],
		control: AsyncRunControl
	): Promise<boolean> {
		const lengths = ranges.map((range) => Math.max(0, range.end - range.start));
		const total = lengths.reduce((sum, length) => sum + length, 0);
		const progress = control.onProgress;
		let done = 0;
		let startIndex = 0;
		for (let i = 0; i < ranges.length; i++) {
			if (control.shouldStop?.()) return false;
			const range = ranges[i]!;
			const length = lengths[i]!;
			if (i > 0) {
				this.flow = "next";
				this.zeroTest = undefined;
				this.table = undefined;
				if (this.arrivals.size > 0) this.arrivals.clear();
				this.reset();
			}
			const next = await this.runRangeAsync(range.start, range.end, startIndex, control, (offset) => {
				const within = Math.max(0, Math.min(1, (offset - range.start) / Math.max(1, length)));
				progress?.(total > 0 ? Math.min(1, (done + within * length) / total) : 1);
			});
			if (next === null) return false;
			startIndex = next;
			done += length;
			progress?.(total > 0 ? Math.min(1, done / total) : 1);
			if (control.shouldPause()) await control.pause();
		}
		progress?.(1);
		return !control.shouldStop?.();
	}

	/** Apply one range; returns null if stopped early. */
	private async runRangeAsync(
		from: number,
		to: number,
		startIndex: number,
		control: AsyncRunControl,
		onAdvance?: (offset: number) => void
	): Promise<number | null> {
		const starts = this.options.functionStarts;
		if (starts) {
			while (startIndex < starts.length && starts[startIndex]! < from) startIndex++;
		}
		const hasStarts = starts !== undefined;
		let nextStart = starts?.[startIndex] ?? Number.POSITIVE_INFINITY;
		const step = this.step;
		let ticks = 0;
		for (let offset = from; offset < to; ) {
			const next = step(this, offset);
			if (this.flow === "next" && this.zeroTest === undefined && next < nextStart) {
				offset = next;
				if ((++ticks & PAUSE_CHECK_MASK) === 0) {
					if (control.shouldStop?.()) return null;
					onAdvance?.(offset);
					if (control.shouldPause()) await control.pause();
				}
				continue;
			}
			if (this.flow !== "next") this.offerAtFlow();
			const flow = this.flow as Flow;
			if (hasStarts) {
				while (nextStart < next) {
					startIndex++;
					nextStart = starts![startIndex] ?? Number.POSITIVE_INFINITY;
				}
			}
			const isFunctionStart = nextStart === next;
			const zeroTest = this.zeroTest as { register: number; isZeroAtTarget: boolean } | undefined;
			if (flow === "jump" || flow === "branch") this.follow(next);
			// Without function starts, the end of the cases of a jump table is unknown
			else if (flow === "table" && hasStarts) this.table = this.fork();
			if (zeroTest && !zeroTest.isZeroAtTarget) this.setZero(zeroTest.register, next);
			if (isFunctionStart) {
				this.table = undefined;
				if (this.arrivals.size > 0) this.arrivals.clear();
			}
			if (flow === "call") this.clobber();
			const falls = flow === "next" || flow === "call" || flow === "branch";
			if (isFunctionStart || !falls) this.reset();
			if (!falls) this.arrive(next);
			if (flow !== "next") this.flow = "next";
			if (zeroTest !== undefined) this.zeroTest = undefined;
			offset = next;
			if ((++ticks & PAUSE_CHECK_MASK) === 0) {
				if (control.shouldStop?.()) return null;
				onAdvance?.(offset);
				if (control.shouldPause()) await control.pause();
			}
		}
		return control.shouldStop?.() ? null : startIndex;
	}

	/** Apply the instruction at `offset`. A call to a tiny function applies that function's instead. */
	private apply(offset: number): number {
		this.flow = "next";
		this.zeroTest = undefined;
		const next = this.step(this, offset);
		if ((this.flow as Flow) !== "next") this.offerAtFlow();
		return next;
	}

	/** Offer the values passed where code leaves the straight line. A call to a tiny function applies that function's code instead. */
	private offerAtFlow(): void {
		const { flow, target, options } = this;
		if (flow === "call" && this.isInline(target)) this.applyInline(target);
		else if (flow === "return") this.offerRegisters(options.resultRegisters, options.wordCount);
		else if (flow === "call" || flow === "table" || (flow === "jump" && !this.isInRange(target))) {
			this.offerRegisters(options.argumentRegisters);
		}
	}

	private isInRange(offset: number): boolean {
		return offset >= this.start && offset < this.end;
	}

	/** Whether the function at `start` is a few straight-line instructions, ending in a return or tail call. */
	private isInline(start: number): boolean {
		if (start < this.start || start >= this.end) return false;
		const cache = this.inlineEnds;
		const index = (start - this.start) >> 2;
		if (cache.ends !== null) {
			const value = cache.ends[index]!;
			if (value !== 0) return value > 0;
		} else {
			const cached = cache.map!.get(start);
			if (cached !== undefined) return cached !== null;
		}
		const probe = this.freshProbe();
		let offset = start;
		let end: number | null = null;
		for (let i = 0; i < MAX_INLINE_LENGTH && this.isInRange(offset); i++) {
			offset = this.step(probe, offset);
			if (probe.flow === "return" || probe.flow === "jump") end = offset;
			if (probe.flow !== "next") break;
		}
		if (cache.ends !== null) cache.ends[index] = end === null ? -1 : end + 1;
		else cache.map!.set(start, end);
		return end !== null;
	}

	/** A tracker that knows nothing yet, reused between calls. */
	private freshProbe(): ConstantTracker {
		const cache = this.inlineEnds;
		cache.probe ??= new ConstantTracker(this.options, this.step, this.start, this.end, cache);
		cache.probe.restart();
		cache.probe.flow = "next";
		return cache.probe;
	}

	private applyInline(start: number): void {
		const cache = this.inlineEnds;
		const end =
			cache.ends !== null ? cache.ends[(start - this.start) >> 2]! - 1 : (cache.map!.get(start) as number);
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
		if (!this.isInRange(this.target)) return;
		const isBeforeTag = this.flow === "jump" && !this.active && this.isDirty && this.startsWithTag(this.target);
		if (!this.hasConstants && !this.zeroTest?.isZeroAtTarget && !isBeforeTag) return;
		if (this.arrivals.size >= MAX_ARRIVALS) this.arrivals.clear(); // mostly passed already
		const isNew = this.target > next && !this.arrivals.has(this.target);
		const isWorthApplying = this.active || isBeforeTag || this.isInline(this.target);
		if (!isNew && !isWorthApplying) return;
		const ahead = this.fork();
		if (this.zeroTest?.isZeroAtTarget) ahead.setZero(this.zeroTest.register, this.target);
		if (isNew) this.arrivals.set(this.target, isWorthApplying ? ahead.fork() : ahead);
		if (!isWorthApplying) return;
		ahead.applyFrom(this.target);
	}

	/** Apply the first instructions from `offset`, to reach the use of values already held. */
	private applyFrom(offset: number): void {
		for (let i = 0; i < BRANCH_LOOKAHEAD && this.isInRange(offset); i++) {
			offset = this.apply(offset);
			if (this.flow === "call") this.clobber();
			else if (this.flow === "jump") offset = this.target;
			else if (this.flow !== "next" && this.flow !== "branch") return;
		}
	}

	/** Whether code at `start` soon builds a tag, for text that was built before jumping there. */
	private startsWithTag(start: number): boolean {
		const { tagStarts } = this.inlineEnds;
		let result = tagStarts.get(start);
		if (result === undefined) {
			const probe = this.freshProbe();
			let offset = start;
			for (let i = 0; i < TAG_LOOKAHEAD && !probe.active && this.isInRange(offset); i++) {
				offset = this.step(probe, offset);
				if (probe.flow !== "next") break;
			}
			result = probe.active;
			tagStarts.set(start, result);
		}
		return result;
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
		this.vectors = other.vectors === undefined ? undefined : other.vectors.slice();
		const hasSlots = other.slots.size > 0;
		this.slots = hasSlots ? other.slots : EMPTY_SLOTS;
		this.slotsBorrowed = true;
		this.slotsInnerShared = hasSlots;
		this.ownedSlots = undefined;
		if (hasSlots) {
			other.slotsBorrowed = true;
			other.slotsInnerShared = true;
			other.ownedSlots = undefined;
		}
		this.origins = other.origins.slice();
		this.displacements = other.displacements.slice();
		this.partials = other.partials && new Map(other.partials);
		this.sums = other.sums;
		this.sumsShared = other.sumsShared = other.sums !== undefined;
		this.copyScalars(other);
	}

	/** Continue at `offset`, which nothing falls through to, with the state of a branch or jump table that leads there. */
	private arrive(offset: number): void {
		const stored = this.arrivals.get(offset);
		this.arrivals.delete(offset);
		if (stored !== undefined) this.moveFrom(stored);
		else if (this.table) this.adopt(this.table);
	}

	/** Take over the state of a stored arrival that will not be used again. */
	private moveFrom(other: ConstantTracker): void {
		this.registers = other.registers;
		this.vectors = other.vectors;
		this.slots = other.slots;
		this.slotsBorrowed = other.slotsBorrowed;
		this.slotsInnerShared = other.slotsInnerShared;
		this.ownedSlots = other.ownedSlots;
		this.origins = other.origins;
		this.displacements = other.displacements;
		this.partials = other.partials;
		this.sums = other.sums;
		this.sumsShared = other.sumsShared;
		this.copyScalars(other);
	}

	private copyScalars(other: ConstantTracker): void {
		this.compared = other.compared;
		Object.assign(this.flags, other.flags);
		this.writes = other.writes;
		this.active = other.active;
		this.isDirty = other.isDirty;
		this.hasConstants = other.hasConstants;
		this.epoch = other.epoch;
	}

	/** Offer the values that start at every `step`th register. */
	private offerRegisters(order: readonly number[], step = 1): void {
		if (!this.active) return;
		const { wordCount, wordSize } = this.options;
		const registers = this.registers;
		for (let i = 0; i + wordCount <= order.length; i += step) {
			let used = false;
			for (let j = 0; j < wordCount; j++) {
				const known = registers[order[i + j]!];
				// A tag with no text in it fits any string of its length, so the compiler keeps it around
				if (known?.isUsed && !(j === wordCount - 1 && this.isBareTag(known.constant))) {
					used = true;
					break;
				}
			}
			if (used) continue;
			const words: (Known | undefined)[] = new Array(wordCount);
			for (let j = 0; j < wordCount; j++) {
				const known = registers[order[i + j]!];
				words[j] = wordSize === 8 ? known : this.split(known, 4)[0];
			}
			this.offer(words);
		}
	}

	private isBareTag(constant: Constant): boolean {
		return typeof constant === "bigint" && (constant & ~this.options.tagBits) === 0n;
	}

	/** Offer the words on every path that selects them; returns whether there were any. */
	private offer(words: (Known | undefined)[]): boolean {
		if (words.length < this.options.wordCount || words.includes(undefined)) return false;
		const known = words as Known[];
		const constants = known.map((w) => w.constant);
		if (!anyValue(constants.at(-1), this.options.isTag)) return false;

		const offset = Math.min(...known.map((w) => w.offset));
		if (constants.every((c) => typeof c === "bigint")) {
			this.options.onWords(constants, offset);
			return true;
		}

		// Words selected by unrelated conditions could pair up in ways that never run
		const conditions = constants.map((c) => conditionsOf(c)).sort((a, b) => b.size - a.size);
		if (conditions.some((set) => [...set].some((c) => !conditions[0]!.has(c)))) return false;
		for (const path of paths(constants)) this.options.onWords(path, offset);
		return true;
	}

	private holdsTagPart(constant: Constant | undefined): boolean {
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
		const callerSaved = this.callerSaved;
		for (let i = 0; i < callerSaved.length; i++) {
			const register = callerSaved[i]!;
			registers[register] = undefined;
			origins[register] = ++writes;
			displacements[register] = 0;
		}
		if (vectors !== undefined) {
			for (let i = 0; i < callerSaved.length; i++) vectors[callerSaved[i]!] = undefined;
		}
		this.writes = writes;
		if (this.partials !== undefined) {
			for (const register of this.partials.keys()) if (!isCalleeSaved(register)) this.partials.delete(register);
			if (this.partials.size === 0) this.partials = undefined;
		}
		if (this.slots !== EMPTY_SLOTS && this.slots.size > 0) {
			const slotMap = this.slots;
			if (this.slotsBorrowed) {
				let kept: Map<number, Map<number, Slot>> | undefined;
				for (const register of frameRegisters) {
					const origin = origins[register]!;
					const inner = slotMap.get(origin);
					if (inner !== undefined) {
						if (kept === undefined) kept = new Map();
						kept.set(origin, inner);
					}
				}
				if (kept === undefined) {
					this.slots = EMPTY_SLOTS;
					this.slotsBorrowed = true;
					this.slotsInnerShared = false;
				} else {
					// Still readable, but no longer half of a value being written
					this.slots = kept;
					this.slotsBorrowed = false;
				}
			} else {
				for (const origin of slotMap.keys()) {
					if (!frameRegisters.some((register) => origins[register] === origin)) slotMap.delete(origin);
				}
			}
			this.epoch++;
		}
		this.compared = EMPTY_COMPARED;
		if (this.active) {
			this.active = this.preserved.some((register) => this.holdsTagPart(registers[register]?.constant));
		}
	}

	/** The constant last stored at an address, if `size` is a whole word. */
	load(base: number, offset: number, size: number): Known | undefined {
		if (this.slots === EMPTY_SLOTS || size < this.options.wordSize) return undefined;
		const slots = this.slots.get(this.origins[base]!);
		return slots && readSlots(slots, this.displacements[base]! + offset, size, undefined);
	}

	/** Set `register` to the constant last stored at an address. */
	loadInto(register: number, base: number, offset: number, size: number): void {
		this.replace(register, this.load(base, offset, size));
	}

	private reset(): void {
		if (this.isDirty) this.restart();
	}

	private restart(): void {
		if (this.registers === NONE) {
			this.registers = NONE.slice();
			this.origins = INITIAL_ORIGINS.slice();
			this.displacements = ZEROS.slice();
		} else {
			this.registers.fill(undefined);
			this.origins.set(INITIAL_ORIGINS);
			this.displacements.fill(0);
		}
		this.vectors = undefined;
		if (this.slotsBorrowed || this.slots === undefined) {
			this.slots = EMPTY_SLOTS;
			this.slotsBorrowed = true;
			this.slotsInnerShared = false;
		} else if (this.slots.size > 0) {
			this.slots.clear();
			this.slotsInnerShared = false;
		}
		this.ownedSlots = undefined;
		this.partials = undefined;
		this.sums = undefined;
		this.sumsShared = false;
		this.compared = EMPTY_COMPARED;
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
	const first = slots.get(at);
	if (first === undefined) return undefined;
	if (first.size === wordSize) {
		if (epoch !== undefined && (first.isSettled || first.epoch !== epoch)) return undefined;
		return first.known;
	}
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

/**
 * Apply `fn` to the values two constants have on each path. Every unrelated condition
 * doubles the paths, so those that take more than `maxDepth` are left unknown.
 */
export function combineConstants(
	a: Constant,
	b: Constant,
	fn: (a: bigint, b: bigint) => bigint,
	maxDepth = MAX_SELECT_DEPTH
): Constant | undefined {
	if (typeof a === "bigint" && typeof b === "bigint") return fn(a, b);
	if (maxDepth === 0) return undefined;
	const { condition } = (typeof a === "bigint" ? b : a) as Select;
	const side = (outcome: boolean): Constant | undefined => {
		const [left, right] = [resolve(a, condition, outcome), resolve(b, condition, outcome)];
		return left === undefined || right === undefined ? undefined : combineConstants(left, right, fn, maxDepth - 1);
	};
	return { condition, whenTrue: side(true), whenFalse: side(false) };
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
