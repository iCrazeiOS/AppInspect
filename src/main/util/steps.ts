/**
 * Long computations that let others in between.
 *
 * The main process shows windows and answers them while it analyses, so nothing may keep it busy for
 * long. A computation that can take a while is a generator that yields wherever it may be interrupted,
 * at least every few milliseconds. Others can be under way meanwhile, so it must not rely on state that
 * they share.
 */

export type Steps<T> = Generator<void, T>;

/** Let the event loop have a turn, for example to show progress. */
export function yieldToEventLoop(): Promise<void> {
	return new Promise((resolve) => setImmediate(resolve));
}

/** Longest time to compute before the event loop gets its turn. */
const SLICE_MS = 8;

/** Compute it all at once. */
export function runSteps<T>(steps: Steps<T>): T {
	for (;;) {
		const step = steps.next();
		if (step.done) return step.value;
	}
}

/**
 * Compute it with a turn for the event loop every few milliseconds. Gives it up, for null, once
 * `shouldStop` says so.
 */
export async function runStepsInSlices<T>(steps: Steps<T>): Promise<T>;
export async function runStepsInSlices<T>(steps: Steps<T>, shouldStop: () => boolean): Promise<T | null>;
export async function runStepsInSlices<T>(steps: Steps<T>, shouldStop = () => false): Promise<T | null> {
	let sliceEnd = performance.now() + SLICE_MS;
	for (;;) {
		if (shouldStop()) return null;
		const step = steps.next();
		if (step.done) return step.value;
		if (performance.now() < sliceEnd) continue;
		await yieldToEventLoop();
		sliceEnd = performance.now() + SLICE_MS;
	}
}
