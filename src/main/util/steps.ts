/**
 * Long computations that let others in between.
 *
 * The main process shows windows and answers them while it analyses, so nothing may keep it busy for
 * long. A computation that can take a while is a generator that yields wherever it may be interrupted,
 * at least every few milliseconds. Others can be under way meanwhile, so it must not rely on state that
 * they share.
 */

export type Steps<T> = Generator<void, T>;

/** Let the event loop have a turn, for example to show progress. Throws if `signal` is aborted by then. */
export async function yieldToEventLoop(signal?: AbortSignal): Promise<void> {
	await new Promise((resolve) => setImmediate(resolve));
	signal?.throwIfAborted();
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

/** Compute it with a turn for the event loop every few milliseconds. Throws once `signal` is aborted. */
export async function runStepsInSlices<T>(steps: Steps<T>, signal?: AbortSignal): Promise<T> {
	signal?.throwIfAborted();
	let sliceEnd = performance.now() + SLICE_MS;
	for (;;) {
		const step = steps.next();
		if (step.done) return step.value;
		if (performance.now() < sliceEnd) continue;
		await yieldToEventLoop();
		if (signal?.aborted) {
			// Gives it the chance to close files
			steps.return(undefined as T);
			throw signal.reason;
		}
		sliceEnd = performance.now() + SLICE_MS;
	}
}
