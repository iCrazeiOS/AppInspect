/**
 * Electron's patched `fs` reports an `.asar` path as a directory with size 0,
 * so a plain `statSync` cannot see the archive as a file. Run a synchronous
 * block with ASAR support disabled so the archive looks like the regular file
 * it is. The previous flag is restored even when the block throws. A damaged
 * archive does worse: Electron crashes on it, so this has to go around anything
 * that looks at files of a bundle. For `fs.promises`, wrap each call, as the
 * flag only matters when it is made.
 */

import type { Steps } from "./steps";

interface ProcessWithNoAsar {
	noAsar: boolean;
}

export function withoutAsar<T>(fn: () => T): T {
	const proc = process as unknown as ProcessWithNoAsar;
	const previous = proc.noAsar;
	proc.noAsar = true;
	try {
		return fn();
	} finally {
		proc.noAsar = previous;
	}
}

/** `withoutAsar` for a computation in steps, leaving ASAR support as it is between them. */
export function* withoutAsarInSteps<T>(steps: Steps<T>): Steps<T> {
	for (;;) {
		const step = withoutAsar(() => steps.next());
		if (step.done) return step.value;
		yield;
	}
}
