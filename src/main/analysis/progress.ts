/** Receives the current phase and its overall 0–100 progress. */
export type ProgressCallback = (phase: string, percent: number) => void;

/** Map a step's 0–100 progress into the `[start, end]` part of an overall 0–100 scale. */
export function scaleProgress(callback: ProgressCallback, start: number, end: number): ProgressCallback {
	let lastPhase = "";
	let lastPercent = -1;
	return (phase, percent) => {
		const clamped = Math.max(0, Math.min(100, percent));
		const scaled = Math.round(start + ((end - start) * clamped) / 100);
		if (phase === lastPhase && scaled === lastPercent) return;
		lastPhase = phase;
		lastPercent = scaled;
		callback(phase, scaled);
	};
}
