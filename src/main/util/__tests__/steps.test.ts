import { describe, expect, it } from "bun:test";
import { runSteps, runStepsInSlices, type Steps } from "../steps";

function* busy(milliseconds: number): Steps<string> {
	const end = performance.now() + milliseconds;
	while (performance.now() < end) yield;
	return "done";
}

describe("runStepsInSlices", () => {
	it("gives the same value as computing it all at once", async () => {
		expect(runSteps(busy(1))).toBe("done");
		expect(await runStepsInSlices(busy(1))).toBe("done");
	});

	it("lets others run in between", async () => {
		let turns = 0;
		let isDone = false;
		const count = (): void => {
			turns++;
			if (!isDone) setImmediate(count);
		};
		setImmediate(count);
		await runStepsInSlices(busy(60));
		isDone = true;
		expect(turns).toBeGreaterThan(2);
	});

	it("stops when aborted, and lets the computation clean up", async () => {
		const controller = new AbortController();
		let state = "running";
		const steps = (function* () {
			try {
				yield* busy(5000);
				state = "done";
			} finally {
				if (state === "running") state = "cleaned up";
			}
		})();
		setTimeout(() => controller.abort(new Error("stopped")), 20);
		await expect(runStepsInSlices(steps, controller.signal)).rejects.toThrow("stopped");
		expect(state).toBe("cleaned up");
		await expect(runStepsInSlices(busy(1), controller.signal)).rejects.toThrow("stopped");
	});
});
