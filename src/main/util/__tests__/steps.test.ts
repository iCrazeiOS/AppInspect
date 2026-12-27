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

	it("gives up when asked to", async () => {
		let steps = 0;
		expect(await runStepsInSlices(busy(5000), () => ++steps > 3)).toBeNull();
	});
});
