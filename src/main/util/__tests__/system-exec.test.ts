import { describe, expect, it } from "bun:test";
import { killActiveSystemTools, runSystemTool } from "../system-exec";

describe("runSystemTool", () => {
	it("resolves when the command succeeds", async () => {
		await runSystemTool(process.execPath, ["-e", "process.exit(0)"], { timeoutMs: 10000 });
	});

	it("rejects when the command fails", async () => {
		await expect(
			runSystemTool(process.execPath, ["-e", "process.exit(1)"], { timeoutMs: 10000 })
		).rejects.toThrow();
	});

	it("hard-kills a hung command on timeout", async () => {
		const start = Date.now();
		await expect(
			runSystemTool(process.execPath, ["-e", "setTimeout(() => {}, 60000)"], {
				timeoutMs: 300
			})
		).rejects.toThrow();
		expect(Date.now() - start).toBeLessThan(10000);
	});

	it("stops running tools when asked", async () => {
		const pending = runSystemTool(process.execPath, ["-e", "setTimeout(() => {}, 60000)"], {
			timeoutMs: 60000
		});
		// Give the child a moment to spawn before killing it.
		await new Promise((resolve) => setTimeout(resolve, 200));
		killActiveSystemTools();
		await expect(pending).rejects.toThrow();
	});
});
