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

	it("kills only the tool whose signal is aborted", async () => {
		const controller = new AbortController();
		const wait = (milliseconds: number) => ["-e", `setTimeout(() => {}, ${milliseconds})`];
		const stopped = runSystemTool(process.execPath, wait(60000), {
			timeoutMs: 60000,
			signal: controller.signal
		});
		const other = runSystemTool(process.execPath, wait(500), { timeoutMs: 60000 });
		setTimeout(() => controller.abort(), 200);
		await expect(stopped).rejects.toThrow();
		await other;
		await expect(
			runSystemTool(process.execPath, wait(0), { timeoutMs: 60000, signal: controller.signal })
		).rejects.toThrow();
	});

	it("rejects when its signal is aborted as the command finishes", async () => {
		const controller = new AbortController();
		const stopped = runSystemTool(process.execPath, ["-e", "process.exit(0)"], {
			timeoutMs: 10000,
			signal: controller.signal
		});
		controller.abort(new Error("Stopped"));
		await expect(stopped).rejects.toThrow("Stopped");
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
