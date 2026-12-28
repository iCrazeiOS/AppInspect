import { execFileSync, spawn } from "node:child_process";

export interface SystemExecOptions {
	/** Hard-kill the tool after this long. */
	timeoutMs: number;
	/** Non-zero exit codes that still mean success. */
	okExitCodes?: number[];
	/** Hard-kills the tool when aborted. */
	signal?: AbortSignal;
}

/** PIDs of extraction tools currently running. */
const activePids = new Set<number>();

function killProcessTree(pid: number): void {
	if (process.platform === "win32") {
		try {
			execFileSync("taskkill", ["/pid", String(pid), "/T", "/F"], { stdio: "ignore" });
		} catch {
			/* already gone */
		}
		return;
	}
	// POSIX tools run in their own process group (see `detached` below), so the
	// negative PID reaches the tool and anything it spawned.
	try {
		process.kill(-pid, "SIGKILL");
	} catch {
		/* already gone */
	}
	try {
		process.kill(pid, "SIGKILL");
	} catch {
		/* already gone */
	}
}

/** Hard-kill every extraction tool still running. */
export function killActiveSystemTools(): void {
	for (const pid of activePids) killProcessTree(pid);
	activePids.clear();
}

// Extraction tools must not outlive the app: a child orphaned by a quit or a
// crash keeps running (and a wedged one keeps burning CPU) until reboot.
process.on("exit", killActiveSystemTools);

/**
 * POSIX watchdog. Runs the tool in the background, then `exec`s it so the
 * shell PID becomes the tool PID. If the app disappears — including a
 * force-quit, where no Node exit handler runs — the watchdog SIGKILLs the
 * tool. It also exits once the tool finishes normally.
 *
 * `$0` is the command, `$1` is the parent PID, the rest are tool arguments.
 * The watchdog's own stdio is discarded so it does not keep the caller's pipes
 * open: `close` must fire as soon as the tool exits, not a poll tick later.
 */
const WATCHDOG_SCRIPT = `
parent="$1"
shift
self=$$
( while kill -0 "$parent" 2>/dev/null && kill -0 "$self" 2>/dev/null; do sleep 1; done
  kill -9 "$self" 2>/dev/null ) >/dev/null 2>&1 &
exec "$0" "$@"
`;

/**
 * Run an external extraction tool (`unzip`, `tar`, …) with a hard timeout.
 *
 * Archives are attacker-controlled and a malformed one can make these tools
 * spin forever. Node's own `timeout` sends SIGTERM and only kills the direct
 * child, so use SIGKILL and track the process group.
 */
export function runSystemTool(command: string, args: string[], options: SystemExecOptions): Promise<void> {
	const [file, fileArgs] =
		process.platform === "win32"
			? [command, args]
			: ["/bin/sh", ["-c", WATCHDOG_SCRIPT, command, String(process.pid), ...args]];

	const { signal } = options;
	return new Promise((resolve, reject) => {
		signal?.throwIfAborted();
		const child = spawn(file, fileArgs, {
			timeout: options.timeoutMs,
			killSignal: "SIGKILL",
			detached: process.platform !== "win32",
			windowsHide: true,
			// No stdin: tools like `unzip` must not block on a password prompt.
			stdio: ["ignore", "pipe", "pipe"]
		});
		if (child.pid !== undefined) activePids.add(child.pid);

		let stderr = "";
		child.stderr?.on("data", (chunk: Buffer) => {
			if (stderr.length < 4096) stderr += chunk.toString();
		});

		const kill = () => {
			if (child.pid !== undefined) killProcessTree(child.pid);
		};
		signal?.addEventListener("abort", kill);

		let settled = false;
		const finish = (err?: Error) => {
			if (settled) return;
			settled = true;
			signal?.removeEventListener("abort", kill);
			if (child.pid !== undefined) activePids.delete(child.pid);
			if (signal?.aborted) reject(signal.reason ?? new Error("Command stopped"));
			else if (err) reject(err);
			else resolve();
		};

		child.on("error", (err) => finish(err));
		child.on("close", (code) => {
			if (code === 0 || (code !== null && options.okExitCodes?.includes(code))) return finish();
			const detail = stderr.trim();
			finish(new Error(`Command failed: ${command}${detail ? `\n${detail}` : ""}`));
		});
	});
}
