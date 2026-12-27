/**
 * Temporary copies of files that have no path of their own, for opening them in other apps.
 *
 * Another app may keep using a copy, so it stays until its owner is done. Folders are named after
 * the process that made them, which tells those a crash left behind from those still in use.
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

const PREFIX = "appinspect-open-";

function remove(dir: string): void {
	try {
		fs.rmSync(dir, { recursive: true, force: true });
	} catch {
		// Open in another app on Windows; the next launch tries again
	}
}

function isRunning(pid: number): boolean {
	try {
		process.kill(pid, 0);
		return true;
	} catch (err) {
		return (err as NodeJS.ErrnoException).code === "EPERM";
	}
}

/** The copies made for one session. */
export class OpenedFiles {
	private dir: string | null = null;
	private readonly copies = new Map<string, string>();

	/** Path of a copy of `key`, made from `data` the first time. */
	add(key: string, data: Uint8Array): string {
		const existing = this.copies.get(key);
		if (existing && fs.existsSync(existing)) return existing;
		this.dir ??= fs.mkdtempSync(path.join(os.tmpdir(), `${PREFIX}${process.pid}-`));
		// Files in different folders can share a name
		const copy = path.join(this.dir, String(this.copies.size), path.basename(key));
		fs.mkdirSync(path.dirname(copy), { recursive: true });
		fs.writeFileSync(copy, data, { mode: 0o600 });
		this.copies.set(key, copy);
		return copy;
	}

	/** Delete every copy. */
	clear(): void {
		if (this.dir) remove(this.dir);
		this.dir = null;
		this.copies.clear();
	}
}

/** Delete copies whose process ended without doing so. */
export function clearAbandonedFiles(baseDir = os.tmpdir()): void {
	for (const name of fs.readdirSync(baseDir)) {
		if (!name.startsWith(PREFIX)) continue;
		const pid = /^(\d+)-/.exec(name.slice(PREFIX.length))?.[1];
		if (!pid || !isRunning(Number(pid))) remove(path.join(baseDir, name));
	}
}
