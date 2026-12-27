/**
 * Tells whether a file is still the one that was read earlier.
 */

import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { withoutAsar } from "./no-asar";

const describe = ({ size, mtimeMs }: fs.Stats) => `${size} ${mtimeMs}`;

/**
 * Changes when the file does: its size and modification time, or those of everything
 * inside for a folder or bundle. Null when it can't be read.
 */
export async function fingerprint(filePath: string): Promise<string | null> {
	const root = path.resolve(filePath);
	try {
		const stat = await withoutAsar(() => fs.promises.stat(root));
		if (!stat.isDirectory()) return describe(stat);
	} catch {
		return null;
	}
	const found: string[] = [];
	const visit = async (dir: string): Promise<void> => {
		const entries = await withoutAsar(() => fs.promises.readdir(dir, { withFileTypes: true })).catch(() => []);
		await Promise.all(
			entries.map(async (entry) => {
				const full = path.join(dir, entry.name);
				const stat = entry.isDirectory()
					? null
					: await withoutAsar(() => fs.promises.lstat(full)).catch(() => null);
				found.push(`${full}\0${stat ? describe(stat) : ""}\0`);
				if (entry.isDirectory()) await visit(full);
			})
		);
	};
	await visit(root);
	// Entries are read all at once for speed, so they arrive in no particular order
	const hash = crypto.createHash("sha256");
	for (const line of found.sort()) hash.update(line);
	return hash.digest("hex");
}
