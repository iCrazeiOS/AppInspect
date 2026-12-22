import * as fs from "node:fs";

/** Lists a directory in no particular order. Throws when it cannot be read. */
export type ListDir = (dir: string) => readonly fs.Dirent[];

export const listDir: ListDir = (dir) => fs.readdirSync(dir, { withFileTypes: true });

/**
 * A `listDir` that reads each directory once. Share it between the walks of one analysis,
 * and let go of it afterwards.
 */
export function cachedListDir(): ListDir {
	const listings = new Map<string, readonly fs.Dirent[]>();
	return (dir) => {
		let entries = listings.get(dir);
		if (!entries) {
			entries = listDir(dir);
			listings.set(dir, entries);
		}
		return entries;
	};
}

/**
 * List a directory by name, for listings whose order shows in results. Node sorts entries
 * and Bun does not, so the desktop app would otherwise disagree with the CLI and MCP server.
 */
export function readDirSorted(dir: string, list: ListDir = listDir): fs.Dirent[] {
	return [...list(dir)].sort((a, b) => (a.name < b.name ? -1 : 1));
}
