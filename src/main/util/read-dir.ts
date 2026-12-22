import * as fs from "node:fs";

/**
 * List a directory by name, for listings whose order shows in results. Node sorts entries
 * and Bun does not, so the desktop app would otherwise disagree with the CLI and MCP server.
 */
export function readDirSorted(dir: string): fs.Dirent[] {
	return fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1));
}
