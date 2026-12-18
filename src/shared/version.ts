import { readFileSync } from "node:fs";

/**
 * Version from package.json, two levels up from both the source module and the
 * Bun bundles (dist/cli, dist/mcp).
 */
export function readVersion(): string {
	try {
		const pkg = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8")) as {
			version?: string;
		};
		return pkg.version ?? "0.0.0";
	} catch {
		return "0.0.0";
	}
}
