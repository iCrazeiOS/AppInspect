/**
 * Library hijacking checks for macOS binaries.
 *
 * Follows the places dyld looks for each linked library, in order, to find those it would
 * take from a folder that is neither part of the app nor protected by the system.
 */

import * as fs from "node:fs";
import * as path from "node:path";
import { LC_RPATH, type LoadCommandsResult, type RpathCommand } from "../parser/load-commands";
import { MH_EXECUTE } from "../parser/macho";

/** Libraries that dyld would load from `directory`. */
export interface HijackableLibraries {
	directory: string;
	libraries: string[];
}

/** Folders of the system, and of apps such as Xcode, whose toolchain is a common leftover from the build. */
const PROTECTED_PATH = /^\/(?:usr\/lib|System|Library|Applications)(?:\/|$)/;

/** What a `@loader_path` or `@executable_path` path stands for; null when it depends on what loads the binary. */
function expandPath(value: string, binaryDir: string, isExecutable: boolean): string | null {
	const match = /^@(loader_path|executable_path)(?=\/|$)/.exec(value);
	if (!match) return value;
	if (match[1] === "executable_path" && !isExecutable) return null;
	return path.join(binaryDir, value.slice(match[0].length));
}

export function findHijackableLibraries(
	binaryPath: string,
	fileType: number,
	{ loadCommands, libraries }: Pick<LoadCommandsResult, "loadCommands" | "libraries">
): HijackableLibraries[] {
	const binaryDir = path.dirname(binaryPath);
	const rpaths = loadCommands
		.filter((command): command is RpathCommand => command.cmd === LC_RPATH)
		.map((command) => ({
			raw: command.path,
			expanded: expandPath(command.path, binaryDir, fileType === MH_EXECUTE)
		}));

	/** The unprotected folder `library` would come from, or null when it is found in a safe place first. */
	const outsideFolder = (library: string): string | null => {
		if (library.startsWith("/")) return PROTECTED_PATH.test(library) ? null : path.posix.dirname(library);
		if (!library.startsWith("@rpath/")) return null;
		const name = library.slice("@rpath/".length);
		for (const { raw, expanded } of rpaths) {
			if (expanded === null) return null;
			if (PROTECTED_PATH.test(raw)) {
				// The Swift runtime is in the shared cache rather than on disk
				if (name.startsWith("libswift") || fs.existsSync(path.join(raw, name))) return null;
			} else if (raw.startsWith("/")) {
				return raw;
			} else if (fs.existsSync(path.join(expanded, name))) {
				return null;
			}
		}
		return null;
	};

	const byFolder = new Map<string, string[]>();
	for (const { name } of libraries) {
		const directory = outsideFolder(name);
		if (directory === null) continue;
		const found = byFolder.get(directory);
		if (found) found.push(name);
		else byFolder.set(directory, [name]);
	}
	return [...byFolder].map(([directory, names]) => ({ directory, libraries: names }));
}
