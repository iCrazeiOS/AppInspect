/** What the Compare tab can put side by side: open files, and the binaries of open folders. */

import type { BinaryInfo } from "../../shared/types";

export interface CompareFile {
	path: string;
	/** Of a folder with several, which can then be compared one by one. Empty for anything else. */
	binaries: readonly Pick<BinaryInfo, "name" | "path" | "size">[];
	/** Path of the binary that the file's other tabs show. */
	viewed?: string;
}

/** The open folder that a path is one of the binaries of. */
export function folderOf(files: readonly CompareFile[], path: string | null): CompareFile | undefined {
	return files.find(({ binaries }) => binaries.some((binary) => binary.path === path));
}

/**
 * The binary of a folder to compare another with: one with the same file name if there is any, else the
 * one being viewed, else the one listed after it.
 */
function counterpart({ binaries, viewed }: CompareFile, path: string, name: string): string {
	const baseName = (full: string) => full.split(/[\\/]/).pop();
	const others = binaries.filter((binary) => binary.path !== path);
	const namesake = others.find((binary) => baseName(binary.name) === baseName(name));
	if (namesake) return namesake.path;
	if (viewed !== undefined && viewed !== path) return viewed;
	const index = binaries.findIndex((binary) => binary.path === path);
	return (binaries[index + 1] ?? others[0]!).path;
}

/**
 * What belongs on one side, now `current`, once `chosen` is on the other. One binary of a folder is
 * compared with one of another, and a folder as a whole with another as a whole. Null to choose again.
 */
export function pairWith(files: readonly CompareFile[], chosen: string, current: string | null): string | null {
	const from = folderOf(files, chosen);
	if (from) {
		const whole = files.find((file) => file.path === current && file.binaries.length > 0);
		const { name } = from.binaries.find((binary) => binary.path === chosen)!;
		return whole ? counterpart(whole, chosen, name) : current;
	}
	const isWholeFolder = files.some((file) => file.path === chosen && file.binaries.length > 0);
	const other = folderOf(files, current);
	if (!isWholeFolder || !other) return current;
	return other.path === chosen ? null : other.path;
}
