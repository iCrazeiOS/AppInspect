/**
 * Which sections the Export menu includes. One choice covers every file and survives restarts.
 * Only unticked sections are stored, so a file without a section leaves its setting alone.
 */

import type { SectionName } from "../../shared/ipc-types";

const EXCLUDED_KEY = "appinspect:export:excluded";

function loadExcluded(): Set<string> {
	try {
		const stored = JSON.parse(localStorage.getItem(EXCLUDED_KEY) ?? "[]");
		return new Set(Array.isArray(stored) ? stored : []);
	} catch {
		return new Set();
	}
}

export function isSectionExported(section: SectionName): boolean {
	return !loadExcluded().has(section);
}

export function setSectionExported(section: SectionName, exported: boolean): void {
	const excluded = loadExcluded();
	if (exported) excluded.delete(section);
	else excluded.add(section);
	try {
		localStorage.setItem(EXCLUDED_KEY, JSON.stringify([...excluded]));
	} catch {
		/* quota exceeded or unavailable — ignore */
	}
}
