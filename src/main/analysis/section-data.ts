/** What each section of a result holds, for the GUI and the MCP server. */

import { entitlementsToObject } from "../../shared/entitlements";
import type { SectionData, SectionName } from "../../shared/ipc-types";
import type { AnalysisFailure, AnalysisResult } from "../../shared/types";

type DataOf<S extends SectionName> = Extract<SectionData, { section: S }>["data"];

const READERS: {
	[S in Exclude<SectionName, "electron">]: (result: AnalysisResult) => DataOf<S>;
} & { electron: (result: AnalysisResult) => AnalysisResult["electron"] } = {
	overview: ({ overview, hooks, electron }) => ({ ...overview, hooks, electron }),
	strings: ({ strings, localisationStrings }) => ({ binary: strings, localisation: localisationStrings }),
	headers: ({ headers }) => headers,
	libraries: ({ libraries }) => libraries,
	symbols: ({ symbols }) => symbols,
	objc: ({ objc }) => objc,
	swift: ({ swift }) => swift,
	entitlements: ({ entitlements, entitlementsRaw, signing }) => ({
		entries: entitlementsToObject(entitlements),
		raw: entitlementsRaw,
		signing
	}),
	infoPlist: ({ infoPlist }) => infoPlist,
	electron: ({ electron }) => electron,
	hooks: ({ hooks }) => hooks,
	security: ({ security }) => security,
	files: ({ files }) => files,
	size: ({ size }) => size
};

/** What could not be read of a section. */
export function getSectionErrors({ errors }: AnalysisResult, section: SectionName): AnalysisFailure[] {
	return errors.filter(({ sections }) => sections.includes(section));
}

export function getSectionData<S extends SectionName>(
	result: AnalysisResult,
	section: S
): ReturnType<(typeof READERS)[S]> {
	const read = READERS[section] as ((result: AnalysisResult) => ReturnType<(typeof READERS)[S]>) | undefined;
	if (!read) throw new Error(`Unknown section: ${section}`);
	return read(result);
}
