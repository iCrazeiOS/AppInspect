/**
 * JSON Export
 *
 * Serializes analysis data as JSON with metadata wrapper.
 * Supports full export or export filtered to chosen sections.
 */

import type { SectionName } from "../../shared/ipc-types";
import { jsonChunks } from "../../shared/json";
import type { AnalysisResult } from "../../shared/types";

/** Result fields that belong to a section but are stored beside it */
const COMPANION_FIELDS: Partial<Record<SectionName, keyof AnalysisResult>> = {
	strings: "localisationStrings",
	entitlements: "entitlementsRaw"
};

/**
 * App version for the export wrapper: the bundle's short version string, then
 * its build number, then a DEB package version.
 */
function appVersion(result: AnalysisResult): string {
	const candidates = [
		result.infoPlist?.CFBundleShortVersionString,
		result.infoPlist?.CFBundleVersion,
		result.overview?.debControl?.version
	];
	for (const candidate of candidates) {
		if (typeof candidate === "string" && candidate.trim() !== "") return candidate;
	}
	return "Unknown";
}

/**
 * Serialize analysis data as JSON, in pieces to be written one after another.
 *
 * @param result - The full analysis result
 * @param sections - If specified, include only these sections' data. If omitted, export everything.
 * @param isPretty - Whether to indent the output
 * @returns Pieces of the JSON text with metadata wrapper
 */
export function exportAnalysisChunks(
	result: AnalysisResult,
	sections?: SectionName[],
	isPretty = true
): Generator<string> {
	const appName = result.overview?.ipa?.appName ?? "Unknown";

	let data: Record<string, unknown>;

	if (!sections || sections.length === 0) {
		// Export everything
		data = { ...result } as Record<string, unknown>;
	} else {
		// Export only requested sections
		data = {};
		for (const section of sections) {
			data[section] = result[section];
			const companion = COMPANION_FIELDS[section];
			if (companion) data[companion] = result[companion];
		}
	}

	const wrapper = {
		exportedAt: new Date().toISOString(),
		appName,
		version: appVersion(result),
		data
	};

	return jsonChunks(wrapper, isPretty);
}

/** `exportAnalysisChunks` as one string. */
export function exportAnalysis(result: AnalysisResult, sections?: SectionName[]): string {
	return [...exportAnalysisChunks(result, sections)].join("");
}
