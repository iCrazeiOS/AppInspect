import type { SectionName } from "../../shared/ipc-types";
import { MH_DYLIB } from "../../shared/macho";
import type { AnalysisResult } from "../../shared/types";

/** Sections that have data worth showing for the given result. Others are hidden in the sidebar. */
export function sectionAvailability(result: AnalysisResult): Record<SectionName, boolean> {
	const {
		overview,
		swift,
		objc,
		entitlements,
		entitlementsRaw,
		signing,
		infoPlist,
		electron,
		hooks,
		files,
		libraries,
		symbols
	} = result;
	const hasHooks =
		hooks.frameworks.length > 0 ||
		hooks.hookedClasses.length > 0 ||
		hooks.targetBundles.length > 0 ||
		hooks.hookSymbols.length > 0;
	return {
		overview: true,
		strings: true,
		headers: true,
		libraries: libraries.length > 0,
		symbols: symbols.length > 0,
		objc: objc.classes.length > 0 || objc.categories.length > 0 || objc.protocols.length > 0,
		swift: swift.present || swift.types.length > 0 || swift.protocols.length > 0,
		entitlements: entitlements.length > 0 || Boolean(entitlementsRaw) || signing !== null,
		infoPlist: Object.keys(infoPlist).length > 0,
		electron: electron != null,
		hooks: overview.header.filetype === MH_DYLIB && hasHooks,
		security: true,
		files: files.length > 0,
		size: true
	};
}
