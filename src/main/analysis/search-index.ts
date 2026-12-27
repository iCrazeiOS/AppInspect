/**
 * Cross-binary search types.
 *
 * Lightweight per-binary name index consumed by AnalysisSession.searchAllBinaries.
 */

import type { ObjCCategory, ObjCClass } from "../../shared/types";

interface IndexedMethod {
	/** `Class`, or `Class(Category)` */
	owner: string;
	selector: string;
	isClassMethod: boolean;
}

export interface BinarySearchIndex {
	objc: string[];
	objcMethods: IndexedMethod[];
	strings: string[];
	symbols: string[];
	symbolTypes: string[];
	libraries: string[];
	swift: string[];
	/** Descriptor address of each `swift` entry. */
	swiftAddresses: (string | undefined)[];
}

/** The methods that classes and categories implement. */
export function listMethods({
	classes,
	categories
}: {
	classes: readonly ObjCClass[];
	categories: readonly ObjCCategory[];
}): IndexedMethod[] {
	const methodsOf = (owner: string, { methods }: ObjCClass | ObjCCategory): IndexedMethod[] =>
		methods
			.filter(({ selector }) => selector)
			.map(({ selector, _isClassMethod }) => ({ owner, selector, isClassMethod: !!_isClassMethod }));
	return [
		...classes.flatMap((cls) => methodsOf(cls.name, cls)),
		...categories.flatMap((category) => methodsOf(`${category.className}(${category.name})`, category))
	];
}

export type { CrossBinarySearchResult, SearchableSection } from "../../shared/ipc-types";
