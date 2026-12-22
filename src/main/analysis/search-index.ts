/**
 * Cross-binary search types.
 *
 * Lightweight per-binary name index consumed by AnalysisSession.searchAllBinaries.
 */

export interface BinarySearchIndex {
	objc: string[];
	strings: string[];
	symbols: string[];
	symbolTypes: string[];
	libraries: string[];
	swift: string[];
	/** Descriptor address of each `swift` entry. */
	swiftAddresses: (string | undefined)[];
}

export type { CrossBinarySearchResult, SearchableSection } from "../../shared/ipc-types";
