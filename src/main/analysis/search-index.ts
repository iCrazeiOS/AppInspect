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
}

export type { SearchableSection } from "../../shared/ipc-types";

export interface CrossBinarySearchResult {
	binaryIndex: number;
	binaryName: string;
	binaryType: string;
	match: string;
	symbolType?: string;
}
