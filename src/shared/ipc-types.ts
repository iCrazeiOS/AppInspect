// ── IPC channel definitions and payload types for AppInspect ──

import type { VersionDiff } from "./diff";
import type {
	AnalysisFailure,
	AnalysisResult,
	AppSettings,
	AsarEntry,
	BinaryHardening,
	ElectronInfo,
	Endpoint,
	FatArch,
	FileEntry,
	FilePreviewContent,
	HookInfo,
	LibraryGraphData,
	LinkedLibrary,
	LoadCommand,
	LocalisationString,
	MachOHeader,
	ObjCMetadata,
	PlistValue,
	SecurityFinding,
	SigningInfo,
	SizeBreakdown,
	SizeTreeNode,
	StringEntry,
	StringReferences,
	SwiftMetadata,
	SymbolEntry
} from "./types";

/**
 * The parts of a result the renderer keeps for each open file. Sections are fetched one at a
 * time through get-section-data, since a whole result can run to hundreds of megabytes.
 */
export type AnalysisSummary = Pick<AnalysisResult, "overview" | "headers" | "hooks" | "electron" | "errors"> & {
	/** Whether each section has data in this result; false hides its sidebar tab, unless it could not be read. */
	availableSections: Record<SectionName, boolean>;
};

// ── Section data returned by get-section-data ──

export interface OverviewSectionData {
	section: "overview";
	data: AnalysisResult["overview"] & { hooks: HookInfo; electron: ElectronInfo | null };
}

export interface StringsSectionData {
	section: "strings";
	data: {
		binary: StringEntry[];
		localisation: LocalisationString[];
	};
}

export interface HeadersSectionData {
	section: "headers";
	data: {
		machO: MachOHeader;
		fatArchs: FatArch[];
		loadCommands: LoadCommand[];
	};
}

export interface LibrariesSectionData {
	section: "libraries";
	data: LinkedLibrary[];
}

export interface SymbolsSectionData {
	section: "symbols";
	data: SymbolEntry[];
}

export interface ObjCSectionData {
	section: "objc";
	data: ObjCMetadata;
}

export interface SwiftSectionData {
	section: "swift";
	data: SwiftMetadata;
}

export interface EntitlementsSectionData {
	section: "entitlements";
	data: {
		entries: Record<string, unknown>;
		/** Raw XML plist exactly as embedded in the code signature, when present. */
		raw: string | null;
		signing: SigningInfo | null;
	};
}

export interface InfoPlistSectionData {
	section: "infoPlist";
	data: { [key: string]: PlistValue };
}

export interface ElectronSectionData {
	section: "electron";
	data: { info: ElectronInfo; files: AsarEntry[] };
}

export interface SecuritySectionData {
	section: "security";
	data: {
		findings: SecurityFinding[];
		hardening: BinaryHardening;
	};
}

export interface FilesSectionData {
	section: "files";
	data: FileEntry[];
}

export interface SizeSectionData {
	section: "size";
	data: SizeBreakdown;
}

export interface HooksSectionData {
	section: "hooks";
	data: HookInfo;
}

export type SectionData =
	| OverviewSectionData
	| StringsSectionData
	| HeadersSectionData
	| LibrariesSectionData
	| SymbolsSectionData
	| ObjCSectionData
	| SwiftSectionData
	| EntitlementsSectionData
	| InfoPlistSectionData
	| ElectronSectionData
	| SecuritySectionData
	| FilesSectionData
	| HooksSectionData
	| SizeSectionData;

export interface CrossBinarySearchResult {
	binaryIndex: number;
	binaryName: string;
	binaryType: string;
	match: string;
	/** Symbol type (exported/imported/local) — only present for symbols section results. */
	symbolType?: string;
	/** Descriptor address, which tells apart Swift types that share a name — only present for swift section results. */
	descriptorAddress?: string;
}

/** Sections search-all-binaries and the MCP search tool can search */
export const SEARCHABLE_SECTIONS = ["objc", "strings", "symbols", "libraries", "swift"] as const;

export type SearchableSection = (typeof SEARCHABLE_SECTIONS)[number];

export type SectionName = SectionData["section"];

export const SECTION_NAMES = [
	"overview",
	"strings",
	"headers",
	"libraries",
	"symbols",
	"objc",
	"swift",
	"entitlements",
	"infoPlist",
	"electron",
	"hooks",
	"security",
	"files",
	"size"
] as const satisfies readonly SectionName[];

// ── Invoke channels (renderer -> main) ──

export type InvokeChannelMap = {
	"list-cache-images": {
		params: { path: string };
		/** Install paths. Null when it is not a dyld_shared_cache, or could not be read: `analyse-file` says why. */
		result: string[] | null;
	};
	"analyse-file": {
		/** `images` of a dyld_shared_cache, by install path. */
		params: { path: string; images?: string[] };
		/** Null when the analysis failed. */
		result: { sessionId: string; result: AnalysisSummary } | null;
	};
	"get-section-data": {
		params: { sessionId: string; section: SectionName };
		/** The `SectionData` for `joinJson`. Null when it could not be read. */
		result: string[] | null;
	};
	"save-png": {
		params: { defaultName: string; data: Uint8Array };
		result: { success: boolean; path?: string };
	};
	"export-json": {
		params: { sessionId: string; sections?: SectionName[] };
		result: { success: boolean; path?: string };
	};
	"export-headers": {
		params: { sessionId: string };
		result: { success: boolean; path?: string; files?: number };
	};
	"export-asar": {
		params: { sessionId: string };
		result: { success: boolean; path?: string; files?: number; skipped?: number };
	};
	"open-file-picker": {
		params: { mode?: "file" | "folder" } | undefined;
		result: string | null;
	};
	"is-supported-file": {
		params: { path: string };
		result: boolean;
	};
	"analyse-binary": {
		params: { sessionId: string; binaryIndex: number; cpuType?: number; cpuSubtype?: number };
		/** Null when the analysis failed. */
		result: AnalysisSummary | null;
	};
	"search-all-binaries": {
		params: {
			sessionId: string;
			query: string;
			section: SearchableSection;
			isRegex?: boolean;
			caseSensitive?: boolean;
		};
		/** `CrossBinarySearchResult[]` for `joinJson`. Null when the search failed. */
		result: string[] | null;
	};
	"close-session": {
		params: { sessionId: string };
		result: undefined;
	};
	"compare-files": {
		params: {
			/** The open file the comparison belongs to. */
			sessionId: string;
			/** Open files, or any others, which are then analysed in the background. */
			oldPath: string;
			newPath: string;
		};
		/** Null when a later comparison for the same open file replaced this one. */
		result: { diff: VersionDiff } | { error: string } | null;
	};
	"close-comparison": {
		params: { sessionId: string };
		result: undefined;
	};
	"get-library-graph": {
		params: { sessionId: string };
		result: LibraryGraphData;
	};
	"get-string-references": {
		params: { sessionId: string };
		result: StringReferences;
	};
	"get-endpoints": {
		params: { sessionId: string };
		result: Endpoint[];
	};
	"get-size-tree": {
		params: { sessionId: string };
		result: SizeTreeNode;
	};
	"get-settings": {
		params: undefined;
		result: AppSettings;
	};
	"set-settings": {
		params: AppSettings;
		result: undefined;
	};
	"get-cache-info": {
		params: undefined;
		result: {
			path: string;
			entryCount: number;
			totalBytes: number;
			/** Entries a clear would remove right now. */
			clearableEntries: number;
			keptInUse: number;
			/** `-tmp-` entries kept because an extraction may still be writing to them. */
			keptRecentTemp: number;
		};
	};
	"clear-cache": {
		params: undefined;
		result: {
			cleared: boolean;
			entryCount: number;
			removedEntries: number;
			removedBytes: number;
			keptInUse: number;
			keptRecentTemp: number;
			failed: number;
		};
	};
	"read-hex": {
		params: { sessionId: string; offset: number; length: number };
		result: { offset: number; length: number; data: number[]; fileSize: number } | null;
	};
	"read-asar-file": {
		params: { sessionId: string; path: string; maxBytes?: number; includeImage?: boolean };
		result: FilePreviewContent | null;
	};
	"open-asar-file": {
		params: { sessionId: string; path: string };
		result: undefined;
	};
	"read-file-preview": {
		params: { sessionId: string; path: string; maxBytes?: number; includeImage?: boolean };
		result: FilePreviewContent | null;
	};
	"search-hex": {
		params: {
			sessionId: string;
			regionOffset: number;
			regionSize: number;
			pattern: number[];
			caseInsensitive?: boolean;
		};
		result: { matches: number[] } | null;
	};
	"show-item-in-folder": {
		params: { path: string };
		result: undefined;
	};
	"open-file": {
		params: { path: string };
		result: undefined;
	};
	"get-platform": {
		params: undefined;
		result: NodeJS.Platform;
	};
};

// ── Send channels (main -> renderer) ──

export interface ProgressPayload {
	sessionId: string;
	phase: string;
	percent: number;
	message: string;
}

export interface AnalysisCompletePayload {
	sessionId: string;
}

export interface AnalysisErrorPayload {
	sessionId: string;
	message: string;
}

export interface DeferredProgressPayload {
	sessionId: string;
	phase: string;
	/** Scan progress from 0 to 100. */
	percent: number;
	/** Strings added or changed since the previous update. */
	strings: StringEntry[];
	/** Sections whose data changed and should be refreshed if already shown. */
	sections: SectionName[];
	/** True once deferred background work has finished. */
	done: boolean;
	/** Everything that could not be read, once done. */
	errors?: AnalysisFailure[];
}
