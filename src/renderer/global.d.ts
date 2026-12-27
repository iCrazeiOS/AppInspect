import type {
	AppSettings,
	Endpoint,
	FilePreviewContent,
	LibraryGraphData,
	SizeTreeNode,
	StringReferences
} from "../shared/types";
import type {
	AnalysisSummary,
	SectionName,
	ProgressPayload,
	AnalysisCompletePayload,
	AnalysisErrorPayload,
	DeferredProgressPayload,
	InvokeChannelMap,
	SearchableSection
} from "../shared/ipc-types";

export interface AppInspectAPI {
	/** Null when it is not a dyld_shared_cache, or could not be read. */
	listCacheImages(filePath: string): Promise<string[] | null>;
	analyseFile(filePath: string, images?: string[]): Promise<{ sessionId: string; result: AnalysisSummary } | null>;
	analyseBinary(
		sessionId: string,
		binaryIndex: number,
		cpuType?: number,
		cpuSubtype?: number
	): Promise<AnalysisSummary>;
	/** The `SectionData` for `joinJson`. Null when it could not be read. */
	getSectionData(sessionId: string, section: SectionName): Promise<string[] | null>;
	exportJSON(sessionId: string, sections?: SectionName[]): Promise<{ success: boolean; path?: string }>;
	exportHeaders(sessionId: string): Promise<{ success: boolean; path?: string; files?: number }>;
	exportAsar(sessionId: string): Promise<{ success: boolean; path?: string; files?: number; skipped?: number }>;
	savePNG(defaultName: string, data: Uint8Array): Promise<{ success: boolean; path?: string }>;
	openFilePicker(): Promise<string | null>;
	openFolderPicker(): Promise<string | null>;
	isSupportedFile(filePath: string): Promise<boolean>;
	getSettings(): Promise<AppSettings>;
	setSettings(settings: AppSettings): Promise<void>;
	getCacheInfo(): Promise<InvokeChannelMap["get-cache-info"]["result"]>;
	clearCache(): Promise<InvokeChannelMap["clear-cache"]["result"]>;
	/** `CrossBinarySearchResult[]` for `joinJson`. Null when the search failed. */
	searchAllBinaries(
		sessionId: string,
		query: string,
		section: SearchableSection,
		isRegex?: boolean,
		caseSensitive?: boolean
	): Promise<string[] | null>;
	closeSession(sessionId: string): Promise<void>;
	compareFiles(
		sessionId: string,
		oldPath: string,
		newPath: string
	): Promise<InvokeChannelMap["compare-files"]["result"]>;
	closeComparison(sessionId: string): Promise<void>;
	getLibraryGraph(sessionId: string): Promise<LibraryGraphData>;
	getStringReferences(sessionId: string): Promise<StringReferences>;
	getEndpoints(sessionId: string): Promise<Endpoint[]>;
	getSizeTree(sessionId: string): Promise<SizeTreeNode>;
	readHex(
		sessionId: string,
		offset: number,
		length: number
	): Promise<{ offset: number; length: number; data: number[]; fileSize: number } | null>;
	searchHex(
		sessionId: string,
		regionOffset: number,
		regionSize: number,
		pattern: number[],
		caseInsensitive?: boolean
	): Promise<{ matches: number[] } | null>;
	readAsarFile(
		sessionId: string,
		path: string,
		maxBytes?: number,
		includeImage?: boolean
	): Promise<FilePreviewContent | null>;
	openAsarFile(sessionId: string, path: string): Promise<void>;
	readFilePreview(
		sessionId: string,
		path: string,
		maxBytes?: number,
		includeImage?: boolean
	): Promise<FilePreviewContent | null>;
	showItemInFolder(filePath: string): Promise<void>;
	openFile(filePath: string): Promise<void>;
	getPlatform(): Promise<string>;
	getPathForFile(file: File): string;
	onProgress(cb: (data: ProgressPayload) => void): void;
	onComplete(cb: (data: AnalysisCompletePayload) => void): void;
	onError(cb: (data: AnalysisErrorPayload) => void): void;
	onDeferredProgress(cb: (data: DeferredProgressPayload) => void): void;
	onCloseActiveTab(cb: () => void): void;
	onOpenFile(cb: () => void): void;
	onOpenFolder(cb: () => void): void;
}

declare global {
	interface Window {
		api: AppInspectAPI;
	}
}
