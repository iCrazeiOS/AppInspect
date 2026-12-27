import { contextBridge, ipcRenderer, webUtils } from "electron";
import type { DeferredProgressPayload, SearchableSection, SectionName } from "../shared/ipc-types";
import type { AppSettings } from "../shared/types";

contextBridge.exposeInMainWorld("api", {
	listCacheImages: (filePath: string) => ipcRenderer.invoke("list-cache-images", { path: filePath }),
	analyseFile: (filePath: string, images?: string[]) =>
		ipcRenderer.invoke("analyse-file", { path: filePath, images }),
	analyseBinary: (sessionId: string, binaryIndex: number, cpuType?: number, cpuSubtype?: number) =>
		ipcRenderer.invoke("analyse-binary", { sessionId, binaryIndex, cpuType, cpuSubtype }),
	getSectionData: (sessionId: string, section: SectionName) =>
		ipcRenderer.invoke("get-section-data", { sessionId, section }),
	savePNG: (defaultName: string, data: Uint8Array) => ipcRenderer.invoke("save-png", { defaultName, data }),
	exportJSON: (sessionId: string, sections?: SectionName[]) =>
		ipcRenderer.invoke("export-json", { sessionId, sections }),
	exportHeaders: (sessionId: string) => ipcRenderer.invoke("export-headers", { sessionId }),
	exportAsar: (sessionId: string) => ipcRenderer.invoke("export-asar", { sessionId }),
	openFilePicker: () => ipcRenderer.invoke("open-file-picker", { mode: "file" }),
	openFolderPicker: () => ipcRenderer.invoke("open-file-picker", { mode: "folder" }),
	isSupportedFile: (filePath: string) => ipcRenderer.invoke("is-supported-file", { path: filePath }),
	getSettings: () => ipcRenderer.invoke("get-settings"),
	setSettings: (settings: AppSettings) => ipcRenderer.invoke("set-settings", settings),
	getCacheInfo: () => ipcRenderer.invoke("get-cache-info"),
	clearCache: () => ipcRenderer.invoke("clear-cache"),
	searchAllBinaries: (
		sessionId: string,
		query: string,
		section: SearchableSection,
		isRegex?: boolean,
		caseSensitive?: boolean
	) =>
		ipcRenderer.invoke("search-all-binaries", {
			sessionId,
			query,
			section,
			isRegex,
			caseSensitive
		}),
	closeSession: (sessionId: string) => ipcRenderer.invoke("close-session", { sessionId }),
	compareFiles: (sessionId: string, oldPath: string, newPath: string) =>
		ipcRenderer.invoke("compare-files", { sessionId, oldPath, newPath }),
	closeComparison: (sessionId: string) => ipcRenderer.invoke("close-comparison", { sessionId }),
	getLibraryGraph: (sessionId: string) => ipcRenderer.invoke("get-library-graph", { sessionId }),
	getStringReferences: (sessionId: string) => ipcRenderer.invoke("get-string-references", { sessionId }),
	getEndpoints: (sessionId: string) => ipcRenderer.invoke("get-endpoints", { sessionId }),
	getSizeTree: (sessionId: string) => ipcRenderer.invoke("get-size-tree", { sessionId }),
	readHex: (sessionId: string, offset: number, length: number) =>
		ipcRenderer.invoke("read-hex", { sessionId, offset, length }),
	readAsarFile: (sessionId: string, path: string, maxBytes?: number, includeImage?: boolean) =>
		ipcRenderer.invoke("read-asar-file", { sessionId, path, maxBytes, includeImage }),
	openAsarFile: (sessionId: string, path: string) => ipcRenderer.invoke("open-asar-file", { sessionId, path }),
	readFilePreview: (sessionId: string, path: string, maxBytes?: number, includeImage?: boolean) =>
		ipcRenderer.invoke("read-file-preview", { sessionId, path, maxBytes, includeImage }),
	searchHex: (
		sessionId: string,
		regionOffset: number,
		regionSize: number,
		pattern: number[],
		caseInsensitive?: boolean
	) =>
		ipcRenderer.invoke("search-hex", {
			sessionId,
			regionOffset,
			regionSize,
			pattern,
			caseInsensitive
		}),
	showItemInFolder: (filePath: string) => ipcRenderer.invoke("show-item-in-folder", { path: filePath }),
	openFile: (filePath: string) => ipcRenderer.invoke("open-file", { path: filePath }),
	getPlatform: () => ipcRenderer.invoke("get-platform"),
	getPathForFile: (file: File) => webUtils.getPathForFile(file),
	onProgress: (cb: (data: { sessionId: string; phase: string; percent: number; message: string }) => void) => {
		ipcRenderer.on("update-progress", (_event, data) => cb(data));
	},
	onComplete: (cb: (data: { sessionId: string }) => void) => {
		ipcRenderer.on("analysis-complete", (_event, data) => cb(data));
	},
	onError: (cb: (data: { sessionId: string; message: string }) => void) => {
		ipcRenderer.on("analysis-error", (_event, data) => cb(data));
	},
	onDeferredProgress: (cb: (data: DeferredProgressPayload) => void) => {
		ipcRenderer.on("deferred-progress", (_event, data) => cb(data));
	},
	onCloseActiveTab: (cb: () => void) => {
		ipcRenderer.on("close-active-tab", () => cb());
	},
	onOpenFile: (cb: () => void) => {
		ipcRenderer.on("open-file-menu", () => cb());
	},
	onOpenFolder: (cb: () => void) => {
		ipcRenderer.on("open-folder-menu", () => cb());
	}
});
