/**
 * IPC Handlers
 *
 * Registers all Electron IPC handlers for the main process.
 * Bridges renderer requests to the analysis orchestrator.
 */

import { writeFileSync } from "node:fs";
import path from "node:path";
import { BrowserWindow, dialog, type IpcMainInvokeEvent, ipcMain, shell } from "electron";
import { entitlementsToObject } from "../../shared/entitlements";
import { FILE_PREVIEW_BYTES } from "../../shared/file-preview";
import { formatCount, formatSize } from "../../shared/format";
import type { AnalysisSummary, InvokeChannelMap, SectionName } from "../../shared/ipc-types";
import { bigintReplacer } from "../../shared/json";
import type { AnalysisResult, AppSettings } from "../../shared/types";
import { clearCache, getCacheInfo } from "../analysis/cache";
import type { SearchableSection } from "../analysis/orchestrator";
import { AnalysisSession, Comparisons, isSupportedFile } from "../analysis/orchestrator";
import { sectionAvailability } from "../analysis/section-availability";
import { buildHeaders } from "../export/headers";
import { exportAnalysisChunks } from "../export/json";
import { loadSettings, saveSettings } from "../settings";
import { isInsideAny } from "../util/safe-path";
import { writeFileChunks } from "../util/write-chunks";

/**
 * Deep-clone an object, converting all BigInt values to numbers.
 * This is necessary because Electron's structured clone for IPC
 * does not support BigInt.
 */
function sanitizeBigInts<T>(obj: T): T {
	return JSON.parse(JSON.stringify(obj, bigintReplacer)) as T;
}

function summarise(result: AnalysisResult): AnalysisSummary {
	const { overview, headers, hooks, electron } = result;
	return sanitizeBigInts({ overview, headers, hooks, electron, availableSections: sectionAvailability(result) });
}

const sessions = new Map<string, AnalysisSession>();
const comparisons = new Comparisons((path) => sessions.get(path));

function getSession(sessionId: string): AnalysisSession {
	const session = sessions.get(sessionId);
	if (!session) throw new Error(`No session for ${sessionId}. Analyse a file first.`);
	return session;
}

function closeSession(sessionId: string): void {
	const session = sessions.get(sessionId);
	sessions.delete(sessionId);
	comparisons.close(sessionId);
	// Another file may be being compared with this one
	if (session) comparisons.disposeWhenIdle(session);
}

/** Stop background work for every open file, e.g. when the window closes or the app quits. */
export function disposeAllSessions(): void {
	for (const sessionId of [...sessions.keys()]) closeSession(sessionId);
	comparisons.disposeAll();
}

/** True when the path belongs to one of the loaded sessions. */
function isKnownPath(candidate: string): boolean {
	for (const session of sessions.values()) {
		if (isInsideAny(session.getAllowedOpenRoots(), candidate)) return true;
	}
	return false;
}

/** Cache directories read by any open session or comparison. Never clear these. */
function inUseCacheDirs(): Set<string> {
	const dirs = new Set<string>();
	for (const session of [...sessions.values(), ...comparisons.getSessions()]) {
		for (const dir of session.getCacheDirs()) dirs.add(path.resolve(dir));
	}
	return dirs;
}

/** First eight bytes of every PNG file. */
const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

/** The window whose renderer sent this IPC call (dialogs are parented to it). */
function senderWindow(event: IpcMainInvokeEvent): BrowserWindow {
	const win = BrowserWindow.fromWebContents(event.sender);
	if (!win) throw new Error("IPC sender has no window");
	return win;
}

export function registerIPCHandlers(): void {
	// ── analyse-file (unified: IPA, Mach-O, or DEB) ──
	ipcMain.handle("analyse-file", async (event, args: { path: string }) => {
		const sessionId = args.path;
		try {
			const session = new AnalysisSession();
			// The GUI renders the Overview summary first; the expensive inline
			// Swift string scan runs after the response and is awaited by
			// get-section-data/export/binary-switch consumers.
			session.setDeferredInlineStrings(true);
			session.setDeferredProgressListener((progress) => {
				event.sender.send("deferred-progress", { sessionId, ...progress });
			});
			sessions.set(sessionId, session);
			comparisons.noteOpening(session, args.path);
			const result = await session.analyseFile(args.path, (phase, percent) => {
				event.sender.send("update-progress", {
					sessionId,
					phase,
					percent,
					message: phase
				});
			});

			const summary = summarise(result);
			event.sender.send("analysis-complete", { sessionId });
			session.startDeferredWork();
			return { sessionId, result: summary };
		} catch (err) {
			const message = err instanceof Error ? err.message : String(err);
			event.sender.send("analysis-error", { sessionId, message });
			return null;
		}
	});

	// ── analyse-binary ──
	ipcMain.handle(
		"analyse-binary",
		async (event, args: { sessionId: string; binaryIndex: number; cpuType?: number; cpuSubtype?: number }) => {
			const { sessionId } = args;
			try {
				const session = getSession(sessionId);
				const result = await session.analyseBinary(
					args.binaryIndex,
					(phase, percent) => {
						event.sender.send("update-progress", {
							sessionId,
							phase,
							percent,
							message: phase
						});
					},
					args.cpuType,
					args.cpuSubtype
				);

				const summary = summarise(result);
				event.sender.send("analysis-complete", { sessionId });
				session.startDeferredWork();
				return summary;
			} catch (err) {
				const message = err instanceof Error ? err.message : String(err);
				event.sender.send("analysis-error", { sessionId, message });
				return null;
			}
		}
	);

	// ── get-section-data ──
	ipcMain.handle("get-section-data", async (event, args: { sessionId: string; section: SectionName }) => {
		const { sessionId } = args;
		try {
			const session = getSession(sessionId);
			const { section } = args;
			// Deferred inline Swift strings are merged into the result as they are found;
			// return what is known now and let deferred-progress update shown sections.
			const cached = session.getResult();
			if (!cached) {
				throw new Error("No analysis result available");
			}

			switch (section) {
				case "overview":
					return sanitizeBigInts({
						section: "overview",
						data: {
							...cached.overview,
							hooks: cached.hooks,
							electron: cached.electron
						}
					});
				case "strings":
					return sanitizeBigInts({
						section: "strings",
						data: {
							binary: cached.strings,
							localisation: cached.localisationStrings ?? []
						}
					});
				case "headers":
					return sanitizeBigInts({
						section: "headers",
						data: cached.headers
					});
				case "libraries":
					return sanitizeBigInts({
						section: "libraries",
						data: cached.libraries
					});
				case "symbols":
					return sanitizeBigInts({
						section: "symbols",
						data: cached.symbols
					});
				case "swift":
					return sanitizeBigInts({
						section: "swift",
						data: cached.swift
					});
				case "objc":
					return sanitizeBigInts({
						section: "objc",
						data: cached.objc
					});
				case "entitlements":
					return sanitizeBigInts({
						section: "entitlements",
						data: {
							entries: entitlementsToObject(cached.entitlements),
							raw: cached.entitlementsRaw
						}
					});
				case "infoPlist":
					return sanitizeBigInts({
						section: "infoPlist",
						data: cached.infoPlist
					});
				case "electron":
					if (!cached.electron) throw new Error("No Electron bundle in this analysis");
					return sanitizeBigInts({
						section: "electron",
						data: { info: cached.electron, files: session.getAsarTree() }
					});
				case "security":
					return sanitizeBigInts({
						section: "security",
						data: cached.security
					});
				case "files":
					return sanitizeBigInts({
						section: "files",
						data: cached.files
					});
				case "hooks":
					return sanitizeBigInts({
						section: "hooks",
						data: cached.hooks
					});
				case "size":
					return sanitizeBigInts({
						section: "size",
						data: cached.size
					});
				default:
					throw new Error(`Unknown section: ${section}`);
			}
		} catch (err) {
			const message = err instanceof Error ? err.message : String(err);
			event.sender.send("analysis-error", { sessionId, message });
			return null;
		}
	});

	// ── search-all-binaries ──
	ipcMain.handle(
		"search-all-binaries",
		async (
			event,
			args: {
				sessionId: string;
				query: string;
				section: SearchableSection;
				isRegex?: boolean;
				caseSensitive?: boolean;
			}
		) => {
			const { sessionId } = args;
			try {
				const session = getSession(sessionId);
				const results = await session.searchAllBinaries(
					args.query,
					args.section,
					(phase, percent) => {
						event.sender.send("update-progress", {
							sessionId,
							phase,
							percent,
							message: phase
						});
					},
					args.isRegex,
					args.caseSensitive
				);
				// Clears the tab's loading state set by the indexing progress events
				event.sender.send("analysis-complete", { sessionId });
				return results;
			} catch (err) {
				const message = err instanceof Error ? err.message : String(err);
				event.sender.send("analysis-error", { sessionId, message });
				return [];
			}
		}
	);

	// ── compare-files ──
	ipcMain.handle(
		"compare-files",
		async (
			event,
			args: InvokeChannelMap["compare-files"]["params"]
		): Promise<InvokeChannelMap["compare-files"]["result"]> => {
			const { sessionId } = args;
			try {
				const diff = await comparisons.compare(args, (phase, percent) => {
					event.sender.send("update-progress", { sessionId, phase, percent, message: phase });
				});
				if (!diff) return null;
				event.sender.send("analysis-complete", { sessionId });
				return { diff };
			} catch (err) {
				// The Compare tab shows the message in place of the result
				event.sender.send("analysis-complete", { sessionId });
				return { error: err instanceof Error ? err.message : String(err) };
			}
		}
	);

	// ── close-comparison ──
	ipcMain.handle("close-comparison", (event, args: { sessionId: string }) => {
		comparisons.close(args.sessionId);
		// Clears the loading state set by a comparison this stopped
		event.sender.send("analysis-complete", { sessionId: args.sessionId });
	});

	// ── get-library-graph ──
	ipcMain.handle("get-library-graph", async (_event, args: { sessionId: string }) => {
		const session = getSession(args.sessionId);
		return sanitizeBigInts(await session.getLibraryGraph());
	});

	// ── get-size-tree ──
	ipcMain.handle("get-size-tree", async (_event, args: { sessionId: string }) => {
		const session = getSession(args.sessionId);
		return session.getSizeTree();
	});

	// ── read-hex ──
	ipcMain.handle("read-hex", (event, args: { sessionId: string; offset: number; length: number }) => {
		try {
			const session = getSession(args.sessionId);
			return session.readHex(args.offset, args.length);
		} catch (err) {
			const message = err instanceof Error ? err.message : String(err);
			event.sender.send("analysis-error", { sessionId: args.sessionId, message });
			return null;
		}
	});

	// ── read-asar-file ──
	ipcMain.handle(
		"read-asar-file",
		(event, args: { sessionId: string; path: string; maxBytes?: number; includeImage?: boolean }) => {
			try {
				const session = getSession(args.sessionId);
				return session.readAsarFile(args.path, args.maxBytes ?? FILE_PREVIEW_BYTES, args.includeImage === true);
			} catch (err) {
				const message = err instanceof Error ? err.message : String(err);
				event.sender.send("analysis-error", { sessionId: args.sessionId, message });
				return null;
			}
		}
	);

	// ── open-asar-file ──
	ipcMain.handle("open-asar-file", async (event, args: { sessionId: string; path: string }) => {
		try {
			const target = getSession(args.sessionId).extractAsarFile(args.path);
			if (target) await shell.openPath(target);
		} catch (err) {
			const message = err instanceof Error ? err.message : String(err);
			event.sender.send("analysis-error", { sessionId: args.sessionId, message });
		}
	});

	// ── read-file-preview ──
	ipcMain.handle(
		"read-file-preview",
		(event, args: { sessionId: string; path: string; maxBytes?: number; includeImage?: boolean }) => {
			try {
				const session = getSession(args.sessionId);
				return session.readWorkspaceFile(
					args.path,
					args.maxBytes ?? FILE_PREVIEW_BYTES,
					args.includeImage === true
				);
			} catch (err) {
				const message = err instanceof Error ? err.message : String(err);
				event.sender.send("analysis-error", { sessionId: args.sessionId, message });
				return null;
			}
		}
	);

	// ── search-hex ──
	ipcMain.handle(
		"search-hex",
		(
			event,
			args: {
				sessionId: string;
				regionOffset: number;
				regionSize: number;
				pattern: number[];
				caseInsensitive?: boolean;
			}
		) => {
			try {
				const session = getSession(args.sessionId);
				return session.searchHex(args.regionOffset, args.regionSize, args.pattern, args.caseInsensitive);
			} catch (err) {
				const message = err instanceof Error ? err.message : String(err);
				event.sender.send("analysis-error", { sessionId: args.sessionId, message });
				return null;
			}
		}
	);

	// ── export-json ──
	ipcMain.handle("export-json", async (event, args: { sessionId: string; sections?: SectionName[] }) => {
		const { sessionId } = args;
		try {
			const session = getSession(sessionId);
			await session.ensureComplete();
			const cached = session.getResult();
			if (!cached) {
				throw new Error("No analysis result available");
			}

			// Build filename from app/input name + active binary
			const appName = cached.overview?.ipa?.appName;
			const inputFile = cached.overview?.filePath;
			const inputName =
				appName ?? (inputFile ? path.basename(inputFile, path.extname(inputFile)) : null) ?? "appinspect";
			const binaryName = session.getActiveBinaryName();
			const needsBinarySuffix = binaryName && binaryName !== appName && binaryName !== inputName;
			const defaultPath = needsBinarySuffix
				? `${inputName}-${binaryName}-export.json`
				: `${inputName}-export.json`;

			const { canceled, filePath } = await dialog.showSaveDialog(senderWindow(event), {
				defaultPath,
				filters: [{ name: "JSON", extensions: ["json"] }]
			});

			if (canceled || !filePath) {
				return { success: false };
			}

			writeFileChunks(filePath, exportAnalysisChunks(cached, args.sections));
			return { success: true, path: filePath };
		} catch (err) {
			const message = err instanceof Error ? err.message : String(err);
			event.sender.send("analysis-error", { sessionId, message });
			return { success: false };
		}
	});

	// ── export-headers ──
	ipcMain.handle("export-headers", async (event, args: { sessionId: string }) => {
		const { sessionId } = args;
		try {
			const session = getSession(sessionId);
			await session.ensureComplete();
			const cached = session.getResult();
			if (!cached) {
				throw new Error("No analysis result available");
			}

			const { canceled, filePaths } = await dialog.showOpenDialog(senderWindow(event), {
				title: "Export Headers",
				message:
					"Choose a folder for the generated header files. Existing files with the same names are overwritten.",
				buttonLabel: "Export",
				properties: ["openDirectory", "createDirectory", "promptToCreate"]
			});

			const outputDir = filePaths[0];
			if (canceled || !outputDir) {
				return { success: false };
			}

			const files = buildHeaders({
				...cached.objc,
				binaryName: session.getActiveBinaryName()
			});

			for (const file of files) {
				writeFileSync(path.join(outputDir, file.name), file.content, "utf-8");
			}

			return { success: true, path: outputDir, files: files.length };
		} catch (err) {
			const message = err instanceof Error ? err.message : String(err);
			event.sender.send("analysis-error", { sessionId, message });
			return { success: false };
		}
	});

	// ── export-asar ──
	ipcMain.handle("export-asar", async (event, args: { sessionId: string }) => {
		const { sessionId } = args;
		try {
			const session = getSession(sessionId);
			if (!session.hasAsarArchive()) {
				throw new Error("No readable app.asar archive available");
			}

			const { canceled, filePaths } = await dialog.showOpenDialog(senderWindow(event), {
				title: "Export app.asar",
				message: "Choose a folder to extract app.asar into. Files with the same paths are overwritten.",
				buttonLabel: "Export",
				properties: ["openDirectory", "createDirectory", "promptToCreate"]
			});

			const outputDir = filePaths[0];
			if (canceled || !outputDir) {
				return { success: false };
			}

			const { files, skipped } = session.exportAsar(outputDir);
			return { success: true, path: outputDir, files, skipped };
		} catch (err) {
			const message = err instanceof Error ? err.message : String(err);
			event.sender.send("analysis-error", { sessionId, message });
			return { success: false };
		}
	});

	// ── save-png ──
	ipcMain.handle("save-png", async (event, args: { defaultName: string; data: Uint8Array }) => {
		const data = Buffer.from(args.data);
		if (!data.subarray(0, PNG_SIGNATURE.length).equals(PNG_SIGNATURE)) {
			throw new Error("Refusing to save: data is not a PNG");
		}
		// The renderer only suggests a name; never let it pick the directory
		const defaultPath = `${path.basename(args.defaultName).replace(/\.png$/i, "")}.png`;
		const { canceled, filePath } = await dialog.showSaveDialog(senderWindow(event), {
			defaultPath,
			filters: [{ name: "PNG image", extensions: ["png"] }]
		});
		if (canceled || !filePath) return { success: false };
		writeFileSync(filePath, data);
		return { success: true, path: filePath };
	});

	// ── close-session ──
	ipcMain.handle("close-session", (_event, args: { sessionId: string }) => {
		closeSession(args.sessionId);
	});

	// ── get-settings ──
	ipcMain.handle("get-settings", () => {
		return loadSettings();
	});

	// ── set-settings ──
	ipcMain.handle("set-settings", (_event, settings: AppSettings) => {
		saveSettings(settings);
	});

	// ── get-cache-info ──
	ipcMain.handle("get-cache-info", async () => {
		const info = await getCacheInfo();
		const { removedEntries, keptInUse, keptRecentTemp } = await clearCache({
			inUse: inUseCacheDirs,
			dryRun: true
		});
		return { ...info, clearableEntries: removedEntries, keptInUse, keptRecentTemp };
	});

	// ── clear-cache ──
	ipcMain.handle("clear-cache", async (event) => {
		const none = {
			cleared: false,
			entryCount: 0,
			removedEntries: 0,
			removedBytes: 0,
			keptInUse: 0,
			keptRecentTemp: 0,
			failed: 0
		};
		try {
			const { entryCount } = await getCacheInfo();
			if (entryCount === 0) return none;

			// Re-read the in-use set on every removal: a file may be opened while the dialog is up.
			const options = { inUse: inUseCacheDirs };
			const preview = await clearCache({ ...options, dryRun: true });
			if (preview.removedEntries === 0) return { ...none, entryCount, keptInUse: preview.keptInUse };

			const { response } = await dialog.showMessageBox(senderWindow(event), {
				type: "warning",
				title: "Clear cache",
				message: `Clear ${formatSize(preview.removedBytes)} of cached data?`,
				detail:
					`${formatCount(preview.removedEntries, "entry", "entries")} will be removed.` +
					(preview.keptInUse
						? ` ${formatCount(preview.keptInUse, "entry", "entries")} used by open files will be kept.`
						: "") +
					"\n\nFiles are extracted again the next time you open them.",
				buttons: ["Cancel", "Clear cache"],
				defaultId: 1,
				cancelId: 0,
				noLink: true
			});
			if (response !== 1) return { ...none, entryCount };

			return { cleared: true, entryCount, ...(await clearCache(options)) };
		} catch (err) {
			console.error("[AppInspect] Failed to clear cache:", err);
			return { ...none, failed: 1 };
		}
	});

	// ── show-item-in-folder ──
	ipcMain.handle("show-item-in-folder", (_event, args: { path: string }) => {
		if (!isKnownPath(args.path)) return;
		shell.showItemInFolder(args.path);
	});

	// ── open-file ──
	ipcMain.handle("open-file", async (_event, args: { path: string }) => {
		if (!isKnownPath(args.path)) return;
		await shell.openPath(args.path);
	});

	// ── get-platform ──
	ipcMain.handle("get-platform", () => process.platform);

	// ── open-file-picker ──
	ipcMain.handle("open-file-picker", async (event, args?: { mode?: "file" | "folder" }) => {
		try {
			if (args?.mode === "folder") {
				const result = await dialog.showOpenDialog(senderWindow(event), {
					properties: ["openDirectory"]
				});
				return result.canceled ? null : (result.filePaths[0] ?? null);
			}

			// On macOS, .app bundles and .xcframeworks are directories that appear as files in
			// Finder, so we need both openFile and openDirectory. On Windows
			// and Linux, combining the two flags results in a folder-only
			// picker, so we only allow openFile (folders can still be dropped).
			const props: Electron.OpenDialogOptions["properties"] =
				process.platform === "darwin" ? ["openFile", "openDirectory"] : ["openFile"];

			const isMac = process.platform === "darwin";

			const filters: Electron.FileFilter[] = [
				{
					name: "Supported Files",
					extensions: isMac
						? ["ipa", "tipa", "deb", "dylib", "a", "app", "xcframework", "zip"]
						: ["ipa", "tipa", "deb", "dylib", "a", "zip"]
				},
				...(isMac ? [{ name: "App Bundles", extensions: ["app"] }] : []),
				...(isMac ? [{ name: "XCFrameworks", extensions: ["xcframework"] }] : []),
				{ name: "Zipped XCFrameworks", extensions: ["zip"] },
				{ name: "IPA Files", extensions: ["ipa", "tipa"] },
				{ name: "DEB Packages", extensions: ["deb"] },
				{ name: "Mach-O Binaries", extensions: ["dylib"] },
				{ name: "Static Libraries", extensions: ["a"] },
				{ name: "All Files", extensions: ["*"] }
			];

			const result = await dialog.showOpenDialog(senderWindow(event), {
				filters,
				properties: props
			});

			if (result.canceled || result.filePaths.length === 0) {
				return null;
			}

			return result.filePaths[0] ?? null;
		} catch {
			return null;
		}
	});

	// ── is-supported-file ──
	ipcMain.handle("is-supported-file", (_event, args: { path: string }) => {
		return isSupportedFile(args.path);
	});
}
