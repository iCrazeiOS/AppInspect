/**
 * IPC Handlers
 *
 * Registers all Electron IPC handlers for the main process.
 * Bridges renderer requests to the analysis orchestrator.
 */

import { writeFileSync } from "node:fs";
import path from "node:path";
import { BrowserWindow, dialog, type IpcMainInvokeEvent, ipcMain, type OpenDialogOptions, shell } from "electron";
import { errorMessage } from "../../shared/error";
import { FILE_PREVIEW_BYTES } from "../../shared/file-preview";
import { formatCount, formatSize } from "../../shared/format";
import type { AnalysisSummary, InvokeChannelMap, SectionData } from "../../shared/ipc-types";
import { bigintReplacer } from "../../shared/json";
import type { AnalysisResult } from "../../shared/types";
import { clearCache, getCacheInfo } from "../analysis/cache";
import {
	AnalysisSession,
	Comparisons,
	detectFileType,
	isSupportedFile,
	listCacheImages
} from "../analysis/orchestrator";
import { sectionAvailability } from "../analysis/section-availability";
import { getSectionData } from "../analysis/section-data";
import { writeHeaders } from "../export/header-folders";
import { exportAnalysisChunks } from "../export/json";
import { loadSettings, saveSettings } from "../settings";
import { isInsideAny } from "../util/safe-path";
import { writeFileChunks } from "../util/write-chunks";
import { sectionsAnswered, writeJson, writeSection } from "./json-text";

/**
 * Deep-clone an object, converting all BigInt values to numbers.
 * This is necessary because Electron's structured clone for IPC
 * does not support BigInt.
 */
function sanitizeBigInts<T>(obj: T): T {
	return JSON.parse(JSON.stringify(obj, bigintReplacer)) as T;
}

function summarise(result: AnalysisResult): AnalysisSummary {
	const { overview, headers, hooks, electron, errors } = result;
	const availableSections = sectionAvailability(result);
	return sanitizeBigInts({ overview, headers, hooks, electron, errors, availableSections });
}

const sessions = new Map<string, AnalysisSession>();
const comparisons = new Comparisons((path) => sessions.get(path));

type Channel = keyof InvokeChannelMap;
type Params<C extends Channel> = InvokeChannelMap[C]["params"];
type Result<C extends Channel> = InvokeChannelMap[C]["result"];
/** Handlers of channels without a result need no return. */
type Handler<C extends Channel> =
	undefined extends Result<C>
		? (args: Params<C>, event: IpcMainInvokeEvent) => void | Promise<void>
		: (args: Params<C>, event: IpcMainInvokeEvent) => Result<C> | Promise<Result<C>>;

function handle<C extends Channel>(channel: C, handler: Handler<C>): void {
	ipcMain.handle(channel, (event, args: Params<C>) => handler(args, event));
}

/** Channels about one open file. */
type SessionChannel = { [C in Channel]: Params<C> extends { sessionId: string } ? C : never }[Channel];

/** `handle` for one open file: a failure is shown in its tab if that is still open, and the renderer gets `fallback`. */
function handleSession<C extends SessionChannel>(channel: C, fallback: Result<C>, handler: Handler<C>): void {
	const guarded = async (args: Params<C>, event: IpcMainInvokeEvent) => {
		const send = sender(event, (args as { sessionId: string }).sessionId);
		try {
			return await handler(args, event);
		} catch (err) {
			send("analysis-error", { message: errorMessage(err) });
			return fallback;
		}
	};
	handle(channel, guarded as Handler<C>);
}

type Send = (channel: string, payload?: object) => void;

/** Sends events about an open file until it is closed. By then, another tab may have opened the same file. */
function sender(event: IpcMainInvokeEvent, sessionId: string): Send {
	const session = sessions.get(sessionId);
	return (channel, payload) => {
		if (sessions.get(sessionId) === session) event.sender.send(channel, { sessionId, ...payload });
	};
}

/** Passes the progress of an open file's analysis on to the renderer. */
function progressSender(send: Send): (phase: string, percent: number) => void {
	return (phase, percent) => send("update-progress", { phase, percent, message: phase });
}

function getSession(sessionId: string): AnalysisSession {
	const session = sessions.get(sessionId);
	if (!session) throw new Error(`No session for ${sessionId}. Analyse a file first.`);
	return session;
}

/** The active binary's result, once everything in it is final. */
async function getCompleteResult(session: AnalysisSession): Promise<AnalysisResult> {
	await session.ensureComplete();
	const result = session.getResult();
	if (!result) throw new Error("No analysis result available");
	return result;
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

/** Where the last file or folder was picked. Electron opens every dialog in Downloads unless told otherwise. */
let lastPickedFolder: string | undefined;

/** Ask for a file or folder. Null when cancelled. */
async function pickPath(event: IpcMainInvokeEvent, options: OpenDialogOptions): Promise<string | null> {
	const { canceled, filePaths } = await dialog.showOpenDialog(senderWindow(event), {
		defaultPath: lastPickedFolder,
		...options
	});
	const picked = canceled ? undefined : filePaths[0];
	if (!picked) return null;
	lastPickedFolder = path.dirname(picked);
	return picked;
}

/** Ask for a folder to export into. Null when cancelled. */
function pickExportFolder(event: IpcMainInvokeEvent, title: string, message: string): Promise<string | null> {
	return pickPath(event, {
		title,
		message,
		buttonLabel: "Export",
		properties: ["openDirectory", "createDirectory", "promptToCreate"]
	});
}

/** File name to suggest for a JSON export: the app or input file, and the binary where that adds something. */
function exportFileName(result: AnalysisResult, binaryName: string): string {
	const { ipa, filePath } = result.overview;
	const inputName = ipa.appName || path.basename(filePath, path.extname(filePath));
	return binaryName && binaryName !== inputName
		? `${inputName}-${binaryName}-export.json`
		: `${inputName}-export.json`;
}

export function registerIPCHandlers(): void {
	// ── Analysis ──
	handle("list-cache-images", (args) => {
		try {
			return detectFileType(args.path) === "dyldcache" ? listCacheImages(args.path) : null;
		} catch {
			return null;
		}
	});

	handle("analyse-file", async (args, event) => {
		const sessionId = args.path;
		// There is one if it failed before, or if the window was reloaded
		closeSession(sessionId);
		const session = new AnalysisSession();
		sessions.set(sessionId, session);
		const send = sender(event, sessionId);
		try {
			// The GUI renders the Overview summary first; the expensive inline
			// Swift string scan runs after the response and is awaited by
			// get-section-data/export/binary-switch consumers.
			session.setDeferredInlineStrings(true);
			session.setDeferredProgressListener(async (progress) => {
				if (progress.done) await sectionsAnswered();
				send("deferred-progress", progress);
			});
			session.setImages(args.images ?? []);
			comparisons.noteOpening(session, args.path);
			const result = await session.analyseFile(args.path, progressSender(send));

			const summary = summarise(result);
			send("analysis-complete");
			session.startDeferredWork();
			void session.prepareImages();
			return { sessionId, result: summary };
		} catch (err) {
			send("analysis-error", { message: errorMessage(err) });
			return null;
		}
	});

	handleSession("analyse-binary", null, async ({ sessionId, binaryIndex, cpuType, cpuSubtype }, event) => {
		const session = getSession(sessionId);
		const send = sender(event, sessionId);
		const summary = summarise(await session.analyseBinary(binaryIndex, progressSender(send), cpuType, cpuSubtype));
		await sectionsAnswered();
		send("analysis-complete");
		session.startDeferredWork();
		return summary;
	});

	handleSession("get-section-data", null, ({ sessionId, section }) => {
		const session = getSession(sessionId);
		// Deferred inline Swift strings are merged into the result as they are found;
		// return what is known now and let deferred-progress update shown sections.
		const result = session.getResult();
		if (!result) throw new Error("No analysis result available");
		if (section === "electron") {
			if (!result.electron) throw new Error("No Electron bundle in this analysis");
			return writeSection({ section, data: { info: result.electron, files: session.getAsarTree() } });
		}
		return writeSection({ section, data: getSectionData(result, section) } as SectionData);
	});

	handleSession("search-all-binaries", null, async (args, event) => {
		const { sessionId, query, section, isRegex, caseSensitive } = args;
		const send = sender(event, sessionId);
		const progress = progressSender(send);
		const results = await getSession(sessionId).searchAllBinaries(query, section, progress, isRegex, caseSensitive);
		// Clears the tab's loading state set by the indexing progress events
		send("analysis-complete");
		return writeJson(results);
	});

	handle("get-library-graph", async ({ sessionId }) =>
		sanitizeBigInts(await getSession(sessionId).getLibraryGraph())
	);

	handle("get-string-references", ({ sessionId }) => getSession(sessionId).getStringReferences());

	handle("get-endpoints", ({ sessionId }) => getSession(sessionId).getEndpoints());

	handle("get-size-tree", ({ sessionId }) => getSession(sessionId).getSizeTree());

	handle("close-session", ({ sessionId }) => closeSession(sessionId));

	// ── Comparison ──
	handle("compare-files", async (args, event) => {
		const { sessionId } = args;
		const send = sender(event, sessionId);
		try {
			const diff = await comparisons.compare(args, progressSender(send));
			if (!diff) return null;
			send("analysis-complete");
			return { diff };
		} catch (err) {
			// The Compare tab shows the message in place of the result
			send("analysis-complete");
			return { error: errorMessage(err) };
		}
	});

	handle("close-comparison", ({ sessionId }, event) => {
		comparisons.close(sessionId);
		// Clears the loading state set by a comparison this stopped
		event.sender.send("analysis-complete", { sessionId });
	});

	// ── File contents ──
	handleSession("read-hex", null, ({ sessionId, offset, length }) => getSession(sessionId).readHex(offset, length));

	handleSession("search-hex", null, ({ sessionId, regionOffset, regionSize, pattern, caseInsensitive }) =>
		getSession(sessionId).searchHex(regionOffset, regionSize, pattern, caseInsensitive)
	);

	handleSession("read-asar-file", null, ({ sessionId, path, maxBytes = FILE_PREVIEW_BYTES, includeImage }) =>
		getSession(sessionId).readAsarFile(path, maxBytes, includeImage)
	);

	handleSession("read-file-preview", null, ({ sessionId, path, maxBytes = FILE_PREVIEW_BYTES, includeImage }) =>
		getSession(sessionId).readWorkspaceFile(path, maxBytes, includeImage)
	);

	handleSession("open-asar-file", undefined, async ({ sessionId, path }) => {
		const target = getSession(sessionId).extractAsarFile(path);
		if (target) await shell.openPath(target);
	});

	// ── Exports ──
	handleSession("export-json", { success: false }, async ({ sessionId, sections }, event) => {
		const session = getSession(sessionId);
		const result = await getCompleteResult(session);
		const { canceled, filePath } = await dialog.showSaveDialog(senderWindow(event), {
			defaultPath: exportFileName(result, session.getActiveBinaryName()),
			filters: [{ name: "JSON", extensions: ["json"] }]
		});
		if (canceled || !filePath) return { success: false };

		writeFileChunks(filePath, exportAnalysisChunks(result, sections));
		return { success: true, path: filePath };
	});

	handleSession("export-headers", { success: false }, async ({ sessionId }, event) => {
		const session = getSession(sessionId);
		const { objc } = await getCompleteResult(session);
		const outputDir = await pickExportFolder(
			event,
			"Export Headers",
			"Choose a folder for the generated header files. Existing files with the same names are overwritten."
		);
		if (!outputDir) return { success: false };

		const files = writeHeaders(outputDir, { ...objc, binaryName: session.getActiveBinaryName() });
		return { success: true, path: outputDir, files };
	});

	handleSession("export-asar", { success: false }, async ({ sessionId }, event) => {
		const session = getSession(sessionId);
		if (!session.hasAsarArchive()) throw new Error("No readable app.asar archive available");
		const outputDir = await pickExportFolder(
			event,
			"Export app.asar",
			"Choose a folder to extract app.asar into. Files with the same paths are overwritten."
		);
		if (!outputDir) return { success: false };

		const { files, skipped } = session.exportAsar(outputDir);
		return { success: true, path: outputDir, files, skipped };
	});

	handle("save-png", async (args, event) => {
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

	// ── Settings ──
	handle("get-settings", () => loadSettings());

	handle("set-settings", (settings) => saveSettings(settings));

	handle("get-cache-info", async () => {
		const info = await getCacheInfo();
		const { removedEntries, keptInUse, keptRecentTemp } = await clearCache({
			inUse: inUseCacheDirs,
			dryRun: true
		});
		return { ...info, clearableEntries: removedEntries, keptInUse, keptRecentTemp };
	});

	handle("clear-cache", async (_args, event) => {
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

	// ── System ──
	handle("show-item-in-folder", (args) => {
		if (isKnownPath(args.path)) shell.showItemInFolder(args.path);
	});

	handle("open-file", async (args) => {
		if (isKnownPath(args.path)) await shell.openPath(args.path);
	});

	handle("get-platform", () => process.platform);

	handle("open-file-picker", async (args, event) => {
		try {
			if (args?.mode === "folder") {
				return await pickPath(event, { properties: ["openDirectory"] });
			}

			// On macOS, .app bundles and .xcframeworks are directories that appear as files in
			// Finder, so we need both openFile and openDirectory. On Windows
			// and Linux, combining the two flags results in a folder-only
			// picker, so we only allow openFile (folders can still be dropped).
			const props: OpenDialogOptions["properties"] =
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

			return await pickPath(event, { filters, properties: props });
		} catch {
			return null;
		}
	});

	handle("is-supported-file", (args) => isSupportedFile(args.path));
}
