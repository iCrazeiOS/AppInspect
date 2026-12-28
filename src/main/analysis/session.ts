/**
 * Analysis session.
 *
 * Isolated, stateful driver for a single loaded container. Each instance holds
 * its own parsed result, extracted directory, discovered binaries, and search
 * index, so multiple analyses can run concurrently without interfering. Wraps
 * the free-function pipeline/hex/graph helpers with the session's state.
 */

import * as fs from "node:fs";
import * as path from "node:path";
import { type ArchPreference, archMatches, selectSlice } from "../../shared/arch";
import { printable } from "../../shared/diff-format";
import { errorMessage } from "../../shared/error";
import {
	FILE_PREVIEW_BYTES,
	FILE_PREVIEW_FULL_BYTES,
	FILE_PREVIEW_IMAGE_BYTES,
	imageMimeType
} from "../../shared/file-preview";
import type { SectionName } from "../../shared/ipc-types";
import { compileSafeRegex } from "../../shared/safe-regex";
import type {
	AnalysisFailure,
	AnalysisResult,
	AsarEntry,
	ElectronInfo,
	Endpoint,
	FileEntry,
	FilePreviewContent,
	HookInfo,
	LibraryGraphData,
	LocalisationString,
	PlistValue,
	SecurityFinding,
	SizeTreeNode,
	StringEntry,
	StringReferences
} from "../../shared/types";
import type { DEBBinaryInfo } from "../deb/extractor";
import { findMainCacheFile } from "../dyld-cache/cache-file";
import { extractCacheImages } from "../dyld-cache/extractor";
import type { AsarArchive, AsarExtractSummary } from "../electron/asar";
import { extractAsarArchive, readAsarFile as readAsarArchiveFile, readAsarHeader } from "../electron/asar";
import { detectElectron } from "../electron/detect";
import {
	readAppDirectoryTextFiles,
	readAsarTextFiles,
	readAsarUnpackedHtmlFiles,
	scanElectronMetadata,
	scanElectronText
} from "../electron/scan";
import type { BinaryInfo } from "../ipa/extractor";
import {
	discoverAppBundle,
	discoverBinaries,
	discoverMacOSBinaries,
	extractIPA,
	isMacOSAppBundle,
	resolveWrappedAppBundle
} from "../ipa/extractor";
import { decodeBomText, isBinaryPlist, parseInfoPlist, parsePlistBuffer } from "../parser/plist";
import { parseOpenStepPlist } from "../parser/plist-openstep";
import { listStaticLibraryMembers, memberArchitectures, type StaticLibraryMember } from "../static-library/extractor";
import { OpenedFiles } from "../util/opened-files";
import { cachedListDir, type ListDir } from "../util/read-dir";
import { runStepsInSlices, type Steps, yieldToEventLoop } from "../util/steps";
import { discoverXCFramework, findXCFramework, sliceBinaryName, type XCFrameworkSlice } from "../xcframework/discovery";
import type { BinaryAnalysisOutcome, BinaryAnalysisResult, DeferredBinaryWork, ScanOptions } from "./binary-pipeline";
import {
	analyseBinaryFile,
	analyseBinaryFileWithDeferred,
	binaryOverviewFields,
	buildAnalysisResult
} from "./binary-pipeline";
import { extractLocalisationStrings, type PlistCache, scanBundleFiles } from "./bundle-files";
import { extractToCache, getCacheBase, getCacheDir } from "./cache";
import {
	assembleBinaryList,
	bundleRelativePath,
	extractDebToCache,
	extractStaticLibraryToCache,
	scanAdditionalBinaries,
	tagWithBinary
} from "./containers/shared";
import { findBundleDebugArtifacts } from "./debug-artifacts";
import { type FileUrl, findEndpoints } from "./endpoints";
import { buildFilePreview, readFilePreview } from "./file-preview";
import { buildFileTree } from "./file-tree";
import { detectFileType } from "./file-type";
import { discoverFolderBinaries } from "./folder";
import { detectAppFrameworks } from "./framework-detection";
import { type HexReadResult, readHexAt, searchHexInFile } from "./hex";
import { buildLibraryGraph } from "./library-graph";
import { checkPrivacyManifests } from "./privacy-manifest";
import { type ProgressCallback, scaleProgress } from "./progress";
import {
	type BinarySearchIndex,
	type CrossBinarySearchResult,
	listMethods,
	type SearchableSection
} from "./search-index";
import { dedupeAndCapFindings, scanBundleFileContents } from "./security";
import { buildSizeTree } from "./size-tree";
import { describeStringReferences } from "./string-references";

/** Progress of the deferred inline string scan, for the GUI. */
export interface DeferredSectionProgress {
	phase: string;
	/** Scan progress from 0 to 100. */
	percent: number;
	/** Strings added or changed since the previous update. */
	strings: StringEntry[];
	/** Sections whose data changed and should be refreshed if already shown. */
	sections: SectionName[];
	/** True once the deferred work has finished or failed. */
	done: boolean;
	/** Everything that could not be read, once done. */
	errors?: AnalysisFailure[];
}

/** Record where findings whose `source` is relative to `root` sit relative to the bundle. */
function locateInBundle<T extends { source?: string; path?: string }>(
	findings: T[],
	root: string,
	bundlePath: string
): T[] {
	if (root === bundlePath) return findings;
	return findings.map((finding) =>
		finding.source === undefined
			? finding
			: { ...finding, path: bundleRelativePath(bundlePath, path.join(root, finding.source)) }
	);
}

/** Parse a tweak's filter plist. Unlike other plists it is often OpenStep text. Throws when it is malformed. */
function parseFilterPlist(buf: Buffer): Record<string, unknown> {
	try {
		return parsePlistBuffer(buf);
	} catch (err) {
		const text = decodeBomText(buf);
		if (isBinaryPlist(buf) || text.includes("<plist")) throw err;
		const trimmed = text.trimStart();
		// Some old filters omit the braces around the top-level dictionary.
		let parsed = parseOpenStepPlist(text);
		if (!parsed.ok && !trimmed.startsWith("{") && !trimmed.startsWith("(")) {
			parsed = parseOpenStepPlist(`{${text}}`);
		}
		if (!parsed.ok) throw new Error(parsed.error);
		if (typeof parsed.data === "string" || Array.isArray(parsed.data)) throw new Error("Plist is not a dictionary");
		return parsed.data;
	}
}

/** How many strings and symbols finished analyses may hold together before the oldest are dropped. */
const MAX_KEPT_ENTRIES = 2_000_000;

const ASAR_UNREADABLE = "app.asar could not be read";

const STRING_XREFS_ONLY: ScanOptions = {
	skipStrings: true,
	skipSymbols: true,
	skipObjC: true,
	skipSwift: true,
	skipCodesign: true,
	skipSecurity: true,
	skipHooks: true,
	skipSize: true,
	withStringXrefs: true
};

export class AnalysisSession {
	// ── State ──────────────────────────────────────────────────────────
	private result: AnalysisResult | null = null;
	private extractedDir: string | null = null;
	private appBundlePath: string | null = null;
	private binaries: BinaryInfo[] = [];
	private filePath: string = "";
	/** Position in `binaries`. Names repeat (an app and its framework), so they cannot identify a binary. */
	private activeBinaryIndex: number = 0;
	/** Number of the latest `analyseBinary` call. */
	private switchRequest: number = 0;
	/** Pending or built cross-binary search index; reset when the analysed slice or sections change. */
	private searchIndex: Promise<Map<number, BinarySearchIndex>> | null = null;
	private asarArchive: AsarArchive | null = null;
	private readonly openedFiles = new OpenedFiles();
	private electronFindings: SecurityFinding[] = [];
	/** Findings about the container rather than one binary; shown whichever binary is active. */
	private containerFindings: SecurityFinding[] = [];
	private isJailbreakPackage = false;
	/** What could not be read of the container, whichever binary is active. */
	private readonly containerErrors: AnalysisFailure[] = [];
	/** URLs in the files that were scanned for findings. */
	private readonly fileUrls = new Map<string, FileUrl>();
	/** Tagged findings of every scanned binary by index; empty unless `scanAllBinaries` is on. */
	private binaryFindings = new Map<number, SecurityFinding[]>();
	/** Architecture chosen for the whole file. Binaries without it use their default slice. */
	private preferredArch: ArchPreference | null = null;
	/** Sections the caller will read; null means run the full analysis. */
	private requestedSections: Set<SectionName> | null = null;
	/** Which images of a dyld_shared_cache to analyse. */
	private images: { names: readonly string[]; isLenient: boolean } = { names: [], isLenient: false };
	private unknownImages: string[] = [];
	/** Static libraries extracted for this session: cache directory → library path. */
	private staticLibraries = new Map<string, string>();
	/** Finished analyses of binaries looked at before, one per slice, least recently used first. */
	private keptAnalyses: { binaryIndex: number; analysis: BinaryAnalysisResult }[] = [];
	/** The analysis that `prepareImages` is at. */
	private preparing: { binaryIndex: number; analysis: Promise<BinaryAnalysisResult> } | null = null;
	/** Defer the main binary's inline Swift small-string scan until after the GUI summary is returned. */
	private deferInlineStrings = false;
	/** The active binary's own analysis, before it was merged with the container's data into `result`. */
	private activeAnalysis: BinaryAnalysisResult | null = null;
	private readonly stringReferences = new WeakMap<BinaryAnalysisResult, Promise<StringReferences>>();

	/** Pending deferred work for the active binary, awaited by every consumer that needs complete data. */
	private deferredWork: {
		binaryIndex: number;
		binaryResult: BinaryAnalysisResult;
		complete: () => Promise<void>;
		promise: Promise<void> | null;
		timer: ReturnType<typeof setTimeout> | null;
	} | null = null;
	private readonly disposal = new AbortController();
	/** Aborted on session close. Everything that takes a while gets it, and stops. */
	private readonly signal = this.disposal.signal;
	/** Receives deferred scan updates for the GUI. */
	private deferredProgressListener: ((progress: DeferredSectionProgress) => void) | null = null;

	// ── Getters ────────────────────────────────────────────────────────

	/**
	 * Choose which architecture slice to analyse for every binary in this
	 * session. The main binary has to have it; others fall back to their default.
	 * Passing null restores that: arm64 when present, otherwise the first slice.
	 */
	setPreferredArch(arch: ArchPreference | null): void {
		this.preferredArch = arch;
		// The index holds names from the previous slices
		this.searchIndex = null;
	}

	/**
	 * Restrict analysis to what the given sections need. Passing null (or omitting)
	 * restores the full analysis. Every skipped parser yields its empty default,
	 * so the result shape is unchanged and only the requested sections are populated.
	 */
	setRequestedSections(sections: SectionName[] | null): void {
		this.requestedSections = sections && sections.length > 0 ? new Set(sections) : null;
		this.keptAnalyses = [];
		this.searchIndex = null;
	}

	/**
	 * Choose the images of a dyld_shared_cache to analyse, by install path or the end of one. It has to
	 * be done before `analyseFile`, which fails for a cache otherwise, and for names that are not in it.
	 * With `isLenient` it ignores those as long as there is another, and all of them for other files.
	 */
	setImages(names: readonly string[], { isLenient = false }: { isLenient?: boolean } = {}): void {
		this.images = { names, isLenient };
	}

	/** The names `setImages` was given. */
	getImages(): readonly string[] {
		return this.images.names;
	}

	/** Those of them that the file does not have. */
	getUnknownImages(): readonly string[] {
		return this.unknownImages;
	}

	/**
	 * Defer the main binary's inline Swift small-string scan until after
	 * `analyseFile` returns. Used by the GUI so the Overview summary renders
	 * without waiting; every data consumer must await `ensureComplete()`.
	 * Off by default, so CLI and MCP analyses stay fully complete.
	 */
	setDeferredInlineStrings(deferred: boolean): void {
		this.deferInlineStrings = deferred;
	}

	/** Receive deferred scan progress and partial string results. */
	setDeferredProgressListener(listener: ((progress: DeferredSectionProgress) => void) | null): void {
		this.deferredProgressListener = listener;
	}

	/** Schedule pending deferred work on the next tick (after the current IPC response is sent). */
	startDeferredWork(): void {
		const work = this.deferredWork;
		if (!work || work.promise || work.timer !== null || this.signal.aborted) return;
		this.deferredProgressListener?.({
			phase: "Scanning inline strings...",
			percent: 0,
			strings: [],
			sections: [],
			done: false
		});
		work.timer = setTimeout(() => {
			work.timer = null;
			if (this.deferredWork === work) void this.runDeferredWork(work);
		}, 0);
	}

	/**
	 * Analyse the other images chosen from a dyld_shared_cache, so that switching to one does not take
	 * a wait. Ends early when they are more than are kept.
	 */
	async prepareImages(): Promise<void> {
		if (this.result?.overview.sourceType !== "dyldcache") return;
		await this.ensureComplete();
		for (const binaryIndex of this.binaries.keys()) {
			if (this.signal.aborted) return;
			if (this.keptAnalyses.some((kept) => kept.binaryIndex === binaryIndex)) continue;
			const count = this.keptAnalyses.length;
			this.preparing = { binaryIndex, analysis: this.resolveAnalysis(binaryIndex) };
			// Switching to it tries again, and says what is wrong
			await this.preparing.analysis.catch(() => {});
			this.preparing = null;
			if (this.keptAnalyses.length <= count) return;
		}
	}

	/** Wait for deferred work to finish. Consumers that read strings, security, hooks, or exports call this first. */
	async ensureComplete(): Promise<void> {
		const work = this.deferredWork;
		if (!work) return;
		if (work.timer !== null) {
			clearTimeout(work.timer);
			work.timer = null;
		}
		await this.runDeferredWork(work);
	}

	/** Stop whatever is under way, which makes the calls waiting for it fail, and delete temporary files. */
	dispose(): void {
		this.disposal.abort(new Error("The file was closed"));
		this.deferredProgressListener = null;
		const work = this.deferredWork;
		if (work?.timer != null) clearTimeout(work.timer);
		this.deferredWork = null;
		this.openedFiles.clear();
	}

	private runDeferredWork(work: NonNullable<AnalysisSession["deferredWork"]>): Promise<void> {
		work.promise ??= (async () => {
			let completed = false;
			try {
				await work.complete();
				if (this.deferredWork === work) {
					this.applyCompletedBinaryResult(work.binaryIndex, work.binaryResult);
					this.keepAnalysis(work.binaryIndex, work.binaryResult);
					completed = true;
				}
			} catch (err) {
				if (this.signal.aborted) return;
				// The rest of the analysis stands without the deferred strings
				console.error("[AppInspect] Deferred inline string scan failed:", err);
				if (this.deferredWork === work && this.result) {
					const message = "Short Swift strings in code could not be read";
					this.result.errors.push({ message, detail: errorMessage(err), sections: ["strings", "security"] });
				}
			} finally {
				if (this.deferredWork === work) {
					this.deferredWork = null;
					if (!this.signal.aborted) {
						this.deferredProgressListener?.({
							phase: "Scanning inline strings...",
							percent: 100,
							strings: [],
							sections: completed ? ["security", "hooks", "overview"] : [],
							done: true,
							errors: this.result?.errors
						});
					}
				}
			}
		})();
		return work.promise;
	}

	/** Refresh the active result after deferred inline strings (and dependent fields) complete. */
	private applyCompletedBinaryResult(binaryIndex: number, binaryResult: BinaryAnalysisResult): void {
		const result = this.result;
		if (!result || this.activeBinaryIndex !== binaryIndex) return;
		if (this.binaryFindings.size > 0 && this.appBundlePath && this.binaries[binaryIndex]) {
			this.binaryFindings.set(
				binaryIndex,
				tagWithBinary(binaryResult.security.findings, this.binaries[binaryIndex]!, this.appBundlePath)
			);
		}
		const security = this.securityFor(binaryIndex, binaryResult);
		result.strings = binaryResult.strings;
		result.errors = [...binaryResult.errors, ...this.containerErrors];
		result.security = { ...security, findings: dedupeAndCapFindings(security.findings) };
		result.hooks = { ...binaryResult.hooks, targetBundles: result.hooks.targetBundles };
	}

	/** True when the full result is needed or one of `sections` was requested. */
	private needsSection(...sections: SectionName[]): boolean {
		if (!this.requestedSections) return true;
		return sections.some((section) => this.requestedSections!.has(section));
	}

	/** Skip flags matching the requested sections, honouring their dependencies. */
	private scanOptions(requested: ReadonlySet<SectionName> | null = this.requestedSections): ScanOptions {
		const { signal } = this;
		if (!requested) return { signal };
		const needs = (...sections: SectionName[]) => sections.some((section) => requested.has(section));
		const symbols = needs("symbols", "overview", "security", "size", "hooks", "objc", "swift");
		const objc = needs("objc", "size", "hooks");
		const swift = needs("swift");
		const strings = needs("strings", "security", "hooks");
		const security = needs("security", "overview");
		const codesign = needs("entitlements", "overview");
		const hooks = needs("hooks");
		const size = needs("size");
		return {
			signal,
			skipStrings: !strings,
			skipSymbols: !symbols,
			skipObjC: !objc,
			skipSwift: !swift,
			skipCodesign: !codesign,
			skipSecurity: !security,
			skipHooks: !hooks,
			skipSize: !size
		};
	}

	/** Remember a finished analysis, dropping the oldest ones once they hold too much. */
	private keepAnalysis(binaryIndex: number, analysis: BinaryAnalysisResult): void {
		this.keptAnalyses = this.keptAnalyses.filter((kept) => kept.analysis !== analysis);
		this.keptAnalyses.push({ binaryIndex, analysis });
		let entries = 0;
		for (const kept of this.keptAnalyses) entries += kept.analysis.strings.length + kept.analysis.symbols.length;
		while (entries > MAX_KEPT_ENTRIES && this.keptAnalyses.length > 1) {
			const { analysis: oldest } = this.keptAnalyses.shift()!;
			entries -= oldest.strings.length + oldest.symbols.length;
		}
	}

	/** A finished analysis of the slice that `arch` selects in a binary, if one was kept. */
	private findAnalysis(
		binaryIndex: number,
		arch: ArchPreference | null,
		isArchOptional = true
	): BinaryAnalysisResult | null {
		const kept = this.keptAnalyses.filter((entry) => entry.binaryIndex === binaryIndex);
		const slices = kept[0]?.analysis.fatArchs ?? [];
		const offset = selectSlice(slices, arch)?.offset ?? kept[0]?.analysis.fatSliceOffset;
		const found = kept.find(({ analysis }) => analysis.fatSliceOffset === offset)?.analysis;
		if (!found || (arch && !isArchOptional && !archMatches(found.header, arch))) return null;
		this.keepAnalysis(binaryIndex, found);
		return found;
	}

	/** Analyse a slice, optionally leaving its inline Swift string scan to run after the response. */
	private async analyseSliceOutcome(
		binaryPath: string,
		progressCallback: ProgressCallback,
		options: ScanOptions,
		arch: ArchPreference | null,
		deferInlineStrings: boolean
	): Promise<BinaryAnalysisOutcome> {
		if (!deferInlineStrings) {
			return {
				result: await analyseBinaryFile(binaryPath, progressCallback, arch?.cpuType, arch?.cpuSubtype, options),
				deferred: null
			};
		}
		return analyseBinaryFileWithDeferred(binaryPath, progressCallback, arch?.cpuType, arch?.cpuSubtype, options);
	}

	/** Track deferred work for the active binary and publish its progress to the GUI. */
	private adoptDeferredWork(
		binaryIndex: number,
		binaryResult: BinaryAnalysisResult,
		deferred: DeferredBinaryWork
	): void {
		const work: NonNullable<AnalysisSession["deferredWork"]> = {
			binaryIndex,
			binaryResult,
			complete: deferred.complete,
			promise: null,
			timer: null
		};
		deferred.onProgress = (progress) => {
			if (this.deferredWork !== work || this.signal.aborted) return;
			if (this.activeBinaryIndex === binaryIndex && this.result) {
				this.result.strings = binaryResult.strings;
			}
			this.deferredProgressListener?.({
				phase: "Scanning inline strings...",
				percent: progress.percent,
				strings: progress.strings,
				sections: progress.strings.length > 0 ? ["strings"] : [],
				done: false
			});
		};
		this.deferredWork = work;
	}

	/** Analyse the main binary, deferring inline string scanning in GUI lazy mode. */
	private async analyseMainSlice(
		binaryPath: string,
		progressCallback: ProgressCallback,
		startPercent: number,
		endPercent: number
	): Promise<BinaryAnalysisResult> {
		const { result, deferred } = await this.analyseSliceOutcome(
			binaryPath,
			scaleProgress(progressCallback, startPercent, endPercent),
			this.scanOptions(),
			this.preferredArch,
			this.deferInlineStrings
		);
		this.activeAnalysis = result;
		if (deferred) this.adoptDeferredWork(0, result, deferred);
		else this.keepAnalysis(0, result);
		return result;
	}

	/** Return the cached analysis result, or null if no file has been analysed. */
	getResult(): AnalysisResult | null {
		return this.result;
	}

	/** Return the name of the currently active binary (e.g. the main executable). */
	getActiveBinaryName(): string {
		return this.binaries[this.activeBinaryIndex]?.name ?? "";
	}

	/** Return the file path of the currently active binary. */
	getActiveBinaryPath(): string | null {
		return this.binaries[this.activeBinaryIndex]?.path ?? (this.filePath || null);
	}

	/** Absolute roots the UI may reveal/open: the input file plus extracted dirs. */
	getAllowedOpenRoots(): string[] {
		return [this.filePath, this.extractedDir, this.appBundlePath].filter(
			(p): p is string => typeof p === "string" && p.length > 0
		);
	}

	/** Cache entries this session reads from: its extraction and any extracted DEBs in a folder. */
	getCacheDirs(): string[] {
		const base = getCacheBase();
		const dirs = new Set<string>();
		if (this.extractedDir) dirs.add(this.extractedDir);
		for (const binary of this.binaries) {
			const rel = path.relative(base, binary.path);
			if (rel.startsWith("..") || path.isAbsolute(rel)) continue;
			const entry = rel.split(path.sep)[0];
			if (entry) dirs.add(path.join(base, entry));
		}
		return [...dirs];
	}

	/** False when a cache entry this session reads from was deleted (e.g. cache cleared). */
	isExtractionPresent(): boolean {
		return this.getCacheDirs().every((dir) => fs.existsSync(dir));
	}

	// ── Hex read ──────────────────────────────────────────────────────

	/** Read raw bytes from the active binary for hex display. */
	readHex(offset: number, length: number): HexReadResult | null {
		const { fatSliceOffset = 0, fatSliceSize } = this.activeAnalysis ?? {};
		return readHexAt(this.getActiveBinaryPath(), fatSliceOffset, fatSliceSize, offset, length);
	}

	/** Read raw bytes from a specific binary without changing the active one. */
	async readHexForBinary(binaryIndex: number, offset: number, length: number): Promise<HexReadResult | null> {
		const { fatSliceOffset, fatSliceSize } = await this.resolveAnalysis(binaryIndex);
		return readHexAt(this.binaries[binaryIndex]!.path, fatSliceOffset, fatSliceSize, offset, length);
	}

	/** Search for a byte pattern within a region of the active binary. */
	searchHex(
		regionOffset: number,
		regionSize: number,
		pattern: number[],
		caseInsensitive = false
	): { matches: number[] } | null {
		const { fatSliceOffset = 0, fatSliceSize } = this.activeAnalysis ?? {};
		return searchHexInFile(
			this.getActiveBinaryPath(),
			fatSliceOffset,
			fatSliceSize,
			regionOffset,
			regionSize,
			pattern,
			caseInsensitive
		);
	}

	/** Index of the active binary within the container's binary list. */
	getActiveBinaryIndex(): number {
		return this.activeBinaryIndex;
	}

	/**
	 * Search a specific binary for a byte pattern without changing the active one.
	 * `regionSize` defaults to the whole slice and is clamped to it.
	 */
	async searchHexForBinary(
		binaryIndex: number,
		regionOffset: number,
		regionSize: number | undefined,
		pattern: number[],
		caseInsensitive = false
	): Promise<{
		matches: number[];
		binaryName: string;
		regionOffset: number;
		regionSize: number;
	} | null> {
		const { fatSliceOffset, fatSliceSize } = await this.resolveAnalysis(binaryIndex);
		const { path, name } = this.binaries[binaryIndex]!;
		const sliceSize = readHexAt(path, fatSliceOffset, fatSliceSize, 0, 0)?.fileSize ?? 0;
		const size = Math.max(0, Math.min(regionSize ?? sliceSize, sliceSize - regionOffset));
		const found = searchHexInFile(path, fatSliceOffset, fatSliceSize, regionOffset, size, pattern, caseInsensitive);
		if (!found) return null;
		return {
			matches: found.matches,
			binaryName: name,
			regionOffset,
			regionSize: size
		};
	}

	// ── Objective-C headers ──────────────────────────────────────────

	/** What to export headers of: every binary, or one. The objects of a static library count as one. */
	listHeaderGroups(binaryIndex?: number): { name: string; binaryIndexes: number[] }[] {
		if (binaryIndex !== undefined) {
			const binary = this.binaries[binaryIndex];
			if (!binary) throw new Error(`Binary index ${binaryIndex} out of range (0-${this.binaries.length - 1})`);
			return [{ name: binary.name, binaryIndexes: [binaryIndex] }];
		}
		const groups = new Map<string, { name: string; binaryIndexes: number[] }>();
		this.binaries.forEach(({ name, path: binaryPath }, index) => {
			const directory = path.dirname(binaryPath);
			const library = this.staticLibraries.get(directory);
			const key = library ? directory : binaryPath;
			const slice = / \([^()]+\)$/.exec(name)?.[0] ?? "";
			const group = groups.get(key) ?? {
				name: library ? path.basename(library) + slice : name,
				binaryIndexes: []
			};
			group.binaryIndexes.push(index);
			groups.set(key, group);
		});
		return [...groups.values()];
	}

	/** The Objective-C metadata of a binary, running only the parsers it takes unless it was analysed before. */
	async readObjCMetadata(
		binaryIndex: number
	): Promise<
		Pick<
			BinaryAnalysisResult,
			"classes" | "categories" | "protocols" | "protocolDetails" | "encryptionInfo" | "errors"
		>
	> {
		await this.ensureComplete();
		const kept = this.needsSection("objc") ? this.findAnalysis(binaryIndex, this.preferredArch) : null;
		if (kept) return kept;
		return analyseBinaryFile(
			this.binaries[binaryIndex]!.path,
			() => {},
			this.preferredArch?.cpuType,
			this.preferredArch?.cpuSubtype,
			{ ...this.scanOptions(new Set(["objc"])), isArchOptional: true }
		);
	}

	// ── Endpoints ────────────────────────────────────────────────────

	/** URLs of the active binary and the bundle's files, with the app's URL schemes and associated domains. */
	getEndpoints(): Endpoint[] {
		return this.result ? findEndpoints(this.result, this.fileUrls) : [];
	}

	// ── String references ──────────────────────────────────────────────

	/** Which functions use each string of a binary, by default the active one. Worked out once per slice. */
	async getStringReferences(binaryIndex = this.activeBinaryIndex): Promise<StringReferences> {
		const analysis = await this.resolveAnalysis(binaryIndex);
		let references = this.stringReferences.get(analysis);
		if (!references) {
			references = this.readStringXrefs(this.binaries[binaryIndex]!.path, analysis).then((xrefs) =>
				describeStringReferences(xrefs, analysis.loadCommands)
			);
			references.catch(() => this.stringReferences.delete(analysis));
			this.stringReferences.set(analysis, references);
		}
		return references;
	}

	/** The references the security scan found, or else those of a pass for nothing else. */
	private async readStringXrefs(
		binaryPath: string,
		{ stringXrefs, header }: BinaryAnalysisResult
	): Promise<Map<number, string[]>> {
		if (stringXrefs) return stringXrefs;
		const { stringXrefs: xrefs } = await analyseBinaryFile(
			binaryPath,
			() => {},
			header.cputype,
			header.cpusubtype,
			{ ...STRING_XREFS_ONLY, signal: this.signal }
		);
		return xrefs ?? new Map();
	}

	// ── Library dependency graph ────────────────────────────────────────

	/** Build a dependency graph across all binaries in the container. */
	async getLibraryGraph(): Promise<LibraryGraphData> {
		return buildLibraryGraph(this.binaries, this.result, this.activeBinaryIndex, this.preferredArch ?? undefined);
	}

	// ── Electron bundle ────────────────────────────────────────────────

	/** Archive entries as a tree; empty when the bundle ships no readable app.asar. */
	getAsarTree(): AsarEntry[] {
		return this.asarArchive?.entries ?? [];
	}

	/** True when the bundle ships a readable app.asar that can be extracted. */
	hasAsarArchive(): boolean {
		return this.asarArchive !== null;
	}

	/** Write every entry in app.asar to `outputDir`, preserving archive paths. */
	exportAsar(outputDir: string): AsarExtractSummary {
		if (!this.asarArchive) {
			throw new Error("No readable app.asar archive available");
		}
		const result = extractAsarArchive(this.asarArchive, outputDir);
		if (!result.ok) throw new Error(result.error);
		return result.data;
	}

	/**
	 * Read one archive entry for preview. Text and other non-image entries are
	 * clamped to `maxBytes` (1..32 MB) and return text unless a NUL byte in the
	 * first 8 KB marks them binary. Images ignore `maxBytes`, read up to 4 MB,
	 * and embed a data URL only when `includeImage` is true and not truncated.
	 */
	readAsarFile(entryPath: string, maxBytes: number, includeImage = false): FilePreviewContent | null {
		if (!this.asarArchive) return null;
		const mime = imageMimeType(entryPath);
		const limit = mime
			? FILE_PREVIEW_IMAGE_BYTES
			: Math.min(
					FILE_PREVIEW_FULL_BYTES,
					Math.max(1, Number.isFinite(maxBytes) ? Math.floor(maxBytes) : FILE_PREVIEW_BYTES)
				);

		const result = readAsarArchiveFile(this.asarArchive, entryPath, limit);
		if (!result.ok) return null;

		const { data, truncated } = result.data;
		const record = this.asarArchive.files.get(entryPath);
		return buildFilePreview(entryPath, data, record?.size ?? data.length, truncated, includeImage);
	}

	/**
	 * Copy one archive entry to a temporary file so it can be opened with the system
	 * default app, until the session ends. Returns its path, or null if it cannot be read.
	 */
	extractAsarFile(entryPath: string): string | null {
		const archive = this.asarArchive;
		const record = archive?.files.get(entryPath);
		if (!archive || !record) return null;
		const result = readAsarArchiveFile(archive, entryPath, Math.max(1, record.size));
		return result.ok ? this.openedFiles.add(entryPath, result.data.data) : null;
	}

	/** Read a file from the loaded container for preview, confined to session roots. Relative paths start at the bundle. */
	readWorkspaceFile(filePath: string, maxBytes: number, includeImage = false): FilePreviewContent | null {
		const resolved = path.resolve(this.appBundlePath ?? path.dirname(this.filePath), filePath);
		return readFilePreview(resolved, this.getAllowedOpenRoots(), maxBytes, includeImage);
	}

	// ── Size treemap ────────────────────────────────────────────────────

	/**
	 * Bundle contents for the treemap, with the active binary split into its
	 * modules. XCFrameworks show the active slice's .framework as it would be
	 * embedded in an app (headers, modules and .tbd stubs excluded), or a
	 * static-library slice's object files; bare Mach-O files show just the binary. An Electron app.asar is split into its
	 * packed contents.
	 */
	getSizeTree(): SizeTreeNode {
		if (!this.result) throw new Error("No previous analysis. Run analyseFile first.");
		const activePath = this.getActiveBinaryPath();
		if (!activePath) throw new Error("No active binary");

		let root: string;
		const sourceType = this.result.overview.sourceType;
		if (sourceType === "macho" || sourceType === "dyldcache") {
			root = activePath;
		} else if (sourceType === "xcframework") {
			let dir = path.dirname(activePath);
			while (!dir.endsWith(".framework") && dir !== path.dirname(dir)) dir = path.dirname(dir);
			root = dir.endsWith(".framework") ? dir : path.dirname(activePath);
		} else {
			root = this.appBundlePath ?? path.dirname(activePath);
		}

		// An XCFramework slice is a build input: show only what embedding it ships
		const tree = buildSizeTree(
			root,
			{ path: activePath, breakdown: this.result.size },
			new Set(this.binaries.map((b) => path.resolve(b.path))),
			sourceType === "xcframework",
			this.asarArchive ? { path: this.asarArchive.path, entries: this.asarArchive.entries } : undefined
		);
		// Extracted object files live in a cache directory; name the tree after the library
		const library = this.staticLibraries.get(root);
		if (library) tree.name = path.basename(library);
		return tree;
	}

	// ── Cross-binary search ────────────────────────────────────────────

	/**
	 * Return the cached search index, or start building it. Concurrent callers share
	 * one build, and a build invalidated midway still finishes for its own callers.
	 */
	private ensureSearchIndex(
		progressCallback: (phase: string, percent: number) => void
	): Promise<Map<number, BinarySearchIndex>> {
		if (!this.searchIndex) {
			const build = this.buildSearchIndex(progressCallback);
			this.searchIndex = build;
			build.catch(() => {
				if (this.searchIndex === build) this.searchIndex = null;
			});
		}
		return this.searchIndex;
	}

	/** Build a lightweight per-binary search index. */
	private async buildSearchIndex(
		progressCallback: (phase: string, percent: number) => void
	): Promise<Map<number, BinarySearchIndex>> {
		const index = new Map<number, BinarySearchIndex>();
		const binaries = this.binaries;
		for (let i = 0; i < binaries.length; i++) {
			const bin = binaries[i]!;
			progressCallback(`Indexing ${bin.name}...`, Math.round((i / binaries.length) * 100));
			await yieldToEventLoop();
			try {
				// The index keeps only names, so skip the terminal steps that feed none of them
				const result =
					(this.requestedSections ? null : this.findAnalysis(i, this.preferredArch)) ??
					(await analyseBinaryFile(
						bin.path,
						() => {},
						this.preferredArch?.cpuType,
						this.preferredArch?.cpuSubtype,
						{
							skipCodesign: true,
							skipSecurity: true,
							skipHooks: true,
							skipSize: true,
							isArchOptional: true,
							signal: this.signal
						}
					));
				index.set(i, {
					objc: result.classes.map((c) => c.name),
					objcMethods: listMethods(result),
					strings: result.strings.map((s) => s.value),
					symbols: result.symbols.map((s) => s.demangled ?? s.name),
					symbolTypes: result.symbols.map((s) => s.type),
					libraries: result.libraries.map((l) => l.name),
					swift: result.swift.types.map((t) => t.fullName),
					swiftAddresses: result.swift.types.map((t) => t.descriptorAddress)
				});
			} catch {
				this.signal.throwIfAborted();
				index.set(i, {
					objc: [],
					objcMethods: [],
					strings: [],
					symbols: [],
					symbolTypes: [],
					libraries: [],
					swift: [],
					swiftAddresses: []
				});
			}
		}
		return index;
	}

	/** Search across all binaries in the container for a query string. */
	async searchAllBinaries(
		query: string,
		section: SearchableSection,
		progressCallback: (phase: string, percent: number) => void,
		isRegex?: boolean,
		caseSensitive?: boolean
	): Promise<CrossBinarySearchResult[]> {
		if (this.binaries.length === 0 || !query) return [];

		await this.ensureComplete();
		const index = await this.ensureSearchIndex(progressCallback);
		const results: CrossBinarySearchResult[] = [];

		let matcher: (value: string) => boolean;
		if (isRegex) {
			const flags = caseSensitive ? "" : "i";
			const re = compileSafeRegex(query, flags);
			if (!re) return [];
			matcher = (value) => re.test(value);
		} else if (caseSensitive) {
			matcher = (value) => value.includes(query);
		} else {
			const lowerQuery = query.toLowerCase();
			matcher = (value) => value.toLowerCase().includes(lowerQuery);
		}

		for (const [binaryIndex, entry] of index) {
			const bin = this.binaries[binaryIndex];
			if (!bin) continue;
			const values = entry[section];
			for (let i = 0; i < values.length; i++) {
				const value = values[i]!;
				if (matcher(value)) {
					const result: CrossBinarySearchResult = {
						binaryIndex,
						binaryName: bin.name,
						binaryType: bin.type,
						match: value
					};
					if (section === "symbols") result.symbolType = entry.symbolTypes[i];
					if (section === "swift") result.descriptorAddress = entry.swiftAddresses[i];
					results.push(result);
				}
			}
			// A single character is in nearly every method
			if (section !== "objc" || query.length < 2) continue;
			const isWholeName = query.includes("[");
			for (const { owner, selector, isClassMethod } of entry.objcMethods) {
				const match = `${isClassMethod ? "+" : "-"}[${owner} ${selector}]`;
				if (!matcher(isWholeName ? match : selector)) continue;
				results.push({ binaryIndex, binaryName: bin.name, binaryType: bin.type, match });
			}
		}

		return results;
	}

	// ── Analyse IPA ───────────────────────────────────────────────────

	/** Analyse an IPA archive — extract, discover binaries, and parse the main executable. */
	async analyseIPA(
		ipaPath: string,
		progressCallback: (phase: string, percent: number) => void
	): Promise<AnalysisResult> {
		// Step 1: Extract IPA (skip if a valid cache exists)
		const cacheDir = getCacheDir(ipaPath);
		const ext = await extractToCache(cacheDir, (dest) => {
			progressCallback("Extracting IPA...", 0);
			return extractIPA(ipaPath, dest, this.signal);
		});
		if (ext.cached) {
			progressCallback("Using cached extraction...", 4);
		} else if (!ext.result.success) {
			throw new Error(ext.result.error);
		}

		this.extractedDir = cacheDir;
		this.filePath = ipaPath;

		// Step 2: Discover app bundle and binaries
		progressCallback("Discovering binaries...", 5);
		await yieldToEventLoop();
		const appBundlePath = discoverAppBundle(cacheDir);
		if (!appBundlePath) {
			// Zipped XCFrameworks (e.g. SwiftPM binary targets) share the ZIP magic
			const xcframeworkPath = findXCFramework(cacheDir);
			if (xcframeworkPath) {
				return this.analyseXCFramework(xcframeworkPath, progressCallback, ipaPath);
			}
			throw new Error("No .app bundle found in IPA Payload directory");
		}
		this.appBundlePath = appBundlePath;

		const binaries = discoverBinaries(appBundlePath);
		this.binaries = binaries;
		this.searchIndex = null;

		if (binaries.length === 0) {
			throw new Error("No binaries found in app bundle");
		}

		// Step 3: Parse Info.plist + mobileprovision
		let infoPlistData: Record<string, PlistValue> = {};
		if (this.needsSection("overview", "infoPlist")) {
			progressCallback("Parsing plists...", 6);
			infoPlistData = this.readInfoPlist(appBundlePath);
		}

		// Steps 4-12: Analyse main binary (index 0)
		const mainBinary = binaries[0]!;
		this.activeBinaryIndex = 0;
		const binaryResult = await this.analyseMainSlice(mainBinary.path, progressCallback, 7, 72);

		// Step 13: Detect app frameworks
		const libNames = binaryResult.libraries.map((l) => l.name);
		const appFrameworks = this.needsSection("overview") ? detectAppFrameworks(appBundlePath, libNames) : [];

		const plists: PlistCache = new Map();
		const list = cachedListDir();
		let bundleFindings: SecurityFinding[] = [];
		let bundleArtifactFindings: SecurityFinding[] = [];
		if (this.needsSection("security")) {
			// Step 14: Scan bundle files for secrets (JS bundles, configs, etc.)
			progressCallback("Scanning bundle files...", 72);
			await yieldToEventLoop();
			bundleFindings = await this.attempt(
				"Files in the bundle could not be scanned",
				["security"],
				[],
				this.scanFiles(appBundlePath, appBundlePath, plists, list)
			);

			// Step 14c: Flag leaked development artifacts shipped in the bundle
			progressCallback("Checking debug artifacts...", 76);
			await yieldToEventLoop();
			bundleArtifactFindings = await this.attempt(
				"Debug artifacts in the bundle could not be looked for",
				["security"],
				[],
				findBundleDebugArtifacts(appBundlePath, list)
			);

			progressCallback("Checking privacy manifests...", 79);
			bundleArtifactFindings.push(
				...(await checkPrivacyManifests(
					binaries,
					appBundlePath,
					binaryResult.buildVersion?.platform,
					list,
					this.preferredArch ?? undefined,
					this.signal
				))
			);
		}

		// Step 14b: Extract localisation strings from .lproj directories
		let localisationStrings: LocalisationString[] = [];
		if (this.needsSection("strings")) {
			progressCallback("Extracting localisation strings...", 82);
			localisationStrings = await this.attempt(
				"Localisation strings could not be read",
				["strings"],
				[],
				extractLocalisationStrings(appBundlePath, plists, list)
			);
		}

		// Step 15: Merge all security findings
		const mergedSecurity = await this.mergeSecurity(
			binaryResult,
			[...bundleFindings, ...bundleArtifactFindings],
			progressCallback,
			84,
			94
		);

		// Step 16: Build file tree (start from the .app bundle directly)
		let files: FileEntry[] = [];
		if (this.needsSection("files")) {
			progressCallback("Building file tree...", 96);
			await yieldToEventLoop();
			files = buildFileTree(appBundlePath, list);
		}

		// Assemble final result
		const appName = path.basename(appBundlePath, ".app");
		const result = buildAnalysisResult(
			binaryResult,
			{
				sourceType: "ipa",
				filePath: ipaPath,
				ipa: {
					bundlePath: appBundlePath,
					appName,
					binaries: assembleBinaryList(binaries)
				},
				...binaryOverviewFields(binaryResult),
				infoPlist: infoPlistData,
				appFrameworks: appFrameworks.length > 0 ? appFrameworks : undefined
			},
			{
				localisationStrings,
				infoPlist: infoPlistData,
				security: mergedSecurity,
				files,
				errors: this.containerErrors
			}
		);

		this.result = result;
		progressCallback("Analysis complete", 100);
		return result;
	}

	// ── Re-analyse a different binary ─────────────────────────────────

	/**
	 * Switch to a different binary within the loaded container, analysing it unless
	 * that was done before. The previous binary stays active until this succeeds.
	 * An architecture given here has to exist, and becomes the one for the whole file.
	 */
	async analyseBinary(
		binaryIndex: number,
		progressCallback: (phase: string, percent: number) => void,
		cpuType?: number,
		cpuSubtype?: number
	): Promise<AnalysisResult> {
		if (!this.result) {
			throw new Error("No previous analysis. Run analyseFile first.");
		}

		if (binaryIndex < 0 || binaryIndex >= this.binaries.length) {
			throw new Error(`Binary index ${binaryIndex} out of range (0-${this.binaries.length - 1})`);
		}

		await this.ensureComplete();
		const binary = this.binaries[binaryIndex]!;
		const request = ++this.switchRequest;
		const requiredArch = cpuType === undefined ? null : { cpuType, cpuSubtype };
		const arch = requiredArch ?? this.preferredArch;
		if (this.preparing?.binaryIndex === binaryIndex) await this.preparing.analysis.catch(() => {});
		const kept = this.findAnalysis(binaryIndex, arch, !requiredArch);
		const { result: binaryResult, deferred } = kept
			? { result: kept, deferred: null }
			: await this.analyseSliceOutcome(
					binary.path,
					progressCallback,
					{ ...this.scanOptions(), isArchOptional: !requiredArch },
					arch,
					this.deferInlineStrings
				);
		const result = this.composeBinaryResult(binaryIndex, binaryResult);

		// A later switch started meanwhile decides the active binary
		if (request === this.switchRequest) {
			this.activeBinaryIndex = binaryIndex;
			this.activeAnalysis = binaryResult;
			this.result = result;
			// Only once the binary turned out to have the slice
			if (requiredArch) this.setPreferredArch(requiredArch);
			if (deferred) this.adoptDeferredWork(binaryIndex, binaryResult, deferred);
			else this.keepAnalysis(binaryIndex, binaryResult);
		}
		return result;
	}

	/** A binary's result without changing the active binary. */
	async resolveBinary(binaryIndex: number): Promise<AnalysisResult> {
		const analysis = await this.resolveAnalysis(binaryIndex);
		return analysis === this.activeAnalysis ? this.result! : this.composeBinaryResult(binaryIndex, analysis);
	}

	/** The active binary's analysis, one kept from before, or else a new one. */
	private async resolveAnalysis(binaryIndex: number): Promise<BinaryAnalysisResult> {
		if (!this.result) {
			throw new Error("No previous analysis. Run analyseFile first.");
		}
		if (binaryIndex < 0 || binaryIndex >= this.binaries.length) {
			throw new Error(`Binary index ${binaryIndex} out of range (0-${this.binaries.length - 1})`);
		}

		await this.ensureComplete();
		if (binaryIndex === this.activeBinaryIndex) return this.activeAnalysis!;
		const kept = this.findAnalysis(binaryIndex, this.preferredArch);
		if (kept) return kept;
		const analysis = await analyseBinaryFile(
			this.binaries[binaryIndex]!.path,
			() => {},
			this.preferredArch?.cpuType,
			this.preferredArch?.cpuSubtype,
			{ ...this.scanOptions(), isArchOptional: true }
		);
		this.keepAnalysis(binaryIndex, analysis);
		return analysis;
	}

	/**
	 * One slice of a binary for a version diff, with only its own findings and all of them. Reuses a
	 * finished analysis where that covers `sections`; anything else is analysed afresh and not kept,
	 * so a diff can go through every binary of a large app without holding them all. Stops when either
	 * `signal` is aborted or the session is disposed of.
	 */
	async analyseForDiff(
		binaryIndex: number,
		arch: ArchPreference,
		sections: readonly SectionName[],
		signal?: AbortSignal
	): Promise<AnalysisResult> {
		await this.ensureComplete();
		const kept = sections.every((s) => this.needsSection(s)) ? this.findAnalysis(binaryIndex, arch, false) : null;
		const binaryResult =
			kept ??
			(await analyseBinaryFile(this.binaries[binaryIndex]!.path, () => {}, arch.cpuType, arch.cpuSubtype, {
				...this.scanOptions(new Set(sections)),
				signal: signal ? AbortSignal.any([this.signal, signal]) : this.signal
			}));
		const result = this.composeBinaryResult(binaryIndex, binaryResult);
		return { ...result, security: { ...result.security, findings: binaryResult.security.findings } };
	}

	/** Findings about the package rather than one of its binaries. */
	getContainerFindings(): SecurityFinding[] {
		return this.containerFindings;
	}

	/** The bundle's app.asar, when it ships a readable one. */
	getAsarArchive(): AsarArchive | null {
		return this.asarArchive;
	}

	/** Merge per-binary analysis with the container-level info held on the session. */
	private composeBinaryResult(binaryIndex: number, binaryResult: BinaryAnalysisResult): AnalysisResult {
		const base = this.result!;
		return buildAnalysisResult(
			binaryResult,
			{
				...base.overview,
				...binaryOverviewFields(binaryResult)
			},
			{
				localisationStrings: base.localisationStrings,
				infoPlist: base.infoPlist,
				files: base.files,
				electron: base.electron,
				hooks: ["deb", "folder"].includes(base.overview.sourceType)
					? this.tweakHooks(this.binaries[binaryIndex]!, binaryResult)
					: undefined,
				security: this.securityFor(binaryIndex, binaryResult),
				errors: this.containerErrors
			}
		);
	}

	/**
	 * Security section with one binary active: its own findings, the container's,
	 * and those of the other scanned binaries.
	 */
	private securityFor(binaryIndex: number, binaryResult: BinaryAnalysisResult): AnalysisResult["security"] {
		const others = [...this.binaryFindings].filter(([index]) => index !== binaryIndex);
		const findings = [
			...binaryResult.security.findings,
			...this.containerFindings,
			...others.flatMap(([, findings]) => findings)
		];
		return {
			// A package for jailbroken devices uses their paths rather than looks for them
			findings: this.isJailbreakPackage
				? findings.filter(({ category }) => category !== "jailbreak-detection")
				: findings,
			hardening: binaryResult.security.hardening
		};
	}

	/** Note what could not be read of the container, and the sections that leaves incomplete. */
	private fail(message: string, sections: SectionName[], err: unknown): void {
		this.signal.throwIfAborted();
		this.containerErrors.push({ message, detail: errorMessage(err), sections });
	}

	/** Run a step that the rest of the analysis can do without. */
	private async attempt<T>(message: string, sections: SectionName[], fallback: T, steps: Steps<T>): Promise<T> {
		try {
			return await runStepsInSlices(steps, this.signal);
		} catch (err) {
			this.fail(message, sections, err);
			return fallback;
		}
	}

	/** The Info.plist of the first of these folders that has one. */
	private readInfoPlist(...folders: string[]): Record<string, PlistValue> {
		try {
			for (const folder of folders) {
				const plist = parseInfoPlist(folder);
				if (!plist) continue;
				if (!plist.ok) throw new Error(plist.error);
				return plist.data.raw as Record<string, PlistValue>;
			}
		} catch (err) {
			this.fail("Info.plist could not be read", ["infoPlist", "overview"], err);
		}
		return {};
	}

	/** Look for secrets and URLs in the files under `root`, which is the bundle or a folder in it. */
	private *scanFiles(root: string, bundlePath: string, plists: PlistCache, list: ListDir): Steps<SecurityFinding[]> {
		const urls = new Map<string, FileUrl>();
		const findings = yield* scanBundleFiles(root, plists, list, urls);
		const files = locateInBundle([...urls.values()], root, bundlePath);
		[...urls.keys()].forEach((url, i) => {
			this.fileUrls.set(url, files[i]!);
		});
		return locateInBundle(findings, root, bundlePath);
	}

	/** Record the container's findings, scan the other binaries if enabled, and merge both with the main binary's. */
	private async mergeSecurity(
		mainResult: BinaryAnalysisResult,
		containerFindings: SecurityFinding[],
		progressCallback: ProgressCallback,
		startPercent: number,
		endPercent: number
	): Promise<AnalysisResult["security"]> {
		this.containerFindings = containerFindings;
		progressCallback("Merging security findings...", startPercent);
		if (this.needsSection("security")) {
			const bundlePath = this.appBundlePath!;
			this.binaryFindings = await scanAdditionalBinaries(
				this.binaries,
				bundlePath,
				progressCallback,
				startPercent,
				endPercent,
				this.preferredArch ?? undefined,
				this.signal
			);
			if (this.binaryFindings.size > 0) {
				this.binaryFindings.set(0, tagWithBinary(mainResult.security.findings, this.binaries[0]!, bundlePath));
			}
		}
		return this.securityFor(0, mainResult);
	}

	// ── Analyse bare Mach-O / dylib ──────────────────────────────────

	/** Analyse a bare Mach-O executable or dylib (no container). */
	async analyseMachO(
		filePath: string,
		progressCallback: (phase: string, percent: number) => void
	): Promise<AnalysisResult> {
		this.filePath = filePath;
		this.appBundlePath = null;

		const fileName = path.basename(filePath);
		let fileSize = 0;
		try {
			fileSize = fs.statSync(filePath).size;
		} catch {
			/* ignore */
		}

		// Set up single-binary list for binary switching
		this.binaries = [
			{
				name: fileName,
				path: filePath,
				type: "main"
			}
		];
		this.searchIndex = null;
		this.activeBinaryIndex = 0;

		progressCallback("Analysing binary...", 0);
		const binaryResult = await this.analyseMainSlice(filePath, progressCallback, 0, 100);

		const result = buildAnalysisResult(binaryResult, {
			sourceType: "macho",
			filePath,
			ipa: {
				bundlePath: path.dirname(filePath),
				appName: fileName,
				binaries: [
					{
						name: fileName,
						path: filePath,
						type: "main",
						size: fileSize
					}
				]
			},
			...binaryOverviewFields(binaryResult)
		});

		this.result = result;
		progressCallback("Analysis complete", 100);
		return result;
	}

	/** Hooks of a packaged binary, with the target bundles its tweak filter plist names. */
	private tweakHooks(binary: BinaryInfo, { hooks }: BinaryAnalysisResult): HookInfo {
		if (!this.needsSection("hooks")) return hooks;
		const filterPath = path.join(path.dirname(binary.path), `${path.basename(binary.path, ".dylib")}.plist`);
		if (!fs.existsSync(filterPath)) return hooks;
		try {
			const filter = parseFilterPlist(fs.readFileSync(filterPath)).Filter as Record<string, unknown> | undefined;
			if (!Array.isArray(filter?.Bundles)) return hooks;
			return { ...hooks, targetBundles: filter.Bundles.filter((bundle) => typeof bundle === "string") };
		} catch (err) {
			const message = errorMessage(err);
			console.error(printable(`[AppInspect] Failed to parse tweak filter: ${message} (at ${filterPath})`));
			return hooks;
		}
	}

	// ── Analyse DEB package ──────────────────────────────────────────

	/** Analyse a DEB package — extract, parse control metadata, and analyse binaries. */
	async analyseDEB(
		debPath: string,
		progressCallback: (phase: string, percent: number) => void
	): Promise<AnalysisResult> {
		this.isJailbreakPackage = true;
		this.filePath = debPath;

		// Step 1: Extract DEB (skip if a valid cache exists)
		const extraction = await extractDebToCache(debPath, {
			onExtract: () => progressCallback("Extracting DEB package...", 0),
			signal: this.signal
		});

		this.extractedDir = extraction.extractedDir;
		this.appBundlePath = extraction.dataDir;

		// Convert DEB binaries to BinaryInfo for the binary selector
		this.binaries = extraction.binaries.map((b: DEBBinaryInfo) => ({
			name: b.name,
			path: b.path,
			type: b.type === "tweak" ? ("main" as const) : ("framework" as const)
		}));
		this.searchIndex = null;

		if (this.binaries.length === 0) {
			throw new Error("No Mach-O binaries found in .deb package");
		}

		// Step 2: Analyse main binary
		const mainBinary = this.binaries[0]!;
		this.activeBinaryIndex = 0;
		const binaryResult = await this.analyseMainSlice(mainBinary.path, progressCallback, 5, 72);

		// Step 3: Scan packaged files and merge all security findings
		const plists: PlistCache = new Map();
		const list = cachedListDir();
		let packageFindings: SecurityFinding[] = [];
		if (this.needsSection("security")) {
			progressCallback("Scanning package files...", 72);
			await yieldToEventLoop();
			packageFindings = await runStepsInSlices(
				this.scanFiles(extraction.dataDir, extraction.dataDir, plists, list),
				this.signal
			);
			progressCallback("Checking debug artifacts...", 78);
			await yieldToEventLoop();
			packageFindings.push(
				...(await runStepsInSlices(findBundleDebugArtifacts(extraction.dataDir, list), this.signal))
			);
		}
		const debMergedSecurity = await this.mergeSecurity(binaryResult, packageFindings, progressCallback, 84, 94);

		// Step 3b: Extract localisation strings
		let localisationStrings: LocalisationString[] = [];
		if (this.needsSection("strings")) {
			progressCallback("Extracting localisation strings...", 95);
			localisationStrings = await this.attempt(
				"Localisation strings could not be read",
				["strings"],
				[],
				extractLocalisationStrings(extraction.dataDir, plists, list)
			);
		}

		// Step 4: Build file tree from extracted data
		let files: FileEntry[] = [];
		if (this.needsSection("files")) {
			progressCallback("Building file tree...", 96);
			files = buildFileTree(extraction.dataDir, list);
		}

		const result = buildAnalysisResult(
			binaryResult,
			{
				sourceType: "deb",
				filePath: debPath,
				debControl: extraction.control,
				ipa: {
					bundlePath: extraction.dataDir,
					appName: extraction.control.name || path.basename(debPath, ".deb"),
					binaries: assembleBinaryList(this.binaries)
				},
				...binaryOverviewFields(binaryResult)
			},
			{
				localisationStrings,
				hooks: this.tweakHooks(mainBinary, binaryResult),
				security: debMergedSecurity,
				files,
				errors: this.containerErrors
			}
		);

		this.result = result;
		progressCallback("Analysis complete", 100);
		return result;
	}

	// ── Analyse static library ───────────────────────────────────────

	/**
	 * Analyse a static library (`.a`): extract its object files to the cache and
	 * parse the first one. Every member stays selectable as its own binary.
	 */
	async analyseStaticLibrary(
		libraryPath: string,
		progressCallback: (phase: string, percent: number) => void
	): Promise<AnalysisResult> {
		this.filePath = libraryPath;

		progressCallback("Extracting static library...", 0);
		const cacheDir = await extractStaticLibraryToCache(libraryPath);
		this.staticLibraries.set(cacheDir, libraryPath);
		this.extractedDir = cacheDir;
		this.appBundlePath = cacheDir;

		const members = listStaticLibraryMembers(cacheDir);
		this.binaries = members.map((m) => ({
			name: m.name,
			path: m.path,
			type: "object" as const
		}));
		this.searchIndex = null;
		if (this.binaries.length === 0) {
			throw new Error("Static library contains no Mach-O object files");
		}

		progressCallback("Analysing object file...", 5);
		const mainBinary = this.binaries[0]!;
		this.activeBinaryIndex = 0;
		const binaryResult = await this.analyseMainSlice(mainBinary.path, progressCallback, 5, 80);

		const security = await this.mergeSecurity(binaryResult, [], progressCallback, 82, 94);

		let files: FileEntry[] = [];
		if (this.needsSection("files")) {
			progressCallback("Building file tree...", 96);
			await yieldToEventLoop();
			files = buildFileTree(cacheDir);
		}

		const result = buildAnalysisResult(
			binaryResult,
			{
				sourceType: "staticlib",
				filePath: libraryPath,
				ipa: {
					bundlePath: cacheDir,
					appName: path.basename(libraryPath),
					binaries: assembleBinaryList(this.binaries)
				},
				...binaryOverviewFields(binaryResult),
				staticLibraryArchitectures: memberArchitectures(members)
			},
			{
				security,
				files,
				errors: this.containerErrors
			}
		);

		this.result = result;
		progressCallback("Analysis complete", 100);
		return result;
	}

	// ── Electron bundle ──────────────────────────────────────────────

	/**
	 * Detect an Electron bundle and scan its `app.asar`. Best-effort: a
	 * malformed archive never fails the container analysis.
	 */
	private async loadElectron(
		appRoot: string,
		isMacOS: boolean,
		progressCallback: (phase: string, percent: number) => void,
		percent: number,
		hasBundleScan = true
	): Promise<ElectronInfo | null> {
		this.asarArchive = null;
		this.electronFindings = [];
		let info: ElectronInfo | null = null;
		try {
			info = detectElectron(appRoot, isMacOS);
			if (!info) return null;

			// Fuses, ASAR integrity status and the Electron version do not require an archive.
			this.electronFindings = scanElectronMetadata(info);
			if (info.asarError) this.fail(ASAR_UNREADABLE, ["electron", "security"], info.asarError);
			if (!info.asarPath) {
				if (!info.appPath) return info;

				// Unpacked `Resources/app` build. Any generic bundle scan covers its secrets too.
				progressCallback("Scanning Electron app directory...", percent);
				await yieldToEventLoop();
				const appFiles = await runStepsInSlices(readAppDirectoryTextFiles(info.appPath), this.signal);
				this.electronFindings = [
					...this.electronFindings,
					...(hasBundleScan
						? []
						: await runStepsInSlices(scanBundleFileContents(appFiles, this.fileUrls), this.signal)),
					...(await runStepsInSlices(scanElectronText(info, appFiles), this.signal))
				];
				return info;
			}

			progressCallback("Scanning Electron bundle...", percent);
			await yieldToEventLoop();
			const parsed = readAsarHeader(info.asarPath);
			if (!parsed.ok) {
				this.fail(ASAR_UNREADABLE, ["electron", "security"], parsed.error);
				return info;
			}
			this.asarArchive = parsed.data;
			const files = await runStepsInSlices(readAsarTextFiles(parsed.data), this.signal);
			const unpackedHtml = readAsarUnpackedHtmlFiles(parsed.data);
			const textFiles = [...files, ...unpackedHtml];
			this.electronFindings = [
				...this.electronFindings,
				...(await runStepsInSlices(scanBundleFileContents(files, this.fileUrls), this.signal)),
				...(await runStepsInSlices(scanElectronText(info, textFiles), this.signal))
			];
		} catch (err) {
			this.fail("The Electron app could not be scanned", ["electron", "security"], err);
		} finally {
			// Electron sources are relative to the directory holding the app code
			const electronRoot = info?.asarPath ?? info?.appPath;
			if (electronRoot) {
				this.electronFindings = locateInBundle(this.electronFindings, path.dirname(electronRoot), appRoot);
			}
		}
		return info;
	}

	// ── Analyse macOS .app bundle ────────────────────────────────────

	/** Analyse a macOS .app bundle — discover binaries and parse the main executable. */
	async analyseApp(
		appPath: string,
		progressCallback: (phase: string, percent: number) => void
	): Promise<AnalysisResult> {
		// iOS apps installed on Apple silicon sit inside a wrapper bundle whose
		// only payload is `Wrapper/<Name>.app`. Analyse the inner bundle, but
		// keep the path the user opened for display.
		const bundlePath = resolveWrappedAppBundle(appPath) ?? appPath;
		this.filePath = appPath;
		this.asarArchive = null;

		// macOS .app bundles use Contents/ structure
		const isMacOS = isMacOSAppBundle(bundlePath);
		this.appBundlePath = bundlePath;

		// Step 1: Discover binaries
		progressCallback("Discovering binaries...", 3);
		await yieldToEventLoop();

		const binaries = isMacOS ? discoverMacOSBinaries(bundlePath) : discoverBinaries(bundlePath);
		this.binaries = binaries;
		this.searchIndex = null;

		if (binaries.length === 0) {
			throw new Error("No binaries found in .app bundle");
		}

		// Step 2: Parse Info.plist
		let infoPlistData: Record<string, PlistValue> = {};
		const plistDir = isMacOS ? path.join(bundlePath, "Contents") : bundlePath;
		if (this.needsSection("overview", "infoPlist")) {
			progressCallback("Parsing plists...", 4);
			infoPlistData = this.readInfoPlist(plistDir);
		}

		// Steps 3-12: Analyse main binary
		const mainBinary = binaries[0]!;
		this.activeBinaryIndex = 0;
		const binaryResult = await this.analyseMainSlice(mainBinary.path, progressCallback, 5, 70);

		// Detect app frameworks
		const bundleRoot = isMacOS ? path.join(bundlePath, "Contents") : bundlePath;
		const libNames = binaryResult.libraries.map((l) => l.name);
		const appFrameworks = this.needsSection("overview") ? detectAppFrameworks(bundleRoot, libNames) : [];

		const plists: PlistCache = new Map();
		const list = cachedListDir();
		let bundleFindings: SecurityFinding[] = [];
		let bundleArtifactFindings: SecurityFinding[] = [];
		if (this.needsSection("security")) {
			// Scan bundle files for secrets
			progressCallback("Scanning bundle files...", 70);
			await yieldToEventLoop();
			bundleFindings = await this.attempt(
				"Files in the bundle could not be scanned",
				["security"],
				[],
				this.scanFiles(bundleRoot, bundlePath, plists, list)
			);

			// Flag leaked development artifacts shipped in the bundle
			progressCallback("Checking debug artifacts...", 74);
			await yieldToEventLoop();
			const artifacts = await this.attempt(
				"Debug artifacts in the bundle could not be looked for",
				["security"],
				[],
				findBundleDebugArtifacts(bundleRoot, list)
			);
			bundleArtifactFindings = locateInBundle(artifacts, bundleRoot, bundlePath);

			progressCallback("Checking privacy manifests...", 77);
			bundleArtifactFindings.push(
				...(await checkPrivacyManifests(
					binaries,
					bundlePath,
					binaryResult.buildVersion?.platform,
					list,
					this.preferredArch ?? undefined,
					this.signal
				))
			);
		}

		// Detect an Electron bundle and scan app.asar.
		const electronInfo = this.needsSection("electron", "security")
			? await this.loadElectron(bundlePath, isMacOS, progressCallback, 80)
			: null;

		// Extract localisation strings from .lproj directories
		let localisationStrings: LocalisationString[] = [];
		if (this.needsSection("strings")) {
			progressCallback("Extracting localisation strings...", 84);
			localisationStrings = await this.attempt(
				"Localisation strings could not be read",
				["strings"],
				[],
				extractLocalisationStrings(bundleRoot, plists, list)
			);
		}

		const mergedSecurity = await this.mergeSecurity(
			binaryResult,
			[...bundleFindings, ...this.electronFindings, ...bundleArtifactFindings],
			progressCallback,
			86,
			94
		);

		// Build file tree — for macOS apps where the only top-level entry is
		// "Contents", promote its children to root so users see the useful stuff
		let files: FileEntry[] = [];
		if (this.needsSection("files")) {
			progressCallback("Building file tree...", 96);
			await yieldToEventLoop();
			files = buildFileTree(bundlePath, list);
			if (
				isMacOS &&
				files.length === 1 &&
				files[0]!.isDirectory &&
				files[0]!.name === "Contents" &&
				files[0]!.children
			) {
				files = files[0]!.children;
			}
		}

		const appName = path.basename(bundlePath, ".app");
		const result = buildAnalysisResult(
			binaryResult,
			{
				sourceType: "app",
				filePath: appPath,
				ipa: {
					bundlePath,
					appName,
					binaries: assembleBinaryList(binaries)
				},
				...binaryOverviewFields(binaryResult),
				infoPlist: infoPlistData,
				appFrameworks: appFrameworks.length > 0 ? appFrameworks : undefined
			},
			{
				localisationStrings,
				infoPlist: infoPlistData,
				security: mergedSecurity,
				files,
				electron: electronInfo,
				errors: this.containerErrors
			}
		);

		this.result = result;
		progressCallback("Analysis complete", 100);
		return result;
	}

	// ── Analyse .xcframework ───────────────────────────────────────

	/**
	 * Analyse an .xcframework — enumerate its platform slices and parse the first
	 * one. A static-library slice contributes each of its object files as a
	 * binary. `sourcePath` is the file the user opened when the framework was
	 * extracted from a ZIP.
	 */
	async analyseXCFramework(
		xcframeworkPath: string,
		progressCallback: (phase: string, percent: number) => void,
		sourcePath: string = xcframeworkPath
	): Promise<AnalysisResult> {
		this.filePath = sourcePath;
		this.appBundlePath = xcframeworkPath;

		// Step 1: Discover slices
		progressCallback("Discovering slices...", 3);
		await yieldToEventLoop();
		const { slices, analysableSlices } = discoverXCFramework(xcframeworkPath);
		const binaries: BinaryInfo[] = [];
		const sliceByBinary = new Map<string, XCFrameworkSlice>();
		for (const slice of analysableSlices) {
			const binaryPath = slice.absoluteBinaryPath!;
			if (!slice.isStatic) {
				binaries.push({
					name: sliceBinaryName(slice),
					path: binaryPath,
					type: "framework"
				});
				sliceByBinary.set(binaryPath, slice);
				continue;
			}
			progressCallback(`Extracting ${path.basename(binaryPath)}...`, 5);
			await yieldToEventLoop();
			let members: StaticLibraryMember[] = [];
			try {
				const cacheDir = await extractStaticLibraryToCache(binaryPath);
				this.staticLibraries.set(cacheDir, binaryPath);
				members = listStaticLibraryMembers(cacheDir);
			} catch (err) {
				const msg = errorMessage(err);
				console.warn(`[xcframework] ${msg} (at ${binaryPath})`);
			}
			for (const member of members) {
				binaries.push({
					name: sliceBinaryName(slice, member.name),
					path: member.path,
					type: "object"
				});
				sliceByBinary.set(member.path, slice);
			}
		}
		this.binaries = binaries;
		this.searchIndex = null;

		if (binaries.length === 0) {
			throw new Error(
				slices.length > 0
					? "XCFramework slices contain no analysable binaries"
					: "No binaries found in XCFramework"
			);
		}

		const mainBinary = binaries[0]!;
		const mainSlice = sliceByBinary.get(mainBinary.path)!;
		const libraryDir = fs.statSync(mainSlice.libraryPath).isDirectory()
			? mainSlice.libraryPath
			: path.dirname(mainSlice.libraryPath);

		// Step 2: Parse the main slice's Info.plist (flat iOS or macOS Resources/ layout)
		let infoPlistData: Record<string, PlistValue> = {};
		if (this.needsSection("overview", "infoPlist")) {
			progressCallback("Parsing plists...", 9);
			infoPlistData = this.readInfoPlist(libraryDir, path.join(libraryDir, "Resources"));
		}

		// Steps 3-12: Analyse main slice binary
		this.activeBinaryIndex = 0;
		const binaryResult = await this.analyseMainSlice(mainBinary.path, progressCallback, 10, 70);

		const plists: PlistCache = new Map();
		const list = cachedListDir();
		let bundleFindings: SecurityFinding[] = [];
		let bundleArtifactFindings: SecurityFinding[] = [];
		if (this.needsSection("security")) {
			// Scan the main slice's bundle files for secrets (other slices ship the same resources)
			progressCallback("Scanning bundle files...", 70);
			await yieldToEventLoop();
			bundleFindings = await this.attempt(
				"Files in the bundle could not be scanned",
				["security"],
				[],
				this.scanFiles(libraryDir, xcframeworkPath, plists, list)
			);

			// Flag leaked development artifacts — walk the whole XCFramework, since
			// dSYMs sit beside the library in each slice directory
			progressCallback("Checking debug artifacts...", 76);
			await yieldToEventLoop();
			bundleArtifactFindings = await this.attempt(
				"Debug artifacts in the bundle could not be looked for",
				["security"],
				[],
				findBundleDebugArtifacts(xcframeworkPath, list)
			);
		}

		let localisationStrings: LocalisationString[] = [];
		if (this.needsSection("strings")) {
			progressCallback("Extracting localisation strings...", 82);
			localisationStrings = await this.attempt(
				"Localisation strings could not be read",
				["strings"],
				[],
				extractLocalisationStrings(libraryDir, plists, list)
			);
		}

		const mergedSecurity = await this.mergeSecurity(
			binaryResult,
			[...bundleFindings, ...bundleArtifactFindings],
			progressCallback,
			86,
			94
		);

		let files: FileEntry[] = [];
		if (this.needsSection("files")) {
			progressCallback("Building file tree...", 96);
			await yieldToEventLoop();
			files = buildFileTree(xcframeworkPath, list);
		}

		const result = buildAnalysisResult(
			binaryResult,
			{
				sourceType: "xcframework",
				filePath: sourcePath,
				ipa: {
					bundlePath: xcframeworkPath,
					appName: path.basename(xcframeworkPath, path.extname(xcframeworkPath)),
					binaries: assembleBinaryList(binaries)
				},
				...binaryOverviewFields(binaryResult),
				infoPlist: infoPlistData,
				xcframeworkLibraries: slices.map(({ libraryPath: _l, absoluteBinaryPath: _b, ...lib }) => lib)
			},
			{
				localisationStrings,
				infoPlist: infoPlistData,
				security: mergedSecurity,
				files,
				errors: this.containerErrors
			}
		);

		this.result = result;
		progressCallback("Analysis complete", 100);
		return result;
	}

	// ── Analyse a plain folder ───────────────────────────────────────

	/**
	 * Analyse a folder that is not an .app or .xcframework: scan it for Mach-O
	 * binaries (including .dylibs, framework executables and extracted .debs)
	 * and analyse the first one. Every discovered binary stays selectable.
	 */
	async analyseFolder(
		folderPath: string,
		progressCallback: (phase: string, percent: number) => void
	): Promise<AnalysisResult> {
		this.filePath = folderPath;
		this.appBundlePath = folderPath;

		const binaries = await discoverFolderBinaries(folderPath, progressCallback, this.signal);
		this.binaries = binaries;
		this.searchIndex = null;

		if (binaries.length === 0) {
			throw new Error("No Mach-O binaries found in folder");
		}

		const mainBinary = binaries[0]!;
		this.activeBinaryIndex = 0;
		const binaryResult = await this.analyseMainSlice(mainBinary.path, progressCallback, 15, 82);

		const electronInfo = this.needsSection("electron", "security")
			? await this.loadElectron(folderPath, false, progressCallback, 84, false)
			: null;
		const security = await this.mergeSecurity(binaryResult, this.electronFindings, progressCallback, 86, 94);

		const list = cachedListDir();
		let localisationStrings: LocalisationString[] = [];
		if (this.needsSection("strings")) {
			progressCallback("Extracting localisation strings...", 95);
			localisationStrings = await this.attempt(
				"Localisation strings could not be read",
				["strings"],
				[],
				extractLocalisationStrings(folderPath, undefined, list)
			);
		}

		let files: FileEntry[] = [];
		if (this.needsSection("files")) {
			progressCallback("Building file tree...", 96);
			await yieldToEventLoop();
			files = buildFileTree(folderPath, list);
		}

		const result = buildAnalysisResult(
			binaryResult,
			{
				sourceType: "folder",
				filePath: folderPath,
				ipa: {
					bundlePath: folderPath,
					appName: path.basename(folderPath),
					binaries: assembleBinaryList(binaries)
				},
				...binaryOverviewFields(binaryResult)
			},
			{
				localisationStrings,
				security,
				files,
				electron: electronInfo,
				hooks: this.tweakHooks(mainBinary, binaryResult),
				errors: this.containerErrors
			}
		);

		this.result = result;
		progressCallback("Analysis complete", 100);
		return result;
	}

	// ── Analyse dyld_shared_cache ────────────────────────────────────

	/** Analyse the chosen images of a dyld_shared_cache, each rebuilt as a file of its own. */
	async analyseDyldCache(
		cachePath: string,
		progressCallback: (phase: string, percent: number) => void
	): Promise<AnalysisResult> {
		this.filePath = cachePath;

		const { names, isLenient } = this.images;
		const extraction = await extractCacheImages(cachePath, names, { isLenient }, async (name, index, count) => {
			progressCallback(`Extracting ${name}...`, Math.round((index / count) * 20));
			await yieldToEventLoop();
		});
		this.unknownImages = extraction.unknown;
		this.extractedDir = extraction.directory;
		this.appBundlePath = extraction.directory;
		this.binaries = extraction.files.map((file) => ({ name: path.basename(file), path: file, type: "framework" }));
		this.searchIndex = null;
		if (extraction.missingSymbolsFile) {
			const file = path.basename(extraction.missingSymbolsFile);
			this.fail("Local symbols could not be read", ["symbols"], `${file} is not in the folder of the cache`);
		}

		this.activeBinaryIndex = 0;
		const binaryResult = await this.analyseMainSlice(this.binaries[0]!.path, progressCallback, 20, 84);
		const security = await this.mergeSecurity(binaryResult, [], progressCallback, 86, 98);

		const result = buildAnalysisResult(
			binaryResult,
			{
				sourceType: "dyldcache",
				filePath: cachePath,
				ipa: {
					bundlePath: extraction.directory,
					appName: path.basename(cachePath),
					binaries: assembleBinaryList(this.binaries)
				},
				...binaryOverviewFields(binaryResult)
			},
			{ security, errors: this.containerErrors }
		);

		this.result = result;
		progressCallback("Analysis complete", 100);
		return result;
	}

	// ── Unified file analysis entry point ────────────────────────────

	/** Analyse any supported input — auto-detects type and dispatches to the right method. Fails once disposed of. */
	async analyseFile(
		inputPath: string,
		onProgress: (phase: string, percent: number) => void
	): Promise<AnalysisResult> {
		const progressCallback: ProgressCallback = (phase, percent) => {
			this.signal.throwIfAborted();
			onProgress(phase, percent);
		};
		// Paths found inside are compared with one another, so all have to start the same way
		const filePath = path.resolve(inputPath);
		if (this.deferredWork?.timer != null) clearTimeout(this.deferredWork.timer);
		this.deferredWork = null;
		const fileType = detectFileType(filePath);
		if (fileType !== "dyldcache" && this.images.names.length > 0 && !this.images.isLenient) {
			throw new Error(`${path.basename(filePath)} is no dyld_shared_cache, so it has no images to choose`);
		}

		switch (fileType) {
			case "ipa":
				return this.analyseIPA(filePath, progressCallback);
			case "macho":
				return this.analyseMachO(filePath, progressCallback);
			case "deb":
				return this.analyseDEB(filePath, progressCallback);
			case "app":
				return this.analyseApp(filePath, progressCallback);
			case "xcframework":
				return this.analyseXCFramework(filePath, progressCallback);
			case "staticlib":
				return this.analyseStaticLibrary(filePath, progressCallback);
			case "folder":
				return this.analyseFolder(filePath, progressCallback);
			case "dyldcache":
				return this.analyseDyldCache(findMainCacheFile(filePath), progressCallback);
		}
	}
}
