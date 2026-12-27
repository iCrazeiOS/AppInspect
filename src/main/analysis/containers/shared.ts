/**
 * Shared container-driver helpers.
 *
 * Blocks several container drivers share: an optional secondary-binary
 * security sweep, the binary list assembled for the overview, and extracting
 * a DEB package or a static library's object files into the cache.
 */

import * as fs from "node:fs";
import * as path from "node:path";

import type { ArchPreference } from "../../../shared/arch";
import type { BinaryInfo as ContainerBinary, SecurityFinding } from "../../../shared/types";
import { type DEBExtractionResult, extractDEB } from "../../deb/extractor";
import type { BinaryInfo } from "../../ipa/extractor";
import { loadSettings } from "../../settings";
import { extractStaticLibrary } from "../../static-library/extractor";
import { yieldToEventLoop } from "../../util/steps";
import { analyseBinaryFileWithDeferred, type ScanOptions } from "../binary-pipeline";
import { extractToCache, getCacheDir } from "../cache";
import { type ProgressCallback, scaleProgress } from "../progress";

/** Leaves out everything that no finding is based on. */
const SECURITY_ONLY: ScanOptions = {
	skipObjC: true,
	skipSwift: true,
	skipCodesign: true,
	skipHooks: true,
	skipSize: true
};

/**
 * When the `scanAllBinaries` setting is enabled, run the security scan over
 * every binary past the main one and return their findings by binary index.
 * Empty when disabled or single-binary. Binaries without the requested
 * architecture slice are skipped.
 */
export async function scanAdditionalBinaries(
	binaries: BinaryInfo[],
	bundlePath: string,
	progressCallback: ProgressCallback,
	startPercent: number,
	endPercent: number,
	preferredArch?: ArchPreference,
	signal?: AbortSignal
): Promise<Map<number, SecurityFinding[]>> {
	const findings = new Map<number, SecurityFinding[]>();
	if (!loadSettings().scanAllBinaries || binaries.length <= 1) return findings;

	progressCallback("Scanning additional binaries...", startPercent);
	await yieldToEventLoop();
	const total = binaries.length - 1;
	const span = endPercent - startPercent;
	for (let i = 1; i < binaries.length; i++) {
		const bin = binaries[i]!;
		const index = i - 1;
		const start = startPercent + Math.round((index / total) * span);
		const end = startPercent + Math.round(((index + 1) / total) * span);
		const phase = `Scanning ${bin.name}...`;
		progressCallback(phase, start);
		const deferredStart = Math.round(start + (end - start) * 0.5);
		try {
			const pipelineProgress = scaleProgress(
				(_innerPhase, percent) => progressCallback(phase, percent),
				start,
				deferredStart
			);
			const { result: extraResult, deferred } = await analyseBinaryFileWithDeferred(
				bin.path,
				pipelineProgress,
				preferredArch?.cpuType,
				preferredArch?.cpuSubtype,
				{ ...SECURITY_ONLY, signal }
			);
			if (deferred) {
				deferred.onProgress = ({ percent }) => {
					progressCallback(phase, deferredStart + Math.round(((end - deferredStart) * percent) / 100));
				};
				await deferred.complete();
			}
			findings.set(i, tagWithBinary(extraResult.security.findings, bin, bundlePath));
		} catch {
			signal?.throwIfAborted();
			// Non-critical: skip binaries that fail
		} finally {
			progressCallback(phase, end);
		}
	}
	return findings;
}

/** Attribute findings to the binary they came from: its name, and its path relative to `bundlePath`. */
export function tagWithBinary(findings: SecurityFinding[], binary: BinaryInfo, bundlePath: string): SecurityFinding[] {
	const binaryPath = bundleRelativePath(bundlePath, binary.path);
	return findings.map((finding) => ({ ...finding, source: binary.name, path: binaryPath }));
}

/** `file` relative to `bundlePath`, with `/` separators on every platform. */
export function bundleRelativePath(bundlePath: string, file: string): string {
	return path.relative(bundlePath, file).split(path.sep).join("/");
}

/** Assemble the overview binary list, resolving each on-disk size (0 if unreadable). */
export function assembleBinaryList(binaries: BinaryInfo[]): ContainerBinary[] {
	return binaries.map((b) => ({
		name: b.name,
		path: b.path,
		type: b.type,
		size: (() => {
			try {
				return fs.statSync(b.path).size;
			} catch {
				return 0;
			}
		})()
	}));
}

/**
 * Extract a DEB package into its cache directory (reusing a previous extraction)
 * and return its control metadata and binaries. `onExtract` runs only when the
 * package is actually unpacked. Throws when extraction fails.
 */
export async function extractDebToCache(
	debPath: string,
	{ onExtract, signal }: { onExtract?: () => void; signal?: AbortSignal } = {}
): Promise<DEBExtractionResult> {
	const cacheDir = getCacheDir(debPath);
	const ext = await extractToCache(cacheDir, (dest) => {
		onExtract?.();
		return extractDEB(debPath, dest, signal);
	});
	if (!ext.cached && !ext.result.success) throw new Error(ext.result.error);

	// Re-derive metadata from the stable cache directory (also supplies dataDir on a hit).
	// Data is already extracted, so this just parses control + discovers binaries.
	const extraction = await extractDEB(debPath, cacheDir, signal);
	if (!extraction.success) throw new Error(extraction.error);
	return extraction;
}

/**
 * Extract a static library's object files into its cache directory (reusing a
 * previous extraction) and return the directory. Throws when it holds no objects.
 */
export async function extractStaticLibraryToCache(libraryPath: string): Promise<string> {
	const cacheDir = getCacheDir(libraryPath);
	const ext = await extractToCache(cacheDir, (dest) => extractStaticLibrary(libraryPath, dest));
	if (!ext.cached && !ext.result.success) {
		throw new Error(ext.result.error);
	}
	return cacheDir;
}
