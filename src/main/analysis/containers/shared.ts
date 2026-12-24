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
import { analyseBinaryFileWithDeferred, yieldToEventLoop } from "../binary-pipeline";
import { extractToCache, getCacheDir } from "../cache";

/**
 * When the `scanAllBinaries` setting is enabled, run the security scan over
 * every binary past the main one and return their findings by binary index.
 * Empty when disabled or single-binary. Binaries without the requested
 * architecture slice are skipped.
 */
export async function scanAdditionalBinaries(
	binaries: BinaryInfo[],
	bundlePath: string,
	progressCallback: (phase: string, percent: number) => void,
	progressPercent: number,
	preferredArch?: ArchPreference
): Promise<Map<number, SecurityFinding[]>> {
	const findings = new Map<number, SecurityFinding[]>();
	if (!loadSettings().scanAllBinaries || binaries.length <= 1) return findings;

	progressCallback("Scanning additional binaries...", progressPercent);
	await yieldToEventLoop();
	const total = binaries.length - 1;
	// Keep the extra scan within the 5-point band after `progressPercent` so later steps still advance.
	for (let i = 1; i < binaries.length; i++) {
		const bin = binaries[i]!;
		const index = i - 1;
		const startPercent = progressPercent + Math.round((index / total) * 5);
		const endPercent = progressPercent + Math.round(((index + 1) / total) * 5);
		const phase = `Scanning ${bin.name}...`;
		progressCallback(phase, startPercent);
		try {
			const { result: extraResult, deferred } = await analyseBinaryFileWithDeferred(
				bin.path,
				() => {},
				0,
				preferredArch?.cpuType,
				preferredArch?.cpuSubtype
			);
			if (deferred) {
				deferred.onProgress = ({ percent }) => {
					progressCallback(phase, startPercent + Math.round(((endPercent - startPercent) * percent) / 100));
				};
				await deferred.complete();
			}
			findings.set(i, tagWithBinary(extraResult.security.findings, bin, bundlePath));
		} catch {
			// Non-critical: skip binaries that fail
		} finally {
			progressCallback(phase, endPercent);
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
export async function extractDebToCache(debPath: string, onExtract?: () => void): Promise<DEBExtractionResult> {
	const cacheDir = getCacheDir(debPath);
	const ext = await extractToCache(cacheDir, (dest) => {
		onExtract?.();
		return extractDEB(debPath, dest);
	});
	if (!ext.cached && !ext.result.success) throw new Error(ext.result.error);

	// Re-derive metadata from the stable cache directory (also supplies dataDir on a hit).
	// Data is already extracted, so this just parses control + discovers binaries.
	const extraction = await extractDEB(debPath, cacheDir);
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
