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
import { analyseBinaryFile, yieldToEventLoop } from "../binary-pipeline";
import { extractToCache, getCacheDir } from "../cache";

/**
 * When the `scanAllBinaries` setting is enabled, run the security scan over
 * every binary past the main one and return their findings tagged with the
 * source binary name and its path relative to `bundlePath`. Returns an empty
 * list when disabled or single-binary. Binaries without the requested
 * architecture slice are skipped.
 */
export async function scanAdditionalBinaries(
	binaries: BinaryInfo[],
	bundlePath: string,
	progressCallback: (phase: string, percent: number) => void,
	progressPercent: number,
	preferredArch?: ArchPreference
): Promise<SecurityFinding[]> {
	const findings: SecurityFinding[] = [];
	if (!loadSettings().scanAllBinaries || binaries.length <= 1) return findings;

	progressCallback("Scanning additional binaries...", progressPercent);
	await yieldToEventLoop();
	for (let i = 1; i < binaries.length; i++) {
		try {
			const extraResult = await analyseBinaryFile(
				binaries[i]!.path,
				() => {},
				0,
				preferredArch?.cpuType,
				preferredArch?.cpuSubtype
			);
			const binaryPath = bundleRelativePath(bundlePath, binaries[i]!.path);
			for (const finding of extraResult.security.findings) {
				findings.push({ ...finding, source: binaries[i]!.name, path: binaryPath });
			}
		} catch {
			// Non-critical: skip binaries that fail
		}
	}
	return findings;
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
