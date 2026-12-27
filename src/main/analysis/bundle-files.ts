/**
 * Bundle file reading and localisation string extraction.
 *
 * Walks an app bundle to read text-based files for security scanning
 * and extracts localisation strings from .lproj directories.
 */

import * as fs from "node:fs";
import * as path from "node:path";
import { bigintReplacer } from "../../shared/json";
import type { LocalisationString, SecurityFinding } from "../../shared/types";
import { decodeBomText, parsePlistBuffer } from "../parser/plist";
import { loadSettings } from "../settings";
import { withoutAsar, withoutAsarInSteps } from "../util/no-asar";
import { type ListDir, listDir, readDirSorted } from "../util/read-dir";
import type { Steps } from "../util/steps";
import type { FileUrl } from "./endpoints";
import type { BundleFileEntry } from "./security";
import { isScannableFile, scanBundleFileContents } from "./security";

function getBundleSizeLimits(): { maxTotal: number; maxSingle: number } {
	const settings = loadSettings();
	return {
		maxTotal: settings.maxBundleSizeMB * 1024 * 1024,
		maxSingle: settings.maxFileSizeMB * 1024 * 1024
	};
}

/**
 * Parsed plists by path, or null for a file that is not one. Share it between `readBundleFiles`
 * and `extractLocalisationStrings`, which read the same .strings files.
 */
export type PlistCache = Map<string, Record<string, unknown> | null>;

function parsePlist(fullPath: string, buf: Buffer, cache: PlistCache): Record<string, unknown> | null {
	let parsed = cache.get(fullPath);
	if (parsed === undefined) {
		try {
			parsed = parsePlistBuffer(buf);
		} catch {
			parsed = null;
		}
		cache.set(fullPath, parsed);
	}
	return parsed;
}

/**
 * Check if a file appears to be binary (has null bytes in the first 512 bytes).
 * Plists are handled separately via parsePlist.
 */
function hasBinaryContent(buf: Buffer): boolean {
	const checkLen = Math.min(buf.length, 512);
	for (let i = 0; i < checkLen; i++) {
		if (buf[i] === 0) return true;
	}
	return false;
}

export function readBundleFiles(appBundlePath: string, plists: PlistCache = new Map()): BundleFileEntry[] {
	return withoutAsar(() => [...readFiles(appBundlePath, plists)]);
}

/** Scan the files `readBundleFiles` returns, holding only one in memory at a time. Adds the URLs in them to `urls`. */
export function scanBundleFiles(
	appBundlePath: string,
	plists: PlistCache = new Map(),
	list: ListDir = listDir,
	urls: Map<string, FileUrl> = new Map()
): Steps<SecurityFinding[]> {
	return withoutAsarInSteps(scanBundleFileContents(readFiles(appBundlePath, plists, list), urls));
}

function* readFiles(appBundlePath: string, plists: PlistCache, list: ListDir = listDir): Generator<BundleFileEntry> {
	let totalSize = 0;
	const { maxTotal, maxSingle } = getBundleSizeLimits();

	function* walk(dir: string): Generator<BundleFileEntry> {
		if (totalSize >= maxTotal) return;

		let entries: fs.Dirent[];
		try {
			entries = readDirSorted(dir, list);
		} catch {
			return;
		}

		for (const entry of entries) {
			if (totalSize >= maxTotal) break;
			const fullPath = path.join(dir, entry.name);

			if (entry.isDirectory()) {
				// Skip known binary-only directories
				if (entry.name === "Frameworks" || entry.name === "PlugIns" || entry.name === "_CodeSignature") {
					continue;
				}
				yield* walk(fullPath);
				continue;
			}

			if (!entry.isFile()) continue;

			if (!isScannableFile(entry.name)) continue;

			let content: string;
			try {
				const stat = fs.statSync(fullPath);
				if (stat.size === 0 || stat.size > maxSingle) continue;

				const rawBuf = fs.readFileSync(fullPath);

				// Try parsing plists (.plist, .strings can be binary or XML plist format)
				const parsed = parsePlist(fullPath, rawBuf, plists);
				if (parsed !== null) {
					content = JSON.stringify(parsed, bigintReplacer, 2);
				} else if (hasBinaryContent(rawBuf)) {
					// Skip other binary files (compiled nibs embedded with wrong extension, etc.)
					continue;
				} else {
					content = rawBuf.toString("utf-8");
				}

				totalSize += stat.size;
			} catch {
				continue; // Skip unreadable files
			}
			yield { relativePath: path.relative(appBundlePath, fullPath).replace(/\\/g, "/"), content };
		}
	}

	yield* walk(appBundlePath);
}

// ── Localisation string extraction ──────────────────────────────────

function stringValues(plist: Record<string, unknown>): Record<string, string> {
	const result: Record<string, string> = {};
	for (const [k, v] of Object.entries(plist)) {
		if (typeof v === "string") result[k] = v;
	}
	return result;
}

/**
 * Parse a .strings file content (binary plist, XML plist, or old-style format)
 * into key-value pairs.
 */
function parseStringsFile(fullPath: string, plists: PlistCache): Record<string, string> {
	const cached = plists.get(fullPath);
	if (cached) return stringValues(cached);

	const buf = fs.readFileSync(fullPath);
	const parsed = parsePlist(fullPath, buf, plists);
	if (parsed !== null) return stringValues(parsed);

	function unescapeStringsText(s: string): string {
		// Apple .strings sometimes uses \UXXXX sequences.
		return s
			.replace(/\\U([0-9a-fA-F]{4})/g, (_m, hex: string) => String.fromCharCode(Number.parseInt(hex, 16)))
			.replace(/\\u([0-9a-fA-F]{4})/g, (_m, hex: string) => String.fromCharCode(Number.parseInt(hex, 16)))
			.replace(/\\"/g, '"')
			.replace(/\\n/g, "\n")
			.replace(/\\r/g, "\r")
			.replace(/\\t/g, "\t")
			.replace(/\\\\/g, "\\");
	}

	// Old-style .strings are often UTF-16, with or without a byte order mark
	const hasBom = (buf[0] === 0xff && buf[1] === 0xfe) || (buf[0] === 0xfe && buf[1] === 0xff);
	const text = !hasBom && hasBinaryContent(buf) ? buf.toString("utf16le") : decodeBomText(buf);

	// Old-style .strings format: "key" = "value";
	const result: Record<string, string> = {};
	const regex = /"((?:[^"\\]|\\.)*)"\s*=\s*"((?:[^"\\]|\\.)*)"\s*;/g;
	for (const match of text.matchAll(regex)) {
		const key = unescapeStringsText(match[1]!);
		const value = unescapeStringsText(match[2]!);
		result[key] = value;
	}

	return result;
}

/**
 * Walk the app bundle for .lproj directories and extract localisation strings
 * from all .strings files within them.
 */
export function* extractLocalisationStrings(
	rootPath: string,
	plists: PlistCache = new Map(),
	list: ListDir = listDir
): Steps<LocalisationString[]> {
	const results: LocalisationString[] = [];
	const { maxTotal, maxSingle } = getBundleSizeLimits();
	let totalSize = 0;

	function readStringsFile(fullPath: string, language: string): void {
		try {
			const stat = fs.statSync(fullPath);
			if (stat.size === 0 || stat.size > maxSingle) return;

			const pairs = parseStringsFile(fullPath, plists);
			totalSize += stat.size;
			const relativePath = path.relative(rootPath, fullPath).replace(/\\/g, "/");

			for (const [key, value] of Object.entries(pairs)) {
				results.push({ key, value, file: relativePath, language });
			}
		} catch {
			// Skip unreadable files
		}
	}

	function* walkLproj(dir: string, language: string): Steps<void> {
		if (totalSize >= maxTotal) return;

		let entries: fs.Dirent[];
		try {
			entries = readDirSorted(dir, list);
		} catch {
			return;
		}

		for (const entry of entries) {
			if (totalSize >= maxTotal) break;
			const fullPath = path.join(dir, entry.name);

			if (entry.isDirectory()) {
				yield* walkLproj(fullPath, language);
				continue;
			}

			if (entry.isFile() && entry.name.endsWith(".strings")) {
				readStringsFile(fullPath, language);
				yield;
			}
		}
	}

	function* walk(dir: string): Steps<void> {
		if (totalSize >= maxTotal) return;

		let entries: fs.Dirent[];
		try {
			entries = readDirSorted(dir, list);
		} catch {
			return;
		}

		for (const entry of entries) {
			if (totalSize >= maxTotal) break;
			const fullPath = path.join(dir, entry.name);

			if (entry.isDirectory()) {
				// Skip heavy binary-only dirs
				if (entry.name === "_CodeSignature") continue;

				if (entry.name.endsWith(".lproj")) {
					// Process all .strings files anywhere within this lproj (e.g. storyboardc)
					const language = entry.name.replace(/\.lproj$/, "");
					yield* walkLproj(fullPath, language);
				} else {
					yield* walk(fullPath);
				}
				continue;
			}

			// Standalone .strings files outside .lproj (no language)
			if (entry.isFile() && entry.name.endsWith(".strings")) {
				readStringsFile(fullPath, "");
				yield;
			}
		}
	}

	yield* walk(rootPath);
	return results;
}
