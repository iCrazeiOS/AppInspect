/**
 * Electron bundle detection.
 *
 * Locates `app.asar`, the Electron Framework version and fuse wire, and the
 * archive integrity entry in the app's Info.plist. The archive is parsed once;
 * all reads are best-effort, so a malformed `app.asar` yields info without an
 * `asarPath` instead of failing the analysis.
 */

import * as fs from "node:fs";
import * as path from "node:path";

import type { ElectronAsarIntegrity, ElectronInfo, ElectronIntegrityIssue, PlistValue } from "../../shared/types";
import { parsePlistBuffer } from "../parser/plist";
import { withoutAsar } from "../util/no-asar";
import { type AsarArchive, readAsarFile, readAsarHeader } from "./asar";
import { readFuses } from "./fuses";

const FRAMEWORK_NAME = "Electron Framework";
const FRAMEWORK_DIR = `${FRAMEWORK_NAME}.framework`;
const PACKAGE_JSON_MAX = 1024 * 1024;
/** Electron 30 introduced the embedded ASAR integrity table. */
const ASAR_INTEGRITY_MIN_MAJOR = 30;

const ELECTRON_VERSION_RE = /^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[-+][0-9A-Za-z.-]+)?$/;

/** Major version of an Electron `CFBundleVersion`, or null when it cannot be parsed. */
export function parseElectronMajor(version: string): number | null {
	const match = ELECTRON_VERSION_RE.exec(version.trim());
	if (!match) return null;
	const major = Number.parseInt(match[1]!, 10);
	return Number.isSafeInteger(major) && major > 0 ? major : null;
}

function readPlist(filePath: string): Record<string, unknown> | null {
	try {
		return parsePlistBuffer(fs.readFileSync(filePath));
	} catch {
		return null;
	}
}

function frameworkRoots(appRoot: string): string[] {
	const bases = [path.join(appRoot, "Contents", "Frameworks"), path.join(appRoot, "Frameworks")];
	const roots: string[] = [];
	for (const base of bases) {
		const frameworkDir = path.join(base, FRAMEWORK_DIR);
		roots.push(path.join(frameworkDir, "Versions", "A"), frameworkDir);
	}
	return roots;
}

/** `app.asar` locations for a `.app`, its `Contents`, or an unpacked app root. */
function resourcesDirs(appRoot: string): string[] {
	return [
		path.join(appRoot, "Contents", "Resources"),
		path.join(appRoot, "Resources"),
		path.join(appRoot, "resources")
	];
}

function parsePackageJson(data: Buffer): { [key: string]: PlistValue } | null {
	try {
		const parsed: unknown = JSON.parse(data.toString("utf8"));
		if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return null;
		return parsed as { [key: string]: PlistValue };
	} catch {
		return null;
	}
}

function readPackageJson(archive: AsarArchive): { [key: string]: PlistValue } | null {
	const result = readAsarFile(archive, "package.json", PACKAGE_JSON_MAX);
	if (!result.ok) return null;
	return parsePackageJson(result.data.data);
}

function isDirectory(target: string): boolean {
	try {
		return fs.statSync(target).isDirectory();
	} catch {
		return false;
	}
}

/** Read `package.json` from an unpacked app directory, bounded to the archive read cap. */
function readPackageJsonFromDirectory(appDir: string): { [key: string]: PlistValue } | null {
	const filePath = path.join(appDir, "package.json");
	try {
		const stat = fs.statSync(filePath);
		if (!stat.isFile() || stat.size > PACKAGE_JSON_MAX) return null;
		return parsePackageJson(fs.readFileSync(filePath));
	} catch {
		return null;
	}
}

/** First `app` directory under the resource candidates, preferring one with a package.json. */
function findAppDirectory(candidates: string[]): string | null {
	let fallback: string | null = null;
	for (const dir of candidates) {
		const appDir = path.join(dir, "app");
		if (!isDirectory(appDir)) continue;
		if (fs.existsSync(path.join(appDir, "package.json"))) return appDir;
		fallback ??= appDir;
	}
	return fallback;
}

interface IntegrityRead {
	integrity?: ElectronAsarIntegrity;
	issue?: ElectronIntegrityIssue;
}

function readIntegrity(
	appRoot: string,
	asarName: string,
	archive: AsarArchive,
	electronVersion: string | undefined
): IntegrityRead {
	const plistPaths = [path.join(appRoot, "Contents", "Info.plist"), path.join(appRoot, "Info.plist")];
	let issue: ElectronIntegrityIssue | undefined;
	const major = parseElectronMajor(electronVersion ?? "");

	for (const plistPath of plistPaths) {
		const plist = readPlist(plistPath);
		if (!plist) continue;

		const table = plist.ElectronAsarIntegrity;
		if (typeof table !== "object" || table === null || Array.isArray(table)) {
			// Builds before Electron 30 never wrote the table; an unknown version
			// cannot be attributed, so stay quiet rather than flag legitimate apps.
			if (major !== null && major >= ASAR_INTEGRITY_MIN_MAJOR) {
				issue ??= { kind: "missing" };
			}
			continue;
		}

		for (const [key, value] of Object.entries(table)) {
			if (!key.endsWith(asarName)) continue;
			if (typeof value !== "object" || value === null || Array.isArray(value)) {
				issue ??= { kind: "malformed" };
				continue;
			}

			const record = value as Record<string, unknown>;
			const algorithm = record.algorithm;
			const expected = record.hash;
			if (typeof algorithm !== "string" || typeof expected !== "string") {
				issue ??= { kind: "malformed" };
				continue;
			}

			// Electron only writes SHA-256 here. An unknown algorithm cannot be
			// verified, so report the entry as unusable instead of a mismatch.
			if (algorithm.toLowerCase() !== "sha256") {
				issue ??= { kind: "unsupported-algorithm", algorithm };
				continue;
			}

			const actual = archive.headerHash;
			return {
				integrity: {
					algorithm,
					expected,
					actual,
					valid: expected.toLowerCase() === actual
				}
			};
		}

		// A plist exists but has no entry for the archive.
		issue ??= { kind: "missing" };
	}

	return issue ? { issue } : {};
}

/**
 * Archive names to try, best first. Universal builds (e.g. Slack) ship a tiny
 * `app.asar` loader that requires `app-<arch>.asar`, which holds the real app.
 */
function asarNames(): string[] {
	const other = process.arch === "arm64" ? "x64" : "arm64";
	return [`app-${process.arch}.asar`, `app-${other}.asar`, "app.asar"];
}

export function detectElectron(appRoot: string, isMacOS: boolean): ElectronInfo | null {
	// Electron crashes when its own support for archives meets a damaged one
	return withoutAsar(() => detect(appRoot, isMacOS));
}

function detect(appRoot: string, isMacOS: boolean): ElectronInfo | null {
	const candidates = resourcesDirs(appRoot);
	if (!isMacOS) candidates.reverse();
	const asarPath = candidates
		.flatMap((dir) => asarNames().map((name) => path.join(dir, name)))
		.find((candidate) => fs.existsSync(candidate));
	const hasFramework = frameworkRoots(appRoot).some((root) => fs.existsSync(path.join(root, FRAMEWORK_NAME)));
	const appDir = findAppDirectory(candidates);
	// An unpacked app directory only identifies Electron on its own when it has a
	// manifest; without one the framework or archive must provide the signal.
	const hasAppManifest = appDir !== null && fs.existsSync(path.join(appDir, "package.json"));
	if (!asarPath && !hasAppManifest && !hasFramework) return null;

	const info: ElectronInfo = {
		fileCount: 0,
		unpackedCount: 0,
		fuses: [],
		sourceMaps: [],
		nativeAddons: []
	};

	for (const root of frameworkRoots(appRoot)) {
		if (info.electronVersion === undefined) {
			const plist = readPlist(path.join(root, "Resources", "Info.plist"));
			const version = plist?.CFBundleVersion;
			if (typeof version === "string" && version.length > 0) {
				info.electronVersion = version;
			}
		}
		if (info.fuses.length === 0) {
			const binaryPath = path.join(root, FRAMEWORK_NAME);
			if (fs.existsSync(binaryPath)) {
				info.fuses = readFuses(binaryPath);
			}
		}
	}

	if (asarPath) {
		const parsed = readAsarHeader(asarPath);
		if (parsed.ok) {
			const archive = parsed.data;
			info.asarPath = asarPath;
			info.asarSize = archive.size;
			info.fileCount = archive.fileCount;
			info.unpackedCount = archive.unpackedCount;

			const packageJson = readPackageJson(archive);
			if (packageJson) info.packageJson = packageJson;

			const integrity = readIntegrity(appRoot, path.basename(asarPath), archive, info.electronVersion);
			if (integrity.integrity) info.integrity = integrity.integrity;
			if (integrity.issue) info.integrityIssue = integrity.issue;

			for (const record of archive.files.values()) {
				if (record.link !== undefined) continue;
				const lower = record.path.toLowerCase();
				if (lower.endsWith(".map") && !/\.d\.(?:ts|mts|cts)\.map$/.test(lower)) {
					info.sourceMaps.push(record.path);
				} else if (lower.endsWith(".node")) info.nativeAddons.push(record.path);
			}
		} else info.asarError = parsed.error;
	}

	// Unpacked builds (e.g. VS Code-family apps) ship `Resources/app` instead of
	// an archive; read its manifest so text checks can attribute the app's code.
	if (!info.asarPath && appDir) {
		info.appPath = appDir;
		const packageJson = readPackageJsonFromDirectory(appDir);
		if (packageJson) info.packageJson = packageJson;
	}

	info.sourceMaps.sort((a, b) => a.localeCompare(b));
	info.nativeAddons.sort((a, b) => a.localeCompare(b));
	return info;
}
