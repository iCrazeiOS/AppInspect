/**
 * Privacy manifest check for iOS-family apps.
 *
 * Summarises the bundle's PrivacyInfo.xcprivacy files and flags the required-reason
 * APIs each binary uses without a manifest of its own bundle declaring them.
 */

import * as fs from "node:fs";
import * as path from "node:path";
import type { ArchPreference } from "../../shared/arch";
import { errorMessage } from "../../shared/error";
import { formatCount } from "../../shared/format";
import type { SecurityFinding } from "../../shared/types";
import type { BinaryInfo } from "../ipa/extractor";
import { parsePlistBuffer } from "../parser/plist";
import { parseSymbolTable } from "../parser/symbols";
import { type ListDir, listDir, readDirSorted } from "../util/read-dir";
import { runSteps, yieldToEventLoop } from "../util/steps";
import { bundleRelativePath, tagWithBinary } from "./containers/shared";
import { readLoadCommands } from "./library-graph";
import { IOS_PLATFORMS } from "./security";

const CATEGORY = "privacy-manifest";
const MANIFEST_NAME = "PrivacyInfo.xcprivacy";
const API_PREFIX = "NSPrivacyAccessedAPICategory";
const DATA_TYPE_PREFIX = "NSPrivacyCollectedDataType";

interface RequiredReasonApi {
	/** Category name without `API_PREFIX`. */
	category: string;
	label: string;
	symbols: string[];
	/** Properties that leave only a selector behind, which another class may define too. */
	selectors: string[];
}

/** https://developer.apple.com/documentation/bundleresources/app-privacy-configuration/nsprivacyaccessedapitypes/nsprivacyaccessedapitype */
const REQUIRED_REASON_APIS: RequiredReasonApi[] = [
	{
		category: "UserDefaults",
		label: "user defaults",
		symbols: ["_OBJC_CLASS_$_NSUserDefaults"],
		selectors: []
	},
	{
		category: "FileTimestamp",
		label: "file timestamp",
		symbols: [
			"_NSFileCreationDate",
			"_NSFileModificationDate",
			"_NSURLContentModificationDateKey",
			"_NSURLCreationDateKey",
			"_getattrlist",
			"_getattrlistbulk",
			"_fgetattrlist",
			"_getattrlistat",
			"_stat",
			"_fstat",
			"_fstatat",
			"_lstat"
		],
		selectors: ["fileModificationDate"]
	},
	{
		category: "SystemBootTime",
		label: "system boot time",
		symbols: ["_mach_absolute_time"],
		selectors: ["systemUptime"]
	},
	{
		category: "DiskSpace",
		label: "disk space",
		symbols: [
			"_NSURLVolumeAvailableCapacityKey",
			"_NSURLVolumeAvailableCapacityForImportantUsageKey",
			"_NSURLVolumeAvailableCapacityForOpportunisticUsageKey",
			"_NSURLVolumeTotalCapacityKey",
			"_NSFileSystemFreeSize",
			"_NSFileSystemSize",
			"_statfs",
			"_statvfs",
			"_fstatfs",
			"_fstatvfs"
		],
		selectors: []
	},
	{
		category: "ActiveKeyboards",
		label: "active keyboard",
		symbols: [],
		selectors: ["activeInputModes"]
	}
];

/** Apple lists these under disk space as well as file timestamps, so declaring either covers them. */
const TIMESTAMP_OR_DISK_SPACE = new Set(["_getattrlist", "_fgetattrlist", "_getattrlistat"]);

interface Manifest {
	/** Relative to the app bundle. */
	path: string;
	tracking: boolean;
	trackingDomains: string[];
	dataTypes: string[];
	apis: string[];
}

/**
 * The bundle a file's code or manifest belongs to, relative to the app; "" for the app itself.
 * Resource bundles belong to whatever holds them, as static SDKs ship their manifests in one.
 */
function owningBundle(relativePath: string): string {
	const match = /^.*(?:\.(?:framework|appex|app)|(?:PlugIns|Extensions)\/[^/]+\.bundle)(?=\/)/.exec(relativePath);
	return match?.[0] ?? "";
}

function list(value: unknown): unknown[] {
	return Array.isArray(value) ? value : [];
}

/** The string each dictionary in a plist array holds under `key`, without `prefix`. */
function namesIn(value: unknown, key: string, prefix: string): string[] {
	return list(value)
		.map((entry) => (entry as Record<string, unknown> | null)?.[key])
		.filter((name) => typeof name === "string")
		.map((name) => (name.startsWith(prefix) ? name.slice(prefix.length) : name));
}

function findManifests(bundlePath: string, listEntries: ListDir): Manifest[] {
	const manifests: Manifest[] = [];
	const walk = (dir: string): void => {
		let entries: fs.Dirent[];
		try {
			entries = readDirSorted(dir, listEntries);
		} catch {
			return;
		}
		for (const entry of entries) {
			const fullPath = path.join(dir, entry.name);
			if (entry.isDirectory()) walk(fullPath);
			if (!entry.isFile() || entry.name !== MANIFEST_NAME) continue;
			try {
				const data = parsePlistBuffer(fs.readFileSync(fullPath));
				manifests.push({
					path: bundleRelativePath(bundlePath, fullPath),
					tracking: data.NSPrivacyTracking === true,
					trackingDomains: list(data.NSPrivacyTrackingDomains).map(String),
					dataTypes: namesIn(data.NSPrivacyCollectedDataTypes, DATA_TYPE_PREFIX, DATA_TYPE_PREFIX),
					apis: namesIn(data.NSPrivacyAccessedAPITypes, "NSPrivacyAccessedAPIType", API_PREFIX)
				});
			} catch (err) {
				const message = errorMessage(err);
				console.warn(`[privacy] Failed to read ${fullPath}: ${message}`);
			}
		}
	};
	walk(bundlePath);
	return manifests;
}

function summarise(manifests: Manifest[]): SecurityFinding {
	const dataTypes = [...new Set(manifests.flatMap((manifest) => manifest.dataTypes))].sort();
	const domains = [...new Set(manifests.flatMap((manifest) => manifest.trackingDomains))].sort();
	const tracking = manifests.some((manifest) => manifest.tracking);
	const evidence = [
		`Collected data types: ${dataTypes.join(", ") || "none"}`,
		...(domains.length > 0 ? [`Tracking domains: ${domains.join(", ")}`] : [])
	];
	return {
		severity: "info",
		category: CATEGORY,
		message: `${formatCount(manifests.length, "privacy manifest")}, tracking ${tracking ? "declared" : "not declared"}`,
		evidence: evidence.join("; "),
		source: (manifests.find((manifest) => manifest.path === MANIFEST_NAME) ?? manifests[0]!).path
	};
}

/** Imported symbols, and the selectors when FairPlay leaves them readable. */
function readApiUse(
	binaryPath: string,
	preferredArch?: ArchPreference
): { imports: Set<string>; selectors: Set<string> } {
	const imports = new Set<string>();
	const selectors = new Set<string>();
	const macho = readLoadCommands(binaryPath, preferredArch);
	if (!macho) return { imports, selectors };

	const { buffer, machO, loadCommands } = macho;
	for (const symbol of runSteps(
		parseSymbolTable(buffer, loadCommands.symtabInfo, machO.littleEndian, machO.is64Bit)
	)) {
		// x86_64 variants carry a suffix: _stat$INODE64
		if (symbol.type === "imported") imports.add(symbol.name.replace(/\$INODE64$/, ""));
	}
	if (!loadCommands.encryption?.cryptid) {
		const sections = loadCommands.segments.flatMap((segment) => segment.sections);
		for (const section of sections.filter(({ sectname }) => sectname === "__objc_methname")) {
			const names = Buffer.from(buffer).subarray(section.offset, section.offset + Number(section.size));
			for (const name of names.toString("latin1").split("\0")) selectors.add(name);
		}
	}
	return { imports, selectors };
}

function undeclaredApis(use: ReturnType<typeof readApiUse>, declared: Set<string>): SecurityFinding[] {
	const findings: SecurityFinding[] = [];
	for (const { category, label, symbols, selectors } of REQUIRED_REASON_APIS) {
		if (declared.has(category)) continue;
		const imported = symbols.filter(
			(symbol) => use.imports.has(symbol) && !(declared.has("DiskSpace") && TIMESTAMP_OR_DISK_SPACE.has(symbol))
		);
		const evidence = imported.length > 0 ? imported : selectors.filter((selector) => use.selectors.has(selector));
		if (evidence.length === 0) continue;
		findings.push({
			severity: imported.length > 0 ? "warning" : "info",
			category: CATEGORY,
			message: `${imported.length > 0 ? "Uses" : "May use"} ${label} APIs without declaring ${API_PREFIX}${category} in a privacy manifest`,
			evidence: evidence.join(", ")
		});
	}
	return findings;
}

/** Check every binary of an app against the manifests of the bundle it belongs to. */
export async function checkPrivacyManifests(
	binaries: BinaryInfo[],
	bundlePath: string,
	platform: number | undefined,
	listEntries: ListDir = listDir,
	preferredArch?: ArchPreference,
	signal?: AbortSignal
): Promise<SecurityFinding[]> {
	if (platform === undefined || !IOS_PLATFORMS.has(platform)) return [];

	const manifests = findManifests(bundlePath, listEntries);
	const findings = manifests.length > 0 ? [summarise(manifests)] : [];
	for (const binary of binaries) {
		// Apps for older systems embed Apple's Swift runtime, which is not theirs to declare
		if (/^libswift.*\.dylib$/.test(path.basename(binary.path))) continue;
		await yieldToEventLoop();
		signal?.throwIfAborted();
		const bundle = owningBundle(bundleRelativePath(bundlePath, binary.path));
		const declared = manifests.filter((manifest) => owningBundle(manifest.path) === bundle);
		const apis = new Set(declared.flatMap((manifest) => manifest.apis));
		try {
			findings.push(
				...tagWithBinary(undeclaredApis(readApiUse(binary.path, preferredArch), apis), binary, bundlePath)
			);
		} catch {
			// Non-critical: skip binaries that fail
		}
	}
	return findings;
}
