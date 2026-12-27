/**
 * Info.plist and embedded.mobileprovision Parser
 *
 * Parses Info.plist (binary or XML format) and embedded.mobileprovision
 * (CMS/DER envelope containing XML plist) from an extracted .app bundle.
 */

import * as fs from "node:fs";
import * as path from "node:path";
import { errorMessage } from "../../shared/error";
import { parseBinaryPlist } from "./plist-binary";
import { buildPlistXml, parsePlistXml } from "./plist-xml";
import type { Result } from "./result";

// ── Info.plist Types ──────────────────────────────────────────────────

export interface InfoPlistData {
	CFBundleIdentifier: string | undefined;
	CFBundleName: string | undefined;
	CFBundleDisplayName: string | undefined;
	CFBundleShortVersionString: string | undefined;
	CFBundleVersion: string | undefined;
	CFBundleExecutable: string | undefined;
	MinimumOSVersion: string | undefined;
	LSRequiresIPhoneOS: boolean | undefined;
	UIRequiredDeviceCapabilities: string[] | undefined;
	CFBundleURLTypes: unknown[] | undefined;
	NSAppTransportSecurity: Record<string, unknown> | undefined;
	UIBackgroundModes: string[] | undefined;
	privacyUsageStrings: Record<string, string>;
	raw: Record<string, unknown>;
}

// ── Mobileprovision Types ─────────────────────────────────────────────

export interface MobileprovisionData {
	TeamIdentifier: string[] | undefined;
	TeamName: string | undefined;
	ExpirationDate: Date | undefined;
	CreationDate: Date | undefined;
	Entitlements: Record<string, unknown> | undefined;
	ProvisionedDevices: string[] | undefined;
	ProvisionsAllDevices: boolean | undefined;
}

/** Where a bundle keeps its profile, seen from its executable: on iOS, then on macOS. */
const PROFILE_PATHS = ["embedded.mobileprovision", path.join("..", "embedded.provisionprofile")];

// ── Helpers ───────────────────────────────────────────────────────────

/** Decode text by its byte order mark: UTF-16 in either order, otherwise UTF-8. */
export function decodeBomText(buf: Buffer): string {
	if (buf[0] === 0xff && buf[1] === 0xfe) return buf.toString("utf16le", 2);
	if (buf[0] === 0xfe && buf[1] === 0xff) {
		return Buffer.from(buf.subarray(2, buf.length & ~1))
			.swap16()
			.toString("utf16le");
	}
	if (buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) return buf.toString("utf-8", 3);
	return buf.toString("utf-8");
}

/** Parse a binary or XML plist whose value is a dictionary. Throws when it is anything else. */
export function parsePlistBuffer(buf: Buffer): Record<string, unknown> {
	const parsed = isBinaryPlist(buf) ? parseBinaryPlist(buf) : parsePlistXml(decodeBomText(buf));
	if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
		return parsed as Record<string, unknown>;
	}

	throw new Error("Plist is not a valid dictionary");
}

/** True when the buffer starts with a binary plist header. */
export function isBinaryPlist(buf: Buffer): boolean {
	return buf.length >= 8 && buf.subarray(0, 6).toString("latin1") === "bplist";
}

/**
 * Render a binary plist as XML so it can be shown in a text preview.
 * Returns null when the buffer is not a binary plist or is malformed.
 */
export function binaryPlistToXml(buf: Buffer): string | null {
	if (!isBinaryPlist(buf)) return null;
	try {
		return buildPlistXml(parseBinaryPlist(buf));
	} catch {
		return null;
	}
}

/**
 * Extract privacy usage description strings (NS*UsageDescription keys).
 */
function extractPrivacyStrings(raw: Record<string, unknown>): Record<string, string> {
	const result: Record<string, string> = {};
	for (const key of Object.keys(raw)) {
		if (key.startsWith("NS") && key.endsWith("UsageDescription")) {
			const val = raw[key];
			if (typeof val === "string") {
				result[key] = val;
			}
		}
	}
	return result;
}

// ── Public API ────────────────────────────────────────────────────────

/**
 * Parse Info.plist from an extracted .app bundle directory.
 * Returns null when Info.plist does not exist.
 */
export function parseInfoPlist(appBundlePath: string): Result<InfoPlistData> | null {
	const plistPath = path.join(appBundlePath, "Info.plist");

	if (!fs.existsSync(plistPath)) {
		return null;
	}

	try {
		const buf = fs.readFileSync(plistPath);
		const raw = parsePlistBuffer(buf);

		const data: InfoPlistData = {
			CFBundleIdentifier: raw.CFBundleIdentifier as string | undefined,
			CFBundleName: raw.CFBundleName as string | undefined,
			CFBundleDisplayName: raw.CFBundleDisplayName as string | undefined,
			CFBundleShortVersionString: raw.CFBundleShortVersionString as string | undefined,
			CFBundleVersion: raw.CFBundleVersion as string | undefined,
			CFBundleExecutable: raw.CFBundleExecutable as string | undefined,
			MinimumOSVersion: raw.MinimumOSVersion as string | undefined,
			LSRequiresIPhoneOS: raw.LSRequiresIPhoneOS as boolean | undefined,
			UIRequiredDeviceCapabilities: raw.UIRequiredDeviceCapabilities as string[] | undefined,
			CFBundleURLTypes: raw.CFBundleURLTypes as unknown[] | undefined,
			NSAppTransportSecurity: raw.NSAppTransportSecurity as Record<string, unknown> | undefined,
			UIBackgroundModes: raw.UIBackgroundModes as string[] | undefined,
			privacyUsageStrings: extractPrivacyStrings(raw),
			raw
		};

		return { ok: true, data };
	} catch (err) {
		const message = errorMessage(err);
		return { ok: false, error: `Failed to parse Info.plist: ${message}` };
	}
}

/**
 * Parse the provisioning profile that belongs to the executable in a directory.
 * Extracts the XML plist from the CMS/DER envelope by finding XML boundaries.
 * Returns null when there is no profile.
 */
export function parseMobileprovision(executableDir: string): Result<MobileprovisionData> | null {
	const provisionPath = PROFILE_PATHS.map((relative) => path.join(executableDir, relative)).find(fs.existsSync);
	if (!provisionPath) return null;

	try {
		const buf = fs.readFileSync(provisionPath);

		// Find the XML plist byte boundaries within the DER envelope
		const xmlStart = buf.indexOf("<?xml");
		const xmlEnd = buf.indexOf("</plist>");

		if (xmlStart === -1 || xmlEnd === -1) {
			return {
				ok: false,
				error: "Failed to parse mobileprovision: could not find XML plist boundaries"
			};
		}

		const xmlString = buf.toString("utf8", xmlStart, xmlEnd + "</plist>".length);
		const parsed = parsePlistXml(xmlString) as Record<string, unknown>;

		const data: MobileprovisionData = {
			TeamIdentifier: parsed.TeamIdentifier as string[] | undefined,
			TeamName: parsed.TeamName as string | undefined,
			ExpirationDate: parsed.ExpirationDate as Date | undefined,
			CreationDate: parsed.CreationDate as Date | undefined,
			Entitlements: parsed.Entitlements as Record<string, unknown> | undefined,
			ProvisionedDevices: parsed.ProvisionedDevices as string[] | undefined,
			ProvisionsAllDevices: parsed.ProvisionsAllDevices as boolean | undefined
		};

		return { ok: true, data };
	} catch (err) {
		const message = errorMessage(err);
		return {
			ok: false,
			error: `Failed to parse mobileprovision: ${message}`
		};
	}
}
