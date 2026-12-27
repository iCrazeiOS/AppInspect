/**
 * Info.plist and embedded.mobileprovision Parser
 *
 * Parses Info.plist (binary or XML format) and embedded.mobileprovision
 * (CMS/DER envelope containing XML plist) from an extracted .app bundle.
 */

import * as fs from "node:fs";
import * as path from "node:path";
import bplist from "bplist-parser";
import plist from "plist";
import { errorMessage } from "../../shared/error";
import { parseSimplePlistXml } from "./plist-xml";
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

/**
 * Suppress xmldom's console warnings/errors during a callback.
 * The `plist` package uses xmldom which dumps parse warnings to the console
 * for malformed XML — this silences them.
 */
function silenceXmldom<T>(fn: () => T): T {
	const origWarn = console.warn;
	const origError = console.error;
	console.warn = (...args: unknown[]) => {
		if (typeof args[0] === "string" && args[0].includes("[xmldom")) return;
		origWarn.apply(console, args);
	};
	console.error = (...args: unknown[]) => {
		if (typeof args[0] === "string" && args[0].includes("[xmldom")) return;
		origError.apply(console, args);
	};
	try {
		return fn();
	} finally {
		console.warn = origWarn;
		console.error = origError;
	}
}

/** Parse an XML plist. Throws when it is malformed. */
export function parseXmlPlist(xml: string): unknown {
	return parseSimplePlistXml(xml) ?? silenceXmldom(() => plist.parse(xml));
}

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

/**
 * Parse a plist buffer, trying binary format first, then XML.
 */
export function parsePlistBuffer(buf: Buffer): Record<string, unknown> {
	// Try binary plist first
	try {
		const parsed = bplist.parseBuffer(buf);
		if (Array.isArray(parsed) && parsed.length > 0) {
			return parsed[0] as Record<string, unknown>;
		}
	} catch {
		// Not binary plist — fall through to XML
	}

	// Try XML plist
	const xmlString = decodeBomText(buf);
	// The XML parser is slow to reject the old-style .strings files that callers try here
	if (!xmlString.includes("<plist")) throw new Error("Not a plist");
	const parsed = parseXmlPlist(xmlString);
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
 * Returns null when the buffer is not a binary plist or cannot be serialised.
 */
export function binaryPlistToXml(buf: Buffer): string | null {
	if (!isBinaryPlist(buf)) return null;
	try {
		const parsed = bplist.parseBuffer(buf) as unknown[];
		const value = parsed[0];
		if (value === undefined) return null;
		return plist.build(value as Parameters<typeof plist.build>[0]);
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
		const parsed = parseXmlPlist(xmlString) as Record<string, unknown>;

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
