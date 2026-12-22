import { afterEach, describe, expect, it } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import type { SectionName } from "../../../shared/ipc-types";
import type { SecurityFinding } from "../../../shared/types";
import { exportSarif } from "../../export/sarif";
import { AnalysisSession } from "../session";

const IOS = 2;
const MACOS = 1;
const USER_DEFAULTS = "_OBJC_CLASS_$_NSUserDefaults";
const noop = () => {};

const roots: string[] = [];

afterEach(() => {
	for (const root of roots.splice(0)) fs.rmSync(root, { recursive: true, force: true });
});

/** An arm64 Mach-O importing `imports`, with `selectors` in `__objc_methname`. */
function buildMachO(opts: {
	imports?: string[];
	selectors?: string[];
	platform?: number;
	encrypted?: boolean;
}): Buffer {
	const { imports = [], selectors = [], platform = IOS, encrypted = false } = opts;
	const commandsSize = 152 + 24 + 24 + 24;
	const methnames = Buffer.from(selectors.map((name) => `${name}\0`).join(""));
	const strings = Buffer.from(`\0${imports.map((name) => `${name}\0`).join("")}`);
	const methOffset = 32 + commandsSize;
	const symOffset = methOffset + methnames.length;
	const strOffset = symOffset + imports.length * 16;
	const out = Buffer.alloc(strOffset + strings.length);
	const u32 = (offset: number, ...values: number[]) => {
		for (const [i, value] of values.entries()) out.writeUInt32LE(value, offset + i * 4);
	};

	u32(0, 0xfeedfacf, 0x0100000c, 0, 2, 4, commandsSize, 0x00200000);
	u32(32, 0x19, 152); // LC_SEGMENT_64
	out.write("__TEXT", 40);
	out.writeBigUInt64LE(BigInt(out.length), 64);
	out.writeBigUInt64LE(BigInt(out.length), 80);
	u32(96, 1);
	out.write("__objc_methname", 104);
	out.write("__TEXT", 120);
	out.writeBigUInt64LE(BigInt(methOffset), 136);
	out.writeBigUInt64LE(BigInt(methnames.length), 144);
	u32(152, methOffset);
	u32(184, 0x32, 24, platform); // LC_BUILD_VERSION
	u32(208, 0x2, 24, symOffset, imports.length, strOffset, strings.length); // LC_SYMTAB
	u32(232, 0x2c, 24, 0, 0, encrypted ? 1 : 0); // LC_ENCRYPTION_INFO_64

	methnames.copy(out, methOffset);
	strings.copy(out, strOffset);
	let nameOffset = 1;
	for (const [i, name] of imports.entries()) {
		u32(symOffset + i * 16, nameOffset, 0x01); // undefined external
		nameOffset += name.length + 1;
	}
	return out;
}

function manifest(apis: string[], extra = ""): string {
	const entries = apis.map(
		(api) => `<dict><key>NSPrivacyAccessedAPIType</key><string>NSPrivacyAccessedAPICategory${api}</string></dict>`
	);
	return `<?xml version="1.0"?><plist version="1.0"><dict>${extra}<key>NSPrivacyAccessedAPITypes</key><array>${entries.join("")}</array></dict></plist>`;
}

function makeApp(files: Record<string, string | Buffer>): string {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), "appinspect-privacy-"));
	roots.push(root);
	const app = path.join(root, "App.app");
	for (const [name, data] of Object.entries(files)) {
		const full = path.join(app, name);
		fs.mkdirSync(path.dirname(full), { recursive: true });
		fs.writeFileSync(full, data);
	}
	return app;
}

const privacyOf = (findings: SecurityFinding[]) => findings.filter((f) => f.category === "privacy-manifest");

/** [severity, API category or "summary", evidence, path] of each privacy finding. */
const brief = (findings: SecurityFinding[]) =>
	privacyOf(findings).map((f) => [
		f.severity,
		/NSPrivacyAccessedAPICategory(\w+)/.exec(f.message)?.[1] ?? "summary",
		f.evidence,
		f.path
	]);

async function scan(files: Record<string, string | Buffer>, section?: SectionName) {
	const session = new AnalysisSession();
	if (section) session.setRequestedSections([section]);
	return brief((await session.analyseFile(makeApp(files), noop)).security.findings);
}

describe("privacy manifests", () => {
	it("checks each binary against the manifests of its own bundle", async () => {
		const usesDefaults = buildMachO({ imports: [USER_DEFAULTS] });
		const app = makeApp({
			App: buildMachO({ imports: [USER_DEFAULTS, "_statfs"] }),
			// A static SDK's resource bundle covers the main binary
			"SDK_SDK.bundle/PrivacyInfo.xcprivacy": manifest(
				["UserDefaults"],
				"<key>NSPrivacyTracking</key><true/><key>NSPrivacyTrackingDomains</key><array><string>t.example</string></array>" +
					"<key>NSPrivacyCollectedDataTypes</key><array><dict><key>NSPrivacyCollectedDataType</key><string>NSPrivacyCollectedDataTypeUserID</string></dict></array>"
			),
			// These only cover the bundles they are in
			"Frameworks/Good.framework/Good": usesDefaults,
			"Frameworks/Good.framework/Res.bundle/PrivacyInfo.xcprivacy": manifest(["UserDefaults"]),
			"Frameworks/Disk.framework/Disk": buildMachO({}),
			"Frameworks/Disk.framework/PrivacyInfo.xcprivacy": manifest(["DiskSpace"]),
			"Watch/W.app/W": usesDefaults,
			"Watch/W.app/PrivacyInfo.xcprivacy": manifest(["DiskSpace"]),
			"PlugIns/Share.appex/Share": usesDefaults,
			// Same name and evidence as another binary, in a different bundle
			"PlugIns/Share.appex/PrivacyInfo.xcprivacy": "not a plist",
			"Frameworks/Share.framework/Share": usesDefaults,
			// A loose dylib is part of the app
			"Frameworks/loose.dylib": usesDefaults,
			// Apple's own back-deployed runtime
			"Frameworks/libswiftFoundation.dylib": buildMachO({ imports: ["_NSURLCreationDateKey"] })
		});
		const session = new AnalysisSession();
		const result = await session.analyseFile(app, noop);

		const expected = [
			["warning", "DiskSpace", "_statfs", "App"],
			["warning", "UserDefaults", USER_DEFAULTS, "Frameworks/Share.framework/Share"],
			["warning", "UserDefaults", USER_DEFAULTS, "PlugIns/Share.appex/Share"],
			["warning", "UserDefaults", USER_DEFAULTS, "Watch/W.app/W"]
		];
		const found = brief(result.security.findings);
		expect(found.filter(([, api]) => api !== "summary")).toEqual(expected);

		const summary = privacyOf(result.security.findings).find((f) => f.severity === "info")!;
		expect(summary.message).toBe("4 privacy manifests, tracking declared");
		expect(summary.evidence).toBe("Collected data types: UserID; Tracking domains: t.example");

		// Findings describe the container, so another active binary shows the same ones
		const index = result.overview.ipa.binaries.findIndex((b) => b.name === "Good");
		expect(brief((await session.analyseBinary(index, noop)).security.findings)).toEqual(found);

		const uris = JSON.parse(exportSarif(result))
			.runs[0].results.filter((r: { ruleId: string }) => r.ruleId.includes("privacy-manifest"))
			.map(
				(r: { locations: { physicalLocation: { artifactLocation: { uri: string } } }[] }) =>
					r.locations[0]!.physicalLocation.artifactLocation.uri
			);
		expect(uris).toHaveLength(5);
		for (const uri of uris) expect(fs.existsSync(path.join(app, uri))).toBe(true);
	});

	it("matches exact required-reason symbols, including x86_64 variants", async () => {
		const app = buildMachO({
			imports: ["_stat$INODE64", "_NSURLVolumeIsReadOnlyKey", "_NSUserDefaultsDidChangeNotification", "_statx"]
		});
		expect(await scan({ App: app })).toEqual([["warning", "FileTimestamp", "_stat", "App"]]);
	});

	it("accepts either category for the APIs Apple lists under both", async () => {
		const app = buildMachO({ imports: ["_getattrlist"] });
		expect(await scan({ App: app, "PrivacyInfo.xcprivacy": manifest(["DiskSpace"]) })).toHaveLength(1);
		expect(await scan({ App: app, "PrivacyInfo.xcprivacy": manifest(["FileTimestamp"]) })).toHaveLength(1);
		expect(await scan({ App: app })).toEqual([["warning", "FileTimestamp", "_getattrlist", "App"]]);
	});

	it("reports selector-only evidence as info, and none from an encrypted binary", async () => {
		const selectors = ["systemUptime", "activeInputModes", "systemUptimeOffset"];
		expect(await scan({ App: buildMachO({ selectors }) })).toEqual([
			["info", "SystemBootTime", "systemUptime", "App"],
			["info", "ActiveKeyboards", "activeInputModes", "App"]
		]);
		// Imports sit outside the encrypted range
		expect(await scan({ App: buildMachO({ selectors, imports: ["_lstat"], encrypted: true }) })).toEqual([
			["warning", "FileTimestamp", "_lstat", "App"]
		]);
	});

	it("runs only for iOS-family apps and when security is requested", async () => {
		const ios = buildMachO({ imports: [USER_DEFAULTS] });
		expect(await scan({ App: ios }, "security")).toHaveLength(1);
		expect(await scan({ App: ios }, "strings")).toEqual([]);
		expect(
			await scan({
				"Contents/MacOS/App": buildMachO({ imports: [USER_DEFAULTS], platform: MACOS }),
				"Contents/Resources/PrivacyInfo.xcprivacy": manifest([])
			})
		).toEqual([]);
	});
});
