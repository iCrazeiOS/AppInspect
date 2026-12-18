/**
 * Tests for SARIF export (sarif.ts).
 */

import { describe, expect, it } from "bun:test";
import type { AnalysisResult, BinaryHardening, MachOHeader, SecurityFinding } from "../../../shared/types";
import { EMPTY_SIZE_BREAKDOWN } from "../../analysis/size-breakdown";
import { exportSarif, findingsAtOrAbove } from "../sarif";

const HEADER: MachOHeader = {
	magic: 0xfeedfacf,
	cputype: 0x0100000c,
	cpusubtype: 0,
	filetype: 2,
	ncmds: 0,
	sizeofcmds: 0,
	flags: 0,
	reserved: 0
};

const HARDENING: BinaryHardening = {
	pie: true,
	arc: true,
	stackCanaries: true,
	encrypted: false,
	stripped: true
};

function makeResult(findings: SecurityFinding[]): AnalysisResult {
	return {
		overview: {
			sourceType: "macho",
			filePath: "/tmp/Example.app/Example",
			ipa: {
				bundlePath: "/tmp/Example.app",
				appName: "Example",
				binaries: [{ name: "Example", path: "/tmp/Example.app/Example", type: "main", size: 0 }]
			},
			header: HEADER,
			fatArchs: [],
			buildVersion: null,
			encryptionInfo: null,
			hardening: HARDENING
		},
		hooks: { frameworks: [], targetBundles: [], hookedClasses: [], hookSymbols: [] },
		size: EMPTY_SIZE_BREAKDOWN,
		electron: null,
		strings: [],
		localisationStrings: [],
		headers: { machO: HEADER, fatArchs: [], loadCommands: [] },
		libraries: [],
		symbols: [],
		objc: { classes: [], categories: [], protocols: [], protocolDetails: [] },
		swift: {
			types: [],
			protocols: [],
			conformances: [],
			present: false,
			unresolvedConformances: 0
		},
		entitlements: [],
		entitlementsRaw: null,
		infoPlist: {},
		security: { findings, hardening: HARDENING },
		files: []
	};
}

const FINDINGS: SecurityFinding[] = [
	{
		severity: "critical",
		category: "credential-leak",
		message: "Hardcoded AWS access key",
		evidence: "AKIAIOSFODNN7EXAMPLE",
		source: "Payload/Example.app/main.js"
	},
	{
		severity: "warning",
		category: "binary-hardening",
		message: "Stack canaries not detected",
		evidence: "No stack canary symbols found"
	},
	{
		severity: "info",
		category: "weak-crypto",
		message: "Weak cryptographic function used",
		evidence: "_CC_MD5",
		location: "offset=0x1234",
		functionName: "md5_hash"
	},
	{
		severity: "warning",
		category: "credential-leak",
		message: "Hardcoded password",
		evidence: "password=hunter2"
	}
];

describe("sarif export", () => {
	it("emits a SARIF 2.1.0 log from the AppInspect driver", () => {
		const log = JSON.parse(exportSarif(makeResult(FINDINGS)));
		expect(log.version).toBe("2.1.0");
		expect(log.$schema).toBe("https://json.schemastore.org/sarif-2.1.0.json");
		expect(log.runs[0].tool.driver.name).toBe("AppInspect");
	});

	it("dedupes rules by id and keeps the highest severity level", () => {
		const log = JSON.parse(exportSarif(makeResult(FINDINGS)));
		const rules = log.runs[0].tool.driver.rules;
		const ids = rules.map((r: { id: string }) => r.id);

		expect(ids).toEqual(["appinspect/binary-hardening", "appinspect/credential-leak", "appinspect/weak-crypto"]);
		expect(ids.filter((id: string) => id === "appinspect/credential-leak")).toHaveLength(1);
		expect(
			rules.find((r: { id: string }) => r.id === "appinspect/credential-leak").defaultConfiguration.level
		).toBe("error");
	});

	it("maps severity to SARIF levels", () => {
		const log = JSON.parse(exportSarif(makeResult(FINDINGS)));
		const levels = log.runs[0].results.map((r: { level: string }) => r.level);
		expect(levels).toEqual(["error", "warning", "note", "warning"]);
	});

	it("resolves ruleIndex and ruleId per result", () => {
		const log = JSON.parse(exportSarif(makeResult(FINDINGS)));
		const result = log.runs[0].results[0];
		expect(result.ruleId).toBe("appinspect/credential-leak");
		expect(log.runs[0].tool.driver.rules[result.ruleIndex].id).toBe("appinspect/credential-leak");
	});

	it("parses an offset location into byteOffset and snippet", () => {
		const log = JSON.parse(exportSarif(makeResult(FINDINGS)));
		const region = log.runs[0].results[2].locations[0].physicalLocation.region;
		expect(region.byteOffset).toBe(0x1234);
		expect(region.snippet.text).toBe("_CC_MD5");
	});

	it("uses functionName as a logical location", () => {
		const log = JSON.parse(exportSarif(makeResult(FINDINGS)));
		const logical = log.runs[0].results[2].locations[0].logicalLocations;
		expect(logical[0].name).toBe("md5_hash");
	});

	it("uses finding source, else the analysed file basename", () => {
		const log = JSON.parse(exportSarif(makeResult(FINDINGS)));
		const [first, second] = log.runs[0].results;
		expect(first.locations[0].physicalLocation.artifactLocation.uri).toBe("Payload/Example.app/main.js");
		expect(second.locations[0].physicalLocation.artifactLocation.uri).toBe("Example");
		expect(second.locations[0].physicalLocation.artifactLocation.uriBaseId).toBe("SRCROOT");
	});

	it("emits no undefined values anywhere in the serialised log", () => {
		const output = exportSarif(makeResult(FINDINGS));
		expect(output.includes("undefined")).toBe(false);
	});

	it("labels Electron categories", () => {
		const cases: Array<[string, string]> = [
			["electron-renderer", "Unsafe Electron renderer preference"],
			["electron-runtime", "Electron runtime API misuse"],
			["electron-switches", "Dangerous Electron command-line switch"],
			["electron-cleartext", "Cleartext HTTP content loading"]
		];

		for (const [category, description] of cases) {
			const log = JSON.parse(
				exportSarif(
					makeResult([
						{
							severity: "warning",
							category,
							message: category,
							evidence: "evidence",
							source: "app.asar/main.js"
						}
					])
				)
			);
			const [rule] = log.runs[0].tool.driver.rules;
			expect(rule.id).toBe(`appinspect/${category}`);
			expect(rule.shortDescription.text).toBe(description);
		}

		const log = JSON.parse(
			exportSarif(
				makeResult([
					{
						severity: "warning",
						category: "electron-renderer",
						message: "Renderer runs with Node.js integration",
						evidence: "nodeIntegration: true",
						source: "app.asar/main.js",
						vendor: true
					},
					{
						severity: "critical",
						category: "electron-switches",
						message: "Remote debugging exposed",
						evidence: "appendSwitch(…)"
					}
				])
			)
		);
		const rules = log.runs[0].tool.driver.rules;
		expect(rules.map((r: { id: string }) => r.id)).toEqual([
			"appinspect/electron-renderer",
			"appinspect/electron-switches"
		]);
		expect(log.runs[0].results[0].properties.vendor).toBeUndefined();
		expect(rules[1].defaultConfiguration.level).toBe("error");
	});
});

describe("sarif artifact locations", () => {
	function locations(result: AnalysisResult) {
		const log = JSON.parse(exportSarif(result));
		return log.runs[0].results.map(
			(r: { locations: Array<{ physicalLocation: { artifactLocation: { uri: string }; region?: unknown } }> }) =>
				r.locations[0]!.physicalLocation
		);
	}

	it("points binary offsets at the binary inside an IPA, not the container", () => {
		const result = makeResult([
			{ ...FINDINGS[2]! },
			{ ...FINDINGS[2]!, source: "Widget", path: "PlugIns/Widget.appex/Widget" },
			{ ...FINDINGS[2]!, source: "Assets/config.json" }
		]);
		result.overview.sourceType = "ipa";
		result.overview.filePath = "/tmp/Example.ipa";
		result.overview.ipa = {
			bundlePath: "/cache/Payload/Example.app",
			appName: "Example",
			binaries: [
				{ name: "Example", path: "/cache/Payload/Example.app/Example", type: "main", size: 0 },
				{
					name: "Widget",
					path: "/cache/Payload/Example.app/PlugIns/Widget.appex/Widget",
					type: "extension",
					size: 0
				}
			]
		};

		const [main, widget, asset] = locations(result);
		expect(main.artifactLocation.uri).toBe("Example");
		expect(main.region.byteOffset).toBe(0x1234);
		expect(widget.artifactLocation.uri).toBe("PlugIns/Widget.appex/Widget");
		expect(widget.region.byteOffset).toBe(0x1234);
		expect(asset.artifactLocation.uri).toBe("Assets/config.json");
		expect(asset.region).toBeUndefined();
		const log = JSON.parse(exportSarif(result));
		expect(log.runs[0].originalUriBaseIds.SRCROOT.uri).toBe("file:///cache/Payload/Example.app/");
	});

	it("resolves macOS bundle and Electron findings by path and percent-encodes URIs", () => {
		const finding: SecurityFinding = {
			severity: "warning",
			category: "electron-renderer",
			message: "Renderer runs with Node.js integration",
			evidence: "nodeIntegration: true",
			source: "app.asar/out/main #1.js",
			path: "Contents/Resources/app.asar/out/main #1.js"
		};
		const result = makeResult([
			finding,
			{ ...finding, source: "Resources/notes 100%.txt", path: "Contents/Resources/notes 100%.txt" }
		]);
		result.overview.sourceType = "app";
		result.overview.ipa.bundlePath = "/Apps/Foo.app";

		const [electron, bundle] = locations(result);
		expect(electron.artifactLocation.uri).toBe("Contents/Resources/app.asar/out/main%20%231.js");
		expect(bundle.artifactLocation.uri).toBe("Contents/Resources/notes%20100%25.txt");
	});

	it("attributes findings to the right binary when names collide", () => {
		const result = makeResult([{ ...FINDINGS[2]!, source: "Ex", path: "PlugIns/Ex.appex/Ex" }]);
		result.overview.ipa = {
			bundlePath: "/cache/Payload/Ex.app",
			appName: "Ex",
			binaries: [
				{ name: "Ex", path: "/cache/Payload/Ex.app/Ex", type: "main", size: 0 },
				{ name: "Ex", path: "/cache/Payload/Ex.app/PlugIns/Ex.appex/Ex", type: "extension", size: 0 }
			]
		};

		const [extension] = locations(result);
		expect(extension.artifactLocation.uri).toBe("PlugIns/Ex.appex/Ex");
		expect(extension.region.byteOffset).toBe(0x1234);
	});
});

describe("findingsAtOrAbove", () => {
	it("counts findings at or above a severity threshold", () => {
		expect(findingsAtOrAbove(FINDINGS, "critical")).toBe(1);
		expect(findingsAtOrAbove(FINDINGS, "warning")).toBe(3);
		expect(findingsAtOrAbove(FINDINGS, "info")).toBe(4);
	});
});
