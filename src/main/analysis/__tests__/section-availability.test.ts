import { describe, expect, it } from "bun:test";
import type { AnalysisResult } from "../../../shared/types";
import { sectionAvailability } from "../section-availability";
import { EMPTY_SIZE_BREAKDOWN } from "../size-breakdown";

function result(parts: Partial<AnalysisResult> = {}): AnalysisResult {
	return {
		overview: {
			sourceType: "ipa",
			filePath: "/tmp/a",
			ipa: { bundlePath: "/tmp", appName: "a", binaries: [] },
			header: {
				magic: 0xfeedfacf,
				cputype: 0x0100000c,
				cpusubtype: 0,
				filetype: 2,
				ncmds: 0,
				sizeofcmds: 0,
				flags: 0,
				reserved: 0
			},
			fatArchs: [],
			buildVersion: null,
			encryptionInfo: null,
			hardening: { pie: true, arc: true, stackCanaries: true, encrypted: false, stripped: true }
		},
		hooks: { frameworks: [], targetBundles: [], hookedClasses: [], hookSymbols: [] },
		size: EMPTY_SIZE_BREAKDOWN,
		strings: [],
		localisationStrings: [],
		headers: { machO: {} as never, fatArchs: [], loadCommands: [] },
		libraries: [],
		symbols: [],
		swift: { types: [], protocols: [], conformances: [], present: false, unresolvedConformances: 0 },
		objc: { classes: [], categories: [], protocols: [], protocolDetails: [] },
		entitlements: [],
		entitlementsRaw: null,
		errors: [],
		signing: null,
		infoPlist: {},
		electron: null,
		security: {
			findings: [],
			hardening: { pie: true, arc: true, stackCanaries: true, encrypted: false, stripped: true }
		},
		files: [],
		...parts
	};
}

describe("sectionAvailability", () => {
	it("hides optional tabs with no data", () => {
		const available = sectionAvailability(result());
		expect(available.swift).toBe(false);
		expect(available.objc).toBe(false);
		expect(available.entitlements).toBe(false);
		expect(available.infoPlist).toBe(false);
		expect(available.electron).toBe(false);
		expect(available.libraries).toBe(false);
		expect(available.symbols).toBe(false);
		expect(available.files).toBe(false);
		expect(available.hooks).toBe(false);
		expect(available.overview).toBe(true);
		expect(available.strings).toBe(true);
		expect(available.headers).toBe(true);
		expect(available.security).toBe(true);
		expect(available.size).toBe(true);
	});

	it("shows tabs whose sections have data", () => {
		const available = sectionAvailability(
			result({
				swift: {
					types: [],
					protocols: [],
					conformances: [],
					present: true,
					unresolvedConformances: 0
				},
				objc: {
					classes: [],
					categories: [{ name: "C", className: "A", methods: [], properties: [], protocols: [] }],
					protocols: [],
					protocolDetails: []
				},
				entitlements: [],
				entitlementsRaw: "<plist/>",
				infoPlist: { CFBundleIdentifier: "com.example.a" },
				electron: { fileCount: 0, unpackedCount: 0, fuses: [], sourceMaps: [], nativeAddons: [] },
				libraries: [{ name: "UIKit", currentVersion: "", compatVersion: "", weak: false }],
				symbols: [{ name: "_main", type: "exported", address: 0n, sectionIndex: 0 }],
				files: [{ name: "a", path: "a", size: 1, mtimeMs: 0, isDirectory: false }]
			})
		);
		expect(available.swift).toBe(true);
		expect(available.objc).toBe(true);
		expect(available.entitlements).toBe(true);
		expect(available.infoPlist).toBe(true);
		expect(available.electron).toBe(true);
		expect(available.libraries).toBe(true);
		expect(available.symbols).toBe(true);
		expect(available.files).toBe(true);
	});

	it("shows Hooks only for dylibs with detected hooks", () => {
		const hooks = {
			frameworks: ["Substrate"],
			targetBundles: [],
			hookedClasses: [],
			hookSymbols: ["_MSHookMessageEx"]
		};
		const executable = result({ hooks });
		expect(sectionAvailability(executable).hooks).toBe(false);

		const dylib = result({ hooks });
		dylib.overview.header.filetype = 6;
		expect(sectionAvailability(dylib).hooks).toBe(true);

		const emptyDylib = result();
		emptyDylib.overview.header.filetype = 6;
		expect(sectionAvailability(emptyDylib).hooks).toBe(false);

		const targetBundles = result({
			hooks: { frameworks: [], targetBundles: ["com.example.app"], hookedClasses: [], hookSymbols: [] }
		});
		targetBundles.overview.header.filetype = 6;
		expect(sectionAvailability(targetBundles).hooks).toBe(true);
	});
});
