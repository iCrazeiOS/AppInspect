import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import * as path from "node:path";
import plist from "plist";

import { detectElectron } from "../detect";

const SENTINEL = "dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX";

let TMP_DIR = "";

beforeAll(() => {
	TMP_DIR = mkdtempSync(path.join(tmpdir(), "appinspect-electron-"));
});
afterAll(() => {
	rmSync(TMP_DIR, { recursive: true, force: true });
});

// ── ASAR fixtures ──────────────────────────────────────────────────────

interface FixtureNode {
	data?: string;
	files?: Record<string, FixtureNode>;
}

function packAsar(tree: Record<string, FixtureNode>): { buffer: Buffer; headerHash: string } {
	const chunks: Buffer[] = [];
	let offset = 0;

	const build = (nodes: Record<string, FixtureNode>): Record<string, unknown> => {
		const result: Record<string, unknown> = {};
		for (const [name, node] of Object.entries(nodes)) {
			if (node.files) {
				result[name] = { files: build(node.files) };
				continue;
			}
			const data = Buffer.from(node.data ?? "");
			result[name] = { size: data.length, offset };
			offset += data.length;
			chunks.push(data);
		}
		return result;
	};

	const json = Buffer.from(JSON.stringify({ files: build(tree) }));
	const headerSize = 8 + ((json.length + 3) & ~3);
	const data = Buffer.concat(chunks);
	const buffer = Buffer.alloc(8 + headerSize + data.length);
	buffer.writeUInt32LE(4, 0);
	buffer.writeUInt32LE(headerSize, 4);
	buffer.writeUInt32LE(json.length + 4, 8);
	buffer.writeUInt32LE(json.length, 12);
	json.copy(buffer, 16);
	data.copy(buffer, 8 + headerSize);
	return { buffer, headerHash: createHash("sha256").update(json).digest("hex") };
}

const DEFAULT_ASAR = packAsar({
	"package.json": { data: '{"name":"demo","version":"1.0.0","main":"index.js"}' },
	"index.js": { data: "console.log(1)" },
	maps: { files: { "app.js.map": { data: "{}" } } },
	addons: { files: { "native.node": { data: "" } } }
});

function fuseWire(states: number[] = [0x31]): Buffer {
	return Buffer.concat([
		Buffer.from(SENTINEL, "latin1"),
		Buffer.from([1, states.length]),
		Buffer.from(states)
	]);
}

interface AppOptions {
	electronVersion?: string;
	integrityHash?: string | null;
	algorithm?: string;
	/** "valid" writes the normal table; "absent" writes a plist with no table. */
	integrityEntry?: "valid" | "absent" | "malformed" | "unsupported" | "other";
	asar?: Buffer | null;
	flatFramework?: boolean;
}

function makeApp(name: string, options: AppOptions = {}): string {
	const root = path.join(TMP_DIR, name);
	const contents = path.join(root, "Contents");
	const resources = path.join(contents, "Resources");
	mkdirSync(resources, { recursive: true });

	const frameworkDir = path.join(contents, "Frameworks", "Electron Framework.framework");
	const frameworkRoot = options.flatFramework
		? frameworkDir
		: path.join(frameworkDir, "Versions", "A");
	mkdirSync(path.join(frameworkRoot, "Resources"), { recursive: true });
	writeFileSync(path.join(frameworkRoot, "Electron Framework"), fuseWire());
	writeFileSync(
		path.join(frameworkRoot, "Resources", "Info.plist"),
		plist.build({ CFBundleVersion: options.electronVersion ?? "40.4.0" })
	);

	if (options.asar !== null) {
		writeFileSync(path.join(resources, "app.asar"), options.asar ?? DEFAULT_ASAR.buffer);
	}

	if (options.integrityHash !== null) {
		const entry = options.integrityEntry ?? "valid";
		let plistData: Record<string, unknown> = {};
		if (entry === "absent") {
			plistData = { CFBundleName: "Demo" };
		} else if (entry === "malformed") {
			plistData = {
				ElectronAsarIntegrity: {
					"Resources/app.asar": { algorithm: "SHA256", hash: 123 }
				}
			};
		} else if (entry === "unsupported") {
			plistData = {
				ElectronAsarIntegrity: {
					"Resources/app.asar": {
						algorithm: "MD5",
						hash: options.integrityHash ?? DEFAULT_ASAR.headerHash
					}
				}
			};
		} else if (entry === "other") {
			plistData = {
				ElectronAsarIntegrity: {
					"Resources/other.asar": {
						algorithm: "SHA256",
						hash: DEFAULT_ASAR.headerHash
					}
				}
			};
		} else {
			plistData = {
				ElectronAsarIntegrity: {
					"Resources/app.asar": {
						algorithm: options.algorithm ?? "SHA256",
						hash: options.integrityHash ?? DEFAULT_ASAR.headerHash
					}
				}
			};
		}
		writeFileSync(path.join(contents, "Info.plist"), plist.build(plistData));
	}

	return root;
}

/** Unpacked `Resources/app` layout: a framework plus a plain app directory. */
function makeUnpackedApp(name: string, packageJson: object | null): string {
	const root = makeApp(name, { asar: null, integrityHash: null });
	const appDir = path.join(root, "Contents", "Resources", "app");
	mkdirSync(path.join(appDir, "out"), { recursive: true });
	writeFileSync(path.join(appDir, "out", "main.js"), "console.log(1)");
	if (packageJson) {
		writeFileSync(path.join(appDir, "package.json"), JSON.stringify(packageJson));
	}
	return root;
}

describe("detectElectron", () => {
	it("reads the framework, archive and integrity entry", () => {
		const root = makeApp("Demo.app");
		const info = detectElectron(root, true);
		if (!info) throw new Error("expected Electron info");

		expect(info.electronVersion).toBe("40.4.0");
		expect(info.asarPath).toBe(path.join(root, "Contents", "Resources", "app.asar"));
		expect(info.asarSize).toBe(DEFAULT_ASAR.buffer.length);
		expect(info.fileCount).toBe(4);
		expect(info.unpackedCount).toBe(0);
		expect(info.packageJson).toEqual({
			name: "demo",
			version: "1.0.0",
			main: "index.js"
		});
		expect(info.integrity).toEqual({
			algorithm: "SHA256",
			expected: DEFAULT_ASAR.headerHash,
			actual: DEFAULT_ASAR.headerHash,
			valid: true
		});
		expect(info.sourceMaps).toEqual(["maps/app.js.map"]);
		expect(info.nativeAddons).toEqual(["addons/native.node"]);
		expect(info.fuses).toEqual([{ name: "RunAsNode", state: "enabled" }]);
		expect(info.integrityIssue).toBeUndefined();
	});

	it("prefers the arch-specific archive over a universal loader stub", () => {
		const stub = packAsar({
			"index.js": { data: "require('./app-' + process.arch + '.asar')" }
		});
		const root = makeApp("Universal.app", { asar: stub.buffer, integrityHash: null });
		const resources = path.join(root, "Contents", "Resources");
		const archName = `app-${process.arch}.asar`;
		writeFileSync(path.join(resources, archName), DEFAULT_ASAR.buffer);
		writeFileSync(
			path.join(root, "Contents", "Info.plist"),
			plist.build({
				ElectronAsarIntegrity: {
					"Resources/app.asar": { algorithm: "SHA256", hash: stub.headerHash },
					[`Resources/${archName}`]: {
						algorithm: "SHA256",
						hash: DEFAULT_ASAR.headerHash
					}
				}
			})
		);

		const info = detectElectron(root, true);
		expect(info?.asarPath).toBe(path.join(resources, archName));
		expect(info?.packageJson?.name).toBe("demo");
		expect(info?.integrity?.valid).toBe(true);
		expect(info?.integrity?.expected).toBe(DEFAULT_ASAR.headerHash);
	});

	it("falls back to the other arch archive when the host arch one is absent", () => {
		const root = makeApp("OtherArch.app", { asar: null, integrityHash: null });
		const other = process.arch === "arm64" ? "x64" : "arm64";
		const archPath = path.join(root, "Contents", "Resources", `app-${other}.asar`);
		writeFileSync(archPath, DEFAULT_ASAR.buffer);

		expect(detectElectron(root, true)?.asarPath).toBe(archPath);
	});

	it("excludes declaration maps from the source map list", () => {
		const asar = packAsar({
			"package.json": { data: "{}" },
			maps: { files: { "app.js.map": { data: "{}" } } },
			"types.d.ts.map": { data: "{}" },
			"types.d.mts.map": { data: "{}" },
			"types.d.cts.map": { data: "{}" }
		});

		const info = detectElectron(makeApp("DeclarationMaps.app", { asar: asar.buffer }), true);
		expect(info?.sourceMaps).toEqual(["maps/app.js.map"]);
	});

	it("marks a mismatched integrity hash as invalid", () => {
		const info = detectElectron(
			makeApp("Mismatch.app", { integrityHash: "00".repeat(32) }),
			true
		);
		if (!info) throw new Error("expected Electron info");

		expect(info.integrity?.valid).toBe(false);
		expect(info.integrity?.expected).toBe("00".repeat(32));
		expect(info.integrity?.actual).toBe(DEFAULT_ASAR.headerHash);
	});

	it("accepts a lower-case algorithm name", () => {
		const info = detectElectron(makeApp("Lowercase.app", { algorithm: "sha256" }), true);
		expect(info?.integrity?.valid).toBe(true);
		expect(info?.integrityIssue).toBeUndefined();
	});

	it("reports a plist without an integrity entry as missing", () => {
		const info = detectElectron(makeApp("Absent.app", { integrityEntry: "absent" }), true);
		expect(info?.integrity).toBeUndefined();
		expect(info?.integrityIssue).toEqual({ kind: "missing" });
	});

	it("does not report an absent table for pre-Electron 30 builds", () => {
		const info = detectElectron(
			makeApp("PreIntegrity.app", {
				electronVersion: "22.3.1",
				integrityEntry: "absent"
			}),
			true
		);
		expect(info?.electronVersion).toBe("22.3.1");
		expect(info?.integrity).toBeUndefined();
		expect(info?.integrityIssue).toBeUndefined();
	});

	it("does not report an absent table when the version is unknown", () => {
		const info = detectElectron(
			makeApp("UnknownVersion.app", { electronVersion: "", integrityEntry: "absent" }),
			true
		);
		expect(info?.electronVersion).toBeUndefined();
		expect(info?.integrityIssue).toBeUndefined();
	});

	it("reports missing when the table exists but has no app.asar entry", () => {
		const info = detectElectron(
			makeApp("OtherEntry.app", {
				electronVersion: "22.3.1",
				integrityEntry: "other"
			}),
			true
		);
		expect(info?.integrity).toBeUndefined();
		expect(info?.integrityIssue).toEqual({ kind: "missing" });
	});

	it("reports an unsupported integrity algorithm", () => {
		const info = detectElectron(
			makeApp("Unsupported.app", { integrityEntry: "unsupported" }),
			true
		);
		expect(info?.integrity).toBeUndefined();
		expect(info?.integrityIssue).toEqual({
			kind: "unsupported-algorithm",
			algorithm: "MD5"
		});
	});

	it("reports a malformed integrity entry", () => {
		const info = detectElectron(
			makeApp("MalformedEntry.app", { integrityEntry: "malformed" }),
			true
		);
		expect(info?.integrity).toBeUndefined();
		expect(info?.integrityIssue).toEqual({ kind: "malformed" });
	});

	it("does not record an issue when no Info.plist exists", () => {
		const info = detectElectron(makeApp("NoPlist.app", { integrityHash: null }), true);
		expect(info?.integrity).toBeUndefined();
		expect(info?.integrityIssue).toBeUndefined();
	});

	it("keeps info when the archive is malformed", () => {
		const info = detectElectron(
			makeApp("Malformed.app", {
				asar: Buffer.from("not an asar"),
				integrityHash: null
			}),
			true
		);
		if (!info) throw new Error("expected Electron info");

		expect(info.electronVersion).toBe("40.4.0");
		expect(info.asarPath).toBeUndefined();
		expect(info.fileCount).toBe(0);
		expect(info.packageJson).toBeUndefined();
		expect(info.integrity).toBeUndefined();
		expect(info.sourceMaps).toEqual([]);
		expect(info.nativeAddons).toEqual([]);
		expect(info.fuses).toHaveLength(1);
	});

	it("supports a flat framework layout", () => {
		const info = detectElectron(makeApp("Flat.app", { flatFramework: true }), true);
		if (!info) throw new Error("expected Electron info");

		expect(info.electronVersion).toBe("40.4.0");
		expect(info.fuses).toEqual([{ name: "RunAsNode", state: "enabled" }]);
	});

	it("detects an archive without a framework", () => {
		const root = path.join(TMP_DIR, "AsarOnly");
		mkdirSync(path.join(root, "resources"), { recursive: true });
		writeFileSync(path.join(root, "resources", "app.asar"), DEFAULT_ASAR.buffer);

		const info = detectElectron(root, false);
		if (!info) throw new Error("expected Electron info");

		expect(info.asarPath).toBe(path.join(root, "resources", "app.asar"));
		expect(info.fileCount).toBe(4);
		expect(info.electronVersion).toBeUndefined();
		expect(info.fuses).toEqual([]);
		expect(info.integrity).toBeUndefined();
	});

	it("finds an archive when given the Contents directory", () => {
		const root = path.join(TMP_DIR, "ContentsOnly");
		mkdirSync(path.join(root, "Resources"), { recursive: true });
		writeFileSync(path.join(root, "Resources", "app.asar"), DEFAULT_ASAR.buffer);

		const info = detectElectron(root, true);
		expect(info?.asarPath).toBe(path.join(root, "Resources", "app.asar"));
	});

	it("detects a framework without an archive", () => {
		const info = detectElectron(
			makeApp("NoAsar.app", { asar: null, integrityHash: null }),
			true
		);
		if (!info) throw new Error("expected Electron info");

		expect(info.asarPath).toBeUndefined();
		expect(info.appPath).toBeUndefined();
		expect(info.fileCount).toBe(0);
		expect(info.electronVersion).toBe("40.4.0");
	});

	it("reads an unpacked app directory and its package.json", () => {
		const root = makeUnpackedApp("Unpacked.app", {
			name: "sample-editor",
			main: "out/main.js"
		});
		const info = detectElectron(root, true);
		if (!info) throw new Error("expected Electron info");

		expect(info.asarPath).toBeUndefined();
		expect(info.appPath).toBe(path.join(root, "Contents", "Resources", "app"));
		expect(info.packageJson).toEqual({ name: "sample-editor", main: "out/main.js" });
		expect(info.fileCount).toBe(0);
		expect(info.electronVersion).toBe("40.4.0");
	});

	it("prefers an app directory that has a package.json", () => {
		const root = makeUnpackedApp("PreferManifest.app", null);
		const fallbackDir = path.join(root, "Contents", "Resources", "app");
		expect(existsSync(path.join(fallbackDir, "package.json"))).toBe(false);

		const preferredDir = path.join(root, "Resources", "app");
		mkdirSync(preferredDir, { recursive: true });
		writeFileSync(
			path.join(preferredDir, "package.json"),
			JSON.stringify({ name: "preferred" })
		);

		const info = detectElectron(root, true);
		expect(info?.appPath).toBe(preferredDir);
		expect(info?.packageJson).toEqual({ name: "preferred" });
	});

	it("keeps the app path when the manifest is malformed", () => {
		const root = makeUnpackedApp("MalformedManifest.app", { name: "demo" });
		writeFileSync(path.join(root, "Contents", "Resources", "app", "package.json"), "not json");

		const info = detectElectron(root, true);
		expect(info?.appPath).toBe(path.join(root, "Contents", "Resources", "app"));
		expect(info?.packageJson).toBeUndefined();
	});

	it("detects an unpacked app directory without a framework", () => {
		const root = path.join(TMP_DIR, "AppOnly");
		const appDir = path.join(root, "resources", "app");
		mkdirSync(appDir, { recursive: true });
		writeFileSync(path.join(appDir, "package.json"), JSON.stringify({ name: "demo" }));

		const info = detectElectron(root, false);
		expect(info?.asarPath).toBeUndefined();
		expect(info?.appPath).toBe(appDir);
		expect(info?.packageJson).toEqual({ name: "demo" });
		expect(info?.fuses).toEqual([]);
	});

	it("ignores a bare app directory without a manifest or framework", () => {
		const root = path.join(TMP_DIR, "BareAppDir");
		mkdirSync(path.join(root, "resources", "app"), { recursive: true });
		expect(detectElectron(root, false)).toBeNull();
	});

	it("returns null for a non-Electron bundle", () => {
		const root = path.join(TMP_DIR, "Native.app");
		mkdirSync(path.join(root, "Contents", "Resources"), { recursive: true });
		expect(detectElectron(root, true)).toBeNull();
	});
});
