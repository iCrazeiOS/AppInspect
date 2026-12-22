import { afterEach, describe, expect, it } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { zipSync } from "fflate";
import {
	discoverAppBundle,
	discoverBinaries,
	discoverMacOSBinaries,
	extractIPA,
	resolveWrappedAppBundle
} from "../extractor";

/** Create a unique temp directory for each test */
function makeTempDir(prefix: string): string {
	return fs.mkdtempSync(path.join(os.tmpdir(), `appinspect-test-${prefix}-`));
}

/** Build a minimal IPA-like ZIP with the standard Payload/App.app structure */
function buildTestIPA(): Uint8Array {
	const encoder = new TextEncoder();

	// Minimal Info.plist content (just a stub, not parsed in this module)
	const infoPlist = encoder.encode(
		'<?xml version="1.0"?><plist version="1.0"><dict>' +
			"<key>CFBundleExecutable</key><string>TestApp</string>" +
			"</dict></plist>"
	);

	// Stub binary data
	const mainBinary = new Uint8Array([0xfe, 0xed, 0xfa, 0xce, 0x00, 0x01]);
	const frameworkBinary = new Uint8Array([0xfe, 0xed, 0xfa, 0xce, 0x00, 0x02]);

	return zipSync({
		"Payload/TestApp.app/TestApp": mainBinary,
		"Payload/TestApp.app/Info.plist": infoPlist,
		"Payload/TestApp.app/Frameworks/SomeFramework.framework/SomeFramework": frameworkBinary
	});
}

// Track temp dirs for cleanup
const tempDirs: string[] = [];

afterEach(() => {
	for (const dir of tempDirs) fs.rmSync(dir, { recursive: true, force: true });
	tempDirs.length = 0;
});

describe("extractIPA", () => {
	it("should extract a valid IPA/ZIP file preserving directory structure", async () => {
		const tmpDir = makeTempDir("extract");
		tempDirs.push(tmpDir);

		const ipaData = buildTestIPA();
		const ipaPath = path.join(tmpDir, "test.ipa");
		fs.writeFileSync(ipaPath, ipaData);

		const destDir = path.join(tmpDir, "extracted");
		const result = await extractIPA(ipaPath, destDir);

		expect(result.success).toBe(true);
		if (!result.success) return;

		// Verify directory structure
		const payloadDir = path.join(destDir, "Payload");
		expect(fs.existsSync(payloadDir)).toBe(true);

		const appDir = path.join(payloadDir, "TestApp.app");
		expect(fs.existsSync(appDir)).toBe(true);

		// Verify main binary
		const mainBinary = path.join(appDir, "TestApp");
		expect(fs.existsSync(mainBinary)).toBe(true);
		const mainData = fs.readFileSync(mainBinary);
		expect(mainData[0]).toBe(0xfe);

		// Verify Info.plist
		const infoPlist = path.join(appDir, "Info.plist");
		expect(fs.existsSync(infoPlist)).toBe(true);

		// Verify framework
		const fwBinary = path.join(appDir, "Frameworks", "SomeFramework.framework", "SomeFramework");
		expect(fs.existsSync(fwBinary)).toBe(true);
	});

	// `unzip` extracts these but exits with 1
	it.skipIf(process.platform === "win32")("should accept an archive with junk before its first entry", async () => {
		const tmpDir = makeTempDir("junk");
		tempDirs.push(tmpDir);
		const ipaPath = path.join(tmpDir, "junk.ipa");
		fs.writeFileSync(ipaPath, Buffer.concat([Buffer.alloc(8), buildTestIPA()]));

		const destDir = path.join(tmpDir, "extracted");
		expect((await extractIPA(ipaPath, destDir)).success).toBe(true);
		expect(fs.existsSync(path.join(destDir, "Payload/TestApp.app/TestApp"))).toBe(true);
	});

	it("should return an error for non-ZIP data", async () => {
		const tmpDir = makeTempDir("nonzip");
		tempDirs.push(tmpDir);

		// Write random bytes that are not a valid ZIP
		const badPath = path.join(tmpDir, "bad.ipa");
		const randomBytes = new Uint8Array(256);
		for (let i = 0; i < randomBytes.length; i++) {
			randomBytes[i] = Math.floor(Math.random() * 256);
		}
		fs.writeFileSync(badPath, randomBytes);

		const destDir = path.join(tmpDir, "extracted");
		const result = await extractIPA(badPath, destDir);

		expect(result.success).toBe(false);
		if (result.success) return;
		expect(result.error).toContain("Failed to extract IPA");
	});

	it("should return an error for a non-existent file", async () => {
		const tmpDir = makeTempDir("nofile");
		tempDirs.push(tmpDir);

		const result = await extractIPA(path.join(tmpDir, "does-not-exist.ipa"), path.join(tmpDir, "out"));

		expect(result.success).toBe(false);
	});
});

describe("discoverAppBundle", () => {
	it("should find the .app directory inside Payload/", () => {
		const tmpDir = makeTempDir("discover");
		tempDirs.push(tmpDir);

		const appBundle = path.join(tmpDir, "Payload", "TestApp.app");
		fs.mkdirSync(appBundle, { recursive: true });

		expect(discoverAppBundle(tmpDir)).toBe(appBundle);
	});

	it("should return null if Payload directory is missing", () => {
		const tmpDir = makeTempDir("nopayload");
		tempDirs.push(tmpDir);

		fs.mkdirSync(path.join(tmpDir, "SomeOtherDir"));
		expect(discoverAppBundle(tmpDir)).toBeNull();
	});
});

describe("discoverBinaries", () => {
	it("should find the main binary and framework", () => {
		const tmpDir = makeTempDir("binaries");
		tempDirs.push(tmpDir);

		const appBundle = path.join(tmpDir, "Payload", "TestApp.app");
		fs.mkdirSync(appBundle, { recursive: true });
		fs.writeFileSync(
			path.join(appBundle, "Info.plist"),
			'<?xml version="1.0"?><plist version="1.0"><dict>' +
				"<key>CFBundleExecutable</key><string>TestApp</string>" +
				"</dict></plist>"
		);
		fs.writeFileSync(path.join(appBundle, "TestApp"), new Uint8Array([0xfe, 0xed, 0xfa, 0xce]));
		fs.mkdirSync(path.join(appBundle, "Frameworks", "SomeFramework.framework"), {
			recursive: true
		});
		fs.writeFileSync(
			path.join(appBundle, "Frameworks", "SomeFramework.framework", "SomeFramework"),
			new Uint8Array([0xfe, 0xed, 0xfa, 0xce])
		);

		const binaries = discoverBinaries(appBundle);

		// Should find main binary
		const mainBin = binaries.find((b) => b.type === "main");
		expect(mainBin).toBeDefined();
		expect(mainBin!.name).toBe("TestApp");

		// Should find framework
		const framework = binaries.find((b) => b.type === "framework");
		expect(framework).toBeDefined();
		expect(framework!.name).toBe("SomeFramework");
		expect(framework!.type).toBe("framework");

		// Should have exactly 2 binaries (no extensions in fixture)
		expect(binaries.length).toBe(2);
	});

	it("should list a framework by its CFBundleExecutable and skip frameworks without one", () => {
		const tmpDir = makeTempDir("frameworks");
		tempDirs.push(tmpDir);

		const appBundle = path.join(tmpDir, "TestApp.app");
		const renamed = path.join(appBundle, "Frameworks", "Renamed.framework");
		fs.mkdirSync(renamed, { recursive: true });
		fs.writeFileSync(
			path.join(renamed, "Info.plist"),
			'<plist version="1.0"><dict><key>CFBundleExecutable</key><string>RealName</string></dict></plist>'
		);
		fs.writeFileSync(path.join(renamed, "RealName"), new Uint8Array([0xfe, 0xed, 0xfa, 0xce]));
		fs.mkdirSync(path.join(appBundle, "Frameworks", "ResourcesOnly.framework"));

		expect(discoverBinaries(appBundle)).toEqual([
			{ name: "Renamed", path: path.join(renamed, "RealName"), type: "framework" }
		]);
	});

	it("should resolve app extensions to their executables", () => {
		const tmpDir = makeTempDir("extensions");
		tempDirs.push(tmpDir);

		const appBundle = path.join(tmpDir, "TestApp.app");
		const write = (relPath: string, data: string | Uint8Array): string => {
			const full = path.join(appBundle, relPath);
			fs.mkdirSync(path.dirname(full), { recursive: true });
			fs.writeFileSync(full, data);
			return full;
		};
		const machO = new Uint8Array([0xfe, 0xed, 0xfa, 0xce]);
		const plist = (exec: string): string =>
			`<plist version="1.0"><dict><key>CFBundleExecutable</key><string>${exec}</string></dict></plist>`;
		write("TestApp", machO);
		write("PlugIns/Named.appex/Info.plist", plist("Renamed"));
		const named = write("PlugIns/Named.appex/Renamed", machO);
		const noPlist = write("PlugIns/NoPlist.appex/NoPlist", machO);
		write("PlugIns/Escaping.appex/Info.plist", plist("../../TestApp"));
		const escaping = write("PlugIns/Escaping.appex/Escaping", machO);
		write("PlugIns/Empty.appex/Info.plist", plist("Missing"));
		const extensionKit = write("Extensions/Kit.appex/Kit", machO);

		const extensions = discoverBinaries(appBundle).filter((b) => b.type === "extension");
		expect(Object.fromEntries(extensions.map((b) => [b.name, b.path]))).toEqual({
			Named: named,
			NoPlist: noPlist,
			Escaping: escaping,
			Kit: extensionKit
		});
	});

	it("should find Watch apps and App Clips with their own frameworks and extensions", () => {
		const tmpDir = makeTempDir("embedded");
		tempDirs.push(tmpDir);
		const files = [
			"TestApp",
			"Frameworks/Kit.framework/Kit",
			"Watch/Mini.app/Mini",
			"Watch/Mini.app/Frameworks/Kit.framework/Kit",
			"Watch/Mini.app/PlugIns/Face.appex/Face",
			"AppClips/Clip.app/Clip"
		];
		const appBundle = path.join(tmpDir, "TestApp.app");
		for (const file of files) {
			const full = path.join(appBundle, file);
			fs.mkdirSync(path.dirname(full), { recursive: true });
			fs.writeFileSync(full, new Uint8Array([0xfe, 0xed, 0xfa, 0xce]));
		}

		expect(discoverBinaries(appBundle)).toEqual([
			{ name: "TestApp", type: "main", path: path.join(appBundle, files[0]!) },
			{ name: "Kit", type: "framework", path: path.join(appBundle, files[1]!) },
			{ name: "Mini", type: "app", path: path.join(appBundle, files[2]!) },
			{ name: "Mini/Kit", type: "framework", path: path.join(appBundle, files[3]!) },
			{ name: "Mini/Face", type: "extension", path: path.join(appBundle, files[4]!) },
			{ name: "Clip", type: "app", path: path.join(appBundle, files[5]!) }
		]);
	});

	it("should return an empty list for a directory with no binaries", () => {
		const tmpDir = makeTempDir("nobinaries");
		tempDirs.push(tmpDir);

		// Create a bare .app dir with no matching binary
		const appDir = path.join(tmpDir, "Empty.app");
		fs.mkdirSync(appDir, { recursive: true });

		const binaries = discoverBinaries(appDir);
		expect(binaries.length).toBe(0);
	});
});

describe("discoverBinaries – symlink dedup", () => {
	it("should not return duplicate binaries when a symlink points to an already-discovered binary", () => {
		const tmpDir = makeTempDir("symlink-dedup");
		tempDirs.push(tmpDir);

		// Build a minimal .app with a main binary and a symlink to it
		const appDir = path.join(tmpDir, "TestApp.app");
		const fwDir = path.join(appDir, "Frameworks", "Dup.framework");
		fs.mkdirSync(fwDir, { recursive: true });

		// Write a stub Mach-O (just magic bytes)
		const machO = Buffer.from([0xfe, 0xed, 0xfa, 0xce, 0x00, 0x00, 0x00, 0x00]);
		const mainPath = path.join(appDir, "TestApp");
		fs.writeFileSync(mainPath, machO);

		// Symlink the framework binary to the main binary
		fs.symlinkSync(mainPath, path.join(fwDir, "Dup"));

		const binaries = discoverBinaries(appDir);

		// Should find only the main binary, not the symlinked framework
		expect(binaries.length).toBe(1);
		expect(binaries[0]!.type).toBe("main");
	});
});

describe("discoverMacOSBinaries – symlink dedup", () => {
	it("should not return duplicate binaries for versioned framework symlinks", () => {
		const tmpDir = makeTempDir("macos-symlink");
		tempDirs.push(tmpDir);

		const appDir = path.join(tmpDir, "TestApp.app");
		const macosDir = path.join(appDir, "Contents", "MacOS");
		const fwDir = path.join(appDir, "Contents", "Frameworks", "Lib.framework");
		const versionsA = path.join(fwDir, "Versions", "A");
		fs.mkdirSync(macosDir, { recursive: true });
		fs.mkdirSync(versionsA, { recursive: true });

		// Write Info.plist
		const plistContent =
			'<?xml version="1.0"?><plist version="1.0"><dict>' +
			"<key>CFBundleExecutable</key><string>TestApp</string>" +
			"</dict></plist>";
		fs.writeFileSync(path.join(appDir, "Contents", "Info.plist"), plistContent);

		// Write stub Mach-O binaries
		const machO = Buffer.from([0xfe, 0xed, 0xfa, 0xce, 0x00, 0x00, 0x00, 0x00]);
		fs.writeFileSync(path.join(macosDir, "TestApp"), machO);

		// Real framework binary in Versions/A/
		fs.writeFileSync(path.join(versionsA, "Lib"), machO);

		// Current -> A symlink
		fs.symlinkSync("A", path.join(fwDir, "Versions", "Current"));

		const binaries = discoverMacOSBinaries(appDir);

		// Should find main + one framework (not two copies of the framework)
		const frameworks = binaries.filter((b) => b.name === "Lib");
		expect(frameworks.length).toBe(1);
	});
});

describe("discoverMacOSBinaries – order", () => {
	it("lists the main binary, then the rest by name", () => {
		const tmpDir = makeTempDir("macos-order");
		tempDirs.push(tmpDir);
		const macosDir = path.join(tmpDir, "TestApp.app", "Contents", "MacOS");
		const frameworksDir = path.join(tmpDir, "TestApp.app", "Contents", "Frameworks");
		fs.mkdirSync(macosDir, { recursive: true });
		fs.mkdirSync(frameworksDir);
		const machO = Buffer.from([0xfe, 0xed, 0xfa, 0xce, 0x00, 0x00, 0x00, 0x00]);
		for (const name of ["zeta", "TestApp", "beta", "Gamma", "alpha"]) {
			fs.writeFileSync(path.join(macosDir, name), machO);
		}
		for (const name of ["libz.dylib", "libm.dylib", "liba.dylib", "libq.dylib"]) {
			fs.writeFileSync(path.join(frameworksDir, name), machO);
		}

		expect(discoverMacOSBinaries(path.join(tmpDir, "TestApp.app")).map((b) => b.name)).toEqual([
			"TestApp",
			"Gamma",
			"alpha",
			"beta",
			"zeta",
			"liba.dylib",
			"libm.dylib",
			"libq.dylib",
			"libz.dylib"
		]);
	});
});

describe("discoverMacOSBinaries – CFBundleExecutable traversal", () => {
	const machO = Buffer.from([0xfe, 0xed, 0xfa, 0xce, 0x00, 0x00, 0x00, 0x00]);

	function plistWithExecutable(exec: string): string {
		return (
			'<?xml version="1.0"?><plist version="1.0"><dict>' +
			`<key>CFBundleExecutable</key><string>${exec}</string>` +
			"</dict></plist>"
		);
	}

	it("should ignore a plugin executable name that escapes the app bundle", () => {
		const tmpDir = makeTempDir("macos-traversal");
		tempDirs.push(tmpDir);

		const appDir = path.join(tmpDir, "TestApp.app");
		const macosDir = path.join(appDir, "Contents", "MacOS");
		const pluginDir = path.join(appDir, "Contents", "PlugIns", "Evil.appex");
		const pluginMacosDir = path.join(pluginDir, "Contents", "MacOS");
		fs.mkdirSync(macosDir, { recursive: true });
		fs.mkdirSync(pluginMacosDir, { recursive: true });

		fs.writeFileSync(path.join(appDir, "Contents", "Info.plist"), plistWithExecutable("TestApp"));
		fs.writeFileSync(path.join(macosDir, "TestApp"), machO);

		// A Mach-O outside the bundle that the traversal would otherwise reach.
		const outsidePath = path.join(tmpDir, "outside-binary");
		fs.writeFileSync(outsidePath, machO);

		const escapePath = path.relative(pluginMacosDir, outsidePath).split(path.sep).join("/");
		fs.writeFileSync(path.join(pluginDir, "Contents", "Info.plist"), plistWithExecutable(escapePath));

		const binaries = discoverMacOSBinaries(appDir);

		expect(binaries.some((b) => b.path === outsidePath)).toBe(false);
		expect(binaries.every((b) => b.path.startsWith(appDir + path.sep))).toBe(true);
	});

	it("should still discover a plugin binary named by a relative CFBundleExecutable", () => {
		const tmpDir = makeTempDir("macos-plugin");
		tempDirs.push(tmpDir);

		const appDir = path.join(tmpDir, "TestApp.app");
		const macosDir = path.join(appDir, "Contents", "MacOS");
		const pluginDir = path.join(appDir, "Contents", "PlugIns", "Widget.appex");
		fs.mkdirSync(macosDir, { recursive: true });
		fs.mkdirSync(path.join(pluginDir, "Contents", "MacOS"), { recursive: true });

		fs.writeFileSync(path.join(appDir, "Contents", "Info.plist"), plistWithExecutable("TestApp"));
		fs.writeFileSync(path.join(macosDir, "TestApp"), machO);
		fs.writeFileSync(path.join(pluginDir, "Contents", "Info.plist"), plistWithExecutable("WidgetExt"));
		fs.writeFileSync(path.join(pluginDir, "Contents", "MacOS", "WidgetExt"), machO);

		const binaries = discoverMacOSBinaries(appDir);
		const extension = binaries.find((b) => b.type === "extension");

		expect(extension).toBeDefined();
		expect(extension!.path).toBe(path.join(pluginDir, "Contents", "MacOS", "WidgetExt"));
	});
});

describe("resolveWrappedAppBundle", () => {
	/** Build the `Name.app/Wrapper/Name.app` + `WrappedBundle` layout. */
	function makeWrapper(tmpDir: string, name: string): { outer: string; inner: string } {
		const outer = path.join(tmpDir, `${name}.app`);
		const inner = path.join(outer, "Wrapper", `${name}.app`);
		fs.mkdirSync(inner, { recursive: true });
		fs.writeFileSync(path.join(inner, `${name}`), Buffer.from([0xfe, 0xed, 0xfa, 0xce]));
		fs.symlinkSync(path.join("Wrapper", `${name}.app`), path.join(outer, "WrappedBundle"));
		return { outer, inner };
	}

	it("should resolve the inner bundle through the WrappedBundle symlink", () => {
		const tmpDir = makeTempDir("wrapper");
		tempDirs.push(tmpDir);

		const { outer, inner } = makeWrapper(tmpDir, "Wrapped");
		expect(resolveWrappedAppBundle(outer)).toBe(fs.realpathSync(inner));
	});

	it("should resolve the inner bundle without the symlink", () => {
		const tmpDir = makeTempDir("wrapper-nolink");
		tempDirs.push(tmpDir);

		const { outer, inner } = makeWrapper(tmpDir, "Wrapped");
		fs.unlinkSync(path.join(outer, "WrappedBundle"));
		expect(resolveWrappedAppBundle(outer)).toBe(fs.realpathSync(inner));
	});

	it("should return null for a flat iOS bundle", () => {
		const tmpDir = makeTempDir("flat");
		tempDirs.push(tmpDir);

		const appDir = path.join(tmpDir, "Flat.app");
		fs.mkdirSync(appDir, { recursive: true });
		fs.writeFileSync(path.join(appDir, "Flat"), Buffer.from([0xfe, 0xed, 0xfa, 0xce]));

		expect(resolveWrappedAppBundle(appDir)).toBeNull();
	});

	it("should return null for a macOS bundle", () => {
		const tmpDir = makeTempDir("macos");
		tempDirs.push(tmpDir);

		const macosDir = path.join(tmpDir, "Mac.app", "Contents", "MacOS");
		fs.mkdirSync(macosDir, { recursive: true });

		expect(resolveWrappedAppBundle(path.join(tmpDir, "Mac.app"))).toBeNull();
	});

	it("should ignore a WrappedBundle symlink that escapes the bundle", () => {
		const tmpDir = makeTempDir("wrapper-escape");
		tempDirs.push(tmpDir);

		const outer = path.join(tmpDir, "Wrapped.app");
		fs.mkdirSync(path.join(outer, "Wrapper"), { recursive: true });
		const outside = path.join(tmpDir, "Outside.app");
		fs.mkdirSync(outside, { recursive: true });
		fs.symlinkSync(outside, path.join(outer, "WrappedBundle"));

		expect(resolveWrappedAppBundle(outer)).toBeNull();
	});

	it("should return null when Wrapper holds no .app", () => {
		const tmpDir = makeTempDir("wrapper-nobundle");
		tempDirs.push(tmpDir);

		const outer = path.join(tmpDir, "Wrapped.app");
		fs.mkdirSync(path.join(outer, "Wrapper", "resources"), { recursive: true });

		expect(resolveWrappedAppBundle(outer)).toBeNull();
	});
});
