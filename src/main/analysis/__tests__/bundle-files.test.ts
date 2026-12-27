import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { runSteps } from "../../util/steps";
import { extractLocalisationStrings, readBundleFiles } from "../bundle-files";

const TMP_DIR = path.join(import.meta.dir, ".tmp-bundle-files");

function writeFile(filePath: string, content: string | Buffer): void {
	mkdirSync(path.dirname(filePath), { recursive: true });
	writeFileSync(filePath, content);
}

describe("extractLocalisationStrings", () => {
	beforeAll(() => {
		rmSync(TMP_DIR, { recursive: true, force: true });
		mkdirSync(TMP_DIR, { recursive: true });
	});

	afterAll(() => {
		rmSync(TMP_DIR, { recursive: true, force: true });
	});

	it("extracts .strings from nested paths inside .lproj (macOS storyboardc layout)", () => {
		const appPath = path.join(TMP_DIR, "Test.app");
		const contentsPath = path.join(appPath, "Contents");
		const enStringsPath = path.join(
			contentsPath,
			"Resources",
			"en.lproj",
			"Main.storyboardc",
			"Localizable.strings"
		);
		const frStringsPath = path.join(
			contentsPath,
			"Resources",
			"fr.lproj",
			"Main.storyboardc",
			"Localizable.strings"
		);

		writeFile(enStringsPath, '"HELLO" = "Hello";\n');
		writeFile(frStringsPath, '"HELLO" = "Bonjour";\n');

		const results = runSteps(extractLocalisationStrings(contentsPath));

		expect(
			results.some(
				(r) =>
					r.language === "en" &&
					r.key === "HELLO" &&
					r.value === "Hello" &&
					r.file === "Resources/en.lproj/Main.storyboardc/Localizable.strings"
			)
		).toBe(true);

		expect(
			results.some(
				(r) =>
					r.language === "fr" &&
					r.key === "HELLO" &&
					r.value === "Bonjour" &&
					r.file === "Resources/fr.lproj/Main.storyboardc/Localizable.strings"
			)
		).toBe(true);
	});

	it("parses old-style UTF-16LE .strings files (common on macOS)", () => {
		const appPath = path.join(TMP_DIR, "TestUtf16.app");
		const contentsPath = path.join(appPath, "Contents");
		const stringsPath = path.join(contentsPath, "Resources", "en.lproj", "DFLocalizable.strings");

		const body = Buffer.from('"HELLO" = "Hello";\n', "utf16le");
		const withBom = Buffer.concat([Buffer.from([0xff, 0xfe]), body]);
		writeFile(stringsPath, withBom);

		const results = runSteps(extractLocalisationStrings(contentsPath));
		expect(results.some((r) => r.language === "en" && r.key === "HELLO" && r.value === "Hello")).toBe(true);
	});

	it("reads UTF-16 XML plists, for strings and for the secret scan", () => {
		const root = path.join(TMP_DIR, "Utf16Xml.app");
		const xml =
			'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>' +
			"<key>KEY</key><string>ä &amp; b</string></dict></plist>";
		const le = Buffer.from(`\ufeff${xml}`, "utf16le");
		writeFile(path.join(root, "pt.lproj", "Localizable.strings"), le);
		writeFile(path.join(root, "pt-BR.lproj", "Localizable.strings"), Buffer.from(le).swap16());

		const plists = new Map();
		expect(readBundleFiles(root, plists).map((f) => JSON.parse(f.content))).toEqual([
			{ KEY: "ä & b" },
			{ KEY: "ä & b" }
		]);
		expect(runSteps(extractLocalisationStrings(root, plists)).map((r) => [r.language, r.key, r.value])).toEqual([
			["pt-BR", "KEY", "ä & b"],
			["pt", "KEY", "ä & b"]
		]);
	});
});
