/** Closing a file while it is analysed, or while something else is worked out for it. */

import { afterAll, beforeAll, describe, expect, it, spyOn } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { zipSync } from "fflate";
import { arArchive, buildObjectFile } from "../../parser/__tests__/fixtures";
import * as smallStrings from "../../parser/swift-small-strings";
import * as settings from "../../settings";
import { getCacheBase, getCacheDir } from "../cache";
import { AnalysisSession } from "../session";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appinspect-dispose-"));
const noop = () => {};
let loadSettings: { mockRestore(): void };

function machO(text: string): Uint8Array {
	const data = new TextEncoder().encode(`${text}\0`);
	const { buffer } = buildObjectFile({ sections: [{ sectname: "__cstring", segname: "__TEXT", data, flags: 2 }] });
	return new Uint8Array(buffer);
}

const APP = {
	"App.app/App": machO("AKIAZ7Q2M4X8P1L5K9R3"),
	"App.app/Frameworks/Kit.framework/Kit": machO("AKIAY6W3N5V9T2J4H8G1"),
	"App.app/en.lproj/Localizable.strings": new TextEncoder().encode('"key" = "value";'),
	"App.app/config.json": new TextEncoder().encode("{}")
};
const app = path.join(root, "App.app");
const ipa = path.join(root, "App.ipa");
const folder = path.join(root, "folder");
const library = path.join(root, "libKit.a");

beforeAll(() => {
	for (const [name, data] of Object.entries(APP)) {
		for (const file of [path.join(root, name), path.join(folder, name)]) {
			fs.mkdirSync(path.dirname(file), { recursive: true });
			fs.writeFileSync(file, data);
		}
	}
	const payload = Object.entries(APP).map(([name, data]) => [`Payload/${name}`, data]);
	fs.writeFileSync(ipa, zipSync(Object.fromEntries(payload)));
	fs.writeFileSync(library, arArchive([{ name: "a.o", data: Buffer.from(machO("object")) }]));
	fs.copyFileSync(ipa, path.join(folder, "Other.ipa"));
	loadSettings = spyOn(settings, "loadSettings").mockReturnValue({
		scanAllBinaries: true,
		maxBundleSizeMB: 200,
		maxFileSizeMB: 50
	});
});

afterAll(() => {
	loadSettings.mockRestore();
	for (const file of [ipa, library, path.join(folder, "Other.ipa")]) {
		fs.rmSync(getCacheDir(file), { recursive: true, force: true });
	}
	fs.rmSync(root, { recursive: true, force: true });
});

describe("dispose", () => {
	for (const file of [app, ipa, folder, library]) {
		it(`stops the analysis of ${path.basename(file)} wherever it has got to`, async () => {
			const phases: string[] = [];
			await new AnalysisSession().analyseFile(file, (phase) => phases.push(phase));
			expect(phases.at(-1)).toBe("Analysis complete");
			for (let last = 1; last < phases.length; last++) {
				const session = new AnalysisSession();
				let reports = 0;
				const analysis = session.analyseFile(file, () => {
					if (++reports === last) session.dispose();
				});
				await expect(analysis).rejects.toThrow();
				expect(reports).toBe(last);
			}
		});
	}

	it("leaves nothing of an extraction it stops", async () => {
		const file = path.join(root, "Stopped.ipa");
		fs.copyFileSync(ipa, file);
		const session = new AnalysisSession();
		const analysis = session.analyseFile(file, noop);
		session.dispose();
		await expect(analysis).rejects.toThrow();
		const key = path.basename(getCacheDir(file));
		expect(fs.readdirSync(getCacheBase()).filter((name) => name.startsWith(key))).toEqual([]);
	});

	it("stops in the middle of a long step", async () => {
		let isOver = false;
		const scan = spyOn(smallStrings, "scanSwiftSmallStrings").mockImplementation(function* () {
			const end = performance.now() + 5000;
			while (performance.now() < end) yield;
			isOver = true;
			return [];
		});
		try {
			const session = new AnalysisSession();
			const analysis = session.analyseFile(app, noop);
			while (scan.mock.calls.length === 0) await Bun.sleep(1);
			session.dispose();
			await expect(analysis).rejects.toThrow("The file was closed");
			expect(isOver).toBe(false);
		} finally {
			scan.mockRestore();
		}
	});

	it("stops switching binary, searching all of them and finding what uses a string", async () => {
		for (const start of [
			(session: AnalysisSession) => session.analyseBinary(1, noop),
			(session: AnalysisSession) => session.searchAllBinaries("A", "strings", noop),
			(session: AnalysisSession) => session.getStringReferences(1)
		]) {
			const session = new AnalysisSession();
			await session.analyseFile(app, noop);
			const pending = start(session);
			session.dispose();
			await expect(pending).rejects.toThrow("The file was closed");
		}
	});
});
