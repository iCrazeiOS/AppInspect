import { afterAll, describe, expect, it, spyOn } from "bun:test";
import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { zipSync } from "fflate";
import { CPU_TYPE_X86_64 } from "../../../shared/arch";
import type { AnalysisResult } from "../../../shared/types";
import { arArchive, buildObjectFile } from "../../parser/__tests__/fixtures";
import * as settings from "../../settings";
import { getCacheDir } from "../cache";
import { AnalysisSession } from "../session";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appinspect-switching-"));
const noop = () => {};

afterAll(() => fs.rmSync(root, { recursive: true, force: true }));

function write(relPath: string, data: string | Uint8Array): string {
	const full = path.join(root, relPath);
	fs.mkdirSync(path.dirname(full), { recursive: true });
	fs.writeFileSync(full, data);
	return full;
}

/** A Mach-O whose only string is `text`. */
function machO(text: string): Uint8Array {
	const data = new TextEncoder().encode(`${text}\0`);
	const { buffer } = buildObjectFile({ sections: [{ sectname: "__cstring", segname: "__TEXT", data, flags: 2 }] });
	return new Uint8Array(buffer);
}

describe("binaries that share a name", () => {
	it("are told apart by index", async () => {
		const mainPath = write("Twin.app/Twin", machO("from the app"));
		const frameworkPath = write("Twin.app/Frameworks/Twin.framework/Twin", machO("from the framework"));
		const session = new AnalysisSession();
		const { overview } = await session.analyseFile(path.join(root, "Twin.app"), noop);
		expect(overview.ipa.binaries.map((b) => b.path)).toEqual([mainPath, frameworkPath]);

		const strings = async (index: number) =>
			(await session.resolveBinary(index)).result.strings.map((s) => s.value);
		expect(await strings(1)).toEqual(["from the framework"]);

		await session.analyseBinary(1, noop);
		expect(session.getActiveBinaryIndex()).toBe(1);
		expect(session.getActiveBinaryPath()).toBe(frameworkPath);
		expect(await strings(0)).toEqual(["from the app"]);

		const graph = await session.getLibraryGraph();
		expect(graph.nodes.map((n) => n.id)).toEqual([mainPath, frameworkPath]);
	});
});

describe("analyseBinary", () => {
	async function openApp(): Promise<AnalysisSession> {
		write("App.app/App", machO("main binary"));
		write("App.app/Frameworks/Kit.framework/Kit", machO("framework"));
		const session = new AnalysisSession();
		await session.analyseFile(path.join(root, "App.app"), noop);
		return session;
	}
	const strings = (result: AnalysisResult) => result.strings.map((s) => s.value);

	it("keeps the previous binary active when the new one lacks the architecture", async () => {
		const session = await openApp();
		await expect(session.analyseBinary(1, noop, CPU_TYPE_X86_64)).rejects.toThrow("not present");
		expect(session.getActiveBinaryIndex()).toBe(0);
		expect(strings((await session.resolveBinary(1)).result)).toEqual(["framework"]);
	});

	it("reads from the previous binary until the switch completes", async () => {
		const session = await openApp();
		const pending = session.analyseBinary(1, noop);
		expect(session.getActiveBinaryIndex()).toBe(0);
		await pending;
		expect(session.getActiveBinaryIndex()).toBe(1);
	});

	it("lands on the binary requested last when switches overlap", async () => {
		const session = await openApp();
		let latest: Promise<unknown> | undefined;
		await session.analyseBinary(1, () => {
			latest ??= session.analyseBinary(0, noop);
		});
		await latest;
		expect(session.getActiveBinaryIndex()).toBe(0);
		expect(strings(session.getResult()!)).toEqual(["main binary"]);
	});
});

describe("security findings after a switch", () => {
	const KEYS = ["AKIAZ7Q2M4X8P1L5K9R3", "AKIAY6W3N5V9T2J4H8G1", "AKIAX5E4B6C8D1F3S7Q2"] as const;

	async function openLeakyApp(scanAllBinaries: boolean) {
		write("Leaky.app/Leaky", machO(KEYS[0]));
		write("Leaky.app/Frameworks/Kit.framework/Kit", machO(KEYS[1]));
		write("Leaky.app/config.json", JSON.stringify({ key: KEYS[2] }));
		write("Leaky.app/main.js.map", "{}");
		const loadSettings = spyOn(settings, "loadSettings").mockReturnValue({
			scanAllBinaries,
			maxBundleSizeMB: 200,
			maxFileSizeMB: 50
		});
		try {
			const session = new AnalysisSession();
			await session.analyseFile(path.join(root, "Leaky.app"), noop);
			return session;
		} finally {
			loadSettings.mockRestore();
		}
	}
	const evidence = (result: AnalysisResult) => result.security.findings.map((f) => f.evidence).sort();

	it("keep the bundle's findings alongside the active binary's", async () => {
		const session = await openLeakyApp(false);
		const initial = session.getResult()!.security;
		expect(evidence(session.getResult()!)).toEqual([KEYS[2], KEYS[0], "main.js.map"]);

		expect(evidence((await session.resolveBinary(1)).result)).toEqual([KEYS[2], KEYS[1], "main.js.map"]);
		expect(evidence(await session.analyseBinary(1, noop))).toEqual([KEYS[2], KEYS[1], "main.js.map"]);
		expect((await session.analyseBinary(0, noop)).security).toEqual(initial);
	});

	it("list every scanned binary once, whichever is active", async () => {
		const session = await openLeakyApp(true);
		const initial = session.getResult()!.security;
		const all = [KEYS[2], KEYS[1], KEYS[0], "main.js.map"];
		expect(evidence(session.getResult()!)).toEqual(all);

		const switched = await session.analyseBinary(1, noop);
		expect(evidence(switched)).toEqual(all);
		expect(switched.security.findings.find((f) => f.evidence === KEYS[0])).toMatchObject({
			source: "Leaky",
			path: "Leaky"
		});
		expect((await session.analyseBinary(0, noop)).security).toEqual(initial);
	});
});

describe("DEB packages", () => {
	/** Run `check` on a session that has opened a DEB of the files under `dir`. */
	async function withDeb(dir: string, check: (session: AnalysisSession) => Promise<void>): Promise<void> {
		const tarPath = path.join(root, `${dir}.tar`);
		execFileSync("tar", ["cf", `${dir}.tar`, "-C", dir, "."], { cwd: root });
		const debPath = write(
			`${dir}.deb`,
			arArchive([
				{ name: "debian-binary", data: "2.0\n" },
				{ name: "data.tar", data: fs.readFileSync(tarPath) }
			])
		);
		try {
			const session = new AnalysisSession();
			await session.analyseFile(debPath, noop);
			await check(session);
		} finally {
			fs.rmSync(getCacheDir(debPath), { recursive: true, force: true });
		}
	}
	const TWEAK_DIR = "Library/MobileSubstrate/DynamicLibraries";

	it("name the target bundles from the filter plist beside each tweak", async () => {
		for (const name of ["First", "Second"]) {
			write(`filters/${TWEAK_DIR}/${name}.dylib`, machO(name));
			write(
				`filters/${TWEAK_DIR}/${name}.plist`,
				`<plist version="1.0"><dict><key>Filter</key><dict><key>Bundles</key><array><string>com.example.${name}</string></array></dict></dict></plist>`
			);
		}
		await withDeb("filters", async (session) => {
			const { binaries } = session.getResult()!.overview.ipa;
			for (const index of [0, 1, 0]) {
				const { hooks } = await session.analyseBinary(index, noop);
				expect(hooks.targetBundles).toEqual([`com.example.${path.basename(binaries[index]!.name, ".dylib")}`]);
			}
		});
	});

	it("have their packaged files scanned for secrets and debug artifacts", async () => {
		write(`leaky/${TWEAK_DIR}/Tweak.dylib`, machO("tweak"));
		write("leaky/Library/PreferenceBundles/Prefs.bundle/config.json", '{"key":"AKIAX5E4B6C8D1F3S7Q2"}');
		write("leaky/Library/PreferenceBundles/Prefs.bundle/main.js.map", "{}");
		await withDeb("leaky", async (session) => {
			expect(session.getResult()!.security.findings.map((f) => f.source)).toEqual([
				"Library/PreferenceBundles/Prefs.bundle/config.json",
				"Library/PreferenceBundles/Prefs.bundle/main.js.map"
			]);
		});
	});
});

describe("entitlements after a switch", () => {
	it("come from the active binary, with the provisioning profile standing in for the main one only", async () => {
		const profile =
			'<?xml version="1.0"?><plist version="1.0"><dict><key>Entitlements</key><dict><key>get-task-allow</key><true/></dict></dict></plist>';
		const ipaPath = write(
			"Unsigned.ipa",
			zipSync({
				"Payload/App.app/App": machO("main binary"),
				"Payload/App.app/embedded.mobileprovision": new TextEncoder().encode(profile),
				"Payload/App.app/Frameworks/Kit.framework/Kit": machO("framework")
			})
		);
		try {
			const session = new AnalysisSession();
			const fromProfile = [{ key: "get-task-allow", value: true }];
			expect((await session.analyseFile(ipaPath, noop)).entitlements).toEqual(fromProfile);
			expect((await session.analyseBinary(1, noop)).entitlements).toEqual([]);
			expect((await session.analyseBinary(0, noop)).entitlements).toEqual(fromProfile);
		} finally {
			fs.rmSync(getCacheDir(ipaPath), { recursive: true, force: true });
		}
	});
});
