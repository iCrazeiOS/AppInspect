import { afterAll, describe, expect, it } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { CPU_TYPE_X86_64 } from "../../../shared/arch";
import type { AnalysisResult } from "../../../shared/types";
import { buildObjectFile } from "../../parser/__tests__/fixtures";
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
