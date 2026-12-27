import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { BASE, DEMO, writeCache } from "../../main/dyld-cache/__tests__/cache-fixture";
import { buildObjectFile } from "../../main/parser/__tests__/fixtures";

const base = fs.mkdtempSync(path.join(os.tmpdir(), "appinspect-mcp-"));
const root = path.join(base, "allowed");
fs.mkdirSync(root);

function write(file: string, strings: string[]): string {
	const data = new TextEncoder().encode(strings.map((text) => `${text}\0`).join(""));
	const { buffer } = buildObjectFile({ sections: [{ sectname: "__cstring", segname: "__TEXT", data, flags: 2 }] });
	fs.writeFileSync(file, new Uint8Array(buffer));
	return file;
}

const oldPath = write(path.join(root, "old.o"), ["kept string", "dropped string"]);
const newPath = write(path.join(root, "new.o"), ["kept string", "fresh string"]);
const outside = write(path.join(base, "outside.o"), ["kept string"]);

const client = new Client({ name: "test", version: "1" });

beforeAll(async () => {
	await client.connect(
		new StdioClientTransport({
			command: process.execPath,
			args: [path.join(import.meta.dir, "..", "server.ts")],
			// A home of its own keeps the server away from the real cache
			env: {
				...(process.env as Record<string, string>),
				HOME: base,
				USERPROFILE: base,
				APPINSPECT_ALLOW_ROOT: root
			},
			stderr: "ignore"
		})
	);
});

afterAll(async () => {
	await client.close();
	fs.rmSync(base, { recursive: true, force: true });
});

async function call(name: string, args: Record<string, unknown>) {
	const result = await client.callTool({ name, arguments: args });
	const { text } = (result.content as { text: string }[])[0]!;
	return result.isError ? { error: text } : JSON.parse(text);
}

async function changedStrings(): Promise<string[]> {
	const { groups } = await call("diff_files", { oldPath, newPath, section: "strings" });
	return groups.flatMap((g: { items: { change: string; name: string }[] }) =>
		g.items.map((item) => `${item.change} ${item.name}`)
	);
}

describe("diff_files", () => {
	it("refuses either path outside the allowed root before looking for the file", async () => {
		const missing = path.join(base, "missing.o");
		for (const args of [
			{ oldPath: outside, newPath },
			{ oldPath, newPath: outside },
			{ oldPath: path.join(root, "missing.o"), newPath: missing }
		]) {
			expect((await call("diff_files", args)).error).toContain("outside APPINSPECT_ALLOW_ROOT");
		}
		// Windows needs a privilege for links
		if (process.platform === "win32") return;
		for (const target of [outside, missing]) {
			const link = path.join(root, `to-${path.basename(target)}`);
			fs.symlinkSync(target, link);
			for (const result of [
				await call("diff_files", { oldPath, newPath: link }),
				await call("analyse_file", { path: link })
			]) {
				expect(result.error).toBe(`Path outside APPINSPECT_ALLOW_ROOT: ${link}`);
			}
		}
	});

	it("leaves the default file alone and notices when an analysed or compared file changes", async () => {
		await call("analyse_file", { path: newPath });
		await call("analyse_file", { path: oldPath });
		expect(await changedStrings()).toEqual(["added fresh string", "removed dropped string"]);
		expect((await call("get_overview", {})).filePath).toBe(oldPath);

		write(newPath, ["kept string", "dropped string", "another string"]);
		expect(await changedStrings()).toEqual(["added another string"]);

		await call("diff_files", { oldPath: newPath, newPath });
		expect((await call("get_overview", {})).filePath).toBe(oldPath);
	});
});

describe("dyld_shared_cache", () => {
	it("is analysed and compared by image, and an error says how to choose some", async () => {
		const [old, next] = [
			writeCache(path.join(root, "old"), "iOS 15, arm64e"),
			writeCache(path.join(root, "new"), "iOS 27, arm64e")
		];
		for (const result of [
			await call("analyse_file", { path: old }),
			await call("analyse_file", { path: old, images: ["Nope"] }),
			await call("diff_files", { oldPath: old, newPath: next })
		]) {
			expect(result.error).toContain("Pass images");
			expect(result.error).toContain("list_cache_images");
		}

		expect(await call("list_cache_images", { path: old })).toMatchObject({ total: 2, images: [BASE, DEMO] });
		expect(await call("list_cache_images", { path: old, filter: "demo" })).toMatchObject({ images: [DEMO] });

		await call("analyse_file", { path: old, images: ["Demo"] });
		expect((await call("get_section", { section: "objc" })).classes).toMatchObject([{ name: "Demo" }]);

		// The classes are the same in both
		for (const images of [["libbase.dylib", "Demo"], ["libbase.dylib"]]) {
			const { binaries } = await call("diff_files", { oldPath: old, newPath: next, images });
			expect(binaries).toMatchObject({ total: 0, unchanged: images.length });
		}
	});
});
