import { afterAll, describe, expect, it } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { BASE, DEMO, writeCache } from "../../main/dyld-cache/__tests__/cache-fixture";
import { buildObjectFile } from "../../main/parser/__tests__/fixtures";
import { CPU_TYPE_ARM64, CPU_TYPE_X86_64 } from "../../shared/arch";

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "appinspect-cli-"));
afterAll(() => fs.rmSync(dir, { recursive: true, force: true }));

describe("CLI output", () => {
	it("writes the whole report to a pipe before exiting", async () => {
		// Enough strings for the JSON to exceed a pipe buffer many times over
		const strings = Array.from({ length: 20_000 }, (_, i) => `string number ${i}\0`).join("");
		const { buffer } = buildObjectFile({
			sections: [
				{
					segname: "__TEXT",
					sectname: "__cstring",
					data: new TextEncoder().encode(strings)
				}
			]
		});
		const file = path.join(dir, "big.o");
		fs.writeFileSync(file, new Uint8Array(buffer));

		const proc = Bun.spawn(["bun", path.join(import.meta.dir, "..", "index.ts"), file, "--quiet", "--no-pretty"], {
			stdout: "pipe",
			stderr: "ignore"
		});
		const text = await new Response(proc.stdout).text();
		expect(await proc.exited).toBe(0);
		expect(text.length).toBeGreaterThan(1_000_000);
		expect(JSON.parse(text).data.strings).toHaveLength(20_000);
	});

	it("minifies SARIF with --no-pretty", async () => {
		const file = path.join(dir, "small.o");
		fs.writeFileSync(file, new Uint8Array(buildObjectFile({ sections: [] }).buffer));

		const proc = Bun.spawn(
			["bun", path.join(import.meta.dir, "..", "index.ts"), file, "--quiet", "--sarif", "--no-pretty"],
			{ stdout: "pipe", stderr: "ignore" }
		);
		const text = await new Response(proc.stdout).text();
		expect(await proc.exited).toBe(0);
		expect(text.trimEnd()).not.toContain("\n");
		expect(JSON.parse(text).version).toBe("2.1.0");
	});

	it("applies --fail-on to the whole security scan when --section leaves security out", async () => {
		const file = path.join(dir, "secret.o");
		const { buffer } = buildObjectFile({
			sections: [
				{
					segname: "__TEXT",
					sectname: "__cstring",
					data: new TextEncoder().encode("AKIAIOSFODNN7EXAMPLQ\0")
				}
			]
		});
		fs.writeFileSync(file, new Uint8Array(buffer));

		const args = [file, "--quiet", "--section", "headers", "--fail-on", "critical"];
		const proc = Bun.spawn(["bun", path.join(import.meta.dir, "..", "index.ts"), ...args], {
			stdout: "pipe",
			stderr: "ignore"
		});
		const text = await new Response(proc.stdout).text();
		expect(await proc.exited).toBe(3);
		expect(Object.keys(JSON.parse(text).data)).toEqual(["headers"]);
	});

	it("applies --arch to the --binary it selects, even when the main binary lacks that slice", async () => {
		const folder = path.join(dir, "mixed");
		fs.mkdirSync(folder);
		const cputypes = [CPU_TYPE_ARM64, CPU_TYPE_X86_64];
		for (const [index, name] of ["a", "b"].entries()) {
			const { buffer } = buildObjectFile({ cputype: cputypes[index], cpusubtype: index * 3, sections: [] });
			fs.writeFileSync(path.join(folder, name), new Uint8Array(buffer));
		}

		const args = [folder, "--quiet", "--section", "headers", "--binary", "1", "--arch"];
		const run = (arch: string) =>
			Bun.spawn(["bun", path.join(import.meta.dir, "..", "index.ts"), ...args, arch], {
				stdout: "pipe",
				stderr: "pipe"
			});
		const found = run("x86_64");
		expect(JSON.parse(await new Response(found.stdout).text()).data.headers.machO.cputype).toBe(CPU_TYPE_X86_64);
		const missing = run("armv7");
		expect(await new Response(missing.stderr).text()).toContain("armv7 not present; binary is x86_64");
		expect(await missing.exited).toBe(1);
	});

	it("reports the app version whichever sections are exported", async () => {
		const app = path.join(dir, "Versioned.app");
		fs.mkdirSync(app);
		fs.writeFileSync(path.join(app, "Versioned"), new Uint8Array(buildObjectFile({ sections: [] }).buffer));
		fs.writeFileSync(
			path.join(app, "Info.plist"),
			`<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleExecutable</key><string>Versioned</string><key>CFBundleShortVersionString</key><string>1.2</string></dict></plist>`
		);

		const args = [app, "--quiet", "--section", "headers"];
		const proc = Bun.spawn(["bun", path.join(import.meta.dir, "..", "index.ts"), ...args], {
			stdout: "pipe",
			stderr: "ignore"
		});
		const { version, data } = JSON.parse(await new Response(proc.stdout).text());
		expect(version).toBe("1.2");
		expect(Object.keys(data)).toEqual(["headers"]);
	});

	it("exits 0 for a diff with differences, 1 when nothing can be compared and 2 for a missing file", async () => {
		const write = (name: string, text: string, cputype = CPU_TYPE_ARM64) => {
			const data = new TextEncoder().encode(`${text}\0`);
			const { buffer } = buildObjectFile({
				cputype,
				sections: [{ segname: "__TEXT", sectname: "__cstring", data }]
			});
			const file = path.join(dir, name);
			fs.writeFileSync(file, new Uint8Array(buffer));
			return file;
		};
		const run = async (...args: string[]) => {
			const proc = Bun.spawn(["bun", path.join(import.meta.dir, "..", "index.ts"), "diff", ...args, "--quiet"], {
				stdout: "pipe",
				stderr: "pipe"
			});
			const [stdout, stderr] = await Promise.all([proc.stdout, proc.stderr].map((s) => new Response(s).text()));
			return { code: await proc.exited, stdout: stdout!, stderr: stderr! };
		};
		const old = write("v1.o", "shared text \u001b[31m");
		const next = write("v2.o", "other text \u001b[31m");

		const text = await run(old, next);
		expect(text.code).toBe(0);
		expect(text.stdout).toContain("+ other text");
		expect(text.stdout).not.toContain("\u001b");

		const json = await run(old, next, "--json", "--section", "strings");
		expect(JSON.parse(json.stdout)).toMatchObject({ sections: ["strings"], counts: { added: 1, removed: 1 } });

		const mismatch = await run(old, write("intel.o", "shared text", CPU_TYPE_X86_64));
		expect(mismatch.code).toBe(1);
		expect(mismatch.stderr).toContain("the old one has arm64, the new one x86_64");
		expect((await run(old, path.join(dir, "absent"))).code).toBe(2);
	});

	it("says how to choose images of a dyld_shared_cache, and lists them", async () => {
		const cache = writeCache(path.join(dir, "cache"), "iOS 12, arm64");
		const run = async (...args: string[]) => {
			const proc = Bun.spawn(["bun", path.join(import.meta.dir, "..", "index.ts"), ...args], {
				stdout: "pipe",
				stderr: "pipe",
				env: { ...process.env, HOME: dir, USERPROFILE: dir }
			});
			const [stdout, stderr] = await Promise.all([proc.stdout, proc.stderr].map((s) => new Response(s).text()));
			return { code: await proc.exited, stdout: stdout!, stderr: stderr! };
		};
		for (const command of [
			[cache],
			["headers", cache, "--out", path.join(dir, "headers")],
			["diff", cache, cache]
		]) {
			const { code, stdout, stderr } = await run(...command, "--quiet");
			expect([code, stdout]).toEqual([2, ""]);
			expect(stderr).toContain("Pass --image <name>");
			expect(stderr).toContain(`appinspect images ${JSON.stringify(cache)}`);
		}
		expect(await run("images", cache)).toEqual({ code: 0, stdout: `${BASE}\n${DEMO}\n`, stderr: "" });

		const { code, stdout } = await run(cache, "--image", "Demo", "--section", "objc", "--quiet");
		expect(code).toBe(0);
		expect(JSON.parse(stdout).data.objc.classes).toMatchObject([{ name: "Demo" }]);
	});
});
