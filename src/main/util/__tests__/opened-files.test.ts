import { afterEach, describe, expect, it } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { clearAbandonedFiles, OpenedFiles } from "../opened-files";

const files = new OpenedFiles();
afterEach(() => files.clear());
const data = new TextEncoder().encode("hello");

describe("OpenedFiles", () => {
	it("keeps files that share a name apart, and copies each once", () => {
		const first = files.add("a/index.js", data);
		const second = files.add("b/index.js", data);
		expect(first).not.toBe(second);
		expect(path.basename(first)).toBe("index.js");
		expect(fs.readFileSync(second, "utf8")).toBe("hello");
		expect(files.add("a/index.js", data)).toBe(first);
	});

	it("deletes the copies, and can be used again", () => {
		const first = files.add("a.js", data);
		files.clear();
		expect(fs.existsSync(path.dirname(path.dirname(first)))).toBe(false);
		expect(fs.existsSync(files.add("a.js", data))).toBe(true);
	});
});

describe("clearAbandonedFiles", () => {
	it("deletes only what no running process owns", () => {
		const base = fs.mkdtempSync(path.join(os.tmpdir(), "appinspect-abandoned-"));
		try {
			const make = (name: string) => fs.mkdirSync(path.join(base, name));
			make(`appinspect-open-${process.pid}-abc`);
			make("appinspect-open-999999999-abc");
			make("appinspect-open-AbCdEf");
			make("unrelated");
			clearAbandonedFiles(base);
			expect(fs.readdirSync(base).sort()).toEqual([`appinspect-open-${process.pid}-abc`, "unrelated"]);
		} finally {
			fs.rmSync(base, { recursive: true, force: true });
		}
	});
});
