/**
 * Tests for CLI argument parsing (parseArgs).
 */

import { describe, expect, it } from "bun:test";
import { parseArgs, UsageError } from "../index";

describe("parseArgs", () => {
	it("applies defaults with a single positional file", () => {
		const options = parseArgs(["/tmp/App.ipa"]);
		expect(options.file).toBe("/tmp/App.ipa");
		expect(options.format).toBe("json");
		expect(options.pretty).toBe(true);
		expect(options.failOn).toBe("none");
		expect(options.quiet).toBe(false);
		expect(options.sections).toBeUndefined();
	});

	it("parses format, output and threshold flags", () => {
		const options = parseArgs([
			"--sarif",
			"--out",
			"report.sarif",
			"--no-pretty",
			"--fail-on",
			"warning",
			"--quiet",
			"/tmp/App.ipa"
		]);
		expect(options.format).toBe("sarif");
		expect(options.out).toBe("report.sarif");
		expect(options.pretty).toBe(false);
		expect(options.failOn).toBe("warning");
		expect(options.quiet).toBe(true);
		expect(options.file).toBe("/tmp/App.ipa");
	});

	it("collects repeated --section values in order", () => {
		const options = parseArgs(["--section", "security", "--section", "strings", "/tmp/App.ipa"]);
		expect(options.sections).toEqual(["security", "strings"]);
	});

	it("parses --binary as a non-negative integer", () => {
		expect(parseArgs(["--binary", "2", "/tmp/App.ipa"]).binary).toBe(2);
		expect(parseArgs(["--binary", "0", "/tmp/App.ipa"]).binary).toBe(0);
	});

	it("rejects a non-integer --binary", () => {
		expect(() => parseArgs(["--binary", "-1", "/tmp/App.ipa"])).toThrow(UsageError);
		expect(() => parseArgs(["--binary", "abc", "/tmp/App.ipa"])).toThrow(UsageError);
		expect(() => parseArgs(["/tmp/App.ipa", "--binary"])).toThrow(UsageError);
	});

	it("parses --arch by name", () => {
		expect(parseArgs(["--arch", "arm64", "/tmp/App.ipa"]).arch).toEqual({
			cpuType: 0x0100000c
		});
		expect(parseArgs(["--arch", "x86_64h", "/tmp/App.ipa"]).arch).toEqual({
			cpuType: 0x01000007,
			cpuSubtype: 8
		});
		expect(parseArgs(["--arch", "arm64e.x1", "/tmp/App.ipa"]).arch).toEqual({
			cpuType: 0x0100000c,
			cpuSubtype: 12
		});
	});

	it("rejects an unknown or missing --arch", () => {
		expect(() => parseArgs(["--arch", "riscv64", "/tmp/App.ipa"])).toThrow(UsageError);
		expect(() => parseArgs(["/tmp/App.ipa", "--arch"])).toThrow(UsageError);
	});

	it("rejects unknown flags as a usage error", () => {
		expect(() => parseArgs(["--nope", "/tmp/App.ipa"])).toThrow(UsageError);
	});

	it("rejects an invalid --section value", () => {
		expect(() => parseArgs(["--section", "bogus", "/tmp/App.ipa"])).toThrow(UsageError);
	});

	it("rejects --section with --sarif, in either order", () => {
		expect(() => parseArgs(["--sarif", "--section", "security", "/tmp/App.ipa"])).toThrow(UsageError);
		expect(() => parseArgs(["--section", "strings", "--sarif", "/tmp/App.ipa"])).toThrow(UsageError);
	});

	it("rejects a second positional argument", () => {
		expect(() => parseArgs(["/tmp/App.ipa", "/tmp/Other.ipa"])).toThrow(UsageError);
	});

	it("parses --no-clobber", () => {
		expect(parseArgs(["x"]).noClobber).toBe(false);
		expect(parseArgs(["--no-clobber", "x"]).noClobber).toBe(true);
	});

	it("supports --help and --version without a file", () => {
		expect(parseArgs(["--help"]).help).toBe(true);
		expect(parseArgs(["--version"]).version).toBe(true);
	});

	it("reads two files after diff, printing text unless told otherwise", () => {
		const options = parseArgs(["diff", "old.ipa", "--section", "swift", "new.ipa", "--arch", "arm64"]);
		expect(options).toMatchObject({ command: "diff", file: "old.ipa", newFile: "new.ipa", format: "text" });
		expect(options.sections).toEqual(["swift"]);
		expect(parseArgs(["diff", "old.ipa", "new.ipa", "--json"]).format).toBe("json");
		expect(() => parseArgs(["diff", "a", "b", "c"])).toThrow(UsageError);
	});

	it("rejects options that only apply to one file with diff", () => {
		for (const args of [["--sarif"], ["--binary", "1"], ["--fail-on", "info"]]) {
			expect(() => parseArgs(["diff", "old.ipa", "new.ipa", ...args])).toThrow("does not apply to diff");
		}
	});

	it("still analyses a file called diff when given as a path", () => {
		expect(parseArgs(["./diff"])).toMatchObject({ command: "analyse", file: "./diff" });
		expect(parseArgs(["diff", "./diff", "diff"])).toMatchObject({ file: "./diff", newFile: "diff" });
	});

	it("parses the headers command and rejects what does not apply to it", () => {
		const options = parseArgs(["headers", "/tmp/App.ipa", "--out", "headers", "--binary", "2", "--quiet"]);
		expect(options).toMatchObject({ command: "headers", file: "/tmp/App.ipa", out: "headers", binary: 2 });
		expect(parseArgs(["./headers"])).toMatchObject({ command: "analyse", file: "./headers" });
		expect(() => parseArgs(["headers", "/tmp/App.ipa", "--sarif"])).toThrow(UsageError);
		expect(() => parseArgs(["headers", "/tmp/App.ipa", "/tmp/Other.ipa"])).toThrow(UsageError);
	});

	it("collects --image for every command but the one that lists them", () => {
		const images = ["--image", "UIKitCore", "--image", "/usr/lib/libobjc.A.dylib"];
		const expected = { images: ["UIKitCore", "/usr/lib/libobjc.A.dylib"] };
		expect(parseArgs(["/tmp/cache", ...images])).toMatchObject({ command: "analyse", ...expected });
		expect(parseArgs(["diff", "/tmp/a", "/tmp/b", ...images])).toMatchObject(expected);
		expect(parseArgs(["headers", "/tmp/cache", "--out", "x", ...images])).toMatchObject(expected);
		expect(parseArgs(["images", "/tmp/cache"])).toMatchObject({
			command: "images",
			file: "/tmp/cache",
			images: []
		});
		expect(() => parseArgs(["images", "/tmp/cache", ...images])).toThrow(UsageError);
		expect(() => parseArgs(["/tmp/cache", "--image"])).toThrow(UsageError);
	});
});
