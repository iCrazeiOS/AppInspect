import { afterAll, afterEach, describe, expect, it } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { isInside, isReallyInside, removeEscapingSymlinks, safeJoin } from "../safe-path";

/**
 * Create a temp dir under the *resolved* OS temp dir. On macOS `os.tmpdir()` is
 * `/var/folders/...`, which is a symlink to `/private/var/folders/...`; anchoring
 * tests to the real path keeps `removeEscapingSymlinks`'s resolve-vs-realpath
 * comparison meaningful.
 */
function makeTempDir(prefix: string): string {
	return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), `appinspect-safe-path-${prefix}-`));
}

const tempDirs: string[] = [];

afterEach(() => {
	for (const dir of tempDirs) {
		try {
			fs.rmSync(dir, { recursive: true, force: true });
		} catch {
			// Best-effort cleanup
		}
	}
	tempDirs.length = 0;
});

describe("safeJoin", () => {
	it("rejects parent-directory traversal", () => {
		expect(safeJoin("/base/dir", "../x")).toBeNull();
	});

	it("rejects absolute paths", () => {
		expect(safeJoin("/base/dir", "/etc/passwd")).toBeNull();
	});

	it("rejects traversal buried in the middle of the name", () => {
		expect(safeJoin("/base/dir", "a/../../b")).toBeNull();
	});

	it("accepts a flat member name", () => {
		expect(safeJoin("/base/dir", "data.tar.xz")).toBe(path.resolve("/base/dir", "data.tar.xz"));
	});
});

describe("isInside", () => {
	it("accepts a child path", () => {
		expect(isInside("/foo", "/foo/bar")).toBe(true);
	});

	it("accepts the root itself", () => {
		expect(isInside("/foo", "/foo")).toBe(true);
	});

	it("rejects a sibling sharing a name prefix", () => {
		expect(isInside("/foo", "/foo-bar")).toBe(false);
	});
});

describe("removeEscapingSymlinks", () => {
	it("keeps an in-tree symlink and removes nothing", () => {
		if (process.platform === "win32") return;

		const root = makeTempDir("intree");
		tempDirs.push(root);

		fs.writeFileSync(path.join(root, "real.txt"), "hello");
		fs.symlinkSync("real.txt", path.join(root, "link.txt"));

		expect(removeEscapingSymlinks(root)).toBe(0);
		expect(fs.existsSync(path.join(root, "link.txt"))).toBe(true);
	});

	it("removes a symlink pointing outside the root", () => {
		if (process.platform === "win32") return;

		const parent = makeTempDir("escape");
		tempDirs.push(parent);
		const root = path.join(parent, "root");
		fs.mkdirSync(root, { recursive: true });

		fs.writeFileSync(path.join(parent, "outside.txt"), "secret");
		fs.symlinkSync(path.join(parent, "outside.txt"), path.join(root, "escape.txt"));

		expect(removeEscapingSymlinks(root)).toBe(1);
		expect(fs.existsSync(path.join(root, "escape.txt"))).toBe(false);
		expect(fs.existsSync(path.join(parent, "outside.txt"))).toBe(true);
	});

	it("removes a broken symlink", () => {
		if (process.platform === "win32") return;

		const root = makeTempDir("dangling");
		tempDirs.push(root);

		fs.symlinkSync("does-not-exist.txt", path.join(root, "dangling.txt"));

		expect(removeEscapingSymlinks(root)).toBe(1);
		// Must use lstat: existsSync would report false for a still-present
		// dangling link because it follows the (broken) target.
		const stat = fs.lstatSync(path.join(root, "dangling.txt"), { throwIfNoEntry: false });
		expect(stat?.isSymbolicLink() ?? false).toBe(false);
	});

	it("checks inside symlinked directories and removes nothing valid", () => {
		if (process.platform === "win32") return;

		const root = makeTempDir("symdir");
		tempDirs.push(root);

		fs.mkdirSync(path.join(root, "Payload"));
		fs.writeFileSync(path.join(root, "Payload", "real.txt"), "x");
		fs.symlinkSync("Payload", path.join(root, "payload-link"));

		expect(removeEscapingSymlinks(root)).toBe(0);
		expect(fs.existsSync(path.join(root, "Payload", "real.txt"))).toBe(true);
	});

	it("terminates on links to an ancestor and still removes escapes reached through links", () => {
		if (process.platform === "win32") return;

		const root = makeTempDir("cycle");
		tempDirs.push(root);

		const bin = path.join(root, "usr", "bin");
		fs.mkdirSync(bin, { recursive: true });
		fs.symlinkSync(".", path.join(bin, "X11"));
		fs.symlinkSync("../..", path.join(bin, "top"));
		fs.symlinkSync("usr/bin", path.join(root, "bin"));
		fs.symlinkSync(os.homedir(), path.join(bin, "escape"));
		fs.symlinkSync("bin/X11/escape", path.join(root, "indirect"));

		expect(removeEscapingSymlinks(root)).toBe(2);
		expect(fs.readdirSync(root).sort()).toEqual(["bin", "usr"]);
		expect(fs.readdirSync(bin).sort()).toEqual(["X11", "top"]);
	});

	it("returns 0 for an empty tree", () => {
		const root = makeTempDir("empty");
		tempDirs.push(root);

		expect(removeEscapingSymlinks(root)).toBe(0);
	});
});

describe.skipIf(process.platform === "win32")("isReallyInside", () => {
	const base = fs.mkdtempSync(path.join(os.tmpdir(), "appinspect-real-"));
	afterAll(() => fs.rmSync(base, { recursive: true, force: true }));
	const root = path.join(base, "root");
	const at = (name: string) => path.join(root, name);
	fs.mkdirSync(path.join(root, "folder"), { recursive: true });
	fs.writeFileSync(at("file"), "");
	fs.writeFileSync(path.join(base, "secret"), "");
	fs.mkdirSync(path.join(base, "other", "folder"), { recursive: true });
	const links = {
		in: "file",
		out: "../secret",
		missing: "../nothing",
		up: "..",
		loop: "loop",
		hop: "folder/../missing",
		back: "elsewhere/../nothing",
		elsewhere: "../other/folder"
	};
	for (const [name, target] of Object.entries(links)) fs.symlinkSync(target, at(name));
	fs.symlinkSync(root, path.join(base, "alias"));

	it("follows links on the way to a file, whether or not it exists", () => {
		for (const name of ["", "file", "in", "folder/new/file", "nothing"]) {
			expect([name, isReallyInside(root, at(name))]).toEqual([name, true]);
		}
		for (const name of ["out", "missing", "hop", "loop", "back", "up/secret", "up/nothing", "up/nothing/file"]) {
			expect([name, isReallyInside(root, at(name))]).toEqual([name, false]);
		}
		expect(isReallyInside(root, `${root}-2`)).toBe(false);
	});

	it("accepts a root that is itself a link", () => {
		const alias = path.join(base, "alias");
		expect(isReallyInside(alias, path.join(alias, "file"))).toBe(true);
		expect(isReallyInside(alias, at("nothing"))).toBe(true);
		expect(isReallyInside(root, path.join(alias, "file"))).toBe(true);
		expect(isReallyInside(alias, path.join(alias, "out"))).toBe(false);
	});
});
