import { describe, expect, it, spyOn } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { extractLocalisationStrings, scanBundleFiles } from "../../analysis/bundle-files";
import { findBundleDebugArtifacts } from "../../analysis/debug-artifacts";
import { buildFileTree } from "../../analysis/file-tree";
import { cachedListDir } from "../read-dir";
import { runSteps } from "../steps";

describe("cachedListDir", () => {
	it("reads each directory once without changing what the walks of a bundle find", () => {
		const root = fs.mkdtempSync(path.join(os.tmpdir(), "appinspect-list-"));
		const write = (file: string, content: string): void => {
			fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
			fs.writeFileSync(path.join(root, file), content);
		};
		// The walks order names differently and skip different folders
		write("node_modules/dep/index.js.map", "{}");
		write("Zeta/app.js.map", "{}");
		write("alpha/config.json", '{"url":"mongodb://user:pass@db.internal/one"}');
		write("Beta/config.json", '{"url":"mongodb://user:pass@db.internal/two"}');
		write("en.lproj/Localizable.strings", '"key" = "value";');
		write("Frameworks/Kit.framework/fr.lproj/Kit.strings", '"cle" = "valeur";');
		write("_CodeSignature/CodeResources", "x");
		const readdir = spyOn(fs, "readdirSync");
		try {
			const walks = [
				(list?: ReturnType<typeof cachedListDir>) => runSteps(scanBundleFiles(root, undefined, list)),
				(list?: ReturnType<typeof cachedListDir>) => runSteps(findBundleDebugArtifacts(root, list)),
				(list?: ReturnType<typeof cachedListDir>) =>
					runSteps(extractLocalisationStrings(root, undefined, list)),
				(list?: ReturnType<typeof cachedListDir>) => buildFileTree(root, list)
			];
			const separate = walks.map((walk) => walk());
			for (const found of separate) expect(found.length).toBeGreaterThan(1);

			readdir.mockClear();
			const list = cachedListDir();
			expect(walks.map((walk) => walk(list))).toEqual(separate);
			const directories = readdir.mock.calls.map(([dir]) => String(dir));
			expect(directories).toHaveLength(new Set(directories).size);
		} finally {
			readdir.mockRestore();
			fs.rmSync(root, { recursive: true, force: true });
		}
	});

	it("tries again after a directory could not be read", () => {
		const root = fs.mkdtempSync(path.join(os.tmpdir(), "appinspect-list-"));
		const dir = path.join(root, "late");
		const list = cachedListDir();
		try {
			expect(() => list(dir)).toThrow();
			fs.mkdirSync(dir);
			expect(list(dir)).toEqual([]);
		} finally {
			fs.rmSync(root, { recursive: true, force: true });
		}
	});
});
