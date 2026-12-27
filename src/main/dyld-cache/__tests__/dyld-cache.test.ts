import { afterAll, describe, expect, it } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { diffSessions } from "../../analysis/diff-session";
import { detectFileType } from "../../analysis/file-type";
import { AnalysisSession } from "../../analysis/session";
import { ImageChoiceError, listCacheImages } from "../extractor";
import { BASE, BASE_ALIAS, DEMO, LAYOUTS, writeCache } from "./cache-fixture";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appinspect-dyld-"));
const cacheDirs: string[] = [];
afterAll(() => {
	for (const dir of [root, ...cacheDirs]) fs.rmSync(dir, { recursive: true, force: true });
});

let folders = 0;
const NAMES = Object.keys(LAYOUTS) as (keyof typeof LAYOUTS)[];
const create = (name: keyof typeof LAYOUTS) => writeCache(path.join(root, String(folders++)), name);

async function open(cache: string, images: string[], isLenient = false) {
	const session = new AnalysisSession();
	session.setImages(images, { isLenient });
	const result = await session.analyseFile(cache, () => {});
	cacheDirs.push(...session.getCacheDirs());
	return { session, result };
}

describe("dyld_shared_cache", () => {
	it.each(NAMES)("opens a library, %s", async (name) => {
		const cache = create(name);
		expect(detectFileType(cache)).toBe("dyldcache");
		expect(listCacheImages(cache)).toEqual([BASE, DEMO]);

		const { result } = await open(cache, [DEMO]);
		expect(result.errors).toEqual([]);
		const demo = result.objc.classes.find((c) => c.name === "Demo")!;
		expect(result.objc.classes).toHaveLength(1);
		expect(demo.superclass).toBe("Base");
		// Without what a category of another library adds
		expect(demo.methods.map((method) => method.signature)).toEqual(["-(void)run:(id)arg0"]);
		expect(demo.protocols).toEqual(["Shared", "Own"]);
		expect(result.objc.protocols).toEqual(["Own"]);

		const symbols = result.symbols.map((symbol) => symbol.name);
		expect(symbols).toContain("-[Demo run:]");
		expect(symbols).toContain("_demo");
		expect(symbols).not.toContain("<redacted>");
		// The cache is signed, not the library
		expect(result.signing).toBeNull();
	});

	it("has an image for each binary, in the order they were chosen", async () => {
		const { result, session } = await open(create("iOS 27, arm64e"), ["libbase.dylib", "demo", BASE_ALIAS]);
		const { binaries, bundlePath } = result.overview.ipa;
		expect(binaries.map((binary) => binary.path.slice(bundlePath.length).replaceAll(path.sep, "/"))).toEqual([
			BASE,
			DEMO
		]);
		expect(result.objc.classes.map((c) => c.name)).toEqual(["Base"]);
		expect((await session.analyseBinary(1, () => {})).objc.classes.map((c) => c.name)).toEqual(["Demo"]);
	});

	it("switches to an image without analysing it again, or at all once that was done ahead", async () => {
		const { session } = await open(create("iOS 27, arm64e"), [DEMO, BASE]);
		let steps = 0;
		const switchTo = async (index: number) => {
			steps = 0;
			const { objc } = await session.analyseBinary(index, () => steps++);
			return [objc.classes[0]!.name, steps > 0];
		};
		const preparing = session.prepareImages();
		// Waits for what is under way
		expect(await switchTo(1)).toEqual(["Base", false]);
		await preparing;
		expect(await switchTo(0)).toEqual(["Demo", false]);
		expect(await switchTo(1)).toEqual(["Base", false]);
	});

	it("says what to choose from", async () => {
		const cache = create("iOS 12, arm64");
		await expect(open(cache, [])).rejects.toThrow("holds 2 images");
		await expect(open(cache, ["base"])).rejects.toThrow(`has no image called "base". Similar: ${BASE}`);
		await expect(open(cache, [DEMO, "Nope"])).rejects.toThrow(ImageChoiceError);
		await expect(open(cache, ["Nope"], true)).rejects.toThrow(ImageChoiceError);
		const { session } = await open(cache, [DEMO, "Nope"], true);
		expect(session.getUnknownImages()).toEqual(["Nope"]);
	});

	it("takes images for nothing but a cache", async () => {
		await expect(open(process.execPath, [DEMO])).rejects.toThrow("no dyld_shared_cache");
	});

	it("opens a cache by any of its files", async () => {
		const cache = create("iOS 15, arm64e");
		for (const file of [`${cache}.1`, `${cache}.symbols`]) {
			expect(detectFileType(file)).toBe("dyldcache");
			expect(listCacheImages(file)).toEqual([BASE, DEMO]);
			expect((await open(file, [DEMO])).result.objc.classes).toHaveLength(1);
		}
	});

	it("names the files that are missing or from another build", async () => {
		const cache = create("iOS 27, arm64e");
		fs.renameSync(`${cache}.symbols`, `${cache}.moved`);
		const { result } = await open(cache, [DEMO]);
		expect(result.errors).toMatchObject([{ sections: ["symbols"], detail: expect.stringContaining(".symbols") }]);
		// Not taken from what was extracted without them
		fs.renameSync(`${cache}.moved`, `${cache}.symbols`);
		expect((await open(cache, [DEMO])).result.errors).toEqual([]);

		fs.copyFileSync(cache, `${cache}.01`);
		expect(() => listCacheImages(cache)).toThrow("dyld_shared_cache_arm64e.01 belongs to another build");
		fs.rmSync(`${cache}.01`);
		expect(() => listCacheImages(cache)).toThrow("Missing: dyld_shared_cache_arm64e.01");
	});

	it("fails for a damaged cache without crashing", () => {
		const cache = create("iOS 12, arm64");
		const bytes = fs.readFileSync(cache);
		fs.writeFileSync(cache, bytes.subarray(0, 0x1010));
		expect(() => listCacheImages(cache)).toThrow("cut short");
	});

	it("compares the images of two versions by install path", async () => {
		const [old, next] = [create("iOS 15, arm64e"), create("iOS 27, arm64e")];
		const sides = await Promise.all(
			[old, next].map(async (cache) => (await open(cache, [DEMO, BASE], true)).session)
		);
		const diff = await diffSessions(sides[0]!, sides[1]!);
		expect(diff.binaries.map(({ name, status }) => [name, status])).toEqual([
			["Demo", "compared"],
			["libbase.dylib", "compared"]
		]);

		const missing = await Promise.all([old, next].map(async (c) => (await open(c, [DEMO, "Nope"], true)).session));
		await expect(diffSessions(missing[0]!, missing[1]!)).rejects.toThrow('has an image called "Nope"');
	});
});
