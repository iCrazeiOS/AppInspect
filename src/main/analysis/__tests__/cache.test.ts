import { afterEach, describe, expect, it } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { SMALL_STRING_CODE_SOURCE, SMALL_STRING_SOURCE, type SmallStringHit } from "../../parser/swift-small-strings";
import {
	cachedSwiftSmallStrings,
	cachedSwiftSmallStringsAsync,
	clearCache,
	extractToCache,
	getCacheInfo,
	pruneCache
} from "../cache";

const tempDirs: string[] = [];

function makeTempDir(): string {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "appinspect-cache-"));
	tempDirs.push(dir);
	return dir;
}

afterEach(() => {
	for (const dir of tempDirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

function makeEntry(base: string, name: string, sizes: number[]): string {
	const dir = path.join(base, name, "nested");
	fs.mkdirSync(dir, { recursive: true });
	sizes.forEach((size, i) => {
		fs.writeFileSync(path.join(dir, `f${i}`), Buffer.alloc(size));
	});
	return path.join(base, name);
}

const none = () => new Set<string>();

describe("getCacheInfo", () => {
	it("returns zeros for a missing base without creating it", async () => {
		const base = path.join(makeTempDir(), "missing");
		expect(await getCacheInfo({ baseDir: base })).toEqual({
			path: base,
			entryCount: 0,
			totalBytes: 0
		});
		expect(fs.existsSync(base)).toBe(false);
	});

	it("sums sizes recursively and counts top-level entries", async () => {
		const base = makeTempDir();
		makeEntry(base, "aaa", [100, 50]);
		makeEntry(base, "bbb", [10]);
		const info = await getCacheInfo({ baseDir: base });
		expect(info.entryCount).toBe(2);
		expect(info.totalBytes).toBe(160);
	});
});

describe("clearCache", () => {
	it("returns zeros for a missing base without creating it", async () => {
		const base = path.join(makeTempDir(), "missing");
		const result = await clearCache({ baseDir: base, inUse: none });
		expect(result).toEqual({
			removedEntries: 0,
			removedBytes: 0,
			keptInUse: 0,
			keptRecentTemp: 0,
			failed: 0
		});
		expect(fs.existsSync(base)).toBe(false);
	});

	it("removes entries and reports removed bytes", async () => {
		const base = makeTempDir();
		makeEntry(base, "aaa", [100, 50]);
		makeEntry(base, "bbb", [10]);
		const result = await clearCache({ baseDir: base, inUse: none });
		expect(result.removedEntries).toBe(2);
		expect(result.removedBytes).toBe(160);
		expect(fs.readdirSync(base)).toEqual([]);
	});

	it("keeps in-use entries", async () => {
		const base = makeTempDir();
		const used = makeEntry(base, "aaa", [100]);
		makeEntry(base, "bbb", [10]);
		const result = await clearCache({
			baseDir: base,
			inUse: () => new Set([path.resolve(used)])
		});
		expect(result.keptInUse).toBe(1);
		expect(result.removedEntries).toBe(1);
		expect(fs.readdirSync(base)).toEqual(["aaa"]);
	});

	it("keeps fresh -tmp- entries and removes old ones", async () => {
		const base = makeTempDir();
		makeEntry(base, "aaa-tmp-1", [10]);
		const old = makeEntry(base, "bbb-tmp-2", [10]);
		const hourAgo = new Date(Date.now() - 60 * 60 * 1000);
		fs.utimesSync(old, hourAgo, hourAgo);
		const result = await clearCache({ baseDir: base, inUse: none });
		expect(result.keptRecentTemp).toBe(1);
		expect(result.removedEntries).toBe(1);
		expect(fs.readdirSync(base)).toEqual(["aaa-tmp-1"]);
	});

	it("does not follow symlinks", async () => {
		const base = makeTempDir();
		const outside = makeTempDir();
		fs.writeFileSync(path.join(outside, "keep"), Buffer.alloc(500));
		const entry = makeEntry(base, "aaa", [10]);
		fs.symlinkSync(outside, path.join(entry, "link"));
		const result = await clearCache({ baseDir: base, inUse: none });
		expect(result.removedEntries).toBe(1);
		expect(result.removedBytes).toBeLessThan(500);
		expect(fs.existsSync(path.join(outside, "keep"))).toBe(true);
	});

	it("deletes nothing in dry-run mode", async () => {
		const base = makeTempDir();
		makeEntry(base, "aaa", [100]);
		const result = await clearCache({ baseDir: base, inUse: none, dryRun: true });
		expect(result.removedEntries).toBe(1);
		expect(result.removedBytes).toBe(100);
		expect(fs.readdirSync(base)).toEqual(["aaa"]);
	});
});

describe("extractToCache", () => {
	it("removes the temp directory when extraction fails", async () => {
		const base = makeTempDir();
		const cacheDir = path.join(base, "cache");
		const result = await extractToCache(cacheDir, async () => ({ success: false as const }));
		expect(result.cached).toBe(false);
		// A leftover `cache-tmp-<id>` directory would show up as a cache entry.
		expect(fs.readdirSync(base)).toEqual([]);
	});

	it("moves the temp directory into place on success", async () => {
		const base = makeTempDir();
		const cacheDir = path.join(base, "cache");
		const result = await extractToCache(cacheDir, async (dest) => {
			fs.mkdirSync(dest, { recursive: true });
			fs.writeFileSync(path.join(dest, "file"), "x");
			return { success: true as const };
		});
		expect(result.cached).toBe(false);
		expect(fs.readdirSync(base)).toEqual(["cache"]);
		expect(fs.readdirSync(cacheDir)).toEqual(["file"]);
	});

	it("lets concurrent extractions of the same file both succeed", async () => {
		const base = makeTempDir();
		const cacheDir = path.join(base, "cache");
		const extract = () =>
			extractToCache(cacheDir, async (dest) => {
				fs.mkdirSync(dest, { recursive: true });
				await new Promise((resolve) => setTimeout(resolve, 5));
				fs.writeFileSync(path.join(dest, "file"), "x");
				return { success: true as const };
			});
		const results = await Promise.all([extract(), extract()]);
		expect(results.map((r) => r.cached)).toEqual([false, false]);
		expect(fs.readdirSync(base)).toEqual(["cache"]);
		expect(fs.readdirSync(cacheDir)).toEqual(["file"]);
	});

	it("throws when the extraction cannot be moved into place", async () => {
		const base = makeTempDir();
		const cacheDir = path.join(base, "cache");
		// Reports success without producing the temp directory, so the rename fails
		await expect(extractToCache(cacheDir, async () => ({ success: true as const }))).rejects.toThrow();
		expect(fs.readdirSync(base)).toEqual([]);
	});
});

describe("cachedSwiftSmallStrings", () => {
	const slice = { offset: 0, size: 0, cputype: 0x0100000c, cpusubtype: 0 };
	const hits: SmallStringHit[] = [
		{ value: "alpha", offset: 4, source: SMALL_STRING_CODE_SOURCE },
		{ value: "beta", offset: 8, source: SMALL_STRING_SOURCE }
	];

	function setup() {
		const cacheDir = path.join(makeTempDir(), "cache");
		const binary = path.join(makeTempDir(), "Binary");
		fs.writeFileSync(binary, Buffer.from("binary bytes"));
		return { cacheDir, binary };
	}

	/** A scan over the cacheable duration threshold. */
	function cacheable<T>(scan: () => T): () => T {
		return () => {
			const end = performance.now() + 30;
			while (performance.now() < end) {
				// Burn enough time to be cached.
			}
			return scan();
		};
	}

	it("reuses the cached hits when metadata and content hash match", () => {
		const { cacheDir, binary } = setup();
		const buffer = new Uint8Array(16).fill(1).buffer;
		let scans = 0;
		const scan = cacheable(() => {
			scans++;
			return hits;
		});

		expect(cachedSwiftSmallStrings(binary, slice, buffer, scan, cacheDir)).toEqual(hits);
		expect(cachedSwiftSmallStrings(binary, slice, buffer, scan, cacheDir)).toEqual(hits);
		expect(scans).toBe(1);
		expect(fs.readdirSync(cacheDir)).toHaveLength(1);
	});

	it("rescans when metadata matches but the content hash differs", () => {
		const { cacheDir, binary } = setup();
		const firstBuffer = new Uint8Array(16).fill(1).buffer;
		const secondBuffer = new Uint8Array(16).fill(2).buffer;
		const replacement: SmallStringHit[] = [{ value: "changed", offset: 12, source: SMALL_STRING_CODE_SOURCE }];
		let scans = 0;
		const scan = cacheable(() => {
			scans++;
			return scans === 1 ? hits : replacement;
		});

		expect(cachedSwiftSmallStrings(binary, slice, firstBuffer, scan, cacheDir)).toEqual(hits);
		expect(cachedSwiftSmallStrings(binary, slice, secondBuffer, scan, cacheDir)).toEqual(replacement);
		expect(cachedSwiftSmallStrings(binary, slice, secondBuffer, scan, cacheDir)).toEqual(replacement);
		expect(scans).toBe(2);
	});

	it("misses when the metadata key changes", () => {
		const { cacheDir, binary } = setup();
		const buffer = new Uint8Array(16).fill(1).buffer;
		let scans = 0;
		const scan = cacheable(() => {
			scans++;
			return hits;
		});

		cachedSwiftSmallStrings(binary, slice, buffer, scan, cacheDir);
		fs.utimesSync(binary, new Date(), new Date(Date.now() + 5000));
		cachedSwiftSmallStrings(binary, slice, buffer, scan, cacheDir);
		expect(scans).toBe(2);
	});

	it("repairs corrupt cache entries", () => {
		const { cacheDir, binary } = setup();
		const buffer = new Uint8Array(16).fill(1).buffer;
		let scans = 0;
		const scan = cacheable(() => {
			scans++;
			return hits;
		});

		cachedSwiftSmallStrings(binary, slice, buffer, scan, cacheDir);
		const entry = path.join(cacheDir, fs.readdirSync(cacheDir)[0]!);
		fs.writeFileSync(entry, "{not json");
		expect(cachedSwiftSmallStrings(binary, slice, buffer, scan, cacheDir)).toEqual(hits);
		expect(cachedSwiftSmallStrings(binary, slice, buffer, scan, cacheDir)).toEqual(hits);
		expect(scans).toBe(2);
	});

	it("does not cache short scans", () => {
		const { cacheDir, binary } = setup();
		const buffer = new Uint8Array(16).fill(1).buffer;
		let scans = 0;
		const scan = () => {
			scans++;
			return hits;
		};

		cachedSwiftSmallStrings(binary, slice, buffer, scan, cacheDir);
		cachedSwiftSmallStrings(binary, slice, buffer, scan, cacheDir);
		expect(scans).toBe(2);
		expect(fs.existsSync(cacheDir)).toBe(false);
	});

	it("touches a cache entry's mtime at most once per day", () => {
		const { cacheDir, binary } = setup();
		const buffer = new Uint8Array(16).fill(1).buffer;
		let scans = 0;
		const scan = cacheable(() => {
			scans++;
			return hits;
		});
		cachedSwiftSmallStrings(binary, slice, buffer, scan, cacheDir);
		const entry = path.join(cacheDir, fs.readdirSync(cacheDir)[0]!);

		const hourAgo = new Date(Date.now() - 60 * 60 * 1000);
		fs.utimesSync(entry, hourAgo, hourAgo);
		const before = fs.statSync(entry).mtimeMs;
		cachedSwiftSmallStrings(binary, slice, buffer, scan, cacheDir);
		expect(fs.statSync(entry).mtimeMs).toBe(before);

		const dayAndHourAgo = new Date(Date.now() - 25 * 60 * 60 * 1000);
		fs.utimesSync(entry, dayAndHourAgo, dayAndHourAgo);
		const old = fs.statSync(entry).mtimeMs;
		cachedSwiftSmallStrings(binary, slice, buffer, scan, cacheDir);
		expect(fs.statSync(entry).mtimeMs).toBeGreaterThan(old);
		expect(scans).toBe(1);
	});

	it("caches async scans and does not cache cancelled ones", async () => {
		const { cacheDir, binary } = setup();
		const buffer = new Uint8Array(16).fill(1).buffer;
		let scans = 0;
		const scan = async () => {
			scans++;
			const end = performance.now() + 30;
			while (performance.now() < end) {
				// Burn enough time to be cached.
			}
			return hits;
		};

		expect(
			await cachedSwiftSmallStringsAsync(binary, slice, buffer, () => Promise.resolve(null), cacheDir)
		).toBeNull();
		expect(fs.existsSync(cacheDir)).toBe(false);
		expect(await cachedSwiftSmallStringsAsync(binary, slice, buffer, scan, cacheDir)).toEqual(hits);
		expect(await cachedSwiftSmallStringsAsync(binary, slice, buffer, scan, cacheDir)).toEqual(hits);
		expect(scans).toBe(1);
	});
});

describe("pruneCache", () => {
	it("removes stale temp directories and old entries, keeps fresh ones", () => {
		const base = makeTempDir();
		makeEntry(base, "aaa-tmp-1", [10]);
		makeEntry(base, "bbb-tmp-2", [10]);
		const old = makeEntry(base, "ccc", [10]);
		const oldFile = path.join(base, "scan-old.json");
		const freshFile = path.join(base, "scan-fresh.json");
		fs.writeFileSync(oldFile, "{}");
		fs.writeFileSync(freshFile, "{}");

		const hourAgo = new Date(Date.now() - 60 * 60 * 1000);
		const eightDaysAgo = new Date(Date.now() - 8 * 24 * 60 * 60 * 1000);
		fs.utimesSync(path.join(base, "aaa-tmp-1"), hourAgo, hourAgo);
		fs.utimesSync(old, eightDaysAgo, eightDaysAgo);
		fs.utimesSync(oldFile, eightDaysAgo, eightDaysAgo);

		pruneCache(7, base);

		expect(fs.readdirSync(base).sort()).toEqual(["bbb-tmp-2", "scan-fresh.json"]);
	});
});
