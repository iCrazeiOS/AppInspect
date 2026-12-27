/**
 * Cache management.
 *
 * Stores extracted archive contents in ~/.appinspect/cache/ keyed by
 * MD5(path + size + mtime), plus content-verified inline Swift string scan
 * results as JSON files in the same directory. Touches mtime on access for
 * LRU-style pruning.
 */

import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import * as zlib from "node:zlib";
import { SMALL_STRING_CODE_SOURCE, SMALL_STRING_SOURCE, type SmallStringHit } from "../parser/swift-small-strings";
import { withoutAsar } from "../util/no-asar";

const CACHE_BASE = path.join(os.homedir(), ".appinspect", "cache");

/** Bump when inline Swift string scanning changes so old cached hits are not reused. */
const SCAN_CACHE_VERSION = 4;
const SCAN_CACHE_PREFIX = "scan-";
const SCAN_CACHE_SUFFIX = ".deflate";
/** Cache only scans expensive enough that writing the entry is worthwhile. */
const SCAN_CACHE_MIN_MS = 20;
/** Touch a cache hit's mtime at most once per day for LRU pruning. */
const SCAN_CACHE_TOUCH_MS = 24 * 60 * 60 * 1000;

export interface SwiftScanSlice {
	offset: number;
	size: number;
	cputype: number;
	cpusubtype: number;
}

interface SwiftScanCacheEntry {
	version: number;
	hash: string;
	hits: SmallStringHit[];
}

function isValidHits(value: unknown, bufferLength: number): value is SmallStringHit[] {
	if (!Array.isArray(value)) return false;
	return value.every((entry) => {
		if (typeof entry !== "object" || entry === null) return false;
		const hit = entry as Record<string, unknown>;
		return (
			typeof hit.value === "string" &&
			typeof hit.offset === "number" &&
			Number.isInteger(hit.offset) &&
			hit.offset >= 0 &&
			hit.offset < bufferLength &&
			(hit.source === SMALL_STRING_SOURCE || hit.source === SMALL_STRING_CODE_SOURCE)
		);
	});
}

interface ScanCacheLookup {
	/** Cache file a completed scan belongs in, or null when the path could not be derived. */
	file: string | null;
	/** Content hash computed while checking an existing entry, if any. */
	hash: string | null;
	hits: SmallStringHit[] | null;
}

function lookupScanCache(
	binaryPath: string,
	slice: SwiftScanSlice,
	buffer: ArrayBuffer,
	baseDir: string
): ScanCacheLookup {
	let file: string | null = null;
	let hash: string | null = null;
	try {
		const stat = fs.statSync(binaryPath);
		const meta = [
			path.resolve(binaryPath),
			stat.size,
			stat.mtimeMs,
			slice.offset,
			slice.size,
			slice.cputype,
			slice.cpusubtype,
			buffer.byteLength
		].join("\0");
		const key = crypto.createHash("md5").update(meta).digest("hex");
		file = path.join(baseDir, `${SCAN_CACHE_PREFIX}${key}${SCAN_CACHE_SUFFIX}`);
		if (fs.existsSync(file)) {
			const cacheStat = fs.statSync(file);
			const entry = JSON.parse(
				zlib.inflateRawSync(fs.readFileSync(file)).toString("utf8")
			) as Partial<SwiftScanCacheEntry>;
			if (
				entry.version === SCAN_CACHE_VERSION &&
				typeof entry.hash === "string" &&
				isValidHits(entry.hits, buffer.byteLength)
			) {
				hash = crypto.createHash("sha256").update(new Uint8Array(buffer)).digest("hex");
				if (entry.hash === hash) {
					if (Date.now() - cacheStat.mtimeMs >= SCAN_CACHE_TOUCH_MS) {
						const now = new Date();
						fs.utimesSync(file, now, now);
					}
					return { file, hash, hits: entry.hits };
				}
			}
		}
	} catch {
		// Missing/corrupt cache entries fall through to a fresh scan.
	}
	return { file, hash, hits: null };
}

function storeScanCache(
	lookup: ScanCacheLookup,
	buffer: ArrayBuffer,
	hits: SmallStringHit[],
	scanMs: number,
	baseDir: string
): void {
	if (lookup.file === null) return;
	if (scanMs >= SCAN_CACHE_MIN_MS) {
		try {
			const hash = lookup.hash ?? crypto.createHash("sha256").update(new Uint8Array(buffer)).digest("hex");
			const payload: SwiftScanCacheEntry = { version: SCAN_CACHE_VERSION, hash, hits };
			const compressed = zlib.deflateRawSync(JSON.stringify(payload));
			fs.mkdirSync(baseDir, { recursive: true });
			const temp = `${lookup.file}-tmp-${crypto.randomUUID()}`;
			try {
				fs.writeFileSync(temp, compressed, { mode: 0o600 }); // may hold secrets found in the binary
				fs.renameSync(temp, lookup.file);
			} finally {
				try {
					fs.rmSync(temp, { force: true });
				} catch {
					/* best-effort */
				}
			}
		} catch {
			// Cache writes are best-effort.
		}
	} else {
		try {
			if (fs.existsSync(lookup.file)) fs.rmSync(lookup.file, { force: true });
		} catch {
			// Ignore stale entries that cannot be removed.
		}
	}
}

/**
 * Scan inline Swift small strings, reusing a cached result for the same binary
 * slice. The metadata key is only a lookup hint; a cache hit is accepted only
 * when the SHA-256 of the current slice matches the digest stored in the
 * entry. On a metadata miss the slice is not hashed for lookup; it is hashed
 * once to store the new entry if the scan was expensive enough.
 */
export function cachedSwiftSmallStrings(
	binaryPath: string,
	slice: SwiftScanSlice,
	buffer: ArrayBuffer,
	scan: () => SmallStringHit[],
	baseDir = CACHE_BASE
): SmallStringHit[] {
	const lookup = lookupScanCache(binaryPath, slice, buffer, baseDir);
	if (lookup.hits) return lookup.hits;

	const scanStart = performance.now();
	const hits = scan();
	storeScanCache(lookup, buffer, hits, performance.now() - scanStart, baseDir);
	return hits;
}

/** `cachedSwiftSmallStrings` for an async scan; a cancelled scan (null) is not cached. */
export async function cachedSwiftSmallStringsAsync(
	binaryPath: string,
	slice: SwiftScanSlice,
	buffer: ArrayBuffer,
	scan: () => Promise<SmallStringHit[] | null>,
	baseDir = CACHE_BASE
): Promise<SmallStringHit[] | null> {
	const lookup = lookupScanCache(binaryPath, slice, buffer, baseDir);
	if (lookup.hits) return lookup.hits;

	const scanStart = performance.now();
	const hits = await scan();
	if (hits === null) return null;
	storeScanCache(lookup, buffer, hits, performance.now() - scanStart, baseDir);
	return hits;
}

/**
 * Deterministic cache directory for an extracted archive.
 * Key is derived from file path + size + mtime so modified files get a fresh dir.
 */
export function getCacheDir(filePath: string, variant = ""): string {
	const stat = fs.statSync(filePath);
	const source = `${filePath}\0${stat.size}\0${stat.mtimeMs}${variant && `\0${variant}`}`;
	const key = crypto.createHash("md5").update(source).digest("hex");
	return path.join(CACHE_BASE, key);
}

/** True when a cache dir exists and has content from a previous extraction.
 *  Touches the directory mtime on hit so pruneCache() uses last-accessed age. */
function isCacheValid(dir: string): boolean {
	try {
		if (fs.readdirSync(dir).length > 0) {
			const now = new Date();
			fs.utimesSync(dir, now, now);
			return true;
		}
		return false;
	} catch {
		return false;
	}
}

/**
 * Safely extract into a cache directory, handling concurrent instances.
 *
 * Extracts to a temporary sibling directory first, then atomically renames
 * to the real cache path. If another instance already created it, the temp
 * is cleaned up and the existing cache is reused.
 *
 * Returns `true` when a valid cache already existed (extraction skipped).
 */
export async function extractToCache<T extends { success: boolean }>(
	cacheDir: string,
	extractFn: (destDir: string) => Promise<T>
): Promise<{ cached: true } | { cached: false; result: T }> {
	if (isCacheValid(cacheDir)) {
		return { cached: true };
	}

	// Unique per call: concurrent extractions of one file in this process must not share it
	const tempDir = `${cacheDir}-tmp-${crypto.randomUUID()}`;
	try {
		const result = await extractFn(tempDir);
		if (!result.success) {
			return { cached: false, result };
		}

		// Attempt atomic move — fails if another instance created cacheDir first
		try {
			fs.renameSync(tempDir, cacheDir);
		} catch (err) {
			// Losing that race is fine; any other failure leaves no cache to read from
			if (!isCacheValid(cacheDir)) throw err;
		}

		return { cached: false, result };
	} finally {
		// Remove the temp dir on every path — a failed or interrupted extraction
		// would otherwise leave an empty directory that the settings panel counts
		// as a cache entry. After a successful rename this is a no-op.
		try {
			fs.rmSync(tempDir, { recursive: true, force: true });
		} catch {
			/* best-effort */
		}
	}
}

/**
 * Interrupted-extraction directories younger than this may still be written to.
 */
const TEMP_GRACE_MS = 10 * 60 * 1000;

/**
 * Remove cache entries older than `maxAgeDays` days.
 * Interrupted `-tmp-` directories are removed once they are no longer young
 * enough to belong to a running extraction, regardless of `maxAgeDays`.
 * Runs best-effort — errors on individual entries are silently ignored.
 */
export function pruneCache(maxAgeDays = 7, baseDir = CACHE_BASE): void {
	const maxAgeMs = maxAgeDays * 24 * 60 * 60 * 1000;
	const now = Date.now();

	let entries: string[];
	try {
		entries = fs.readdirSync(baseDir);
	} catch {
		return; // cache dir doesn't exist yet
	}

	for (const entry of entries) {
		try {
			const entryPath = path.join(baseDir, entry);
			const stat = fs.statSync(entryPath);
			const staleTemp = entry.includes("-tmp-") && now - stat.mtimeMs > TEMP_GRACE_MS;
			if (staleTemp || now - stat.mtimeMs > maxAgeMs) {
				fs.rmSync(entryPath, { recursive: true, force: true });
			}
		} catch {
			// best-effort
		}
	}
}

/** Base directory holding every cached extraction. */
export function getCacheBase(): string {
	return CACHE_BASE;
}

export interface CacheInfo {
	path: string;
	/** Top-level entries, including `-tmp-` directories. */
	entryCount: number;
	/** Sum of file sizes, recursive. */
	totalBytes: number;
}

export interface CacheClearResult {
	removedEntries: number;
	removedBytes: number;
	/** Entries kept because an open session uses them. */
	keptInUse: number;
	/** `-tmp-` entries kept because they were written to recently. */
	keptRecentTemp: number;
	/** Entries that could not be removed. */
	failed: number;
}

/** Size of a path in bytes. Symlinks count for themselves and are never followed. */
async function sizeOf(target: string): Promise<number> {
	let stat: fs.Stats;
	try {
		stat = await withoutAsar(() => fs.promises.lstat(target));
	} catch {
		return 0;
	}
	if (!stat.isDirectory()) return stat.size;

	let names: string[];
	try {
		names = await withoutAsar(() => fs.promises.readdir(target));
	} catch {
		return 0;
	}
	let total = 0;
	for (const name of names) total += await sizeOf(path.join(target, name));
	return total;
}

async function listEntries(baseDir: string): Promise<string[]> {
	try {
		return await withoutAsar(() => fs.promises.readdir(baseDir));
	} catch {
		return []; // cache dir doesn't exist yet
	}
}

/** Entry count and disk usage of the cache. Never creates the directory. */
export async function getCacheInfo(options: { baseDir?: string } = {}): Promise<CacheInfo> {
	const baseDir = options.baseDir ?? CACHE_BASE;
	const entries = await listEntries(baseDir);
	let totalBytes = 0;
	for (const entry of entries) {
		totalBytes += await sizeOf(path.join(baseDir, entry));
		await new Promise((resolve) => setImmediate(resolve));
	}
	return { path: baseDir, entryCount: entries.length, totalBytes };
}

/**
 * Remove cache entries except those in use. `inUse` is called before each
 * removal, so entries opened while the clear is running are still kept.
 * With `dryRun`, nothing is deleted and the result shows what would be.
 */
export async function clearCache(options: {
	baseDir?: string;
	inUse: () => ReadonlySet<string>;
	dryRun?: boolean;
}): Promise<CacheClearResult> {
	const baseDir = options.baseDir ?? CACHE_BASE;
	const result: CacheClearResult = {
		removedEntries: 0,
		removedBytes: 0,
		keptInUse: 0,
		keptRecentTemp: 0,
		failed: 0
	};

	for (const entry of await listEntries(baseDir)) {
		const entryPath = path.join(baseDir, entry);
		if (options.inUse().has(path.resolve(entryPath))) {
			result.keptInUse++;
			continue;
		}
		if (entry.includes("-tmp-")) {
			try {
				const stat = await withoutAsar(() => fs.promises.lstat(entryPath));
				if (Date.now() - stat.mtimeMs < TEMP_GRACE_MS) {
					result.keptRecentTemp++;
					continue;
				}
			} catch {
				continue; // already gone
			}
		}

		const bytes = await sizeOf(entryPath);
		try {
			if (!options.dryRun) await withoutAsar(() => fs.promises.rm(entryPath, { recursive: true, force: true }));
			result.removedEntries++;
			result.removedBytes += bytes;
		} catch {
			result.failed++;
		}
		await new Promise((resolve) => setImmediate(resolve));
	}
	return result;
}
