/** Rebuilds libraries chosen from a dyld_shared_cache as files in the cache folder. */

import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { errorMessage } from "../../shared/error";
import { formatCount } from "../../shared/format";
import { getCacheDir } from "../analysis/cache";
import { safeJoin } from "../util/safe-path";
import { type CacheImage, DyldCache, findMainCacheFile } from "./cache-file";
import { ImageIndex } from "./image-index";
import { rebuildImage } from "./rebuild-image";

/** Nothing usable was said about which images of a dyld_shared_cache to open. */
export class ImageChoiceError extends Error {}

export interface ExtractedImages {
	/** Has each image at the path it is installed at. */
	directory: string;
	files: string[];
	/** Names that no image in this cache has. Only with `isLenient`, or else they are an error. */
	unknown: string[];
	/** The file with the names of local symbols, when it is not where it should be. */
	missingSymbolsFile: string | null;
}

/** Matches named in an error. */
const MAX_SUGGESTIONS = 8;

function listPaths(images: readonly CacheImage[]): string {
	const paths = images.slice(0, MAX_SUGGESTIONS).map((image) => image.path);
	const more = images.length - paths.length;
	return paths.join(", ") + (more > 0 ? ` and ${formatCount(more, "other")}` : "");
}

/** The image with an install path, or with the end of one, such as its file name. Null when there is none. */
function findImage(cache: DyldCache, name: string): CacheImage | null {
	const exact = cache.findImage(name);
	if (exact) return exact;
	const ending = `/${name.replace(/^\/+/, "")}`;
	let matches = cache.images.filter((image) => image.path.endsWith(ending));
	if (matches.length === 0) {
		matches = cache.images.filter((image) => image.path.toLowerCase().endsWith(ending.toLowerCase()));
	}
	if (matches.length > 1) {
		// Bundles that extend a framework are often called the same
		const frameworks = matches.filter((image) => image.path.includes(`/${path.basename(image.path)}.framework/`));
		if (frameworks.length === 1) return frameworks[0]!;
		throw new ImageChoiceError(`"${name}" could be any of these, so give more of the path: ${listPaths(matches)}`);
	}
	return matches[0] ?? null;
}

function describeUnknown(cache: DyldCache, name: string): string {
	const text = name.toLowerCase();
	const similar = cache.images.filter((image) => path.basename(image.path).toLowerCase().includes(text));
	const suggestion = similar.length > 0 ? ` Similar: ${listPaths(similar)}` : "";
	return `${path.basename(cache.filePath)} has no image called "${name}".${suggestion}`;
}

/** Install paths of everything in a cache. */
export function listCacheImages(cachePath: string): string[] {
	const cache = new DyldCache(findMainCacheFile(cachePath));
	try {
		return cache.images.map((image) => image.path);
	} finally {
		cache.close();
	}
}

/**
 * Rebuild the images with these names or install paths, but for those an earlier call left in the
 * cache folder. With `isLenient`, names that are not in the cache are left out as long as one is.
 */
export async function extractCacheImages(
	cachePath: string,
	names: readonly string[],
	{ isLenient = false }: { isLenient?: boolean },
	onProgress: (name: string, index: number, count: number) => void | Promise<void>
): Promise<ExtractedImages> {
	const cache = new DyldCache(cachePath);
	try {
		if (names.length === 0) {
			const count = formatCount(cache.images.length, "image");
			throw new ImageChoiceError(`${path.basename(cachePath)} holds ${count}. Choose which to open.`);
		}
		const images = new Set<CacheImage>();
		const unknown: string[] = [];
		for (const name of names) {
			const image = findImage(cache, name);
			if (image) images.add(image);
			else unknown.push(name);
		}
		if (unknown.length > 0 && (!isLenient || images.size === 0)) {
			throw new ImageChoiceError(describeUnknown(cache, unknown[0]!));
		}

		const { missingSymbolsFile } = cache;
		const directory = getCacheDir(cachePath, missingSymbolsFile ? "without local symbols" : "");
		fs.mkdirSync(directory, { recursive: true });
		// Counts as used now, for `pruneCache`
		const now = new Date();
		fs.utimesSync(directory, now, now);

		const index = new ImageIndex(cache);
		const files: string[] = [];
		for (const image of images) {
			const file = safeJoin(directory, image.path.replace(/^\/+/, ""));
			if (!file || file === directory)
				throw new Error(`The dyld_shared_cache has an image with an unusable path: ${image.path}`);
			await onProgress(path.basename(image.path), files.length, images.size);
			files.push(file);
			if (fs.existsSync(file)) continue;
			fs.mkdirSync(path.dirname(file), { recursive: true });
			// Never seen half written, by this process or another one
			const partial = `${file}.${crypto.randomUUID()}`;
			try {
				fs.writeFileSync(partial, rebuildImage(cache, index, image));
				fs.renameSync(partial, file);
			} catch (err) {
				const reason = errorMessage(err);
				throw new Error(`${image.path} could not be taken out of the dyld_shared_cache: ${reason}`);
			} finally {
				fs.rmSync(partial, { force: true });
			}
		}
		return { directory, files, unknown, missingSymbolsFile };
	} finally {
		cache.close();
	}
}
