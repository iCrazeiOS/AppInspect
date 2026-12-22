/**
 * Filesystem path-safety helpers.
 *
 * Centralises the "is this attacker-supplied path allowed?" checks used by the
 * container extractors, the IPC shell handlers and the MCP server, so the
 * path-traversal bug class is handled in exactly one place.
 */

import * as fs from "node:fs";
import * as path from "node:path";

/** Resolve a path, lower-casing on case-insensitive Windows filesystems. */
function normalise(p: string): string {
	const resolved = path.resolve(p);
	return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

/**
 * True when `target` is `root` itself or lives underneath it.
 *
 * The `+ path.sep` guard prevents the `/foo-bar` vs `/foo` sibling-prefix
 * mistake that a bare `startsWith(root)` would allow.
 */
export function isInside(root: string, target: string): boolean {
	const base = normalise(root);
	const candidate = normalise(target);
	return candidate === base || candidate.startsWith(base + path.sep);
}

/**
 * Join an untrusted entry name onto a base directory, refusing anything that
 * resolves outside the base (absolute paths, `..` traversal, sibling prefixes).
 * Returns null when the name is unsafe.
 */
export function safeJoin(baseDir: string, entryName: string): string | null {
	const base = path.resolve(baseDir);
	const target = path.resolve(base, entryName);
	if (!isInside(base, target)) return null;
	return target;
}

/** True when `target` is inside any of the supplied roots. */
export function isInsideAny(roots: readonly string[], target: string): boolean {
	return roots.some((root) => isInside(root, target));
}

/**
 * Walk an extracted tree and delete every symlink whose target resolves
 * outside `root` (broken links included). Neutralises archive-supplied links
 * so no later read can follow them out of the extraction directory, while
 * keeping the (otherwise valid) tree available for analysis. In-tree links are
 * not followed: the walk reaches their targets anyway, and a link to one of its
 * own ancestors would never end.
 * Returns the number of symlinks removed.
 */
export function removeEscapingSymlinks(root: string): number {
	// Resolve the root through its own real path so that a symlinked ancestor
	// (e.g. macOS `/tmp` -> `/private/tmp`) does not make every in-tree symlink
	// look like it escapes.
	let resolvedRoot: string;
	try {
		resolvedRoot = fs.realpathSync(root);
	} catch {
		resolvedRoot = path.resolve(root);
	}
	const stack: string[] = [resolvedRoot];
	let removed = 0;

	while (stack.length > 0) {
		const dir = stack.pop()!;
		let entries: fs.Dirent[];
		try {
			entries = fs.readdirSync(dir, { withFileTypes: true });
		} catch {
			continue;
		}

		for (const entry of entries) {
			const full = path.join(dir, entry.name);
			if (entry.isSymbolicLink()) {
				let target: string | null = null;
				try {
					target = fs.realpathSync(full);
				} catch {
					/* broken symlink — treated like an escaping one */
				}
				if (target === null || !isInside(resolvedRoot, target)) {
					try {
						fs.unlinkSync(full);
						removed++;
					} catch {
						/* best-effort; keep the walk going */
					}
				}
			} else if (entry.isDirectory()) {
				stack.push(full);
			}
		}
	}

	return removed;
}

/** Links followed for one path, as many as macOS does itself. */
const MAX_LINKS = 32;

/**
 * Where a path leads once every link is followed, whether or not anything is there. `fs.realpath`
 * only answers for what exists. Null for links that go round in circles.
 */
function realTarget(filePath: string): string | null {
	const resolved = path.resolve(filePath);
	let current = path.parse(resolved).root;
	const pending = resolved.slice(current.length).split(path.sep).reverse();
	let links = 0;
	while (pending.length > 0) {
		const name = pending.pop()!;
		const next = path.join(current, name);
		let link: string | null = null;
		try {
			link = fs.readlinkSync(next);
		} catch {
			// Not a link, or not there
		}
		if (link === null) {
			current = next;
			continue;
		}
		if (++links > MAX_LINKS) return null;
		const { root } = path.parse(link);
		if (root !== "") current = path.resolve(current, root);
		pending.push(...link.slice(root.length).replaceAll("/", path.sep).split(path.sep).reverse());
	}
	try {
		// Also settles upper and lower case where the file system ignores them
		return fs.realpathSync.native(current);
	} catch {
		return current;
	}
}

/**
 * Like `isInside`, but by where both paths really lead, so that a link inside `root` is no way out
 * and `root` can itself be a link. Neither has to exist.
 */
export function isReallyInside(root: string, target: string): boolean {
	const [realRoot, real] = [realTarget(root), realTarget(target)];
	return realRoot !== null && real !== null && isInside(realRoot, real);
}
