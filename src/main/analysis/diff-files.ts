/**
 * File comparison for version diffs.
 *
 * Contents are compared a chunk at a time, and only for files of the same size. Links are
 * compared by where they point and never followed, so nothing outside the package is read.
 */

import * as fs from "node:fs";
import * as path from "node:path";
import type { DiffItem } from "../../shared/diff";
import type { FileEntry } from "../../shared/types";
import type { AsarArchive } from "../electron/asar";
import { withoutAsar } from "../util/no-asar";
import { yieldToEventLoop } from "./binary-pipeline";
import { bundleRelativePath } from "./containers/shared";

const CHUNK_SIZE = 1024 * 1024;
/** Files compared between pauses. */
const FILES_PER_PAUSE = 100;

/** Rewritten whenever an app is signed or downloaded, whatever else changed. */
const EXPECTED_CHANGE =
	/(?:^|\/)(?:_CodeSignature\/.*|_MASReceipt\/.*|embedded\.(?:mobileprovision|provisionprofile))$/;

const VERSION_NUMBER = /\d+(?:\.\d+)+/g;

/** Where rootless jailbreaks keep what others put at the root. */
const ROOTLESS_PREFIX = /^var\/jb\//;

/** The same for paths that only differ in a version number, or in being packaged for a rootless jailbreak. */
export function placeOf(filePath: string): string {
	return filePath.replace(ROOTLESS_PREFIX, "").replace(VERSION_NUMBER, "*");
}

/** Whether `size` bytes at the given offsets are the same. */
function haveSameBytes(old: { path: string; offset: number }, next: typeof old, size: number): boolean {
	const files: number[] = [];
	try {
		files.push(fs.openSync(old.path, "r"));
		files.push(fs.openSync(next.path, "r"));
		const buffers = [
			Buffer.allocUnsafe(Math.min(size, CHUNK_SIZE)),
			Buffer.allocUnsafe(Math.min(size, CHUNK_SIZE))
		];
		for (let position = 0; position < size; position += CHUNK_SIZE) {
			const length = Math.min(CHUNK_SIZE, size - position);
			for (const [side, start] of [old.offset, next.offset].entries()) {
				if (fs.readSync(files[side]!, buffers[side]!, 0, length, start + position) !== length) return false;
			}
			if (!buffers[0]!.subarray(0, length).equals(buffers[1]!.subarray(0, length))) return false;
		}
		return true;
	} finally {
		for (const file of files) fs.closeSync(file);
	}
}

/** Whether two regular files have the same contents. False when either cannot be read. */
export function isSameFile(oldPath: string, newPath: string): boolean {
	return withoutAsar(() => {
		try {
			const old = fs.statSync(oldPath);
			const next = fs.statSync(newPath);
			if (!old.isFile() || !next.isFile() || old.size !== next.size) return false;
			return haveSameBytes({ path: oldPath, offset: 0 }, { path: newPath, offset: 0 }, old.size);
		} catch {
			return false;
		}
	});
}

interface FileState {
	kind: "file" | "link";
	/** Size, or where a link points. */
	value: number | string;
}

function readState(file: string): FileState | null {
	try {
		const stat = fs.lstatSync(file);
		if (stat.isSymbolicLink()) return { kind: "link", value: fs.readlinkSync(file).split(path.sep).join("/") };
		return { kind: "file", value: stat.size };
	} catch {
		return null;
	}
}

/** The difference between two files at the same place, or null when there is none. */
function compareFiles(name: string, oldPath: string, newPath: string): DiffItem | null {
	return withoutAsar(() => {
		const old = readState(oldPath);
		const next = readState(newPath);
		if (!old || !next) return null;
		if (
			old.kind === next.kind &&
			old.value === next.value &&
			(old.kind === "link" || isSameFile(oldPath, newPath))
		) {
			return null;
		}
		return { change: "changed", kind: next.kind, name, before: old.value, after: next.value };
	});
}

/** Files below `root` by relative path. Directories only matter through what is in them. */
function listFiles(entries: readonly FileEntry[], root: string, excluded: ReadonlySet<string>): Map<string, string> {
	const files = new Map<string, string>();
	const walk = (level: readonly FileEntry[]) => {
		for (const entry of level) {
			if (entry.isDirectory) walk(entry.children ?? []);
			else if (!excluded.has(entry.path)) files.set(bundleRelativePath(root, entry.path), entry.path);
		}
	};
	walk(entries);
	return files;
}

/** Paths by place; null where several share one. */
function byPlace(paths: Iterable<string>): Map<string, string | null> {
	const found = new Map<string, string | null>();
	for (const file of paths) {
		const key = placeOf(file);
		found.set(key, found.has(key) ? null : file);
	}
	return found;
}

export interface FileListing {
	files: readonly FileEntry[];
	root: string;
	/** Absolute paths left out: binaries, which are compared in detail elsewhere. */
	excluded: ReadonlySet<string>;
}

export async function diffFiles(old: FileListing, next: FileListing): Promise<DiffItem[]> {
	const oldFiles = listFiles(old.files, old.root, old.excluded);
	const newFiles = listFiles(next.files, next.root, next.excluded);
	const items: DiffItem[] = [];
	let compared = 0;
	const compare = async (name: string, oldPath: string, newPath: string) => {
		if (++compared % FILES_PER_PAUSE === 0) await yieldToEventLoop();
		return compareFiles(name, oldPath, newPath);
	};

	const removed = new Set<string>();
	const added = new Set([...newFiles.keys()].filter((name) => !oldFiles.has(name)));
	for (const [name, oldPath] of oldFiles) {
		const newPath = newFiles.get(name);
		if (newPath === undefined) {
			removed.add(name);
			continue;
		}
		const item = await compare(name, oldPath, newPath);
		if (item) items.push(item);
	}

	// A folder named after the version takes everything in it along
	const folders = new Map<string, DiffItem>();
	const movedTo = byPlace(added);
	for (const [key, oldName] of byPlace(removed)) {
		const newName = movedTo.get(key);
		if (!oldName || !newName) continue;
		const item = await compare(newName, oldFiles.get(oldName)!, newFiles.get(newName)!);
		removed.delete(oldName);
		added.delete(newName);
		const oldParts = oldName.split("/");
		const newParts = newName.split("/");
		if (oldParts.at(-1) !== newParts.at(-1)) {
			items.push({ ...item, change: "renamed", kind: item?.kind ?? "file", name: newName, oldName });
			continue;
		}
		if (item) items.push(item);
		while (oldParts.length > 0 && oldParts.at(-1) === newParts.at(-1)) {
			oldParts.pop();
			newParts.pop();
		}
		const [oldFolder, folder] = [oldParts, newParts].map((parts) => parts.join("/") || ".");
		folders.set(folder!, { change: "renamed", kind: "folder", name: folder!, oldName: oldFolder });
	}
	items.push(...folders.values());

	const describe = (name: string, file: string, change: "added" | "removed") => {
		const state = withoutAsar(() => readState(file));
		if (state)
			items.push({ change, kind: state.kind, name, [change === "added" ? "after" : "before"]: state.value });
	};
	for (const name of removed) describe(name, oldFiles.get(name)!, "removed");
	for (const name of added) describe(name, newFiles.get(name)!, "added");
	for (const item of items) if (EXPECTED_CHANGE.test(item.name)) item.isExpected = true;
	return items;
}

/** Compare what two app.asar archives pack. Unpacked files are ordinary files of the bundle. */
export async function diffAsar(old: AsarArchive | null, next: AsarArchive | null): Promise<DiffItem[]> {
	const packed = (archive: AsarArchive | null) =>
		new Map([...(archive?.files ?? [])].filter(([, record]) => !record.unpacked));
	const oldFiles = packed(old);
	const newFiles = packed(next);
	const items: DiffItem[] = [];
	let compared = 0;
	for (const [name, before] of oldFiles) {
		const after = newFiles.get(name);
		const oldValue = before.link ?? before.size;
		if (!after) {
			items.push({ change: "removed", kind: "archived file", name, before: oldValue });
			continue;
		}
		if (++compared % FILES_PER_PAUSE === 0) await yieldToEventLoop();
		const newValue = after.link ?? after.size;
		const isSame =
			oldValue === newValue &&
			(before.link !== undefined ||
				withoutAsar(() =>
					haveSameBytes(
						{ path: old!.path, offset: old!.dataOffset + before.offset },
						{ path: next!.path, offset: next!.dataOffset + after.offset },
						before.size
					)
				));
		if (!isSame) items.push({ change: "changed", kind: "archived file", name, before: oldValue, after: newValue });
	}
	for (const [name, after] of newFiles) {
		if (!oldFiles.has(name))
			items.push({ change: "added", kind: "archived file", name, after: after.link ?? after.size });
	}
	return items;
}
