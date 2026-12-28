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
import { yieldToEventLoop } from "../util/steps";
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

type Contents = "same" | "different" | "unreadable";

/** Compare `size` bytes at the given offsets of two files. */
export function compareBytes(
	old: { path: string; offset: number },
	next: { path: string; offset: number },
	size: number
): Contents {
	return withoutAsar(() => {
		const files: number[] = [];
		try {
			files.push(fs.openSync(old.path, "r"), fs.openSync(next.path, "r"));
			const [a, b] = [0, 1].map(() => Buffer.allocUnsafe(Math.min(size, CHUNK_SIZE))) as [Buffer, Buffer];
			for (let position = 0; position < size; ) {
				const length = Math.min(CHUNK_SIZE, size - position);
				const read = fs.readSync(files[0]!, a, 0, length, old.offset + position);
				if (fs.readSync(files[1]!, b, 0, length, next.offset + position) !== read) return "different";
				if (!a.subarray(0, read).equals(b.subarray(0, read))) return "different";
				// Both end early, as a damaged archive does
				if (read === 0) break;
				position += read;
			}
			return "same";
		} catch {
			return "unreadable";
		} finally {
			for (const file of files) fs.closeSync(file);
		}
	});
}

/** Whether two regular files have the same contents. False when either cannot be read. */
export function isSameFile(oldPath: string, newPath: string): boolean {
	return withoutAsar(() => {
		if (oldPath === newPath) return true;
		try {
			const old = fs.statSync(oldPath);
			const next = fs.statSync(newPath);
			if (!old.isFile() || !next.isFile() || old.size !== next.size) return false;
			const at = (file: string) => ({ path: file, offset: 0 });
			return compareBytes(at(oldPath), at(newPath), old.size) === "same";
		} catch {
			return false;
		}
	});
}

interface FileState {
	/** "special" is a socket, pipe or device, which must not be opened. */
	kind: "file" | "link" | "folder" | "special";
	/** Size, or where a link points. Folders only get compared when empty, so have nothing to tell. */
	value: number | string;
}

function readState(file: string): FileState | null {
	try {
		const stat = fs.lstatSync(file);
		if (stat.isSymbolicLink()) return { kind: "link", value: fs.readlinkSync(file).split(path.sep).join("/") };
		if (stat.isDirectory()) return fs.readdirSync(file).length === 0 ? { kind: "folder", value: "empty" } : null;
		return { kind: stat.isFile() ? "file" : "special", value: stat.size };
	} catch {
		return null;
	}
}

/** The difference between two files at the same place, or null when there is none. */
function compareFiles(name: string, oldPath: string, newPath: string): DiffItem | "unreadable" | null {
	return withoutAsar(() => {
		if (oldPath === newPath) return null;
		const old = readState(oldPath);
		const next = readState(newPath);
		if (!old || !next) return "unreadable";
		if (old.kind === next.kind && old.value === next.value) {
			if (old.kind !== "file") return null;
			const contents = compareBytes(
				{ path: oldPath, offset: 0 },
				{ path: newPath, offset: 0 },
				Number(old.value)
			);
			if (contents !== "different") return contents === "same" ? null : contents;
		}
		return { change: "changed", kind: next.kind, name, before: old.value, after: next.value };
	});
}

interface FileTree {
	/** Absolute paths by relative path: files, links and empty folders. */
	files: Map<string, string>;
	/** Every folder, by relative path. */
	folders: Map<string, string>;
	/** Those of `files` that are empty folders. */
	empty: Set<string>;
	/** Files and folders the listing lacks the contents of, by relative path. */
	unreadable: Map<string, string>;
}

/** Look up what a listing leaves out: empty and unreadable folders, and links to nothing. */
function readTree({ files: entries, root, excluded }: FileListing): FileTree {
	const tree: FileTree = { files: new Map(), folders: new Map(), empty: new Set(), unreadable: new Map() };
	const nameOf = (file: string) => bundleRelativePath(root, file);
	const visit = (dir: string, children: readonly FileEntry[]) => {
		const listed = new Set(children.map((child) => child.name));
		let found: fs.Dirent[] = [];
		try {
			found = fs.readdirSync(dir, { withFileTypes: true });
			if (found.length === 0) {
				tree.files.set(nameOf(dir), dir);
				tree.empty.add(nameOf(dir));
			}
		} catch {
			tree.unreadable.set(nameOf(dir), dir);
		}
		for (const { name } of found) {
			if (listed.has(name)) continue;
			const file = path.join(dir, name);
			const isLink = readState(file)?.kind === "link";
			if (!isLink) tree.unreadable.set(nameOf(file), file);
			else if (!fs.existsSync(file)) tree.files.set(nameOf(file), file);
		}
		for (const child of children) {
			if (child.isDirectory) {
				tree.folders.set(nameOf(child.path), child.path);
				visit(child.path, child.children ?? []);
			} else if (!excluded.has(child.path)) tree.files.set(nameOf(child.path), child.path);
		}
	};
	// The tree of a macOS app starts inside Contents, so go by where its entries are
	if (entries[0]) withoutAsar(() => visit(path.dirname(entries[0]!.path), entries));
	return tree;
}

/** Whether a path or a folder it is in could not be read. */
function isUnknown({ unreadable }: FileTree, name: string): boolean {
	for (let end = name.length; end > 0; end = name.lastIndexOf("/", end - 1)) {
		if (unreadable.has(name.slice(0, end))) return true;
	}
	return false;
}

/** Paths by place; null where several share one. */
function byPlace(paths: Iterable<string>, place: (filePath: string) => string): Map<string, string | null> {
	const found = new Map<string, string | null>();
	for (const file of paths) {
		const key = place(file);
		found.set(key, found.has(key) ? null : file);
	}
	return found;
}

export interface FileListing {
	files: readonly FileEntry[];
	root: string;
	/** Absolute paths left out: binaries, which are compared in detail elsewhere. */
	excluded: ReadonlySet<string>;
	/** Path by which to recognise a file that moved, `placeOf` it unless given. */
	place?: (filePath: string) => string;
}

export interface FileDiff {
	items: DiffItem[];
	/** What is in both versions but can't be read, so may or may not differ. Folders end in a slash. */
	unreadable: string[];
}

export async function diffFiles(old: FileListing, next: FileListing, signal?: AbortSignal): Promise<FileDiff> {
	const oldTree = readTree(old);
	const newTree = readTree(next);
	const { files: oldFiles } = oldTree;
	const { files: newFiles } = newTree;
	const items: DiffItem[] = [];
	const unreadable: string[] = [];
	for (const [tree, other] of [
		[oldTree, newTree],
		[newTree, oldTree]
	] as const) {
		// An empty folder counts for what is in it once the other version has something there
		for (const name of tree.empty) if (other.folders.has(name)) tree.files.delete(name);
		for (const [name, file] of tree.unreadable) {
			const isFolder = tree.folders.has(name);
			const counterpart = other.files.get(name) ?? other.folders.get(name) ?? other.unreadable.get(name);
			if (counterpart === undefined) {
				if (!isUnknown(other, name))
					items.push({
						change: tree === oldTree ? "removed" : "added",
						kind: isFolder ? "folder" : "file",
						name
					});
			} else if (counterpart !== file && !(tree === newTree && oldTree.unreadable.has(name))) {
				unreadable.push(isFolder || other.folders.has(name) ? `${name}/` : name);
			}
		}
	}
	let compared = 0;
	const compare = async (name: string, oldPath: string, newPath: string): Promise<DiffItem | null> => {
		if (++compared % FILES_PER_PAUSE === 0) await yieldToEventLoop(signal);
		const result = compareFiles(name, oldPath, newPath);
		if (result !== "unreadable") return result;
		unreadable.push(name);
		return null;
	};

	const removed = new Set<string>();
	const added = new Set([...newFiles.keys()].filter((name) => !oldFiles.has(name) && !isUnknown(oldTree, name)));
	for (const [name, oldPath] of oldFiles) {
		const newPath = newFiles.get(name);
		if (newPath === undefined) {
			if (!isUnknown(newTree, name)) removed.add(name);
			continue;
		}
		const item = await compare(name, oldPath, newPath);
		if (item) items.push(item);
	}

	// A folder named after the version takes everything in it along
	const folders = new Map<string, DiffItem>();
	const movedTo = byPlace(added, next.place ?? placeOf);
	for (const [key, oldName] of byPlace(removed, old.place ?? placeOf)) {
		const newName = movedTo.get(key);
		if (!oldName || !newName) continue;
		const item = await compare(newName, oldFiles.get(oldName)!, newFiles.get(newName)!);
		removed.delete(oldName);
		added.delete(newName);
		const oldParts = oldName.split("/");
		const newParts = newName.split("/");
		if (oldParts.at(-1) !== newParts.at(-1)) {
			items.push({
				...item,
				change: "renamed",
				kind: item?.kind ?? (newTree.empty.has(newName) ? "folder" : "file"),
				name: newName,
				oldName
			});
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
		if (!state) return;
		const value = state.kind === "folder" ? {} : { [change === "added" ? "after" : "before"]: state.value };
		items.push({ change, kind: state.kind, name, ...value });
	};
	for (const name of removed) describe(name, oldFiles.get(name)!, "removed");
	for (const name of added) describe(name, newFiles.get(name)!, "added");
	for (const item of items) if (EXPECTED_CHANGE.test(item.name)) item.isExpected = true;
	return { items, unreadable };
}

/** Compare what two app.asar archives pack. Unpacked files are ordinary files of the bundle. */
export async function diffAsar(
	old: AsarArchive | null,
	next: AsarArchive | null,
	signal?: AbortSignal
): Promise<FileDiff> {
	const packed = (archive: AsarArchive | null) =>
		new Map([...(archive?.files ?? [])].filter(([, record]) => !record.unpacked));
	const oldFiles = packed(old);
	const newFiles = packed(next);
	const items: DiffItem[] = [];
	const unreadable: string[] = [];
	let compared = 0;
	for (const [name, before] of oldFiles) {
		const after = newFiles.get(name);
		const oldValue = before.link ?? before.size;
		if (!after) {
			items.push({ change: "removed", kind: "archived file", name, before: oldValue });
			continue;
		}
		if (++compared % FILES_PER_PAUSE === 0) await yieldToEventLoop(signal);
		const newValue = after.link ?? after.size;
		let contents: Contents = "different";
		if (oldValue === newValue) {
			const at = (archive: AsarArchive, offset: number) => ({
				path: archive.path,
				offset: archive.dataOffset + offset
			});
			contents =
				before.link !== undefined
					? "same"
					: compareBytes(at(old!, before.offset), at(next!, after.offset), before.size);
		}
		if (contents === "unreadable") unreadable.push(name);
		if (contents !== "different") continue;
		items.push({ change: "changed", kind: "archived file", name, before: oldValue, after: newValue });
	}
	for (const [name, after] of newFiles) {
		if (!oldFiles.has(name))
			items.push({ change: "added", kind: "archived file", name, after: after.link ?? after.size });
	}
	return { items, unreadable };
}
