/** Result of comparing two versions of an app or binary. Plain JSON: no BigInt, no addresses. */

import type { SectionName } from "./ipc-types";
import type { BinaryInfo, PlistValue, SourceType } from "./types";

/**
 * - added / removed / changed: as named
 * - renamed: the same entry under another name, matched by everything but its name. Likely, not certain
 * - unpaired: entries that were renamed but look so alike that which became which is unknown
 */
export type DiffChange = "added" | "removed" | "changed" | "renamed" | "unpaired";

export const DIFF_CHANGES = ["added", "removed", "changed", "renamed", "unpaired"] as const satisfies DiffChange[];

export type DiffCounts = Record<DiffChange, number>;

export interface DiffItem {
	change: DiffChange;
	/**
	 * What the entry is within its section: "class", "struct", "imported", "rpath", "field", a finding's
	 * category… In `strings`, "name" marks the names of types and members, which `objc` and `swift` also cover.
	 */
	kind: string;
	/** Name in the newer version, or in the older one when removed. Describes the shape of unpaired entries. */
	name: string;
	/** Set when renamed, and for a member whose type changed as well as its name. */
	oldName?: string;
	/** Value in the older version; absent when added, or when the entry is only a name. */
	before?: PlistValue;
	/** Value in the newer version; absent when removed, or when the entry is only a name. */
	after?: PlistValue;
	/** How many entries this stands for, when not one. */
	count?: number;
	/** Differences inside the entry, for a type or category that was changed or renamed. */
	members?: DiffItem[];
	/**
	 * Candidates in each version. Every one of them for unpaired entries. An added or removed
	 * entry has these when some of several look-alikes went or came and which ones is unknown.
	 */
	oldNames?: string[];
	newNames?: string[];
	/** Mangled name, when `name` is a demangled symbol. */
	symbol?: string;
	/** File a finding is in. */
	source?: string;
	/** True for what differs in every build, such as code signature files. */
	isExpected?: boolean;
}

export interface DiffSection {
	section: SectionName;
	/** Entries by change; an item with a `count` stands for that many. */
	counts: DiffCounts;
	items: DiffItem[];
	/** Why the section was not compared; `items` is then empty. */
	skipped?: string;
	/** What could not be compared, such as files that can't be read, in full sentences. */
	notes?: string[];
}

/** One version of a binary. */
export interface DiffBinary {
	/** Position in that version's `overview.ipa.binaries`. */
	index: number;
	name: string;
	/** Relative to the bundle, without cache directories or the name of the app. */
	path: string;
	type: BinaryInfo["type"];
	size: number;
	architectures: string[];
	/** Known once compared. Differs in every build, so it is not counted as a change. */
	uuid?: string;
}

export interface BinaryDiff {
	name: string;
	/** "incomparable" binaries exist in both versions but share no architecture; see `notes`. */
	status: "compared" | "added" | "removed" | "incomparable";
	old: DiffBinary | null;
	new: DiffBinary | null;
	/** Slice compared on each side; absent when identical files made that unnecessary. */
	arch?: { old: string; new: string };
	/** True when both files hold the same bytes. */
	isIdentical: boolean;
	/** What limits the comparison, in full sentences. */
	notes: string[];
	counts: DiffCounts;
	/** The requested sections that describe a binary. Empty unless compared, or when identical. */
	sections: DiffSection[];
}

export interface DiffSide {
	filePath: string;
	appName: string;
	sourceType: SourceType;
	version?: string;
	/** Set when the file was open and changed since, so that this describes it as it is now and its tab does not. */
	hasChangedSinceOpened?: boolean;
}

export interface VersionDiff {
	old: DiffSide;
	new: DiffSide;
	/** Sections compared. */
	sections: SectionName[];
	/**
	 * False only when nothing is listed and every binary is in both versions, byte for byte. So it is
	 * true for a build that differs in nothing but its UUID or signature, or in code that none of the
	 * sections describe, though all counts are then 0: `BinaryDiff.isIdentical` tells which binaries.
	 */
	hasDifferences: boolean;
	/** Total over `container` and `binaries`; binaries added or removed as a whole are not included. */
	counts: DiffCounts;
	/** The requested sections that describe the package as a whole, such as its files and Info.plist. */
	container: DiffSection[];
	/** Every binary of either version: the main one first, then by path. */
	binaries: BinaryDiff[];
}

export function emptyCounts(): DiffCounts {
	return { added: 0, removed: 0, changed: 0, renamed: 0, unpaired: 0 };
}

export function countItems(items: readonly DiffItem[]): DiffCounts {
	const counts = emptyCounts();
	for (const item of items) counts[item.change] += item.count ?? 1;
	return counts;
}

export function sumCounts(all: readonly DiffCounts[]): DiffCounts {
	const total = emptyCounts();
	for (const counts of all) for (const change of DIFF_CHANGES) total[change] += counts[change];
	return total;
}

export function totalCount(counts: DiffCounts): number {
	return DIFF_CHANGES.reduce((total, change) => total + counts[change], 0);
}
