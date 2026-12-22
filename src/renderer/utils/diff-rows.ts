/**
 * What the Compare tab lists: a version diff grouped by binary and section, narrowed by filters
 * and flattened into rows for a virtual list.
 */

import {
	type BinaryDiff,
	DIFF_CHANGES,
	type DiffChange,
	type DiffCounts,
	type DiffItem,
	type DiffSection,
	emptyCounts,
	totalCount,
	type VersionDiff
} from "../../shared/diff";
import {
	CHANGE_LABELS,
	changedFields,
	describeUnlisted,
	formatSizeChange,
	formatValue,
	isGarbled,
	printable,
	SECTION_TITLES
} from "../../shared/diff-format";
import { formatCount, formatSize } from "../../shared/format";
import type { SectionName } from "../../shared/ipc-types";
import { binaryTypeBadge } from "./cross-binary-search";

/** Lists longer than this start closed, so that they do not bury what follows. */
const MAX_OPEN_ITEMS = 100;
/** Names of types and members listed among the strings before they are folded away. */
const MAX_METADATA_NAMES = 5;
/** Values longer than this get a row for each version. */
const MAX_INLINE_VALUE = 60;

export interface DiffNote {
	text: string;
	/** Set for what limits the comparison, rather than describes the binary. */
	isWarning: boolean;
}

/** Entries under one heading: a section, or a part of one that is rarely of interest. */
export interface DiffPart {
	key: string;
	/** Null for lists of binaries. */
	section: SectionName | null;
	title: string;
	skipped?: string;
	/** What could not be compared. */
	notes: DiffNote[];
	items: DiffItem[];
	folds: DiffPart[];
}

export interface DiffGroup {
	key: string;
	title: string;
	/** Type and architecture of a binary. */
	details: string[];
	/** Path of a binary, where that says more than its name. */
	place?: string;
	notes: DiffNote[];
	parts: DiffPart[];
}

interface HeadingRow {
	depth: number;
	key: string;
	/** Undefined for a section that was not compared, which has nothing to open. */
	isOpen?: boolean;
	counts: DiffCounts;
}

export type DiffRow =
	| (HeadingRow & { type: "group"; group: DiffGroup })
	| (HeadingRow & { type: "part"; part: DiffPart })
	| { type: "note"; depth: number; note: DiffNote }
	| {
			type: "item";
			depth: number;
			item: DiffItem;
			section: SectionName | null;
			/** Undefined when there is nothing more to show. */
			isOpen?: boolean;
	  }
	| { type: "detail"; depth: number; label: string; text: string; change?: DiffChange };

export interface DiffFilter {
	changes: ReadonlySet<DiffChange>;
	/** Key of the only group to show. */
	group: string | null;
	section: SectionName | null;
	matches: ((value: string) => boolean) | null;
}

export interface DiffExpansion {
	/** Headings opened or closed by hand, by key. */
	headings: ReadonlyMap<string, boolean>;
	items: ReadonlySet<DiffItem>;
}

export interface DiffView {
	rows: DiffRow[];
	/** Entries that match everything but the filter by change, which is what picking a change would show. */
	counts: DiffCounts;
	shown: number;
}

// ── Grouping ──

function sectionPart(groupKey: string, { section, items, skipped, notes = [] }: DiffSection): DiffPart {
	const key = `${groupKey}/${section}`;
	const names = section === "strings" ? items.filter((item) => item.kind === "name") : [];
	const hasNamesFold = names.length > MAX_METADATA_NAMES;
	const expected = items.filter((item) => item.isExpected);
	const listed =
		hasNamesFold || expected.length > 0
			? items.filter((item) => !item.isExpected && !(hasNamesFold && item.kind === "name"))
			: items;
	const fold = (name: string, title: string, items: DiffItem[]): DiffPart => ({
		key: `${key}/${name}`,
		section,
		title,
		notes: [],
		items,
		folds: []
	});
	// Data that only passes for text is the least useful to read
	const garbled = new Set(section === "strings" ? listed.filter((item) => isGarbled(item.name)) : []);
	return {
		key,
		section,
		title: SECTION_TITLES[section],
		...(skipped === undefined ? {} : { skipped }),
		notes: notes.map((text) => ({ text: printable(text), isWarning: true })),
		items: garbled.size > 0 ? [...listed.filter((item) => !garbled.has(item)), ...garbled] : listed,
		folds: [
			...(hasNamesFold
				? [fold("names", "Names of types and members, covered by Objective-C and Swift", names)]
				: []),
			...(expected.length > 0 ? [fold("signing", "Rewritten by signing", expected)] : [])
		]
	};
}

const isListed = ({ counts, skipped, notes }: DiffSection) =>
	skipped !== undefined || notes !== undefined || totalCount(counts) > 0;

function binaryNotes(binary: BinaryDiff): DiffNote[] {
	const { old, new: next, notes } = binary;
	const lines = notes.map((text) => ({ text: printable(text), isWarning: true }));
	if (!old || !next) return lines;
	const add = (text: string) => lines.push({ text, isWarning: false });
	if (old.path !== next.path) add(`Previously ${printable(old.path)}`);
	if (old.size !== next.size) add(`File size: ${formatSizeChange(old.size, next.size)}`);
	if (old.uuid !== next.uuid) add(`UUID: ${old.uuid ?? "none"} → ${next.uuid ?? "none"}`);
	const unlisted = describeUnlisted(binary);
	if (unlisted) add(unlisted);
	return lines;
}

/** Arrange a diff for display: the package, each binary compared, then binaries only one version has. */
export function groupDiff(diff: VersionDiff): DiffGroup[] {
	const groups: DiffGroup[] = [];
	const add = (key: string, title: string, sections: readonly DiffSection[], rest: Partial<DiffGroup> = {}) =>
		groups.push({
			key,
			title,
			details: [],
			notes: [],
			parts: sections.filter(isListed).map((section) => sectionPart(key, section)),
			...rest
		});

	if (diff.container.some(isListed)) add("package", "Package", diff.container);

	const identical: BinaryDiff[] = [];
	const unmatched: DiffItem[] = [];
	for (const [index, binary] of diff.binaries.entries()) {
		const { name, old, new: next, arch } = binary;
		const { type, path, size, architectures } = (next ?? old)!;
		if (!old || !next) {
			const value = [formatSize(size), ...architectures].join(", ");
			unmatched.push({
				change: next ? "added" : "removed",
				kind: binaryTypeBadge(type).toLowerCase(),
				name: path,
				[next ? "after" : "before"]: value
			});
			continue;
		}
		if (binary.isIdentical && totalCount(binary.counts) === 0) {
			identical.push(binary);
			continue;
		}
		const slices = arch && (arch.old === arch.new ? arch.new : `${arch.old} → ${arch.new}`);
		add(`binary-${index}`, name, binary.sections, {
			details: [binaryTypeBadge(type), ...(slices ? [slices] : [])],
			...(path === name ? {} : { place: path }),
			notes: binaryNotes(binary)
		});
	}
	if (unmatched.length > 0) {
		const part = {
			key: "unmatched/list",
			section: null,
			title: "Binaries",
			notes: [],
			items: unmatched,
			folds: []
		};
		add("unmatched", "Binaries only in one version", [], { parts: [part] });
	}
	if (identical.length > 0) {
		add("identical", formatCount(identical.length, "identical binary", "identical binaries"), [], {
			notes: identical.map(({ new: next }) => ({ text: printable(next!.path), isWarning: false }))
		});
	}
	return groups;
}

/** Whether two versions are known to be the same byte for byte, which leaves nothing to list. */
export function isSameThroughout({ hasDifferences, container }: VersionDiff): boolean {
	return !hasDifferences && !container.some((section) => section.notes);
}

// ── Filtering ──

function matchesItself(item: DiffItem, matches: (value: string) => boolean): boolean {
	const { name, oldName, kind, symbol, source, before, after, oldNames, newNames } = item;
	const hasValue = (value: DiffItem["before"]) =>
		value !== undefined && matches(typeof value === "object" ? JSON.stringify(value) : String(value));
	return (
		matches(name) ||
		matches(kind) ||
		(oldName !== undefined && matches(oldName)) ||
		(symbol !== undefined && matches(symbol)) ||
		(source !== undefined && matches(source)) ||
		hasValue(before) ||
		hasValue(after) ||
		oldNames?.some(matches) === true ||
		newNames?.some(matches) === true
	);
}

/** Members to list for an item, or null when a search leaves the item out. */
function matchItem(item: DiffItem, matches: DiffFilter["matches"]): { members: DiffItem[]; isInside: boolean } | null {
	const members = item.members ?? [];
	if (!matches || matchesItself(item, matches)) return { members, isInside: false };
	const found = members.filter((member) => matchesItself(member, matches));
	return found.length > 0 ? { members: found, isInside: true } : null;
}

// ── Rows ──

function itemDetails(item: DiffItem, depth: number): DiffRow[] {
	const detail = (label: string, text: string, change?: DiffChange): DiffRow => ({
		type: "detail",
		depth,
		label,
		text,
		...(change === undefined ? {} : { change })
	});
	const { before, after, symbol, oldNames = [], newNames = [] } = item;
	const rows: DiffRow[] = [];
	if (symbol !== undefined) rows.push(detail("mangled", printable(symbol)));
	const fields = changedFields(item, Number.POSITIVE_INFINITY);
	if (fields) {
		if (fields.length > 1 || fields.some((field) => field.length > MAX_INLINE_VALUE * 2)) {
			rows.push(...fields.map((field) => detail("", field, "changed")));
		}
	} else if (before !== undefined && after !== undefined) {
		const values = [before, after].map((value) => formatValue(value, Number.POSITIVE_INFINITY));
		if (values.some((value) => value.length > MAX_INLINE_VALUE)) {
			rows.push(detail("old", values[0]!, "removed"), detail("new", values[1]!, "added"));
		}
	}
	rows.push(...oldNames.map((name) => detail("old", printable(name), "removed")));
	rows.push(...newNames.map((name) => detail("new", printable(name), "added")));
	return rows;
}

/** List a grouped diff as rows, leaving out what the filter excludes and what is folded away. */
export function buildDiffView(groups: readonly DiffGroup[], filter: DiffFilter, expansion: DiffExpansion): DiffView {
	const { matches } = filter;
	const isSearching = matches !== null;
	const isNarrowed =
		isSearching || filter.section !== null || DIFF_CHANGES.some((change) => !filter.changes.has(change));
	const counts = emptyCounts();
	const rows: DiffRow[] = [];
	let shown = 0;

	const isOpen = (key: string, byDefault: boolean) => expansion.headings.get(key) ?? (isSearching || byDefault);

	/** Rows of a part, closed or not, and what they stand for. Null when nothing in it is left. */
	const listPart = (
		part: DiffPart,
		depth: number,
		isFold: boolean
	): { rows: DiffRow[]; counts: DiffCounts } | null => {
		const partCounts = emptyCounts();
		const found: { item: DiffItem; members: DiffItem[]; isInside: boolean }[] = [];
		for (const item of part.items) {
			const match = matchItem(item, matches);
			if (!match) continue;
			const count = item.count ?? 1;
			counts[item.change] += count;
			if (!filter.changes.has(item.change)) continue;
			partCounts[item.change] += count;
			shown += count;
			found.push({ item, ...match });
		}
		const folds = part.folds.flatMap((fold) => listPart(fold, depth + 1, true) ?? []);
		for (const fold of folds) for (const change of DIFF_CHANGES) partCounts[change] += fold.counts[change];

		const isLimited = part.skipped !== undefined || part.notes.length > 0;
		const isLimitShown = isLimited && (!isNarrowed || filter.section === part.section);
		if (totalCount(partCounts) === 0 && !isLimitShown) return null;
		const open = isOpen(part.key, !isFold && found.length <= MAX_OPEN_ITEMS);
		const isSkipped = part.skipped !== undefined;
		const partRows: DiffRow[] = [
			{ type: "part", depth, key: part.key, ...(isSkipped ? {} : { isOpen: open }), counts: partCounts, part }
		];
		if (!open || isSkipped) return { rows: partRows, counts: partCounts };

		for (const note of part.notes) partRows.push({ type: "note", depth: depth + 1, note });
		for (const { item, members, isInside } of found) {
			const details = itemDetails(item, depth + 2);
			const canOpen = members.length + details.length > 0;
			const isItemOpen = canOpen && (isInside || expansion.items.has(item));
			partRows.push({
				type: "item",
				depth: depth + 1,
				item,
				section: part.section,
				...(canOpen ? { isOpen: isItemOpen } : {})
			});
			if (!isItemOpen) continue;
			for (const row of details) partRows.push(row);
			for (const member of members) {
				const memberDetails = itemDetails(member, depth + 3);
				const isMemberOpen = expansion.items.has(member);
				partRows.push({
					type: "item",
					depth: depth + 2,
					item: member,
					section: part.section,
					...(memberDetails.length > 0 ? { isOpen: isMemberOpen } : {})
				});
				if (isMemberOpen) partRows.push(...memberDetails);
			}
		}
		for (const fold of folds) for (const row of fold.rows) partRows.push(row);
		return { rows: partRows, counts: partCounts };
	};

	for (const group of groups) {
		if (filter.group !== null && filter.group !== group.key) continue;
		const parts = group.parts
			.filter((part) => filter.section === null || part.section === filter.section)
			.flatMap((part) => listPart(part, 1, false) ?? []);
		if (isNarrowed && parts.length === 0) continue;
		const groupCounts = emptyCounts();
		for (const part of parts) for (const change of DIFF_CHANGES) groupCounts[change] += part.counts[change];
		const open = isOpen(group.key, group.key !== "identical");
		rows.push({ type: "group", depth: 0, key: group.key, isOpen: open, counts: groupCounts, group });
		if (!open) continue;
		const notes = isNarrowed ? group.notes.filter((note) => note.isWarning) : group.notes;
		for (const note of notes) rows.push({ type: "note", depth: 1, note });
		for (const part of parts) for (const row of part.rows) rows.push(row);
	}
	return { rows, counts, shown };
}

/** Everything that can be opened and closed. */
export function headingKeys(groups: readonly DiffGroup[]): string[] {
	const partKeys = (part: DiffPart): string[] => [part.key, ...part.folds.flatMap(partKeys)];
	return groups.flatMap((group) => [group.key, ...group.parts.flatMap(partKeys)]);
}

/** Counts in words, e.g. "3 added, 1 likely renamed". */
export function countsLabel(counts: DiffCounts): string {
	return DIFF_CHANGES.filter((change) => counts[change] > 0)
		.map((change) => `${counts[change].toLocaleString()} ${CHANGE_LABELS[change]}`)
		.join(", ");
}

/** Shortest endings of paths that tell them apart, by path: "old/App.ipa" and "new/App.ipa", but just "Other.ipa". */
export function distinctNames(paths: readonly string[]): Map<string, string> {
	const names = new Map<string, string>();
	for (const path of new Set(paths)) {
		const parts = path.split(/[\\/]/).filter((part) => part !== "");
		const ending = (count: number, of = parts) => of.slice(-count).join("/");
		const others = paths.filter((other) => other !== path).map((other) => other.split(/[\\/]/).filter(Boolean));
		let count = 1;
		while (count < parts.length && others.some((other) => ending(count, other) === ending(count))) count++;
		names.set(path, ending(count) || path);
	}
	return names;
}
