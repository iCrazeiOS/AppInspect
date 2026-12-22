/**
 * Version diff as text for a terminal. Long lists are cut short with a note of how much is
 * left out; the JSON form has everything.
 */

import type {
	BinaryDiff,
	DiffChange,
	DiffCounts,
	DiffItem,
	DiffSection,
	DiffSide,
	VersionDiff
} from "../../shared/diff";
import { countItems, DIFF_CHANGES, totalCount } from "../../shared/diff";
import {
	CHANGE_LABELS,
	describeOutcome,
	describeUnlisted,
	describeValue,
	formatSizeChange,
	isFullSignature,
	isGarbled,
	listNames,
	PLAIN_KINDS,
	printable,
	SECTION_TITLES,
	shorten
} from "../../shared/diff-format";
import { formatCount, formatSize, plural } from "../../shared/format";
import type { SectionName } from "../../shared/ipc-types";

/** Entries listed for each kind of change in a section. */
const MAX_ITEMS = 20;
const MAX_MEMBERS = 8;
/** Sets of look-alikes listed. */
const MAX_GROUPS = 5;
/** Names of types and members listed among the strings before they are only counted. */
const MAX_METADATA_NAMES = 5;

const MARKS: Record<DiffChange, string> = { added: "+", removed: "-", changed: "~", renamed: ">", unpaired: "?" };

function describeCounts(counts: DiffCounts): string {
	return DIFF_CHANGES.filter((change) => counts[change] > 0)
		.map((change) => `${counts[change].toLocaleString()} ${CHANGE_LABELS[change]}`)
		.join(", ");
}

function formatItem(section: SectionName, item: DiffItem): string {
	const kind = PLAIN_KINDS.has(item.kind) ? "" : `${printable(item.kind)} `;
	const count = item.count ?? 1;
	if (item.oldNames && item.newNames && item.change !== "unpaired") {
		const names = item.change === "added" ? item.newNames : item.oldNames;
		const which = `${count.toLocaleString()} of ${names.length.toLocaleString()} alike`;
		return `${MARKS[item.change]} ${kind}${which} (${printable(item.name)}): ${listNames(names)}`;
	}
	if (item.oldNames && item.newNames) {
		const which = `${listNames(item.oldNames)} → ${listNames(item.newNames)}`;
		return `${MARKS[item.change]} ${count.toLocaleString()} × ${kind}(${printable(item.name)}): ${which}`;
	}
	const name = item.name === "" ? "(unnamed)" : shorten(item.name);
	const oldName = item.oldName === undefined ? "" : `${shorten(item.oldName)} → `;
	const repeats = count > 1 ? ` ×${count.toLocaleString()}` : "";
	const source = item.source ? ` (in ${shorten(item.source)})` : "";
	const value = describeValue(section, item);
	if (isFullSignature(item, value)) {
		return `${MARKS[item.change]} ${kind}${value}${repeats}`;
	}
	return `${MARKS[item.change]} ${kind}${oldName}${name}${repeats}${source}${value && `: ${value}`}`;
}

function* capped(lines: readonly string[], limit: number, indent: string, what = "more"): Generator<string> {
	for (const line of lines.slice(0, limit)) yield indent + line;
	if (lines.length > limit) yield `${indent}  … and ${(lines.length - limit).toLocaleString()} ${what}`;
}

const isRename = ({ change }: DiffItem) => change === "renamed" || change === "unpaired";

function* formatMembers(section: SectionName, { change, members = [] }: DiffItem, indent: string): Generator<string> {
	// Members renamed along with their type are the obfuscator's doing, and there can be dozens
	const listed = change === "renamed" ? members.filter((member) => !isRename(member)) : members;
	yield* capped(
		listed.map((member) => formatItem(section, member)),
		MAX_MEMBERS,
		indent
	);
}

function renamedMembers(item: DiffItem): string {
	if (item.change !== "renamed") return "";
	const { renamed, unpaired } = countItems(item.members ?? []);
	return renamed + unpaired > 0 ? ` (${formatCount(renamed + unpaired, "member")} renamed)` : "";
}

function* formatSection(
	{ section, counts, items, skipped, notes = [] }: DiffSection,
	indent: string
): Generator<string> {
	if (skipped) {
		yield `${indent}${SECTION_TITLES[section]}: not compared. ${skipped}`;
		return;
	}
	if (totalCount(counts) === 0 && notes.length === 0) return;
	yield `${indent}${SECTION_TITLES[section]}: ${describeCounts(counts) || "no differences found"}`;
	const inner = `${indent}  `;
	for (const note of notes) yield `${inner}${printable(note)}`;

	// Told in one line each: names the type sections already list, and files that signing rewrites
	const metadata = section === "strings" ? items.filter((item) => item.kind === "name") : [];
	const names = new Set(metadata.length > MAX_METADATA_NAMES ? metadata : []);
	const expected = items.filter((item) => item.isExpected);
	const listed = items.filter((item) => !names.has(item) && !item.isExpected);
	const isVague = (item: DiffItem) => Number(item.oldNames !== undefined);
	listed.sort((a, b) => isVague(a) - isVague(b));
	// Encrypted or packed data that passes for text is the least useful to read
	if (section === "strings") listed.sort((a, b) => Number(isGarbled(a.name)) - Number(isGarbled(b.name)));
	for (const change of DIFF_CHANGES) {
		const limit = change === "unpaired" ? MAX_GROUPS : MAX_ITEMS;
		const matching = listed.filter((item) => item.change === change);
		for (const item of matching.slice(0, limit)) {
			yield `${inner}${formatItem(section, item)}${renamedMembers(item)}`;
			yield* formatMembers(section, item, `${inner}    `);
		}
		const rest = matching.slice(limit).reduce((total, item) => total + (item.count ?? 1), 0);
		if (rest > 0) yield `${inner}${MARKS[change]} … and ${rest.toLocaleString()} more ${CHANGE_LABELS[change]}`;
	}
	if (names.size > 0) {
		yield `${inner}Names of types and members, covered by Objective-C and Swift: ${describeCounts(countItems([...names]))}`;
	}
	if (expected.length > 0) {
		yield `${inner}Rewritten by signing: ${formatCount(expected.length, "file")} (${describeCounts(countItems(expected))})`;
	}
}

function binaryTitle({ name, old, new: next, arch }: BinaryDiff): string {
	const binary = (next ?? old)!;
	const details: string[] = [binary.type];
	const slice = arch && (arch.old === arch.new ? arch.new : `${arch.old} → ${arch.new}`);
	if (slice) details.push(slice);
	if (binary.path !== name) details.push(printable(binary.path));
	return `${printable(name)} (${details.join(", ")})`;
}

function* formatBinary(diff: BinaryDiff): Generator<string> {
	const { old, new: next } = diff;
	yield "";
	yield binaryTitle(diff);
	if (!old || !next) return;
	if (old.path !== next.path) yield `  Previously ${printable(old.path)}`;
	if (old.size !== next.size) yield `  File size: ${formatSizeChange(old.size, next.size)}`;
	if (old.uuid !== next.uuid) yield `  UUID: ${old.uuid ?? "none"} → ${next.uuid ?? "none"}`;
	for (const note of diff.notes) yield `  ${printable(note)}`;
	for (const section of diff.sections) yield* formatSection(section, "  ");
	const unlisted = describeUnlisted(diff);
	if (unlisted) yield `  ${unlisted}`;
}

function formatSide({ filePath, appName, version }: DiffSide): string {
	return `${printable(appName)}${version ? ` ${printable(version)}` : ""}  ${printable(filePath)}`;
}

/** Lines of the report. */
export function* formatDiffLines(diff: VersionDiff): Generator<string> {
	yield `Old: ${formatSide(diff.old)}`;
	yield `New: ${formatSide(diff.new)}`;
	yield "";
	yield describeCounts(diff.counts) || describeOutcome(diff);

	const container = diff.container.filter((section) => totalCount(section.counts) > 0 || section.notes);
	if (container.length > 0) {
		yield "";
		yield "Package";
		for (const section of container) yield* formatSection(section, "  ");
	}
	if (!diff.hasDifferences) return;

	const paired = diff.binaries.filter(({ old, new: next }) => old && next);
	// Without sections of their own, binaries are listed like any other file
	const hasFiles = diff.container.some((section) => section.section === "files");
	const isWorthShowing = (binary: BinaryDiff) =>
		totalCount(binary.counts) > 0 ||
		(!binary.isIdentical && !(hasFiles && binary.status === "compared" && binary.sections.length === 0));
	for (const binary of paired) if (isWorthShowing(binary)) yield* formatBinary(binary);
	const same = paired.filter((binary) => binary.isIdentical && !isWorthShowing(binary)).length;
	if (same > 0) {
		yield "";
		yield `${formatCount(same, "binary", "binaries")} ${plural(same, "is", "are")} identical`;
	}

	for (const status of ["added", "removed"] as const) {
		const binaries = diff.binaries.filter((binary) => binary.status === status);
		if (binaries.length === 0) continue;
		yield "";
		yield `${formatCount(binaries.length, "binary", "binaries")} ${status}`;
		const lines = binaries.map((binary) => {
			const { type, path, size, architectures } = (binary.new ?? binary.old)!;
			return `${MARKS[status]} ${type} ${shorten(path)} (${[formatSize(size), ...architectures].join(", ")})`;
		});
		yield* capped(lines, MAX_ITEMS, "  ");
	}
}
