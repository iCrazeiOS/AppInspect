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
import { formatCount, formatSize, plural } from "../../shared/format";
import type { SectionName } from "../../shared/ipc-types";
import type { PlistValue } from "../../shared/types";

/** Entries listed for each kind of change in a section. */
const MAX_ITEMS = 20;
const MAX_MEMBERS = 8;
/** Sets of look-alikes listed, and the names from each side of one. */
const MAX_GROUPS = 5;
const MAX_NAMES = 3;
/** Names of types and members listed among the strings before they are only counted. */
const MAX_METADATA_NAMES = 5;
const MAX_VALUE_LENGTH = 160;

const SECTION_TITLES: Record<SectionName, string> = {
	overview: "Overview",
	strings: "Strings",
	headers: "Headers",
	libraries: "Libraries",
	symbols: "Symbols",
	objc: "Objective-C",
	swift: "Swift",
	entitlements: "Entitlements",
	infoPlist: "Info.plist",
	electron: "Electron",
	hooks: "Hooks",
	security: "Security",
	files: "Files",
	size: "Size"
};

const MARKS: Record<DiffChange, string> = { added: "+", removed: "-", changed: "~", renamed: ">", unpaired: "?" };

const CHANGE_LABELS: Record<DiffChange, string> = {
	added: "added",
	removed: "removed",
	changed: "changed",
	renamed: "likely renamed",
	unpaired: "renamed but can't be paired"
};

/** Names come from the files compared, so must not be able to control the terminal. */
function printable(text: string): string {
	return text.replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, (char) => `\\u{${char.codePointAt(0)!.toString(16)}}`);
}

function isGarbled(text: string): boolean {
	return /[\ufffd\p{Co}\p{Cn}]|(?![\t\n\r])\p{Cc}/u.test(text);
}

function shorten(text: string, length = MAX_VALUE_LENGTH): string {
	const characters = [...printable(text.slice(0, length * 2))];
	return characters.length > length ? `${characters.slice(0, length).join("")}…` : characters.join("");
}

function describeCounts(counts: DiffCounts): string {
	return DIFF_CHANGES.filter((change) => counts[change] > 0)
		.map((change) => `${counts[change].toLocaleString()} ${CHANGE_LABELS[change]}`)
		.join(", ");
}

function formatValue(value: PlistValue): string {
	if (typeof value !== "object") return shorten(String(value));
	return shorten(JSON.stringify(value));
}

function isDictionary(value: PlistValue | undefined): value is { [key: string]: PlistValue } {
	return typeof value === "object" && !Array.isArray(value);
}

function formatSizeChange(before: number, after: number): string {
	const delta = after - before;
	return `${formatSize(before)} → ${formatSize(after)} (${delta < 0 ? "-" : "+"}${formatSize(Math.abs(delta))})`;
}

/** What follows the name of an entry: its value, or how it changed. */
function describeValue(section: SectionName, { kind, before, after, change }: DiffItem): string {
	const isSize = section === "size" || kind === "file" || kind === "archived file";
	if (isSize && typeof (before ?? after) === "number") {
		if (typeof before === "number" && typeof after === "number") {
			return before === after ? `contents changed (${formatSize(after)})` : formatSizeChange(before, after);
		}
		return formatSize(Number(before ?? after));
	}
	if (section === "security" && isDictionary(before ?? after)) {
		if (isDictionary(before) && isDictionary(after)) return describeFields(before, after);
		const { severity, evidence } = (before ?? after) as { [key: string]: PlistValue };
		return `${formatValue(evidence ?? "")} [${formatValue(severity ?? "")}]`;
	}
	if (before !== undefined && after !== undefined) {
		if (isDictionary(before) && isDictionary(after)) return describeFields(before, after);
		return `${formatValue(before)} → ${formatValue(after)}`;
	}
	const value = before ?? after;
	if (value === undefined || value === "") return "";
	if (section === "libraries" && isDictionary(value)) {
		return `${formatValue(value.version ?? "")}${value.weak ? ", weak" : ""}`;
	}
	return change === "changed"
		? `${before === undefined ? "" : formatValue(before)} → ${formatValue(value)}`
		: formatValue(value);
}

/** Only the fields of a value that differ. */
function describeFields(before: { [key: string]: PlistValue }, after: { [key: string]: PlistValue }): string {
	const keys = [...new Set([...Object.keys(before), ...Object.keys(after)])];
	return keys
		.filter((key) => JSON.stringify(before[key]) !== JSON.stringify(after[key]))
		.map((key) => `${printable(key)} ${formatValue(before[key] ?? "none")} → ${formatValue(after[key] ?? "none")}`)
		.join(", ");
}

/** Kinds that say nothing the section title does not. */
const PLAIN_KINDS = new Set([
	...["string", "library", "entitlement", "key", "file", "archived file"],
	...["build", "signature", "package", "electron", "total", "module"]
]);

function listNames(names: readonly string[] = []): string {
	const shown = names.slice(0, MAX_NAMES).map((name) => shorten(name));
	const rest = names.length - shown.length;
	return `${shown.join(", ")}${rest > 0 ? ` and ${rest.toLocaleString()} more` : ""}`;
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
	// An Objective-C signature spells the name out already
	if (/^[-+]/.test(item.name) && item.kind.endsWith("method") && value.startsWith(item.name[0]!)) {
		return `${MARKS[item.change]} ${kind}${value}${repeats}`;
	}
	return `${MARKS[item.change]} ${kind}${oldName}${name}${repeats}${source}${value && `: ${value}`}`;
}

function* capped(lines: readonly string[], limit: number, indent: string, what = "more"): Generator<string> {
	for (const line of lines.slice(0, limit)) yield indent + line;
	if (lines.length > limit) yield `${indent}  … and ${(lines.length - limit).toLocaleString()} ${what}`;
}

function* formatMembers(section: SectionName, members: readonly DiffItem[], indent: string): Generator<string> {
	// Members renamed along with their type are the obfuscator's doing, and there can be dozens
	const isNoise = ({ change }: DiffItem) => change === "renamed" || change === "unpaired";
	yield* capped(
		members.filter((member) => !isNoise(member)).map((member) => formatItem(section, member)),
		MAX_MEMBERS,
		indent
	);
}

function renamedMembers(item: DiffItem): string {
	const { renamed, unpaired } = countItems(item.members ?? []);
	return renamed + unpaired > 0 ? ` (${formatCount(renamed + unpaired, "member")} renamed)` : "";
}

function* formatSection({ section, counts, items, skipped }: DiffSection, indent: string): Generator<string> {
	if (skipped) {
		yield `${indent}${SECTION_TITLES[section]}: not compared. ${skipped}`;
		return;
	}
	if (totalCount(counts) === 0) return;
	yield `${indent}${SECTION_TITLES[section]}: ${describeCounts(counts)}`;
	const inner = `${indent}  `;

	// Told in one line each: names the type sections already list, and files that signing rewrites
	const metadata = section === "strings" ? items.filter((item) => item.kind === "name") : [];
	const names = metadata.length > MAX_METADATA_NAMES ? metadata : [];
	const expected = items.filter((item) => item.isExpected);
	const listed = items.filter((item) => !names.includes(item) && !item.isExpected);
	const isVague = (item: DiffItem) => Number(item.oldNames !== undefined);
	listed.sort((a, b) => isVague(a) - isVague(b));
	// Encrypted or packed data that passes for text is the least useful to read
	if (section === "strings") listed.sort((a, b) => Number(isGarbled(a.name)) - Number(isGarbled(b.name)));
	for (const change of DIFF_CHANGES) {
		const limit = change === "unpaired" ? MAX_GROUPS : MAX_ITEMS;
		const matching = listed.filter((item) => item.change === change);
		for (const item of matching.slice(0, limit)) {
			yield `${inner}${formatItem(section, item)}${renamedMembers(item)}`;
			yield* formatMembers(section, item.members ?? [], `${inner}    `);
		}
		const rest = matching.slice(limit).reduce((total, item) => total + (item.count ?? 1), 0);
		if (rest > 0) yield `${inner}${MARKS[change]} … and ${rest.toLocaleString()} more ${CHANGE_LABELS[change]}`;
	}
	if (names.length > 0) {
		yield `${inner}Names of types and members, covered by Objective-C and Swift: ${describeCounts(countItems(names))}`;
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
	for (const note of diff.notes) yield `  ${note}`;
	for (const section of diff.sections) yield* formatSection(section, "  ");
	if (diff.sections.length > 0 && totalCount(diff.counts) === 0) {
		yield "  No differences beyond addresses, layout, UUID or signature";
	}
}

function formatSide({ filePath, appName, version }: DiffSide): string {
	return `${printable(appName)}${version ? ` ${printable(version)}` : ""}  ${printable(filePath)}`;
}

/** Lines of the report. */
export function* formatDiffLines(diff: VersionDiff): Generator<string> {
	yield `Old: ${formatSide(diff.old)}`;
	yield `New: ${formatSide(diff.new)}`;
	yield "";
	if (!diff.hasDifferences && diff.binaries.every((binary) => binary.isIdentical)) {
		yield "No differences";
		return;
	}
	yield totalCount(diff.counts) > 0 ? describeCounts(diff.counts) : "No differences in the sections compared";

	const container = diff.container.filter((section) => totalCount(section.counts) > 0);
	if (container.length > 0) {
		yield "";
		yield "Package";
		for (const section of container) yield* formatSection(section, "  ");
	}

	const paired = diff.binaries.filter(({ old, new: next }) => old && next);
	const isWorthShowing = (binary: BinaryDiff) => !binary.isIdentical || totalCount(binary.counts) > 0;
	for (const binary of paired) if (isWorthShowing(binary)) yield* formatBinary(binary);
	const same = paired.filter((binary) => !isWorthShowing(binary)).length;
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
