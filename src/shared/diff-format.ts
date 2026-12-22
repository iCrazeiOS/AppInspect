/** Wording shared by everything that shows a version diff. */

import { type BinaryDiff, type DiffChange, type DiffItem, totalCount, type VersionDiff } from "./diff";
import { formatSize } from "./format";
import type { SectionName } from "./ipc-types";
import type { PlistValue } from "./types";

const MAX_VALUE_LENGTH = 160;
/** Names listed from each side of a set of look-alikes. */
const MAX_NAMES = 3;

export const SECTION_TITLES: Record<SectionName, string> = {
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

export const CHANGE_LABELS: Record<DiffChange, string> = {
	added: "added",
	removed: "removed",
	changed: "changed",
	renamed: "likely renamed",
	unpaired: "renamed but can't be paired"
};

/** Kinds that say nothing the section title does not. */
export const PLAIN_KINDS: ReadonlySet<string> = new Set([
	...["string", "library", "entitlement", "key", "file", "archived file"],
	...["build", "signature", "package", "electron", "total", "module"]
]);

/** Names come from the files compared, so must not be able to control the terminal or reorder text around them. */
export function printable(text: string): string {
	return text.replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, (char) => `\\u{${char.codePointAt(0)!.toString(16)}}`);
}

/** Whether text looks like encrypted or packed data. */
export function isGarbled(text: string): boolean {
	return /[\ufffd\p{Co}\p{Cn}]|(?![\t\n\r])\p{Cc}/u.test(text);
}

export function shorten(text: string, length = MAX_VALUE_LENGTH): string {
	const characters = [...printable(text.slice(0, length * 2))];
	return characters.length > length ? `${characters.slice(0, length).join("")}…` : characters.join("");
}

export function formatValue(value: PlistValue, length?: number): string {
	return shorten(typeof value === "object" ? JSON.stringify(value) : String(value), length);
}

function isDictionary(value: PlistValue | undefined): value is { [key: string]: PlistValue } {
	return typeof value === "object" && !Array.isArray(value);
}

export function formatSizeChange(before: number, after: number): string {
	const delta = after - before;
	return `${formatSize(before)} → ${formatSize(after)} (${delta < 0 ? "-" : "+"}${formatSize(Math.abs(delta))})`;
}

/** The fields that differ between two dictionaries, or null when the values are not both one. */
export function changedFields({ before, after }: DiffItem, length?: number): string[] | null {
	if (!isDictionary(before) || !isDictionary(after)) return null;
	const keys = [...new Set([...Object.keys(before), ...Object.keys(after)])];
	return keys
		.filter((key) => JSON.stringify(before[key]) !== JSON.stringify(after[key]))
		.map(
			(key) =>
				`${printable(key)} ${formatValue(before[key] ?? "none", length)} → ${formatValue(after[key] ?? "none", length)}`
		);
}

/** What follows the name of an entry: its value, or how it changed. Each value is cut to `length`. */
export function describeValue(section: SectionName, item: DiffItem, length?: number): string {
	const { kind, before, after, change } = item;
	const isSize = section === "size" || kind === "file" || kind === "archived file";
	if (isSize && typeof (before ?? after) === "number") {
		if (typeof before === "number" && typeof after === "number") {
			return before === after ? `contents changed (${formatSize(after)})` : formatSizeChange(before, after);
		}
		return formatSize(Number(before ?? after));
	}
	const fields = changedFields(item, length);
	if (fields) return fields.join(", ");
	const value = before ?? after;
	if (section === "security" && isDictionary(value)) {
		return `${formatValue(value.evidence ?? "", length)} [${formatValue(value.severity ?? "")}]`;
	}
	if (before !== undefined && after !== undefined) {
		return `${formatValue(before, length)} → ${formatValue(after, length)}`;
	}
	if (value === undefined || value === "") return "";
	if (section === "libraries" && isDictionary(value)) {
		return `${formatValue(value.version ?? "")}${value.weak ? ", weak" : ""}`;
	}
	return change === "changed"
		? `${before === undefined ? "" : formatValue(before, length)} → ${formatValue(value, length)}`
		: formatValue(value, length);
}

/** Whether `value` is an Objective-C signature, which spells the name out already. */
export function isFullSignature({ kind, name }: DiffItem, value: string): boolean {
	return /^[-+]/.test(name) && kind.endsWith("method") && value.startsWith(name[0]!);
}

/** The first few of a set of look-alikes. */
export function listNames(names: readonly string[] = []): string {
	const shown = names.slice(0, MAX_NAMES).map((name) => shorten(name));
	const rest = names.length - shown.length;
	return `${shown.join(", ")}${rest > 0 ? ` and ${rest.toLocaleString()} more` : ""}`;
}

/** What to say of a binary that no section lists a difference for, though it is not the same. */
export function describeUnlisted({ status, isIdentical, sections, counts }: BinaryDiff): string | null {
	if (status !== "compared" || isIdentical || sections.length === 0 || totalCount(counts) > 0) return null;
	return "No differences in the sections compared. The bytes differ: code, addresses, UUID or signature";
}

/** How two versions compare when nothing is counted as different. */
export function describeOutcome({ hasDifferences, container }: VersionDiff): string {
	if (hasDifferences) return "Not the same, but no differences in the sections compared";
	return container.some((section) => section.notes)
		? "No differences found, but not everything could be read"
		: "No differences";
}
