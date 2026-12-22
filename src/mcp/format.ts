/**
 * Pure formatting and parsing helpers for the MCP server.
 *
 * Kept free of SDK imports and I/O so they can be unit-tested without
 * starting the server.
 */

import { z } from "zod";
import {
	type BinaryDiff,
	countItems,
	DIFF_CHANGES,
	type DiffChange,
	type DiffCounts,
	type DiffItem,
	type DiffSection,
	totalCount,
	type VersionDiff
} from "../shared/diff";
import { describeUnlisted } from "../shared/diff-format";
import { entitlementsToObject } from "../shared/entitlements";
import { plural } from "../shared/format";
import { SECTION_NAMES, type SectionName } from "../shared/ipc-types";
import { bigintReplacer } from "../shared/json";
import type {
	AnalysisResult,
	LibraryGraphData,
	LibraryGraphNode,
	LinkedLibrary,
	LocalisationString,
	ObjCMetadata,
	StringEntry,
	SwiftMetadata,
	SymbolEntry
} from "../shared/types";

export const DEFAULT_LIMIT = 200;

/** Schema for offsets, counts and indices in tool input */
export const nonNegativeInt = z.number().int().nonnegative();

type DetailSectionName = Exclude<SectionName, "overview">;

/** Sections get_section serves: every section except the overview, which get_overview covers. */
export const DETAIL_SECTION_NAMES = SECTION_NAMES.filter(
	(section): section is DetailSectionName => section !== "overview"
);

const PAGINATED_SECTIONS = ["strings", "symbols", "objc", "swift", "libraries"] as const;

type PaginatedSectionName = (typeof PAGINATED_SECTIONS)[number];

/** True for sections made of lists that filter, offset and limit apply to. */
export function isPaginatedSection(section: DetailSectionName): section is PaginatedSectionName {
	return (PAGINATED_SECTIONS as readonly string[]).includes(section);
}

// ── Section data helpers ─────────────────────────────────────────────

export function getSectionData(cached: AnalysisResult, section: DetailSectionName): unknown {
	switch (section) {
		case "strings":
			return { binary: cached.strings, localisation: cached.localisationStrings ?? [] };
		case "headers":
			return cached.headers;
		case "libraries":
			return cached.libraries;
		case "symbols":
			return cached.symbols;
		case "objc":
			return {
				classes: cached.objc.classes,
				categories: cached.objc.categories,
				protocols: cached.objc.protocols,
				protocolDetails: cached.objc.protocolDetails
			};
		case "swift":
			return cached.swift;
		case "entitlements":
			return {
				entries: entitlementsToObject(cached.entitlements),
				raw: cached.entitlementsRaw
			};
		case "infoPlist":
			return cached.infoPlist;
		case "electron":
			return cached.electron;
		case "security":
			return cached.security;
		case "files":
			return cached.files;
		case "hooks":
			return cached.hooks;
		case "size":
			return cached.size;
	}
}

interface SelectionOptions {
	/** Keep only entries with exactly these names, and categories on classes with these names. */
	names?: string[];
	/** Return names in place of full entries. */
	namesOnly?: boolean;
}

/**
 * Filter every list in a section and take the same offset/limit window from each.
 * `total` and `returned` describe the section's main list; `totals` counts the matches in each.
 */
export function buildPaginatedResult(
	data: unknown,
	section: PaginatedSectionName,
	filter?: string,
	offset = 0,
	limit = DEFAULT_LIMIT,
	{ names, namesOnly }: SelectionOptions = {}
): Record<string, unknown> {
	const lower = filter?.toLowerCase();
	const wanted = names && new Set(names);
	const totals: Record<string, number> = {};
	const page = <T>(
		key: string,
		items: T[],
		fields: (item: T) => (string | undefined)[],
		nameOf?: (item: T) => string
	): T[] => {
		const matching = items.filter(
			(item) =>
				(!lower || fields(item).some((value) => value?.toLowerCase().includes(lower))) &&
				(!wanted || !nameOf || wanted.has(nameOf(item)))
		);
		totals[key] = matching.length;
		return matching.slice(offset, offset + limit);
	};
	const result = (key: string, lists: Record<string, unknown[]>) => ({
		total: totals[key],
		offset,
		limit,
		returned: lists[key]!.length,
		totals,
		...lists
	});

	switch (section) {
		case "strings": {
			const { binary, localisation } = data as { binary: StringEntry[]; localisation: LocalisationString[] };
			return result("binary", {
				binary: page("binary", binary, (s) => [s.value]),
				localisation: page("localisation", localisation, (s) => [s.key, s.value])
			});
		}
		case "objc": {
			const objc = data as ObjCMetadata;
			const classes = page(
				"classes",
				objc.classes,
				(c) => [c.name],
				(c) => c.name
			);
			const categories = page(
				"categories",
				objc.categories,
				(c) => [c.name, c.className],
				(c) => c.className
			);
			const protocols = page(
				"protocols",
				objc.protocols,
				(name) => [name],
				(name) => name
			);
			if (namesOnly) {
				return result("classes", {
					classes: classes.map((c) => c.name),
					categories: categories.map((c) => `${c.className} (${c.name})`),
					protocols
				});
			}
			const protocolDetails = page(
				"protocolDetails",
				objc.protocolDetails,
				(p) => [p.name],
				(p) => p.name
			);
			return result("classes", { classes, categories, protocols, protocolDetails });
		}
		case "swift": {
			const swift = data as SwiftMetadata;
			const types = page(
				"types",
				swift.types,
				(t) => [t.fullName, ...(t.methods ?? []).flatMap((m) => [m.name, m.symbol])],
				(t) => t.fullName
			);
			const protocols = page(
				"protocols",
				swift.protocols,
				(p) => [p.fullName],
				(p) => p.fullName
			);
			if (namesOnly) {
				return {
					...result("types", {
						types: types.map((t) => t.fullName),
						protocols: protocols.map((p) => p.fullName)
					}),
					present: swift.present
				};
			}
			// Private and local types can share a full name
			const returnedTypes = new Set(types.map((t) => t.descriptorAddress));
			return {
				...result("types", { types, protocols }),
				protocolTotal: swift.protocols.length,
				conformances: swift.conformances.filter((c) => returnedTypes.has(c.typeDescriptorAddress)),
				conformanceTotal: swift.conformances.length,
				unresolvedConformances: swift.unresolvedConformances,
				present: swift.present
			};
		}
		case "symbols":
			return result("data", { data: page("data", data as SymbolEntry[], (s) => [s.name, s.demangled]) });
		case "libraries":
			return result("data", { data: page("data", data as LinkedLibrary[], (l) => [l.name]) });
	}
}

// ── Library graph ────────────────────────────────────────────────────

type LibraryCategory = NonNullable<LibraryGraphNode["category"]>;

/**
 * Narrow a graph to library nodes of one category. Edges are kept when they touch
 * a matching node, along with their other endpoint, so every edge still resolves.
 */
export function buildLibraryGraphResult(graph: LibraryGraphData, category?: LibraryCategory) {
	let { nodes, edges } = graph;
	if (category) {
		const matching = new Set(nodes.filter((n) => n.category === category).map((n) => n.id));
		edges = edges.filter((e) => matching.has(e.source) || matching.has(e.target));
		const keep = new Set(matching);
		for (const e of edges) {
			keep.add(e.source);
			keep.add(e.target);
		}
		nodes = nodes.filter((n) => keep.has(n.id));
	}
	return { nodeCount: nodes.length, edgeCount: edges.length, nodes, edges };
}

// ── Hex search ───────────────────────────────────────────────────────

const MAX_HEX_PATTERN_BYTES = 256;

/** Parse a hex string ("de ad be ef") or a "text:" prefixed string into bytes. */
export function parseHexPattern(pattern: string): number[] {
	let bytes: number[];
	if (pattern.startsWith("text:")) {
		bytes = Array.from(new TextEncoder().encode(pattern.slice("text:".length)));
	} else {
		const digits = pattern.replace(/\s+/g, "");
		if (!/^[0-9a-fA-F]*$/.test(digits)) {
			throw new Error(
				'Pattern contains non-hex characters. Use hex digits (e.g. "de ad be ef") ' +
					'or prefix an ASCII string with "text:".'
			);
		}
		if (digits.length % 2 !== 0) throw new Error("Pattern has an odd number of hex digits.");
		bytes = [];
		for (let i = 0; i < digits.length; i += 2) bytes.push(Number.parseInt(digits.slice(i, i + 2), 16));
	}
	if (bytes.length === 0) throw new Error("Pattern is empty.");
	if (bytes.length > MAX_HEX_PATTERN_BYTES) {
		throw new Error(
			`Pattern is ${bytes.length} ${plural(bytes.length, "byte")}; the maximum is ${MAX_HEX_PATTERN_BYTES}.`
		);
	}
	return bytes;
}

export function buildHexSearchResult(
	binary: { index: number; name: string },
	regionOffset: number,
	regionSize: number,
	pattern: number[],
	matches: number[],
	maxMatches: number
) {
	return {
		binary,
		regionOffset,
		regionSize,
		pattern: pattern.map((b) => b.toString(16).padStart(2, "0")).join(""),
		matches,
		matchCount: matches.length,
		truncated: matches.length >= maxMatches
	};
}

// ── Version diff ─────────────────────────────────────────────────────

/** Binaries described per page of a diff overview. */
export const DEFAULT_DIFF_BINARIES = 50;

/** Characters of JSON after which a page of diff items ends early: a single renamed class can take thousands. */
const MAX_DIFF_PAGE_LENGTH = 40_000;

/** Binaries named for each reason why they have nothing to list. */
const MAX_NOT_COMPARED = 20;

/** Stands in for a binary's path to mean the package around the binaries. */
export const DIFF_PACKAGE = "(package)";

export interface DiffQuery {
	filter?: string;
	change?: DiffChange;
	/** Path or name of a binary, or `DIFF_PACKAGE`. */
	binary?: string;
	offset?: number;
	limit?: number;
}

const diffBinaryPath = (binary: BinaryDiff): string => (binary.new ?? binary.old)!.path;

function selectDiffBinaries(diff: VersionDiff, selector: string): BinaryDiff[] {
	const byPath = diff.binaries.filter((b) => b.new?.path === selector || b.old?.path === selector);
	if (byPath.length > 0) return byPath;
	const byName = diff.binaries.filter((b) => b.new?.name === selector || b.old?.name === selector);
	if (byName.length === 0) {
		throw new Error(`No binary "${selector}" in either version. The overview (no section) lists their paths.`);
	}
	if (byName.length > 1) {
		const paths = byName.slice(0, MAX_NOT_COMPARED).map(diffBinaryPath).join(", ");
		throw new Error(`"${selector}" is the name of ${byName.length} binaries. Pass the path of one: ${paths}`);
	}
	return byName;
}

function nonZeroCounts(counts: DiffCounts): Partial<DiffCounts> {
	return Object.fromEntries(DIFF_CHANGES.filter((c) => counts[c] > 0).map((c) => [c, counts[c]]));
}

/** Counts of the sections with changes, and why any were not compared. */
function summariseDiffSections(sections: readonly DiffSection[]) {
	const changed = sections.filter((s) => totalCount(s.counts) > 0);
	const skipped = sections.filter((s) => s.skipped);
	const noted = sections.filter((s) => s.notes);
	return {
		sections: Object.fromEntries(changed.map((s) => [s.section, nonZeroCounts(s.counts)])),
		...(skipped.length > 0 && { skipped: Object.fromEntries(skipped.map((s) => [s.section, s.skipped])) }),
		...(noted.length > 0 && { notes: Object.fromEntries(noted.map((s) => [s.section, s.notes])) })
	};
}

function summariseDiffBinary(binary: BinaryDiff) {
	const { old, new: next, arch, status, isIdentical, notes } = binary;
	const unlisted = describeUnlisted(binary);
	const side = (info: BinaryDiff["old"]) =>
		info && { size: info.size, uuid: info.uuid, architectures: info.architectures.join(", ") };
	return {
		binary: diffBinaryPath(binary),
		...(old && next && old.path !== next.path && { oldPath: old.path }),
		type: (next ?? old)!.type,
		status,
		...(isIdentical && { isIdentical }),
		...(arch && { arch: arch.old === arch.new ? arch.new : `${arch.old} → ${arch.new}` }),
		...(old && { old: side(old) }),
		...(next && { new: side(next) }),
		...(notes.length > 0 && { notes }),
		...(unlisted && { remark: unlisted }),
		...(status === "compared" && summariseDiffSections(binary.sections))
	};
}

/** Both sides and how much changed where, without the changes themselves. */
export function buildDiffOverview(
	diff: VersionDiff,
	{ binary, offset = 0, limit = DEFAULT_DIFF_BINARIES }: Pick<DiffQuery, "binary" | "offset" | "limit"> = {}
) {
	const isPackage = binary === DIFF_PACKAGE;
	const selected = isPackage ? [] : binary === undefined ? diff.binaries : selectDiffBinaries(diff, binary);
	const isWorthListing = (b: BinaryDiff) =>
		binary !== undefined ||
		b.status !== "compared" ||
		!b.isIdentical ||
		b.sections.some((s) => s.skipped || totalCount(s.counts) > 0);
	const listed = selected.filter(isWorthListing);
	const page = listed.slice(offset, offset + limit);
	return {
		old: diff.old,
		new: diff.new,
		hasDifferences: diff.hasDifferences,
		counts: nonZeroCounts(diff.counts),
		...((binary === undefined || isPackage) && { package: summariseDiffSections(diff.container) }),
		...(!isPackage && {
			binaries: {
				total: listed.length,
				offset,
				limit,
				returned: page.length,
				unchanged: selected.length - listed.length,
				data: page.map(summariseDiffBinary)
			}
		})
	};
}

function diffItemMatches(item: DiffItem, lower: string): boolean {
	const names = [item.name, item.oldName, item.symbol, ...(item.oldNames ?? []), ...(item.newNames ?? [])];
	return (
		names.some((name) => name?.toLowerCase().includes(lower)) ||
		(item.members ?? []).some((member) => diffItemMatches(member, lower))
	);
}

/** Why a binary has no items to list in any section. */
function whyNotCompared(binary: BinaryDiff): string | undefined {
	if (binary.status === "added") return "Only in the new version";
	if (binary.status === "removed") return "Only in the old version";
	if (binary.status === "incomparable") return binary.notes.join(" ");
	return undefined;
}

/**
 * One page of a section's changes. The section is taken from the package and from every binary
 * that has it; offset and limit run over all of those as one list, package first.
 */
export function buildDiffSection(
	diff: VersionDiff,
	section: SectionName,
	{ filter, change, binary, offset = 0, limit = DEFAULT_LIMIT }: DiffQuery = {}
) {
	const lower = filter?.toLowerCase();
	const parts: { binary: string; items: DiffItem[] }[] = [];
	const notCompared = new Map<string, string[]>();
	const markNotCompared = (reason: string, name: string) => {
		const names = notCompared.get(reason);
		if (names) names.push(name);
		else notCompared.set(reason, [name]);
	};
	let isDescribed = false;
	const add = (name: string, sections: readonly DiffSection[]) => {
		const found = sections.find((s) => s.section === section);
		if (!found) return;
		isDescribed = true;
		if (found.skipped) markNotCompared(found.skipped, name);
		for (const note of found.notes ?? []) markNotCompared(note, name);
		const items = found.items.filter(
			(item) => (!change || item.change === change) && (!lower || diffItemMatches(item, lower))
		);
		parts.push({ binary: name, items });
	};

	if (binary === undefined || binary === DIFF_PACKAGE) add(DIFF_PACKAGE, diff.container);
	if (binary !== DIFF_PACKAGE) {
		for (const b of binary === undefined ? diff.binaries : selectDiffBinaries(diff, binary)) {
			const name = diffBinaryPath(b);
			const reason = whyNotCompared(b);
			if (reason) markNotCompared(reason, name);
			// Nothing was listed for these because there is nothing to list
			if (reason || b.sections.length === 0) isDescribed = true;
			add(name, b.sections);
		}
	}
	if (!isDescribed && binary !== undefined) {
		throw new Error(
			binary === DIFF_PACKAGE
				? `The ${section} section describes binaries, not the package. Leave binary out, or name one.`
				: `The ${section} section describes the package, not a binary. Leave binary out.`
		);
	}

	const all = parts.flatMap((part) => part.items.map((item) => ({ part, item })));
	const groups: { binary: string; total: number; items: DiffItem[] }[] = [];
	let current: (typeof parts)[number] | undefined;
	let end = offset;
	let length = 0;
	for (const { part, item } of all.slice(offset, offset + limit)) {
		length += JSON.stringify(item, null, 2).length;
		if (end > offset && length > MAX_DIFF_PAGE_LENGTH) break;
		if (part !== current) groups.push({ binary: part.binary, total: part.items.length, items: [] });
		current = part;
		groups.at(-1)!.items.push(item);
		end++;
	}
	return {
		section,
		counts: nonZeroCounts(countItems(all.map(({ item }) => item))),
		total: all.length,
		offset,
		limit,
		returned: end - offset,
		...(end > offset && end < all.length && { nextOffset: end }),
		groups,
		...(notCompared.size > 0 && {
			notCompared: [...notCompared].map(([reason, names]) => ({
				reason,
				count: names.length,
				binaries: names.slice(0, MAX_NOT_COMPARED)
			}))
		})
	};
}

// ── Response helper ──────────────────────────────────────────────────

export function ok(data: unknown) {
	return { content: [{ type: "text" as const, text: JSON.stringify(data, bigintReplacer, 2) }] };
}
