/**
 * Pure formatting and parsing helpers for the MCP server.
 *
 * Kept free of SDK imports and I/O so they can be unit-tested without
 * starting the server.
 */

import { z } from "zod";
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

// ── Response helper ──────────────────────────────────────────────────

export function ok(data: unknown) {
	return { content: [{ type: "text" as const, text: JSON.stringify(data, bigintReplacer, 2) }] };
}
