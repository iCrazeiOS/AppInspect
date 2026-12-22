/**
 * Version diff.
 *
 * Compares two versions of a binary, or of the package around it, one section at a time.
 * Everything here is pure: a result is reduced to a compact snapshot first, so the caller
 * can let go of one binary before analysing the next.
 *
 * Addresses, offsets and order are left out of a snapshot, since every build moves them.
 * Types that only changed name are found by `diff-renames.ts`, and what else mentions them
 * is compared with those names out of the way.
 */

import { createHash } from "node:crypto";
import { countItems, DIFF_CHANGES, type DiffItem, type DiffSection } from "../../shared/diff";
import { entitlementsToObject } from "../../shared/entitlements";
import { plural } from "../../shared/format";
import type { SectionName } from "../../shared/ipc-types";
import { decodeFileType, decodeHeaderFlags, decodePlatform } from "../../shared/macho";
import type {
	AnalysisResult,
	LoadCommand,
	ObjCMethod,
	ObjCProperty,
	PlistValue,
	SwiftMethod,
	SwiftType
} from "../../shared/types";
import {
	matchRenamedTypes,
	RELATION_KINDS,
	type RenameMatches,
	runtimeNamePath,
	type TypeMember,
	type TypeShape
} from "./diff-renames";

// ── Snapshots ─────────────────────────────────────────────────────────

/** One entry of a section. Entries with the same kind and name in both versions are the same entry. */
export interface DiffEntry {
	kind: string;
	name: string;
	value?: PlistValue;
	symbol?: string;
	source?: string;
	/** What makes a value of another version the same entry, when its name can differ too. */
	slot?: string;
	/** Set when `kind` only says how the entry is used, so that a change of it alone is none. */
	isKindIncidental?: boolean;
}

interface SnapshotType extends TypeShape {
	section: "objc" | "swift";
	/** `kind` as reported: classes of both languages are a "class". */
	label: string;
}

export interface BinarySnapshot {
	isEncrypted: boolean;
	entries: Partial<Record<SectionName, DiffEntry[]>>;
	types: SnapshotType[];
	entitlements: PlistValue;
}

/** Sections that describe a single binary, in display order. */
const BINARY_SECTIONS = [
	"overview",
	"headers",
	"entitlements",
	"libraries",
	"objc",
	"swift",
	"strings",
	"symbols",
	"hooks",
	"security",
	"size"
] as const satisfies SectionName[];

/** Sections read from FairPlay-encrypted code. */
const ENCRYPTED_SECTIONS = new Set<SectionName>(["objc", "swift", "strings"]);
/** Sections that draw on those, so say less about an encrypted version than about a decrypted one. */
const DERIVED_SECTIONS = new Set<SectionName>(["hooks", "security", "size"]);
/** Sections whose entries can mention the name of a type. */
const NAMING_SECTIONS = new Set<SectionName>(["objc", "swift", "strings", "symbols", "hooks", "security", "size"]);

export function binaryDiffSections(sections: readonly SectionName[]): SectionName[] {
	return BINARY_SECTIONS.filter((section) => sections.includes(section));
}

/** What has to be parsed to compare `sections`: recognising renamed types takes all type metadata. */
export function sectionsToAnalyse(sections: readonly SectionName[]): SectionName[] {
	const needsTypes = sections.some((section) => NAMING_SECTIONS.has(section));
	return [...new Set<SectionName>([...sections, ...(needsTypes ? (["objc", "swift"] as const) : [])])];
}

/** Containers nested deeper than this are compared as a whole. No real plist comes close. */
const MAX_DEPTH = 64;

/** Hash of a value of any depth, the same whatever order its keys come in. */
function deepDigest(value: unknown): string {
	const hash = createHash("sha256");
	const stack: unknown[] = [value];
	/** Marks text that is written as is, not a value. */
	class Token {
		constructor(readonly text: string) {}
	}
	while (stack.length > 0) {
		const item = stack.pop();
		if (item instanceof Token) {
			hash.update(item.text);
		} else if (Array.isArray(item)) {
			hash.update("[");
			stack.push(new Token("]"));
			for (let i = item.length - 1; i >= 0; i--) stack.push(new Token(","), item[i]);
		} else if (isPlainDictionary(item)) {
			hash.update("{");
			stack.push(new Token("}"));
			for (const key of Object.keys(item).sort().reverse()) {
				stack.push(new Token(","), item[key], new Token(`${JSON.stringify(key)}:`));
			}
		} else {
			hash.update(JSON.stringify(jsonValue(item)));
		}
	}
	return hash.digest("hex");
}

function isPlainDictionary(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !(value instanceof Date) && !(value instanceof Uint8Array);
}

/** A plist value as plain JSON: dates as ISO text, data as its size and hash. */
export function jsonValue(value: unknown, depth = 0): PlistValue {
	if (value instanceof Date) return Number.isNaN(value.getTime()) ? "invalid date" : value.toISOString();
	if (value instanceof Uint8Array) {
		return `<${value.length} bytes, SHA-256 ${createHash("sha256").update(value).digest("hex")}>`;
	}
	if (typeof value === "bigint") return value.toString();
	if (Array.isArray(value) || isPlainDictionary(value)) {
		if (depth > MAX_DEPTH) return `<nested too deeply to show, SHA-256 ${deepDigest(value)}>`;
		if (Array.isArray(value)) return value.map((item) => jsonValue(item, depth + 1));
		const entries = Object.entries(value).filter(([, item]) => item !== undefined);
		return Object.fromEntries(entries.map(([key, item]) => [key, jsonValue(item, depth + 1)]));
	}
	return typeof value === "string" || typeof value === "number" || typeof value === "boolean" ? value : String(value);
}

/** The value as text that is the same whatever order its keys come in. */
function canonical(value: PlistValue | undefined): string {
	if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
	if (typeof value === "object") {
		const keys = Object.keys(value).sort();
		return `{${keys.map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}`;
	}
	return JSON.stringify(value) ?? "";
}

function overviewEntries({ overview }: AnalysisResult, architectures: readonly string[]): DiffEntry[] {
	const { buildVersion, teamId, hardening } = overview;
	const entries: DiffEntry[] = architectures.map((name) => ({ kind: "architecture", name }));
	if (buildVersion) {
		entries.push(
			{ kind: "build", name: "Platform", value: decodePlatform(buildVersion.platform) },
			{ kind: "build", name: "Minimum OS", value: buildVersion.minos },
			{ kind: "build", name: "SDK", value: buildVersion.sdk }
		);
	}
	if (teamId) entries.push({ kind: "signature", name: "Team ID", value: teamId });
	for (const [name, value] of Object.entries(hardening)) {
		// Null means the check does not apply
		entries.push({ kind: "hardening", name, value: value ?? "not applicable" });
	}
	return entries;
}

function protection(bits: number): string {
	return `${bits & 1 ? "r" : "-"}${bits & 2 ? "w" : "-"}${bits & 4 ? "x" : "-"}`;
}

function loadCommandEntries(command: LoadCommand): DiffEntry[] {
	switch (command.type) {
		case "segment": {
			const { name, initprot, maxprot, sections } = command.segment;
			return [
				{ kind: "segment", name, value: `${protection(initprot)} (max ${protection(maxprot)})` },
				...sections.map((section) => ({ kind: "section", name: `${section.segname},${section.sectname}` }))
			];
		}
		case "id_dylib":
			return [
				{ kind: "dylib", name: "Install name", value: command.name },
				{ kind: "dylib", name: "Current version", value: command.currentVersion },
				{ kind: "dylib", name: "Compatibility version", value: command.compatVersion }
			];
		case "rpath":
			return [{ kind: "rpath", name: command.path }];
		case "linker_option":
			return [{ kind: "linker option", name: command.options.join(" ") }];
		case "source_version":
			return [{ kind: "build", name: "Source version", value: command.version }];
		case "main":
			return [{ kind: "load command", name: "LC_MAIN" }];
		case "generic":
			return [{ kind: "load command", name: command.cmdName }];
		case "dyld_info":
			return [{ kind: "load command", name: "LC_DYLD_INFO" }];
		// Compared under libraries and overview, or nothing but offsets and sizes
		default:
			return [];
	}
}

function headerEntries({ headers }: AnalysisResult): DiffEntry[] {
	return [
		{ kind: "header", name: "File type", value: decodeFileType(headers.machO.filetype) },
		...decodeHeaderFlags(headers.machO.flags).map((name) => ({ kind: "flag", name })),
		...headers.loadCommands.flatMap(loadCommandEntries)
	];
}

const METADATA_SECTIONS = new Set(["__objc_methname", "__objc_classname", "__objc_methtype", "__swift5_reflstr"]);

/** Strings, with those that only spell out type metadata told apart from the ones the code uses. */
function stringEntries(result: AnalysisResult): DiffEntry[] {
	const names = new Set<string>();
	const addProperties = (properties: readonly ObjCProperty[] = []) => {
		for (const { name, attributes } of properties) names.add(name).add(attributes);
	};
	for (const cls of result.objc.classes) {
		names.add(cls.name);
		addProperties(cls.properties);
		for (const ivar of cls.ivars ?? []) names.add(ivar.name);
	}
	for (const category of result.objc.categories) {
		names.add(category.name);
		addProperties(category.properties);
	}
	for (const protocol of result.objc.protocolDetails) {
		names.add(protocol.name);
		addProperties(protocol.properties);
	}
	for (const type of result.swift.types) {
		names.add(type.name);
		for (const field of type.fields) names.add(field.name);
	}
	return result.strings.map(({ value, sectionSource }) => {
		const isName = names.has(value) || sectionSource.split(", ").every((source) => METADATA_SECTIONS.has(source));
		return { kind: isName ? "name" : "string", name: value, isKindIncidental: true };
	});
}

function hookEntries({ hooks }: AnalysisResult): DiffEntry[] {
	return [
		...hooks.frameworks.map((name) => ({ kind: "framework", name })),
		...hooks.targetBundles.map((name) => ({ kind: "target bundle", name: String(name) })),
		...hooks.hookedClasses.map((name) => ({ kind: "hooked class", name })),
		...hooks.hookSymbols.map((name) => ({ kind: "hook symbol", name }))
	];
}

/** Findings with those that differ only in where they are found taken as one. */
export function findingEntries(findings: AnalysisResult["security"]["findings"]): DiffEntry[] {
	const unique = new Map<string, DiffEntry>();
	for (const { category, message, evidence, severity, source } of findings) {
		const key = canonical([category, message, evidence, severity, source ?? ""]);
		if (unique.has(key)) continue;
		// Some messages count things
		const slot = message.replace(/\d+/g, "#");
		unique.set(key, { kind: category, name: message, value: { severity, evidence }, source, slot });
	}
	return [...unique.values()];
}

function sizeEntries({ size }: AnalysisResult): DiffEntry[] {
	return [
		{ kind: "total", name: "Binary", value: size.binarySize },
		...size.segments.map((segment) => ({ kind: "segment", name: segment.name, value: segment.fileSize })),
		...size.modules.map((module) => ({
			kind: module.kind === "unattributed" ? "module" : `${module.kind} module`,
			name: module.name,
			value: module.size
		}))
	];
}

const objcMethods = (kind: string, sign: string, methods: readonly ObjCMethod[]): TypeMember[] =>
	methods.map((method) => ({
		kind,
		name: method.selector && `${method._isClassMethod ? "+" : sign}${method.selector}`,
		type: method.signature
	}));

const objcProperties = (properties: readonly ObjCProperty[] = []): TypeMember[] =>
	properties.map((property) => ({
		kind: "property",
		name: property.name,
		type: [property.type, ...property.attributeList].join(", ")
	}));

const conformances = (protocols: readonly string[] = []): TypeMember[] =>
	protocols.map((name) => ({ kind: "protocol", name }));

function objcTypes({ objc }: AnalysisResult): SnapshotType[] {
	const type = (label: string, name: string, members: TypeMember[]): SnapshotType => ({
		section: "objc",
		kind: `objc ${label}`,
		label,
		name,
		swiftPath: runtimeNamePath(name),
		members
	});
	return [
		...objc.classes.map((cls) =>
			type("class", cls.name, [
				...(cls.superclass ? [{ kind: "superclass", name: cls.superclass }] : []),
				...conformances(cls.protocols),
				...(cls.ivars ?? []).map((ivar) => ({
					kind: "ivar",
					name: ivar.name,
					type: ivar.type,
					offset: ivar.offset,
					isOrdered: true
				})),
				...objcProperties(cls.properties),
				...objcMethods("method", "-", cls.methods)
			])
		),
		...objc.categories.map((category) =>
			type("category", `${category.className} (${category.name})`, [
				...conformances(category.protocols),
				...objcProperties(category.properties),
				...objcMethods("method", "-", category.methods)
			])
		),
		...objc.protocolDetails.map((protocol) =>
			type("protocol", protocol.name, [
				...conformances(protocol.protocols),
				...objcProperties(protocol.properties),
				...objcMethods("method", "-", protocol.instanceMethods),
				...objcMethods("method", "+", protocol.classMethods),
				...objcMethods("optional method", "-", protocol.optionalInstanceMethods),
				...objcMethods("optional method", "+", protocol.optionalClassMethods)
			])
		)
	];
}

function swiftMethod(method: SwiftMethod): TypeMember {
	const kind = method.kind ?? "method";
	// A stripped binary only gives the vtable slot, which moves whenever a method is added
	if (method.symbol !== undefined || !method.name.startsWith("vtable[")) return { kind, name: method.name };
	return {
		kind,
		name: "",
		type: [method.instance ? "instance" : "type", method.async ? "async" : ""].join(" ").trim()
	};
}

function swiftTypeMembers(type: SwiftType): TypeMember[] {
	return [
		...(type.superclass ? [{ kind: "superclass", name: type.superclass }] : []),
		...conformances(type.protocols),
		...(type.generic ? [{ kind: "trait", name: "generic" }] : []),
		...type.fields.map((field) => ({
			kind: type.kind === "enum" ? "case" : "property",
			name: field.name,
			type: `${field.indirect ? "indirect " : ""}${field.type ?? ""}`,
			offset: field.offset,
			isOrdered: true
		})),
		...(type.methods ?? []).map(swiftMethod)
	];
}

function swiftTypes({ swift }: AnalysisResult): SnapshotType[] {
	return [
		...swift.types.map(
			(type): SnapshotType => ({
				section: "swift",
				kind: `swift ${type.kind}`,
				label: type.kind,
				name: type.fullName,
				instanceSize: type.instanceSize,
				members: swiftTypeMembers(type)
			})
		),
		...swift.protocols.map(
			(protocol): SnapshotType => ({
				section: "swift",
				kind: "swift protocol",
				label: "protocol",
				name: protocol.fullName,
				members: (protocol.requirements ?? []).map((requirement) => ({
					kind: requirement.kind,
					name: requirement.name ?? "",
					type: [
						requirement.instance ? "instance" : "",
						requirement.async ? "async" : "",
						requirement.defaultImplementation ? "with default" : ""
					]
						.filter(Boolean)
						.join(" "),
					isOrdered: true
				}))
			})
		)
	];
}

/** Conformances of types from elsewhere. Those of the binary's own types are listed on the types. */
function foreignConformances({ swift }: AnalysisResult): DiffEntry[] {
	const own = new Set(swift.types.map((type) => type.fullName));
	return swift.conformances
		.filter((conformance) => !own.has(conformance.typeName))
		.map(({ typeName, protocolName }) => ({ kind: "conformance", name: `${typeName}: ${protocolName}` }));
}

/** Reduce a binary's result to what `sections` compare. */
export function snapshotBinary(
	result: AnalysisResult,
	sections: readonly SectionName[],
	architectures: readonly string[]
): BinarySnapshot {
	const has = (section: SectionName) => sections.includes(section);
	const needsTypes = sections.some((section) => NAMING_SECTIONS.has(section));
	const entries: BinarySnapshot["entries"] = {};
	if (has("overview")) entries.overview = overviewEntries(result, architectures);
	if (has("headers")) entries.headers = headerEntries(result);
	if (has("libraries")) {
		entries.libraries = result.libraries.map(({ name, currentVersion, compatVersion, weak }) => ({
			kind: "library",
			name,
			value: { version: currentVersion, compatibility: compatVersion, weak }
		}));
	}
	if (has("strings")) entries.strings = stringEntries(result);
	if (has("symbols")) {
		entries.symbols = result.symbols.map(({ name, demangled, type }) =>
			demangled === undefined
				? // The compiler numbers blocks and other local symbols in order
					{ kind: type, name: type === "local" ? name.replace(/\.\d+$/, "") : name }
				: { kind: type, name: demangled, symbol: name }
		);
	}
	if (has("swift")) entries.swift = foreignConformances(result);
	if (has("hooks")) entries.hooks = hookEntries(result);
	if (has("security")) entries.security = findingEntries(result.security.findings);
	if (has("size")) entries.size = sizeEntries(result);
	return {
		isEncrypted: (result.overview.encryptionInfo?.cryptid ?? 0) !== 0,
		entries,
		types: needsTypes ? [...objcTypes(result), ...swiftTypes(result)] : [],
		entitlements: has("entitlements") ? jsonValue(entitlementsToObject(result.entitlements)) : {}
	};
}

// ── Comparison ────────────────────────────────────────────────────────

type Identify = Pick<RenameMatches<TypeShape>, "identifyOld" | "identifyNew">;
type Rename = Identify["identifyOld"];

/** Class, category and method symbols of Objective-C, whose every name is that of a type or member. */
const OBJC_SYMBOL = /^(?:_{1,2}OBJC_|_objc_msgSend\$|_*\d*[-+]\[)/;

/**
 * An entry's name with identified names replaced, or null for an entry that does not consist of the
 * names of types and members. Free text and what quotes it, such as the evidence of a finding, must
 * never get here: replacing a word in it could make a real difference disappear.
 */
function identifyEntry(section: SectionName, { kind, name, symbol }: DiffEntry, rename: Rename): string | null {
	switch (section) {
		case "strings":
			return kind === "name" ? rename(name) : null;
		case "symbols":
			if (symbol !== undefined) return rename(name, "paths of types");
			// The number in "___24-[Foo bar]_block_invoke" is the length of what follows
			return OBJC_SYMBOL.test(name) ? rename(name.replace(/^(_+)\d+(?=[-+]\[)/, "$1")) : null;
		case "swift":
			return rename(name, "paths of types");
		case "size":
			return kind.endsWith(" module") ? rename(name) : null;
		case "hooks":
			return kind === "hooked class" ? rename(name) : null;
		default:
			return null;
	}
}

function groupBy<T>(items: readonly T[], keyOf: (item: T) => string): Map<string, T[]> {
	const groups = new Map<string, T[]>();
	for (const item of items) {
		const key = keyOf(item);
		const group = groups.get(key);
		if (group) group.push(item);
		else groups.set(key, [item]);
	}
	return groups;
}

/** Take equal items off both lists, as many as both have. What is left keeps its order. */
function cancel<T>(
	old: readonly T[],
	next: readonly T[],
	oldKey: (item: T) => string | null,
	newKey: (item: T) => string | null
): { old: T[]; new: T[]; equal: [T, T][] } {
	const available = new Map<string, T[]>();
	const leftNew = new Set(next);
	for (const item of next) {
		const key = newKey(item);
		if (key === null) continue;
		const group = available.get(key);
		if (group) group.push(item);
		else available.set(key, [item]);
	}
	for (const group of available.values()) group.reverse();
	const equal: [T, T][] = [];
	const leftOld = old.filter((item) => {
		const key = oldKey(item);
		const match = key === null ? undefined : available.get(key)?.pop();
		if (match === undefined) return true;
		equal.push([item, match]);
		leftNew.delete(match);
		return false;
	});
	return { old: leftOld, new: next.filter((item) => leftNew.has(item)), equal };
}

/** Collapse repeats of the same item into one with a count. */
function countRepeats(items: DiffItem[]): DiffItem[] {
	return [...groupBy(items, (item) => JSON.stringify(item)).values()].map((group) =>
		group.length === 1 ? group[0]! : { ...group[0]!, count: group.length }
	);
}

/** Renamed types and members to look through when comparing the entries of a section. */
interface EntryRenames {
	section: SectionName;
	matches: Identify;
}

/** Compare entries that are either there or not, or that have a value. */
export function diffEntries(
	oldEntries: readonly DiffEntry[],
	newEntries: readonly DiffEntry[],
	renames?: EntryRenames
): DiffItem[] {
	const kindOf = (entry: DiffEntry) => (entry.isKindIncidental ? "" : entry.kind);
	const content = (entry: DiffEntry, name: string) =>
		`${canonical([kindOf(entry), name, entry.source ?? ""])}${canonical(entry.value)}`;
	const exact = (entry: DiffEntry) => content(entry, entry.symbol ?? entry.name);
	let left = cancel(oldEntries, newEntries, exact, exact);

	// What only names a renamed type differently has not changed
	if (renames) {
		const { section, matches } = renames;
		const renamed = (rename: Rename) => (entry: DiffEntry) => {
			const identified = identifyEntry(section, entry, rename);
			return identified === null || identified === entry.name ? null : content(entry, identified);
		};
		left = cancel(left.old, left.new, renamed(matches.identifyOld), renamed(matches.identifyNew));
	}

	const slot = (entry: DiffEntry) =>
		canonical([entry.kind, entry.slot ?? entry.symbol ?? entry.name, entry.source ?? ""]);
	const isLone = (entries: readonly DiffEntry[]) => {
		const slots = groupBy(
			entries.filter((entry) => entry.value !== undefined),
			slot
		);
		return (entry: DiffEntry) => slots.get(slot(entry))?.length === 1;
	};
	// A value replaces another only where each version has just the one
	const isLoneOld = isLone(oldEntries);
	const isLoneNew = isLone(newEntries);
	const values = cancel(
		left.old,
		left.new,
		(entry) => (isLoneOld(entry) ? slot(entry) : null),
		(entry) => (isLoneNew(entry) ? slot(entry) : null)
	);

	const describe = ({ kind, name, symbol, source }: DiffEntry) => ({
		kind,
		name,
		...(symbol === undefined ? {} : { symbol }),
		...(source === undefined ? {} : { source })
	});
	const valueAs = (key: "before" | "after", { value }: DiffEntry) => (value === undefined ? {} : { [key]: value });
	return sortItems(
		countRepeats([
			...values.new.map(
				(entry): DiffItem => ({ change: "added", ...describe(entry), ...valueAs("after", entry) })
			),
			...values.old.map(
				(entry): DiffItem => ({ change: "removed", ...describe(entry), ...valueAs("before", entry) })
			),
			...values.equal.map(
				([old, next]): DiffItem => ({
					change: "changed",
					...describe(next),
					before: old.value,
					after: next.value
				})
			)
		])
	);
}

function isDictionary(value: PlistValue): value is { [key: string]: PlistValue } {
	return typeof value === "object" && !Array.isArray(value);
}

/** Compare plist trees, reporting the deepest value that differs under its path, e.g. "UIBackgroundModes[]". */
export function diffPlist(old: PlistValue, next: PlistValue, kind: string, path = ""): DiffItem[] {
	if (canonical(old) === canonical(next)) return [];
	if (isDictionary(old) && isDictionary(next)) {
		const keys = [...new Set([...Object.keys(old), ...Object.keys(next)])].sort();
		return keys.flatMap((key): DiffItem[] => {
			const name = path ? `${path}.${key}` : key;
			const hasOld = Object.hasOwn(old, key);
			if (!Object.hasOwn(next, key)) return [{ change: "removed", kind, name, before: old[key]! }];
			if (!hasOld) return [{ change: "added", kind, name, after: next[key]! }];
			return diffPlist(old[key]!, next[key]!, kind, name);
		});
	}
	if (Array.isArray(old) && Array.isArray(next)) {
		const left = cancel<{ value: PlistValue }>(
			old.map((value) => ({ value })),
			next.map((value) => ({ value })),
			(item) => canonical(item.value),
			(item) => canonical(item.value)
		);
		const name = `${path}[]`;
		// With one element left on each side, an edited dictionary reads better key by key
		const [before, after] = [left.old[0]?.value, left.new[0]?.value];
		const isSingle = left.old.length === 1 && left.new.length === 1 && before !== undefined && after !== undefined;
		if (isSingle && ((isDictionary(before) && isDictionary(after)) || (old.length === 1 && next.length === 1))) {
			return diffPlist(before, after, kind, name);
		}
		// Only the order differs
		return countRepeats([
			...left.new.map(({ value }): DiffItem => ({ change: "added", kind, name, after: value })),
			...left.old.map(({ value }): DiffItem => ({ change: "removed", kind, name, before: value }))
		]);
	}
	return [{ change: "changed", kind, name: path, before: old, after: next }];
}

/** `diffPlist` for data as parsed, which can hold dates and binary data. */
export function diffInfoPlist(old: AnalysisResult["infoPlist"], next: AnalysisResult["infoPlist"]): DiffItem[] {
	return sortItems(diffPlist(jsonValue(old), jsonValue(next), "key"));
}

/** A member's name; those of Swift methods are whole declarations with argument labels. */
function identifyMember({ name }: TypeMember, rename: Rename): string {
	return rename(name, name.includes(".") ? "paths of types" : "names");
}

const NAME = /[\p{L}_$][\p{L}\p{N}_$]*/gu;

/** Differences between the members of two versions of a type. */
function diffMembers(old: TypeShape, next: TypeShape, matches: RenameMatches<SnapshotType>): DiffItem[] {
	const exact = (member: TypeMember) => canonical([member.kind, member.name, member.type ?? ""]);
	const identified = (rename: Rename) => (member: TypeMember) =>
		canonical([member.kind, identifyMember(member, rename), rename(member.type ?? "")]);
	const same = cancel(old.members, next.members, exact, exact);
	const known = cancel(same.old, same.new, identified(matches.identifyOld), identified(matches.identifyNew));
	const items: DiffItem[] = [];

	const hasOwnName = ({ kind, name }: TypeMember) => name !== "" && !RELATION_KINDS.has(kind) && !name.includes(".");
	for (const [before, after] of known.equal) {
		if (before.name === after.name || !hasOwnName(before)) continue;
		items.push({ change: "renamed", kind: after.kind, name: after.name, oldName: before.name });
	}

	const named = (rename: Rename) => (member: TypeMember) =>
		member.name === "" ? null : `${member.kind} ${identifyMember(member, rename)}`;
	const retyped = cancel(known.old, known.new, named(matches.identifyOld), named(matches.identifyNew));
	for (const [before, after] of retyped.equal) {
		items.push({
			change: "changed",
			kind: after.kind,
			name: after.name,
			...(before.name !== after.name && hasOwnName(before) ? { oldName: before.name } : {}),
			before: before.type ?? "",
			after: after.type ?? ""
		});
	}

	// In obfuscated code, members whose names are gone and that look the same without them
	const oldNames = new Set(old.members.map((member) => member.name));
	const newNames = new Set(next.members.map((member) => member.name));
	const nameless = (rename: Rename) => (member: TypeMember) => {
		const own = new Set(member.name.match(NAME));
		const type = (member.type ?? "").replace(NAME, (name) => (own.has(name) ? "?" : name));
		return canonical([member.kind, rename(type), /^[-+]/.exec(member.name)?.[0] ?? ""]);
	};
	const isHidden = (member: TypeMember, others: ReadonlySet<string>) =>
		matches.isObfuscated && hasOwnName(member) && !others.has(member.name);
	const hiddenOld = groupBy(
		retyped.old.filter((member) => isHidden(member, newNames)),
		nameless(matches.identifyOld)
	);
	const hiddenNew = groupBy(
		retyped.new.filter((member) => isHidden(member, oldNames)),
		nameless(matches.identifyNew)
	);
	const unpaired = new Set<TypeMember>();
	for (const [key, before] of hiddenOld) {
		const after = hiddenNew.get(key);
		// One of each is left out here: it was not taken for a rename for a reason
		if (!after || after.length !== before.length || before.length === 1) continue;
		for (const member of [...before, ...after]) unpaired.add(member);
		const kind = after[0]!.kind;
		items.push({
			change: "unpaired",
			kind,
			name: "same signature",
			count: after.length,
			oldNames: before.map((member) => member.name).sort(),
			newNames: after.map((member) => member.name).sort()
		});
	}

	const single = (change: "added" | "removed", member: TypeMember): DiffItem => ({
		change,
		kind: member.kind,
		name: member.name,
		...(member.type ? { [change === "added" ? "after" : "before"]: member.type } : {})
	});
	const isLeft = (member: TypeMember) => !unpaired.has(member);
	items.push(
		...countRepeats([
			...retyped.new.filter(isLeft).map((member) => single("added", member)),
			...retyped.old.filter(isLeft).map((member) => single("removed", member))
		])
	);
	return sortItems(items);
}

/** What a type holds, e.g. "2 properties, 1 protocol"; for types with nothing better to tell them by. */
function describeShape(type: TypeShape): string {
	const counts = groupBy(type.members, (member) => member.kind);
	if (counts.size === 0) return "no members";
	return [...counts]
		.map(([kind, members]) => {
			const many = kind === "property" ? "properties" : kind === "superclass" ? "superclasses" : `${kind}s`;
			return `${members.length} ${plural(members.length, kind, many)}`;
		})
		.sort()
		.join(", ");
}

function typeNames(types: readonly SnapshotType[]): string[] {
	return types.map((type) => type.name).sort();
}

/** Comparisons made to pair up types of one name. Real binaries have a handful of each. */
const MAX_PAIRINGS = 2500;

/** Pair up types that share a name, most alike first. */
function closestPairs(
	old: readonly SnapshotType[],
	next: readonly SnapshotType[],
	matches: RenameMatches<SnapshotType>,
	content: (type: SnapshotType, rename: Rename) => string
): [SnapshotType, SnapshotType][] {
	if (old.length === 0 || next.length === 0) return [];
	const byContent = (types: readonly SnapshotType[], rename: Rename) =>
		types.map((type) => ({ type, text: content(type, rename) })).sort((a, b) => (a.text < b.text ? -1 : 1));
	const oldTypes = byContent(old, matches.identifyOld);
	const newTypes = byContent(next, matches.identifyNew);
	if (old.length * next.length > MAX_PAIRINGS) {
		// Every pair is still compared, so this can only make for more differences, not hide any
		return oldTypes.slice(0, next.length).map(({ type }, i) => [type, newTypes[i]!.type]);
	}
	const candidates = oldTypes
		.flatMap((a) =>
			newTypes.map((b) => ({
				a: a.type,
				b: b.type,
				differences: totalMembers(diffMembers(a.type, b.type, matches)),
				order: [a.text, b.text].sort().join()
			}))
		)
		.sort((x, y) => x.differences - y.differences || (x.order < y.order ? -1 : 1));
	const used = new Set<SnapshotType>();
	return candidates.flatMap(({ a, b }): [SnapshotType, SnapshotType][] => {
		if (used.has(a) || used.has(b)) return [];
		used.add(a).add(b);
		return [[a, b]];
	});
}

/** Compare the types of one language. */
function diffTypes(
	section: "objc" | "swift",
	old: BinarySnapshot,
	next: BinarySnapshot,
	matches: RenameMatches<SnapshotType>
): DiffItem[] {
	const inSection = (type: SnapshotType | undefined) => type?.section === section;
	const items: DiffItem[] = [];

	const single = (change: "added" | "removed", type: SnapshotType) =>
		items.push({ change, kind: type.label, name: type.name });
	const compare = (before: SnapshotType, after: SnapshotType) => {
		const members = diffMembers(before, after, matches);
		if (before.name !== after.name) {
			items.push({
				change: "renamed",
				kind: after.label,
				name: after.name,
				oldName: before.name,
				...(members.length > 0 ? { members } : {})
			});
		} else if (members.length > 0) {
			items.push({ change: "changed", kind: after.label, name: after.name, members });
		}
	};

	// Several types can share a name: private ones, and protocols each image has a copy of
	const key = (type: SnapshotType) => `${type.kind} ${type.name}`;
	const oldByName = groupBy(old.types.filter(inSection), key);
	const newByName = groupBy(next.types.filter(inSection), key);
	const content = (type: SnapshotType, rename: Rename) =>
		canonical(
			type.members
				.map((member) => `${member.kind} ${identifyMember(member, rename)}: ${rename(member.type ?? "")}`)
				.sort()
		);
	for (const [name, before] of oldByName) {
		const after = newByName.get(name);
		if (!after) continue;
		if (before.length === 1 && after.length === 1) {
			compare(before[0]!, after[0]!);
			continue;
		}
		const left = cancel(
			before,
			after,
			(type) => content(type, matches.identifyOld),
			(type) => content(type, matches.identifyNew)
		);
		for (const [a, b] of left.equal) compare(a, b);
		// Pair the closest of what is left, then whatever remains was added or removed
		const used = new Set<SnapshotType>();
		for (const [a, b] of closestPairs(left.old, left.new, matches, content)) {
			used.add(a).add(b);
			compare(a, b);
		}
		for (const type of left.old) if (!used.has(type)) single("removed", type);
		for (const type of left.new) if (!used.has(type)) single("added", type);
	}

	for (const pair of matches.pairs) if (inSection(pair.new)) compare(pair.old, pair.new);
	for (const type of matches.removed) if (inSection(type)) single("removed", type);
	for (const type of matches.added) if (inSection(type)) single("added", type);
	for (const group of matches.groups) {
		const sample = group.new[0]!;
		if (!inSection(sample)) continue;
		items.push({
			change: "unpaired",
			kind: sample.label,
			name: describeShape(sample),
			count: group.new.length,
			oldNames: typeNames(group.old),
			newNames: typeNames(group.new)
		});
	}
	for (const group of matches.uneven) {
		const sample = group.new[0]!;
		if (!inSection(sample)) continue;
		const names = { oldNames: typeNames(group.old), newNames: typeNames(group.new) };
		const surplus = group.new.length - group.old.length;
		const base = { kind: sample.label, name: describeShape(sample), ...names };
		items.push(
			{ change: "unpaired", ...base, count: Math.min(group.old.length, group.new.length) },
			{ change: surplus > 0 ? "added" : "removed", ...base, count: Math.abs(surplus) }
		);
	}
	return sortItems(countRepeats(items));
}

function totalMembers(items: readonly DiffItem[]): number {
	return items.reduce((total, item) => total + (item.count ?? 1), 0);
}

const CHANGE_ORDER = new Map(DIFF_CHANGES.map((change, index) => [change, index]));

export function sortItems(items: DiffItem[]): DiffItem[] {
	const compare = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
	return items.sort(
		(a, b) =>
			CHANGE_ORDER.get(a.change)! - CHANGE_ORDER.get(b.change)! ||
			compare(a.kind, b.kind) ||
			compare(a.name, b.name)
	);
}

function sizeDelta({ before, after }: DiffItem): number {
	return Math.abs(Number(after ?? 0) - Number(before ?? 0));
}

export function sectionOf(section: SectionName, items: DiffItem[]): DiffSection {
	return { section, counts: countItems(items), items };
}

function skipReason(section: SectionName, old: BinarySnapshot, next: BinarySnapshot): string | null {
	if (!old.isEncrypted && !next.isEncrypted) return null;
	const which =
		old.isEncrypted && next.isEncrypted ? "Both versions are" : `The ${old.isEncrypted ? "old" : "new"} version is`;
	if (ENCRYPTED_SECTIONS.has(section)) return `${which} encrypted, so there is nothing to read here`;
	if (DERIVED_SECTIONS.has(section) && old.isEncrypted !== next.isEncrypted) {
		return `${which} encrypted, so this would list what could not be read as missing`;
	}
	return null;
}

/** Compare two versions of a binary section by section, so that the caller can pause between them. */
export function* diffBinarySnapshots(
	old: BinarySnapshot,
	next: BinarySnapshot,
	sections: readonly SectionName[]
): Generator<DiffSection> {
	let matches: RenameMatches<SnapshotType> | null = null;
	for (const section of binaryDiffSections(sections)) {
		const skipped = skipReason(section, old, next);
		if (skipped) {
			yield { ...sectionOf(section, []), skipped };
			continue;
		}
		// Nothing to match by when either side's metadata is encrypted
		const canMatch = NAMING_SECTIONS.has(section) && !old.isEncrypted && !next.isEncrypted;
		if (canMatch) matches ??= matchRenamedTypes(old.types, next.types);
		const items =
			section === "entitlements"
				? diffPlist(old.entitlements, next.entitlements, "entitlement")
				: diffEntries(
						old.entries[section] ?? [],
						next.entries[section] ?? [],
						matches ? { section, matches } : undefined
					);
		if (matches && (section === "objc" || section === "swift")) {
			items.push(...diffTypes(section, old, next, matches));
			sortItems(items);
		}
		if (section === "size") items.sort((a, b) => sizeDelta(b) - sizeDelta(a));
		yield sectionOf(section, items);
	}
}
