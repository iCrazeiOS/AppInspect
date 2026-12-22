/**
 * Renamed type matching.
 *
 * An obfuscator gives a type a different name in every build, so a comparison by name
 * reports it as removed and added. This pairs such types by what the renaming leaves
 * alone: field types and layout, conformances, method signatures, names that survive,
 * and how already identified types refer to them.
 *
 * Names that exist on one side only are hidden before shapes are compared. Each pair
 * found gets a label shared by both sides, which then shows through in every shape that
 * mentions it, so matching repeats until nothing more is found. A shape shared by several
 * types is never guessed at, and neither is the order types are declared in, which
 * obfuscators shuffle.
 *
 * In an ordinary update most types missing from one side were really added or removed, and
 * a new screen easily has the shape of an old one. So only names nothing else has count as
 * evidence then, unless enough of the missing types pair up to show an obfuscator at work.
 */

import { createHash } from "node:crypto";

/** One part of a type: a stored property, method, conformance and so on. */
export interface TypeMember {
	kind: string;
	/** Empty when the binary does not name it. */
	name: string;
	/** Declared type or signature, which can mention other types. */
	type?: string;
	/** Set for members kept in layout order, whose position therefore identifies them. */
	isOrdered?: boolean;
	/** Byte offset. Evidence for matching only; never reported as a difference. */
	offset?: number;
}

export interface TypeShape {
	kind: string;
	name: string;
	/** Swift path of an Objective-C class that Swift declares, e.g. "App.Foo" for "_TtC3App3Foo". */
	swiftPath?: string;
	instanceSize?: number;
	members: TypeMember[];
}

/**
 * What a text can refer to by a bare name. In "App.Foo.bar(baz: App.Qux)" the types and their members
 * are paths, and "baz" is only an argument label that a member may happen to be called too.
 */
export type NameScope = "names" | "paths of types";

export interface RenameMatches<T extends TypeShape> {
	pairs: { old: T; new: T }[];
	/** Types on both sides that share a shape, as many of each, with nothing to tell them apart. */
	groups: { old: T[]; new: T[] }[];
	/** Shapes with more types on one side than the other, so some were added or removed; which ones is unknown. */
	uneven: { old: T[]; new: T[] }[];
	added: T[];
	removed: T[];
	/** Whether names throughout were replaced, as an obfuscator does. */
	isObfuscated: boolean;
	/**
	 * A name, signature or type of the older version with each identified name replaced by what both
	 * sides call it. Not for free text: a word in a URL is no mention of the member of that name.
	 */
	identifyOld(text: string, scope?: NameScope): string;
	identifyNew(text: string, scope?: NameScope): string;
}

/** What a shape must contain before being the only one of its kind says anything. See `Shape.evidence`. */
const MIN_EVIDENCE = 3;
/** The same for a type that changed as well, and the share of members its two versions must have in common. */
const MIN_CHANGED_EVIDENCE = 6;
const MIN_SIMILARITY = 0.6;
/** The same without signs of an obfuscator, counting only what `Side.specificEvidence` does. */
const MIN_SPECIFIC_EVIDENCE = 3;
/**
 * Signs of an obfuscator: this many types renamed, making up this share of the types missing from
 * one side, which in turn make up this share of all types.
 */
const MIN_OBFUSCATED_PAIRS = 8;
const MIN_PAIRED_SHARE = 0.25;
const MIN_MISSING_SHARE = 0.1;
/** Top-level types that must share their names for one module to be taken for another, renamed. */
const MIN_MODULE_TYPES = 3;
const MAX_ROUNDS = 16;

const HIDDEN = "?";
/** An identifier or dotted path such as "App.Foo.Bar". */
const NAME_PATH = /[\p{L}_$][\p{L}\p{N}_$]*(?:\.[\p{L}_$][\p{L}\p{N}_$]*)*/gu;
/** What compilers put in front of a name: ivar, property attribute and Objective-C metadata symbol prefixes. */
const NAME_PREFIXES = [
	...["_OBJC_CLASS_$_", "_OBJC_METACLASS_$_", "_OBJC_IVAR_$_", "_OBJC_PROTOCOL_$_", "_OBJC_EHTYPE_$_"],
	...["__OBJC_CLASS_RO_$_", "__OBJC_METACLASS_RO_$_", "__OBJC_CLASS_PROTOCOLS_$_", "__OBJC_CLASSLIST_REFERENCES_$_"],
	...["__OBJC_PROTOCOL_$_", "__OBJC_LABEL_PROTOCOL_$_", "__OBJC_PROTOCOL_REFERENCE_$_"],
	...["__OBJC_$_INSTANCE_METHODS_", "__OBJC_$_CLASS_METHODS_", "__OBJC_$_INSTANCE_VARIABLES_"],
	...["__OBJC_$_PROP_LIST_", "__OBJC_$_CLASS_PROP_LIST_", "__OBJC_$_CATEGORY_"],
	...["__OBJC_$_CATEGORY_INSTANCE_METHODS_", "__OBJC_$_CATEGORY_CLASS_METHODS_"],
	...["__OBJC_CATEGORY_PROTOCOLS_$_", "__OBJC_$_PROTOCOL_REFS_", "__OBJC_$_PROTOCOL_METHOD_TYPES_"],
	...["__OBJC_$_PROTOCOL_INSTANCE_METHODS_", "__OBJC_$_PROTOCOL_CLASS_METHODS_"],
	...["__OBJC_$_PROTOCOL_INSTANCE_METHODS_OPT_", "__OBJC_$_PROTOCOL_CLASS_METHODS_OPT_"],
	...["_objc_msgSend$", "V_", "V", "_"]
];
/** Joins class and category in a metadata symbol. */
const CATEGORY_SEPARATOR = "_$_";
/** Longer names are left alone. Nobody writes them, and a crafted one must not cost much. */
const MAX_NAME_LENGTH = 2048;

/**
 * Names from Apple's frameworks. No obfuscator can rename these, so one that is on one side only
 * is a real difference and not hidden.
 */
const SYSTEM_MODULES = new Set([
	...["Swift", "_Concurrency", "_StringProcessing", "Foundation", "CoreFoundation", "CoreGraphics", "Dispatch"],
	...["ObjectiveC", "Darwin", "os", "UIKit", "AppKit", "SwiftUI", "SwiftUICore", "Combine", "Observation", "Network"],
	...["AVFoundation", "CoreMedia", "CoreVideo", "CoreImage", "CoreML", "Vision", "Metal", "MetalKit", "QuartzCore"],
	...["Security", "CryptoKit", "CoreNFC", "CoreLocation", "CoreData", "SwiftData", "WebKit", "StoreKit", "AppIntents"]
]);
const SYSTEM_CLASS = /^(?:NS|UI|CG|CA|CF|CI|CL|CM|CN|CV|AV|WK|MTL|MTK|PH|MK|SK|LA|VN|NFC|OS_)[A-Z_]/;

/** Members that so many unrelated types have that sharing them says nothing. */
const COMMON_MEMBERS = new Set([
	...["init", "initWithCoder", "initWithFrame", "initWithNibName:bundle", "dealloc", "load", "initialize", "new"],
	...["viewDidLoad", "loadView", "viewWillAppear", "viewDidAppear", "viewWillDisappear", "viewDidDisappear"],
	...[
		"viewWillLayoutSubviews",
		"viewDidLayoutSubviews",
		"layoutSubviews",
		"awakeFromNib",
		"drawRect",
		"prepareForReuse"
	],
	...["body", "main", "start", "stop", "run", "execute", "cancel", "reset", "update", "delegate", "dataSource"],
	...[
		"id",
		"identifier",
		"name",
		"title",
		"type",
		"value",
		"key",
		"data",
		"state",
		"status",
		"kind",
		"count",
		"index"
	],
	...[
		"description",
		"debugDescription",
		"hash",
		"isEqual",
		"rawValue",
		"error",
		"url",
		"URL",
		"date",
		"text",
		"message"
	],
	...["view", "label", "button", "image", "imageView", "tableView", "window", "shared", "sharedInstance", "none"],
	...["encodeWithCoder", "copyWithZone", "supportsSecureCoding", "cxx_destruct", "superclass", "completion", "queue"]
]);

/** A setter's selector, or a name that looks like one. */
const IS_SETTER = /^set\P{Ll}/u;

/** Swift path in an Objective-C runtime name, e.g. "_TtCV3App3Foo3Bar"; undefined for other names. */
export function runtimeNamePath(name: string): string | undefined {
	// Some obfuscators strip the "_Tt" that marks a mangled name
	const kinds = /^(?:_Tt)?[CVOP]+(?=\d)/.exec(name);
	if (!kinds) return undefined;
	const parts: string[] = [];
	let position = kinds[0].length;
	while (position < name.length) {
		// A private declaration is preceded by a hash of its file
		const discriminator = /^P33_[0-9A-F]{32}/.exec(name.slice(position));
		if (discriminator) position += discriminator[0].length;
		const length = /^\d+/.exec(name.slice(position))?.[0];
		if (!length) break;
		position += length.length;
		const part = name.slice(position, position + Number(length));
		if (part.length !== Number(length)) return undefined;
		parts.push(part);
		position += part.length;
	}
	if (parts.length < 2 || !/^_?$/.test(name.slice(position))) return undefined;
	return parts.join(".");
}

function lowerFirst(text: string): string {
	return text.charAt(0).toLowerCase() + text.slice(1);
}

/** The last part of a dotted path. */
function lastName(path: string): string {
	return path.slice(path.lastIndexOf(".") + 1);
}

type Resolve = (name: string) => string | undefined;

/** Replace the length-prefixed names in a mangled one. Null when none of them resolves. */
function resolveMangled(name: string, resolve: Resolve): string | null {
	if (!/^(?:_Tt|[CVOP])[A-Z]*\d/.test(name)) return null;
	const digits = /[1-9]\d*/y;
	let result = "";
	let hasResolved = false;
	for (let i = 0; i < name.length; ) {
		digits.lastIndex = i;
		const length = digits.exec(name)?.[0];
		const start = i + (length?.length ?? 0);
		const end = start + Number(length);
		if (!length || end > name.length) {
			result += name[i++];
			continue;
		}
		const part = name.slice(start, end);
		const inner = resolve(part);
		hasResolved ||= inner !== undefined;
		result += `${(inner ?? part).length}${inner ?? part}`;
		i = end;
	}
	return hasResolved ? result : null;
}

/** A name without compiler prefixes: itself, a setter, or a mangled name. */
function resolveBare(name: string, resolve: Resolve): string | null {
	const direct = resolve(name);
	if (direct !== undefined) return direct;
	if (IS_SETTER.test(name)) {
		const property = name.slice(3);
		const inner = resolve(property) ?? resolve(lowerFirst(property));
		if (inner !== undefined) return `set${inner.charAt(0).toUpperCase()}${inner.slice(1)}`;
	}
	return resolveMangled(name, resolve);
}

/**
 * Apply `resolve` to an identifier, looking through a compiler prefix, setter names and
 * mangled names to the identifiers inside. Null when nothing resolves.
 */
function resolveInside(name: string, resolve: Resolve): string | null {
	if (name.length > MAX_NAME_LENGTH) return resolve(name) ?? null;
	const bare = resolveBare(name, resolve);
	if (bare !== null) return bare;
	for (const prefix of NAME_PREFIXES) {
		if (!name.startsWith(prefix) || name.length === prefix.length) continue;
		const rest = name.slice(prefix.length);
		const inner = resolveBare(rest, resolve);
		if (inner !== null) return prefix + inner;
		if (!prefix.startsWith("__OBJC_") || !rest.includes(CATEGORY_SEPARATOR)) continue;
		const parts = rest.split(CATEGORY_SEPARATOR).map((part) => ({ part, inner: resolveBare(part, resolve) }));
		if (parts.every((part) => part.inner === null)) continue;
		return prefix + parts.map((part) => part.inner ?? part.part).join(CATEGORY_SEPARATOR);
	}
	return null;
}

/** Text cut into literal pieces and the name paths between them. */
interface Template {
	literals: string[];
	paths: string[];
}

function parseTemplate(text: string): Template {
	const literals: string[] = [];
	const paths: string[] = [];
	let position = 0;
	for (const match of text.matchAll(NAME_PATH)) {
		literals.push(text.slice(position, match.index));
		paths.push(match[0]);
		position = match.index + match[0].length;
	}
	literals.push(text.slice(position));
	return { literals, paths };
}

interface MemberTemplate {
	member: TypeMember;
	name: Template;
	type: Template;
	/** Position among the members of its kind, when that is meaningful. */
	position: number | null;
}

interface Node<T extends TypeShape> {
	type: T;
	/** Path other types refer to it by. */
	path: string;
	members: MemberTemplate[];
	/** Shared by both sides once identified. */
	label: string | null;
	/** Members of other types that mention this one. */
	uses: { user: Node<T>; member: MemberTemplate; at: number; isInName: boolean }[];
}

interface Shape {
	/** Members as they appear with unknown names hidden. */
	members: string[];
	/**
	 * How much the shape has to say: one for each stored property, case, method and requirement,
	 * and one for each distinct name in it that is known. An empty struct scores 0 and a lone
	 * property of a known type 2; two types that merely both look like that are no evidence of
	 * a rename, however unique they are.
	 */
	evidence: number;
}

/** Members that only relate the type to another one, so count for the name they mention and not for themselves. */
export const RELATION_KINDS = new Set(["superclass", "protocol", "trait"]);

function digest(parts: readonly string[]): string {
	return createHash("sha1").update(parts.join("\u0001")).digest("base64");
}

/** What a member is about: a property's name for its accessors and ivar, a selector without its last colon. */
function subjectOf(name: string): string {
	const bare = name.replace(/^[-+._]+/, "").replace(/:$/, "");
	return IS_SETTER.test(bare) ? lowerFirst(bare.slice(3)) : bare;
}

class Side<T extends TypeShape> {
	readonly nodes: Node<T>[];
	readonly names = new Set<string>();
	private readonly byPath = new Map<string, Node<T>>();
	/** Members and other bare names identified along the way. */
	private readonly nameLabels = new Map<string, string>();
	/** Names present on both sides. */
	private known: ReadonlySet<string> = new Set();
	/** Member names by subject → the only type with one, or null when several have it. */
	private readonly owners = new Map<string, string | null>();

	constructor(types: readonly T[]) {
		this.nodes = types.map((type) => {
			const positions = new Map<string, number>();
			const members = type.members.map((member): MemberTemplate => {
				const position = positions.get(member.kind) ?? 0;
				positions.set(member.kind, position + 1);
				return {
					member,
					name: parseTemplate(member.name),
					type: parseTemplate(member.type ?? ""),
					position: member.isOrdered ? position : null
				};
			});
			return { type, path: type.swiftPath ?? type.name, members, label: null, uses: [] };
		});
		for (const node of this.nodes) {
			// An Objective-C class that Swift declares is the same type; the Swift side describes it better
			if (node.type.swiftPath === undefined || !this.byPath.has(node.path)) this.byPath.set(node.path, node);
			this.addNames(node.path);
			for (const { member, name, type } of node.members) {
				if (!RELATION_KINDS.has(member.kind) && member.name !== "") {
					const subject = subjectOf(member.name);
					const owner = this.owners.get(subject);
					this.owners.set(subject, owner === undefined || owner === node.path ? node.path : null);
				}
				for (const path of name.paths) this.addNames(path);
				for (const path of type.paths) this.addNames(path);
			}
		}
		for (const user of this.nodes) {
			for (const member of user.members) {
				member.name.paths.forEach((path, at) => {
					this.resolve(path)?.node.uses.push({ user, member, at, isInName: true });
				});
				member.type.paths.forEach((path, at) => {
					this.resolve(path)?.node.uses.push({ user, member, at, isInName: false });
				});
			}
		}
	}

	private addNames(path: string): void {
		for (const name of path.split(".")) this.names.add(name);
	}

	/** Names used here that belong to the system. */
	systemNames(): string[] {
		const found: string[] = [];
		const collect = (path: string) => {
			const names = path.split(".");
			if (names.length > 1 ? SYSTEM_MODULES.has(names[0]!) : SYSTEM_CLASS.test(path) && !this.byPath.has(path)) {
				found.push(...names);
			}
		};
		for (const { members } of this.nodes) {
			for (const { name, type } of members) for (const path of [...name.paths, ...type.paths]) collect(path);
		}
		return found;
	}

	setKnownNames(known: ReadonlySet<string>): void {
		this.known = known;
	}

	/** The type a path starts with, preferring the most deeply nested one. */
	private resolve(path: string, isLabelled = false): { node: Node<T>; end: number } | null {
		if (path.length > MAX_NAME_LENGTH) return null;
		for (let end = path.length; end > 0; end = path.lastIndexOf(".", end - 1)) {
			const node = this.byPath.get(path.slice(0, end));
			if (node && (!isLabelled || node.label !== null)) return { node, end };
		}
		return null;
	}

	/** Label every type at the node's path: a class can be described by both Swift and Objective-C metadata. */
	label(node: Node<T>, label: string): void {
		node.label ??= label;
		const main = this.byPath.get(node.path);
		if (main) main.label ??= label;
	}

	hasLabel(node: Node<T>): boolean {
		return node.label !== null || (this.byPath.get(node.path)?.label ?? null) !== null;
	}

	/** Give a hidden bare name a label, unless it already stands for something. */
	labelHiddenName(name: string, label: string): void {
		if (this.isHiddenName(name)) this.nameLabels.set(name, label);
	}

	isHiddenName(name: string): boolean {
		return this.showName(name, HIDDEN) === HIDDEN;
	}

	private showName(name: string, unknown: string): string {
		if (this.known.has(name)) return name;
		const shown = resolveInside(name, (inner) => (this.known.has(inner) ? inner : this.nameLabels.get(inner)));
		return shown ?? unknown;
	}

	/** A path with labels in place of identified names, and any name the other side lacks hidden. */
	show(path: string, isHiding = true): string {
		const showNames = (names: string) =>
			names
				.split(".")
				.map((name) => this.showName(name, isHiding ? HIDDEN : name))
				.join(".");
		const found = this.resolve(path, true);
		if (!found) return showNames(path);
		// A name both sides have needs no label to be recognised
		const isKept = found.node.label!.startsWith("=");
		const start = isKept && !isHiding ? path.slice(0, found.end) : found.node.label!;
		return found.end === path.length ? start : `${start}.${showNames(path.slice(found.end + 1))}`;
	}

	identify(text: string, scope: NameScope = "names"): string {
		return text.replace(NAME_PATH, (path) =>
			scope === "names" || this.resolve(path, true) ? this.show(path, false) : path
		);
	}

	private showTemplate({ literals, paths }: Template, seen: Set<string> | null): string {
		let text = literals[0]!;
		for (let i = 0; i < paths.length; i++) {
			const shown = this.show(paths[i]!);
			if (seen && !shown.endsWith(HIDDEN)) seen.add(shown);
			text += shown + literals[i + 1]!;
		}
		return text;
	}

	showMember(template: MemberTemplate, hasLayout: boolean, seen: Set<string> | null = null): string {
		const { member, position } = template;
		const text = `${member.kind} ${this.showTemplate(template.name, seen)}: ${this.showTemplate(template.type, seen)}`;
		const placed = position === null ? text : `${position} ${text}`;
		return hasLayout && member.offset !== undefined ? `${placed} @${member.offset}` : placed;
	}

	/** The node's enclosing type or module. */
	private showScope(node: Node<T>): string {
		const dot = node.path.lastIndexOf(".");
		return dot === -1 ? "" : this.show(node.path.slice(0, dot));
	}

	shape(node: Node<T>, hasLayout: boolean): Shape {
		const seen = new Set<string>();
		const scope = this.showScope(node);
		if (/^[#=]/.test(scope)) seen.add(scope);
		const own = node.members.map((member) => this.showMember(member, hasLayout, seen));
		const counted = node.members.filter(({ member }) => !RELATION_KINDS.has(member.kind)).length;
		const size = hasLayout && node.type.instanceSize !== undefined ? [`size ${node.type.instanceSize}`] : [];
		return {
			members: [`${node.type.kind} in ${scope}`, ...size, ...own.sort()],
			evidence: counted + seen.size
		};
	}

	private showMemberName({ name }: MemberTemplate): string {
		return this.showTemplate(name, null);
	}

	private labelOf(node: Node<T>): string | null {
		return this.byPath.get(node.path)?.label ?? node.label;
	}

	/**
	 * Names of the node's own members that no other type of either version has, and identified types
	 * it mentions or is mentioned by. Names of the system are left out, as is everything common.
	 */
	specificEvidence(node: Node<T>, other: Side<T>): { found: Set<string>; hidden: number } {
		const found = new Set<string>();
		let hidden = 0;
		for (const { member, name, type } of node.members) {
			for (const path of [...name.paths, ...type.paths]) {
				const mentioned = this.resolve(path, true);
				if (mentioned && mentioned.node.path !== node.path) found.add(`type ${mentioned.node.label}`);
			}
			if (RELATION_KINDS.has(member.kind) || member.name === "") continue;
			if (name.paths.some((path) => this.show(path).includes(HIDDEN))) {
				hidden++;
				continue;
			}
			const subject = subjectOf(member.name);
			if (COMMON_MEMBERS.has(subject) || !this.owners.get(subject) || !other.owners.get(subject)) continue;
			found.add(`member ${subject}`);
		}
		for (const { user, member } of node.uses) {
			const label = this.labelOf(user);
			if (!label || user.path === node.path || this.showMemberName(member).includes(HIDDEN)) continue;
			found.add(`user ${label}`);
		}
		return { found, hidden };
	}

	/** How the types that mention `node` do so. `describe` names a user that is not identified yet. */
	usage(node: Node<T>, describe: (user: Node<T>) => string): { uses: string[]; evidence: number } {
		let evidence = 0;
		const uses = node.uses.map(({ user, member, at, isInName }) => {
			const label = this.labelOf(user);
			if (label) evidence++;
			return `${user.type.kind} ${label ?? describe(user)} ${isInName} ${at} ${this.showMember(member, false)}`;
		});
		return { uses: uses.sort(), evidence };
	}
}

/** Key → the only node with it, or null when several share it. */
function uniqueBy<T extends TypeShape>(
	nodes: readonly Node<T>[],
	keyOf: (node: Node<T>) => string | null
): Map<string, Node<T> | null> {
	const byKey = new Map<string, Node<T> | null>();
	for (const node of nodes) {
		const key = keyOf(node);
		if (key !== null) byKey.set(key, byKey.has(key) ? null : node);
	}
	return byKey;
}

/** Share of members in common, counting repeats. */
function similarity(a: readonly string[], b: readonly string[]): number {
	const counts = new Map<string, number>();
	for (const member of a) counts.set(member, (counts.get(member) ?? 0) + 1);
	let shared = 0;
	for (const member of b) {
		const count = counts.get(member) ?? 0;
		if (count === 0) continue;
		counts.set(member, count - 1);
		shared++;
	}
	return shared / Math.max(a.length, b.length, 1);
}

interface NodePair<T extends TypeShape> {
	old: Node<T>;
	new: Node<T>;
}

/** Orders pairs the same way whichever version is the old one. */
function byEitherName<T extends TypeShape>(a: NodePair<T>, b: NodePair<T>): number {
	const key = (pair: NodePair<T>) =>
		`${pair.old.type.kind} ${[pair.old.type.name, pair.new.type.name].sort().join(" ")}`;
	return key(a) < key(b) ? -1 : 1;
}

class Matcher<T extends TypeShape> {
	private readonly old: Side<T>;
	private readonly new: Side<T>;
	private openOld: Node<T>[] = [];
	private openNew: Node<T>[] = [];
	/** Types whose name is missing from the other side: the smaller of the two counts. */
	private readonly missing: number;
	/** Pairs found by shape with nothing left of either name. */
	private hiddenPairs = 0;
	private readonly pairs: NodePair<T>[] = [];
	private readonly kept: NodePair<T>[] = [];
	private nextLabel = 0;

	/** `isObfuscated` accepts evidence that is only convincing where names were replaced throughout. */
	constructor(
		oldTypes: readonly T[],
		newTypes: readonly T[],
		private readonly isObfuscated: boolean
	) {
		this.old = new Side(oldTypes);
		this.new = new Side(newTypes);
		const known = new Set([...this.old.names].filter((name) => this.new.names.has(name)));
		for (const side of [this.old, this.new]) for (const name of side.systemNames()) known.add(name);
		this.old.setKnownNames(known);
		this.new.setKnownNames(known);

		const key = (node: Node<T>) => `${node.type.kind} ${node.type.name}`;
		const newByName = new Map(this.new.nodes.map((node) => [key(node), node]));
		const oldNames = new Set(this.old.nodes.map(key));
		for (const node of this.old.nodes) {
			const counterpart = newByName.get(key(node));
			if (counterpart) this.kept.push({ old: node, new: counterpart });
			else this.openOld.push(node);
		}
		for (const node of this.new.nodes) if (!oldNames.has(key(node))) this.openNew.push(node);
		this.missing = Math.min(this.openOld.length, this.openNew.length);
		for (const node of [...this.old.nodes, ...this.new.nodes]) {
			if (oldNames.has(key(node)) && newByName.has(key(node))) node.label = `=${node.path}`;
		}
	}

	/** Whether what was found shows an obfuscator at work, rather than types that happen to look alike. */
	hasFoundObfuscation(): boolean {
		const types = Math.min(this.old.nodes.length, this.new.nodes.length);
		return (
			this.hiddenPairs >= MIN_OBFUSCATED_PAIRS &&
			this.hiddenPairs >= this.missing * MIN_PAIRED_SHARE &&
			this.missing >= types * MIN_MISSING_SHARE
		);
	}

	run(): RenameMatches<T> {
		// The outcome must not depend on which version is called the old one
		this.kept.sort(byEitherName);
		this.alignNames(this.kept);
		for (let round = 0; round < MAX_ROUNDS && this.openOld.length > 0 && this.openNew.length > 0; round++) {
			let found = this.matchByPath() + this.matchByModule();
			found += this.matchByShape(true, true);
			found += this.matchByShape(true, false);
			found += this.matchByShape(false, true);
			found += this.matchByShape(false, false);
			// Looser evidence only once the strict kind has run dry
			if (found === 0) found = this.matchChanged();
			if (found === 0) break;
		}
		// Types identified late can make a member's signature recognisable
		this.alignNames([...this.pairs, ...this.kept]);
		return {
			pairs: this.pairs.map((pair) => ({ old: pair.old.type, new: pair.new.type })),
			...this.leftovers(),
			isObfuscated: this.isObfuscated,
			identifyOld: (text, scope) => this.old.identify(text, scope),
			identifyNew: (text, scope) => this.new.identify(text, scope)
		};
	}

	private newLabel(): string {
		return `#${this.nextLabel++}`;
	}

	private pair(old: Node<T>, next: Node<T>): void {
		this.pairs.push({ old, new: next });
		if (!this.old.hasLabel(old) && !this.new.hasLabel(next)) {
			const label = this.newLabel();
			this.old.label(old, label);
			this.new.label(next, label);
		}
		this.pairNames(lastName(old.path), lastName(next.path));
	}

	/** Record that two bare names, each unknown to the other side, stand for the same thing. */
	private pairNames(oldName: string, newName: string): void {
		if (!this.old.isHiddenName(oldName) || !this.new.isHiddenName(newName)) return;
		const [oldBare, newBare] = withoutSharedPrefix(oldName, newName);
		const label = this.newLabel();
		this.old.labelHiddenName(oldBare, label);
		this.new.labelHiddenName(newBare, label);
	}

	/** Members only change name along with everything else; elsewhere one went and another came. */
	private alignNames(pairs: readonly NodePair<T>[]): void {
		if (!this.isObfuscated) return;
		for (const { old, new: next } of pairs) {
			for (const [oldName, newName] of this.alignMembers(old, next)) this.pairNames(oldName, newName);
		}
	}

	private pairUnique(oldKeys: Map<string, Node<T> | null>, newKeys: Map<string, Node<T> | null>): number {
		const found: NodePair<T>[] = [];
		for (const [key, old] of oldKeys) {
			const next = newKeys.get(key);
			if (old && next) found.push({ old, new: next });
		}
		found.sort(byEitherName);
		for (const pair of found) this.pair(pair.old, pair.new);
		this.alignNames(found);
		if (found.length > 0) {
			const paired = new Set(found.flatMap((pair) => [pair.old, pair.new]));
			this.openOld = this.openOld.filter((node) => !paired.has(node));
			this.openNew = this.openNew.filter((node) => !paired.has(node));
		}
		return found.length;
	}

	/** Types whose name follows from one already paired: nested in it, or its Objective-C class. */
	private matchByPath(): number {
		const keyOf = (side: Side<T>) => (node: Node<T>) => {
			const path = side.show(node.path);
			return path.startsWith("#") && !path.includes(HIDDEN) ? `${node.type.kind} ${path}` : null;
		};
		return this.pairUnique(uniqueBy(this.openOld, keyOf(this.old)), uniqueBy(this.openNew, keyOf(this.new)));
	}

	/** Top-level Swift types that kept their own name while their module, usually the app's, was renamed. */
	private matchByModule(): number {
		const topLevel = (side: Side<T>, open: readonly Node<T>[]) =>
			uniqueBy(open, (node) => {
				const names = node.path.split(".");
				return names.length === 2 && side.isHiddenName(names[0]!) ? `${node.type.kind} ${names[1]}` : null;
			});
		const oldTypes = topLevel(this.old, this.openOld);
		const newTypes = topLevel(this.new, this.openNew);
		// Two unrelated modules can both have a "ContentView"
		const shared = new Map<string, number>();
		const modules = (key: string) => {
			const [old, next] = [oldTypes.get(key), newTypes.get(key)];
			return old && next ? `${old.path.split(".")[0]} ${next.path.split(".")[0]}` : null;
		};
		for (const key of oldTypes.keys()) {
			const pair = modules(key);
			if (pair) shared.set(pair, (shared.get(pair) ?? 0) + 1);
		}
		for (const key of oldTypes.keys()) {
			const pair = modules(key);
			if (!pair || shared.get(pair)! < MIN_MODULE_TYPES) oldTypes.delete(key);
		}
		return this.pairUnique(oldTypes, newTypes);
	}

	/** Whether being the only type of its shape says enough about a node. */
	private isTelling(side: Side<T>, node: Node<T>, evidence: number): boolean {
		if (this.isObfuscated) return evidence >= MIN_EVIDENCE;
		const { found, hidden } = side.specificEvidence(node, side === this.old ? this.new : this.old);
		return found.size >= MIN_SPECIFIC_EVIDENCE && hidden <= found.size;
	}

	private matchByShape(hasLayout: boolean, hasUsage: boolean): number {
		const keys = (side: Side<T>, open: readonly Node<T>[]) => {
			const users = new Map<Node<T>, string>();
			const describe = (user: Node<T>): string => {
				let text = users.get(user);
				if (text === undefined) {
					text = digest(side.shape(user, hasLayout).members);
					users.set(user, text);
				}
				return text;
			};
			return uniqueBy(open, (node) => {
				const shape = side.shape(node, hasLayout);
				const usage = hasUsage ? side.usage(node, describe) : { uses: [], evidence: 0 };
				if (!this.isTelling(side, node, shape.evidence + usage.evidence)) return null;
				return digest([...shape.members, "", ...usage.uses]);
			});
		};
		const oldKeys = keys(this.old, this.openOld);
		const newKeys = keys(this.new, this.openNew);
		for (const [key, old] of oldKeys) {
			const next = newKeys.get(key);
			if (!old || !next) continue;
			if (this.old.isHiddenName(lastName(old.path)) && this.new.isHiddenName(lastName(next.path)))
				this.hiddenPairs++;
		}
		return this.pairUnique(oldKeys, newKeys);
	}

	/**
	 * Types that changed as well as being renamed. A candidate comes from an identified type that
	 * refers to both in the same place, or from a surviving name that no other type has, and is
	 * accepted when the two agree on each other and still look alike.
	 */
	private matchChanged(): number {
		const votes = new Map<Node<T>, Map<Node<T>, number>>();
		const vote = (old: Node<T> | undefined, next: Node<T> | undefined) => {
			if (!old || !next || old.type.kind !== next.type.kind) return;
			const row = votes.get(old) ?? new Map<Node<T>, number>();
			row.set(next, (row.get(next) ?? 0) + 1);
			votes.set(old, row);
		};
		const openNew = new Set(this.openNew);
		const openOld = new Set(this.openOld);

		const evidenceOf = (side: Side<T>, open: readonly Node<T>[]) => {
			const usage = new Map<string, Node<T> | null>();
			const names = new Map<string, Node<T> | null>();
			const add = (map: Map<string, Node<T> | null>, key: string, node: Node<T>) =>
				map.set(key, map.has(key) && map.get(key) !== node ? null : node);
			for (const node of open) {
				for (const { user, member, at, isInName } of node.uses) {
					const label = side.show(user.path);
					// The member must be identifiable by its own name
					if (label.includes(HIDDEN) || member.name.paths.length === 0) continue;
					const name = side.showMember(
						{ ...member, type: { literals: [""], paths: [] }, position: null },
						false
					);
					if (!name.includes(HIDDEN)) add(usage, `${label} ${name} ${isInName} ${at}`, node);
				}
				for (const { name } of node.members) {
					for (const path of name.paths) {
						const shown = side.show(path);
						if (!shown.includes(HIDDEN)) add(names, `${node.type.kind} ${shown}`, node);
					}
				}
			}
			return { usage, names };
		};
		const oldEvidence = evidenceOf(this.old, this.openOld);
		const newEvidence = evidenceOf(this.new, this.openNew);
		for (const kind of ["usage", "names"] as const) {
			for (const [key, old] of oldEvidence[kind]) vote(old ?? undefined, newEvidence[kind].get(key) ?? undefined);
		}

		const best = new Map<Node<T>, { node: Node<T>; score: number; isTied: boolean }>();
		const consider = (from: Node<T>, to: Node<T>, score: number) => {
			const current = best.get(from);
			if (!current || score > current.score) best.set(from, { node: to, score, isTied: false });
			else if (score === current.score) current.isTied = true;
		};
		for (const [old, row] of votes) {
			const oldShape = this.old.shape(old, false);
			for (const [next, count] of row) {
				const newShape = this.new.shape(next, false);
				const alike = similarity(oldShape.members, newShape.members);
				const evidence = Math.min(oldShape.evidence, newShape.evidence) + count;
				if (alike < MIN_SIMILARITY || evidence < MIN_CHANGED_EVIDENCE) continue;
				if (!this.isTelling(this.old, old, evidence) || !this.isTelling(this.new, next, evidence)) continue;
				consider(old, next, count + alike);
				consider(next, old, count + alike);
			}
		}
		const oldKeys = new Map<string, Node<T> | null>();
		const newKeys = new Map<string, Node<T> | null>();
		for (const [old, choice] of best) {
			if (!openOld.has(old) || !openNew.has(choice.node) || choice.isTied) continue;
			const back = best.get(choice.node);
			if (back?.node !== old || back.isTied) continue;
			const key = String(oldKeys.size);
			oldKeys.set(key, old);
			newKeys.set(key, choice.node);
		}
		return this.pairUnique(oldKeys, newKeys);
	}

	/**
	 * Hidden member names of two versions of a type that stand for each other: those in the same
	 * place in the layout and, when nothing but names changed, those with a signature of their own.
	 */
	private alignMembers(old: Node<T>, next: Node<T>): [string, string][] {
		const oldKinds = groupByKind(this.old, old);
		const newKinds = groupByKind(this.new, next);
		const found: { key: string; names: [string, string] }[] = [];
		for (const [kind, oldGroup] of oldKinds) {
			const newGroup = newKinds.get(kind);
			if (!newGroup || oldGroup.count !== newGroup.count) continue;
			const keys = (group: MemberGroup) => group.hidden.map(({ key }) => key).sort();
			const isSameSet = keys(oldGroup).join("\n") === keys(newGroup).join("\n");
			if (!isSameSet && !oldGroup.isOrdered) continue;
			const newNames = uniqueNames(newGroup);
			for (const [key, oldName] of uniqueNames(oldGroup)) {
				const newName = newNames.get(key);
				if (oldName && newName) found.push({ key, names: [oldName, newName] });
			}
		}
		return found.sort((a, b) => (a.key < b.key ? -1 : 1)).map(({ names }) => names);
	}

	private leftovers(): Pick<RenameMatches<T>, "groups" | "uneven" | "added" | "removed"> {
		const byShape = new Map<string, { old: Node<T>[]; new: Node<T>[]; isWeak: boolean }>();
		const add = (side: Side<T>, open: readonly Node<T>[], which: "old" | "new") => {
			for (const node of open) {
				const shape = side.shape(node, false);
				const key = digest(shape.members);
				const group = byShape.get(key) ?? { old: [], new: [], isWeak: false };
				group[which].push(node);
				// Types that look alike can still differ in how telling their names are
				if (!this.isObfuscated && !this.isTelling(side, node, shape.evidence)) group.isWeak = true;
				byShape.set(key, group);
			}
		};
		add(this.old, this.openOld, "old");
		add(this.new, this.openNew, "new");

		const types = (nodes: readonly Node<T>[]) => nodes.map((node) => node.type);
		const result: ReturnType<typeof this.leftovers> = { groups: [], uneven: [], added: [], removed: [] };
		for (const { old, new: next, isWeak } of byShape.values()) {
			if (old.length === 0 || next.length === 0 || isWeak) {
				result.removed.push(...types(old));
				result.added.push(...types(next));
			} else if (old.length !== next.length) {
				result.uneven.push({ old: types(old), new: types(next) });
			} else {
				result.groups.push({ old: types(old), new: types(next) });
				// Any of these can stand for any other, so what mentions them has not changed as far as can be told
				const label = this.newLabel();
				for (const node of old) this.old.label(node, label);
				for (const node of next) this.new.label(node, label);
				for (const node of old) this.old.labelHiddenName(lastName(node.path), label);
				for (const node of next) this.new.labelHiddenName(lastName(node.path), label);
			}
		}
		return result;
	}
}

interface MemberGroup {
	count: number;
	isOrdered: boolean;
	/** Members whose own name the other side lacks, by how they look without it. */
	hidden: { key: string; name: string }[];
}

function groupByKind<T extends TypeShape>(side: Side<T>, node: Node<T>): Map<string, MemberGroup> {
	const groups = new Map<string, MemberGroup>();
	for (const template of node.members) {
		const { kind, isOrdered } = template.member;
		const group = groups.get(kind) ?? { count: 0, isOrdered: isOrdered === true, hidden: [] };
		groups.set(kind, group);
		group.count++;
		const name = template.name.paths[0];
		if (template.name.paths.length !== 1 || name === undefined || name.includes(".")) continue;
		if (!RELATION_KINDS.has(kind) && side.isHiddenName(name)) {
			group.hidden.push({ key: side.showMember(template, false), name });
		}
	}
	return groups;
}

/** Hidden names by key; null where members look the same. */
function uniqueNames(group: MemberGroup): Map<string, string | null> {
	const names = new Map<string, string | null>();
	for (const { key, name } of group.hidden) names.set(key, names.has(key) ? null : name);
	return names;
}

/** The names a setter or ivar is derived from, when both are derived the same way. */
function withoutSharedPrefix(a: string, b: string): [string, string] {
	if (IS_SETTER.test(a) && IS_SETTER.test(b)) return [lowerFirst(a.slice(3)), lowerFirst(b.slice(3))];
	if (a.length > 1 && b.length > 1 && a.startsWith("_") && b.startsWith("_")) return [a.slice(1), b.slice(1)];
	return [a, b];
}

/** Pair the types of two versions whose names differ. Types present under the same name are left out. */
export function matchRenamedTypes<T extends TypeShape>(
	oldTypes: readonly T[],
	newTypes: readonly T[]
): RenameMatches<T> {
	const matcher = new Matcher(oldTypes, newTypes, true);
	const matches = matcher.run();
	return matcher.hasFoundObfuscation() ? matches : new Matcher(oldTypes, newTypes, false).run();
}
