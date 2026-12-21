/**
 * ObjC runtime names of Swift classes from their type metadata symbols.
 *
 * A Swift class from another image is referenced by its metadata symbol (`$s6Module5ClassCN`),
 * but the ObjC runtime knows it by Swift's legacy mangling of the same path:
 * `_TtC6Module5Class`, `_TtCC4Main5Outer5Inner`, `_TtC4MainP33_<hash>7Private`,
 * `_TtCE4MainCSo6NSView6Helper` (declared in an extension of an ObjC class). This decodes the
 * subset of the current mangling such paths use and re-spells it in the legacy form.
 */

/** Words collected for `0`-prefixed word substitutions, as in Swift's demangler. */
const MAX_WORDS = 26;

type PathNode =
	| { type: "identifier"; name: string; discriminator?: string }
	/** A module, or a standard-library type, already spelled in legacy form. */
	| { type: "legacy"; text: string; isType: boolean }
	| { type: "nominal"; kind: string; context: PathNode; name: PathNode & { type: "identifier" } }
	| { type: "extension"; module: PathNode; extended: PathNode };

/** Non-generic standard-library types, by their standard substitution letter. */
const STANDARD_TYPES: Record<string, string> = {
	S: "SS",
	i: "Si",
	b: "Sb",
	d: "Sd",
	f: "Sf",
	u: "Su",
	// No legacy shorthand: spelled out in the Swift module
	s: "Vs9Substring",
	J: "Vs9Character"
};

const utf8 = new TextEncoder();
const byteLength = (text: string) => utf8.encode(text).length;
const isDigit = (c: string | undefined) => c !== undefined && c >= "0" && c <= "9";
const isUpper = (c: string | undefined) => c !== undefined && c >= "A" && c <= "Z";
const isLower = (c: string | undefined) => c !== undefined && c >= "a" && c <= "z";

/** Record the words of a literal identifier fragment for later substitutions. */
function addWords(fragment: string, words: string[]): void {
	let start = -1;
	for (let i = 0; i <= fragment.length; i++) {
		const c = fragment[i];
		if (start >= 0 && (c === undefined || c === "_" || (!isUpper(fragment[i - 1]) && isUpper(c)))) {
			if (i - start >= 2 && words.length < MAX_WORDS) words.push(fragment.slice(start, i));
			start = -1;
		}
		if (start < 0 && c !== undefined && c !== "_" && !isDigit(c)) start = i;
	}
}

/** Swift's Punycode variant: digits are `a-z` then `A-J`, and the delimiter is `_`. */
function decodePunycode(input: string): string | null {
	const BASE = 36;
	const T_MIN = 1;
	const T_MAX = 26;
	const adapt = (delta: number, points: number, first: boolean) => {
		let d = first ? Math.floor(delta / 700) : Math.floor(delta / 2);
		d += Math.floor(d / points);
		let k = 0;
		while (d > ((BASE - T_MIN) * T_MAX) / 2) {
			d = Math.floor(d / (BASE - T_MIN));
			k += BASE;
		}
		return k + Math.floor(((BASE - T_MIN + 1) * d) / (d + 38));
	};
	const out: number[] = [];
	const delimiter = input.lastIndexOf("_");
	if (delimiter >= 0) {
		for (const c of input.slice(0, delimiter)) out.push(c.charCodeAt(0));
		input = input.slice(delimiter + 1);
	}
	let n = 128;
	let i = 0;
	let bias = 72;
	let pos = 0;
	while (pos < input.length) {
		const oldI = i;
		let w = 1;
		for (let k = BASE; ; k += BASE) {
			const c = input[pos++];
			if (c === undefined) return null;
			const digit = isLower(c) ? c.charCodeAt(0) - 97 : c >= "A" && c <= "J" ? c.charCodeAt(0) - 39 : -1;
			if (digit < 0) return null;
			i += digit * w;
			const t = k <= bias ? T_MIN : k >= bias + T_MAX ? T_MAX : k - bias;
			if (digit < t) break;
			w *= BASE - t;
		}
		bias = adapt(i - oldI, out.length + 1, oldI === 0);
		n += Math.floor(i / (out.length + 1));
		i %= out.length + 1;
		if (n < 0x80) return null;
		out.splice(i++, 0, n);
	}
	// Characters that are not valid in symbols are shifted into this range before encoding
	return String.fromCodePoint(...out.map((c) => (c >= 0xd800 && c < 0xd880 ? c - 0xd800 : c)));
}

/** Cursor over a Swift mangling, resolving the word substitutions in its identifiers. */
export class SwiftManglingReader {
	pos = 0;
	readonly words: string[] = [];
	readonly substitutions: PathNode[] = [];

	constructor(private readonly text: string) {}

	get done(): boolean {
		return this.pos >= this.text.length;
	}

	peek(): string | undefined {
		return this.text[this.pos];
	}

	next(): string | undefined {
		return this.text[this.pos++];
	}

	nextIf(prefix: string): boolean {
		if (!this.text.startsWith(prefix, this.pos)) return false;
		this.pos += prefix.length;
		return true;
	}

	/** Consume a sticky pattern at the cursor. */
	match(pattern: RegExp): boolean {
		pattern.lastIndex = this.pos;
		if (!pattern.test(this.text)) return false;
		this.pos = pattern.lastIndex;
		return true;
	}

	natural(): number | null {
		const m = /^\d+/.exec(this.text.slice(this.pos));
		if (!m) return null;
		this.pos += m[0].length;
		return Number(m[0]);
	}

	/**
	 * `<len><chars>`; `0` then word substitutions mixed with literal fragments; or `00` then a
	 * Punycode-encoded name.
	 */
	identifier(): string | null {
		let substitutions = this.nextIf("0");
		const punycode = substitutions && this.nextIf("0");
		if (punycode) substitutions = false;
		let out = "";
		do {
			while (substitutions && /[a-zA-Z]/.test(this.peek() ?? "")) {
				const c = this.next()!;
				// Lowercase continues the substitution run, uppercase ends it
				if (isUpper(c)) substitutions = false;
				const word = this.words[c.toLowerCase().charCodeAt(0) - 97];
				if (word === undefined) return null;
				out += word;
			}
			if (this.nextIf("0")) break;
			const length = this.natural();
			if (!length) return null;
			if (punycode) this.nextIf("_");
			if (this.pos + length > this.text.length) return null;
			const fragment = this.text.slice(this.pos, this.pos + length);
			this.pos += length;
			if (punycode) {
				const decoded = decodePunycode(fragment);
				if (decoded === null) return null;
				out += decoded;
			} else {
				out += fragment;
				addWords(fragment, this.words);
			}
		} while (substitutions);
		return out;
	}

	/** `A` then a letter (index 0-25) or `<n>_` (index n + 27, `_` alone is 26). */
	substitution(): PathNode | null {
		const count = this.natural();
		const c = this.next();
		let index: number;
		if (c === "_") index = (count ?? -1) + 27;
		// A repeat count or a lowercase (multi-node) run never appears in a class path
		else if (count === null && isUpper(c)) index = c!.charCodeAt(0) - 65;
		else return null;
		return this.substitutions[index] ?? null;
	}
}

/** Decode a class metadata symbol into its context tree, or null outside the supported subset. */
function parseClassPath(symbol: string): PathNode | null {
	const start = symbol.indexOf("$s");
	if (start < 0 || start > 1 || !symbol.endsWith("CN")) return null;
	// Keep the final `C` (the class's own kind), drop the metadata suffix `N`
	const reader = new SwiftManglingReader(symbol.slice(start + 2, -1));
	const stack: PathNode[] = [];
	const isContext = (node: PathNode | undefined) => node !== undefined && !(node.type === "legacy" && node.isType);
	while (!reader.done) {
		const c = reader.peek()!;
		if (isDigit(c)) {
			const name = reader.identifier();
			if (name === null) return null;
			const node: PathNode = { type: "identifier", name };
			stack.push(node);
			reader.substitutions.push(node);
			continue;
		}
		reader.next();
		if (c === "A") {
			const node = reader.substitution();
			if (!node) return null;
			stack.push(node);
		} else if (c === "s") {
			stack.push({ type: "legacy", text: "s", isType: false });
		} else if (c === "S") {
			const letter = reader.next()!;
			if (letter === "o") stack.push({ type: "legacy", text: "So", isType: false });
			else if (STANDARD_TYPES[letter]) stack.push({ type: "legacy", text: STANDARD_TYPES[letter], isType: true });
			else return null;
		} else if (c === "L" && reader.nextIf("L")) {
			// Private name: the identifier followed by its file discriminator
			const discriminator = stack.pop();
			const name = stack.pop();
			if (name?.type !== "identifier" || discriminator?.type !== "identifier" || name.discriminator) return null;
			stack.push({ type: "identifier", name: name.name, discriminator: discriminator.name });
		} else if (c === "C" || c === "V" || c === "O") {
			const name = stack.pop();
			const context = stack.pop();
			if (name?.type !== "identifier" || !isContext(context)) return null;
			const node: PathNode = { type: "nominal", kind: c, context: context!, name };
			stack.push(node);
			reader.substitutions.push(node);
		} else if (c === "E") {
			const module = stack.pop();
			const extended = stack.pop();
			const isModule = module?.type === "identifier" || (module?.type === "legacy" && !module.isType);
			const isType = extended?.type === "nominal" || (extended?.type === "legacy" && extended.isType);
			if (!isModule || !isType) return null;
			stack.push({ type: "extension", module: module!, extended: extended! });
		} else {
			return null;
		}
	}
	const [root] = stack;
	return stack.length === 1 && root?.type === "nominal" && root.kind === "C" ? root : null;
}

function legacySpelling(node: PathNode): string {
	switch (node.type) {
		case "identifier":
			return `${byteLength(node.name)}${node.name}`;
		case "legacy":
			return node.text;
		case "extension":
			return `E${legacySpelling(node.module)}${legacySpelling(node.extended)}`;
		case "nominal": {
			const { discriminator } = node.name;
			const privacy = discriminator ? `P${byteLength(discriminator)}${discriminator}` : "";
			return `${node.kind}${legacySpelling(node.context)}${privacy}${legacySpelling({ type: "identifier", name: node.name.name })}`;
		}
	}
}

/**
 * The ObjC runtime name of the Swift class whose type metadata symbol is `symbol`
 * (`_$s4Main5OuterC5InnerCN` → `_TtCC4Main5Outer5Inner`). Null for generic contexts and other
 * shapes a non-generic class path never uses.
 */
export function swiftClassObjCName(symbol: string): string | null {
	const path = parseClassPath(symbol);
	return path ? `_Tt${legacySpelling(path)}` : null;
}
