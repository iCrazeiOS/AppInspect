/**
 * Expansion of symbolic references into plain Swift manglings.
 *
 * A mangling refers back to earlier parts of itself by index: `A` operators count the identifiers and
 * types before them, and `0` identifiers count the words. A symbolic reference is one entry in that
 * numbering, but the fragment replacing it adds one for every identifier and context in it, so
 * references are renumbered as fragments are spliced in.
 */

import { SwiftManglingReader } from "./swift-objc-name";

/** Stands for a symbolic reference in the mangling passed to `expandSymbolicReferences`. */
export const SYMBOLIC_REFERENCE = "\u0001";

/** The Swift demangler's own limit on repeated substitutions. */
const MAX_REPEAT_COUNT = 2048;

/** A substitution's index in the expanded mangling, or its text when that adds no entry (`Si`). */
type Substitution = number | string;

/** Type operators that add no substitution. `y`, `_` and `t` build lists and tuples, `c` functions. */
const PLAIN_OPERATOR =
	/[yxs_tcmpznhdKlE]|X[bcwouECBKAlp]|Y[abcKTuiAk]|LL|L\d*_|S(?:c|\d*)[A-Za-z]|H[CPpADI]|g\d*_|q(?:z|d(?:\d*_){2}|\d*_)|B(?:[bBdDjkoOpstTwIec]|[fi]\d+_)/y;
/** Nominal types, bound generics, associated types and `Optional` sugar each add one. */
const SUBSTITUTED_OPERATOR = /[CVOPaG]|Sg|Q(?:[xXzZ]|[yY](?:z|d(?:\d*_){2}|\d*_))/y;

class Expander {
	text = "";
	private count = 0;

	/** Append a mangling whose references are numbered from its own start. False when it can't be parsed. */
	append(mangling: string, fragments: readonly string[] = []): boolean {
		const reader = new SwiftManglingReader(mangling);
		const substitutions: Substitution[] = [];
		let fragmentIndex = 0;
		while (!reader.done) {
			const start = reader.pos;
			const c = reader.peek()!;
			if (c === SYMBOLIC_REFERENCE) {
				reader.next();
				const fragment = fragments[fragmentIndex++];
				if (fragment === undefined) return false;
				const before = this.count;
				if (!this.append(fragment)) return false;
				substitutions.push(this.count > before ? this.count - 1 : fragment);
			} else if (c >= "0" && c <= "9") {
				const name = reader.identifier();
				if (name === null) return false;
				const usesWords = /^0[^0]/.test(mangling.slice(start));
				this.text += usesWords ? `${name.length}${name}` : mangling.slice(start, reader.pos);
				substitutions.push(this.count++);
			} else if (c === "A") {
				reader.next();
				if (!this.appendSubstitutions(reader, substitutions)) return false;
			} else if (reader.match(SUBSTITUTED_OPERATOR)) {
				this.text += mangling.slice(start, reader.pos);
				substitutions.push(this.count++);
			} else if (reader.match(PLAIN_OPERATOR)) {
				this.text += mangling.slice(start, reader.pos);
			} else {
				return false;
			}
		}
		return true;
	}

	/** `A` then lowercase letters for all but the last index and an uppercase one for it, or `<n>_`. */
	private appendSubstitutions(reader: SwiftManglingReader, substitutions: Substitution[]): boolean {
		for (;;) {
			const count = reader.natural();
			const c = reader.next();
			if (c === undefined) return false;
			const isLargeIndex = c === "_";
			const isLast = isLargeIndex || (c >= "A" && c <= "Z");
			if (!isLast && !(c >= "a" && c <= "z")) return false;
			const index = isLargeIndex ? (count ?? -1) + 27 : c.toUpperCase().charCodeAt(0) - 65;
			const target = substitutions[index];
			if (target === undefined || (!isLargeIndex && (count ?? 1) > MAX_REPEAT_COUNT)) return false;
			const reference = typeof target === "string" ? target : substitutionReference(target);
			this.text += reference.repeat(isLargeIndex ? 1 : (count ?? 1));
			if (isLast) return true;
		}
	}
}

function substitutionReference(index: number): string {
	if (index < 26) return `A${String.fromCharCode(65 + index)}`;
	return index === 26 ? "A_" : `A${index - 27}_`;
}

/**
 * Replace each symbolic reference in `mangling` with its fragment, in order. Null when a construct
 * outside field types' usual grammar leaves the numbering unknown.
 */
export function expandSymbolicReferences(mangling: string, fragments: readonly string[]): string | null {
	const expander = new Expander();
	return expander.append(mangling, fragments) ? expander.text : null;
}
