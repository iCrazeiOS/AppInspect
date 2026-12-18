/**
 * Conservative ReDoS guards for user-supplied regular expressions.
 *
 * JavaScript regex execution cannot be interrupted, so the only cheap defence
 * is to reject the classic catastrophic-backtracking shapes *before* compiling
 * them. These heuristics never reject ordinary search text (identifiers, class
 * names, paths, plain substrings).
 */

/** largest pattern we will compile; far beyond any realistic query */
export const MAX_REGEX_LENGTH = 512;

// {n,} or {n,m} at the start of the string
const BRACE_QUANTIFIER = /^\{(\d+)(,(\d*))?\}/;

/** length of the quantifier at `i` that can repeat more than once, or 0 */
function repeatingQuantifierLength(pattern: string, i: number): number {
	const c = pattern[i];
	if (c === "*" || c === "+") return 1;
	if (c !== "{") return 0;
	const m = BRACE_QUANTIFIER.exec(pattern.slice(i));
	if (!m || m[2] === undefined) return 0;
	return m[3] === "" || Number(m[3]) > 1 ? m[0].length : 0;
}

/**
 * (x+)+, ((x+))*, (x{1,})+ and similar: a group whose contents repeat, which
 * is itself repeated. Scans once, tracking per open group whether anything
 * inside it (including nested groups) carries a repeating quantifier.
 */
function hasNestedQuantifier(pattern: string): boolean {
	const groups: boolean[] = [];
	for (let i = 0; i < pattern.length; i++) {
		const c = pattern[i];
		if (c === "\\") {
			i++;
		} else if (c === "[") {
			for (i++; i < pattern.length && pattern[i] !== "]"; i++) {
				if (pattern[i] === "\\") i++;
			}
		} else if (c === "(") {
			groups.push(false);
		} else if (c === ")") {
			const repeatsInside = groups.pop() ?? false;
			const repeated = repeatingQuantifierLength(pattern, i + 1) > 0;
			if (repeatsInside && repeated) return true;
			if ((repeatsInside || repeated) && groups.length > 0) groups[groups.length - 1] = true;
		} else if (groups.length > 0) {
			const len = repeatingQuantifierLength(pattern, i);
			if (len > 0) {
				groups[groups.length - 1] = true;
				i += len - 1;
			}
		}
	}
	return false;
}

// (a|a)+ — identical alternation branches.
const IDENTICAL_ALTERNATION = /\(([^()|]+)\|\1\)/;

/**
 * True when a user-supplied regex pattern is too long or matches a known
 * catastrophic-backtracking shape. Callers should treat a true result as "no
 * matches" (or a friendly "pattern too complex" error) rather than compiling
 * it.
 */
export function isPotentiallyUnsafeRegex(pattern: string): boolean {
	if (pattern.length > MAX_REGEX_LENGTH) return true;
	return hasNestedQuantifier(pattern) || IDENTICAL_ALTERNATION.test(pattern);
}

/**
 * Compile a user-supplied pattern, returning null when it is unsafe or
 * invalid. Callers should treat null as "no matches" (or surface a friendly
 * message) instead of falling back to an unbounded regex.
 */
export function compileSafeRegex(pattern: string, flags?: string): RegExp | null {
	if (isPotentiallyUnsafeRegex(pattern)) return null;
	try {
		return new RegExp(pattern, flags);
	} catch {
		return null;
	}
}
