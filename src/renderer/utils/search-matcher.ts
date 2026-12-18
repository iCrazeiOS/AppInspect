import { compileSafeRegex } from "../../shared/safe-regex";

/** Build a matcher for a search bar's term, or null for an empty term or an invalid pattern. */
export function compileSearchMatcher(
	term: string,
	isRegex: boolean,
	caseSensitive: boolean
): ((value: string) => boolean) | null {
	if (!term) return null;
	if (isRegex) {
		const re = compileSafeRegex(term, caseSensitive ? "" : "i");
		return re ? (value) => re.test(value) : null;
	}
	if (caseSensitive) return (value) => value.includes(term);
	const lower = term.toLowerCase();
	return (value) => value.toLowerCase().includes(lower);
}
