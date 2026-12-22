/** Index just past the `(*` or `(^` that a name goes after, or -1. Struct bodies and templates have their own. */
function declaratorIndex(type: string): number {
	let depth = 0;
	for (let i = 0; i < type.length; i++) {
		const ch = type[i]!;
		if (ch === "{" || ch === "<") depth++;
		else if (ch === "}" || ch === ">") depth--;
		else if (ch === "(" && depth === 0) {
			const declarator = /^(?:\([*^]+)+/.exec(type.slice(i));
			if (declarator) return i + declarator[0].length;
		}
	}
	return -1;
}

/**
 * Write a C declaration of `name` with a decoded type, putting the name inside array, bitfield, block
 * and pointer-to-array types: `char[16]` → `char buf[16]`, `void (^)(int)` → `void (^done)(int)`.
 */
export function declareVariable(type: string, name: string): string {
	const at = declaratorIndex(type);
	if (at !== -1) return type.slice(0, at) + name + type.slice(at);
	const suffix = /(?:\[\d+\])+$| : \d+$/.exec(type);
	const base = suffix ? type.slice(0, suffix.index) : type;
	return `${base}${base.endsWith("*") || name.startsWith("[") ? "" : " "}${name}${suffix?.[0] ?? ""}`;
}
