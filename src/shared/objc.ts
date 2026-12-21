/**
 * Write a C declaration of `name` with a decoded type, putting the name inside array, bitfield and
 * pointer-to-array types: `char[16]` → `char buf[16]`, `char (*)[4]` → `char (*p)[4]`.
 */
export function declareVariable(type: string, name: string): string {
	// Struct bodies and template arguments hold declarators of their own; only what follows is this type's
	const bodyEnd = Math.max(type.lastIndexOf("}"), type.lastIndexOf(">")) + 1;
	const pointer = /\(\*+/.exec(type.slice(bodyEnd));
	if (pointer) {
		const at = bodyEnd + pointer.index + pointer[0].length;
		return type.slice(0, at) + name + type.slice(at);
	}
	const suffix = /(?:\[\d+\])+$| : \d+$/.exec(type.slice(bodyEnd));
	const base = suffix ? type.slice(0, bodyEnd + suffix.index) : type;
	return `${base}${base.endsWith("*") || name.startsWith("[") ? "" : " "}${name}${suffix?.[0] ?? ""}`;
}
