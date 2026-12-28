/** Display formatting for decoded Objective-C declarations. */

/** Index of the first `{` outside a comment, or -1. */
function findOpen(text: string, from: number): number {
	for (let i = from; i < text.length; i++) {
		if (text.startsWith("/*", i)) {
			const end = text.indexOf("*/", i + 2);
			if (end === -1) return -1;
			i = end + 1;
		} else if (text[i] === "{") {
			return i;
		}
	}
	return -1;
}

/** Index of the `}` that closes the `{` at `open`, or -1. */
function findClose(text: string, open: number): number {
	let depth = 0;
	for (let i = open; i < text.length; i++) {
		if (text.startsWith("/*", i)) {
			const end = text.indexOf("*/", i + 2);
			if (end === -1) return -1;
			i = end + 1;
		} else if (text[i] === "{") {
			depth++;
		} else if (text[i] === "}" && --depth === 0) {
			return i;
		}
	}
	return -1;
}

/** The `;`-terminated members of a struct or union body. */
function splitMembers(body: string): string[] {
	const members: string[] = [];
	let depth = 0;
	let start = 0;
	for (let i = 0; i < body.length; i++) {
		if (body.startsWith("/*", i)) {
			const end = body.indexOf("*/", i + 2);
			if (end === -1) break;
			i = end + 1;
		} else if (body[i] === "{") {
			depth++;
		} else if (body[i] === "}") {
			depth--;
		} else if (body[i] === ";" && depth === 0) {
			const member = body.slice(start, i + 1).trim();
			if (member) members.push(member);
			start = i + 1;
		}
	}
	const rest = body.slice(start).trim();
	if (rest) members.push(rest);
	return members;
}

function formatBlocks(text: string, indent: string): string {
	const open = findOpen(text, 0);
	if (open === -1) return text;
	const close = findClose(text, open);
	if (close === -1) return text;

	const body = text.slice(open + 1, close);
	const after = text.slice(close + 1);
	if (!body.trim()) return text.slice(0, close + 1) + formatBlocks(after, indent);

	const innerIndent = `${indent}  `;
	const members = splitMembers(body).map((member) => `${innerIndent}${formatBlocks(member, innerIndent)}`);
	return `${text.slice(0, open)}{\n${members.join("\n")}\n${indent}}${formatBlocks(after, indent)}`;
}

/** Break the members of anonymous structs and unions in a declaration onto their own lines. */
export function formatDeclaration(text: string): string {
	return formatBlocks(text, "");
}
