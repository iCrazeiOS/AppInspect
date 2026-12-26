/**
 * Syntax highlighting for Objective-C declarations (methods, properties, ivars) and Logos hooks.
 *
 * Logos itself is a tiny grammar: a handful of `%directive` keywords bolted
 * onto Objective-C. Rather than pulling in a highlighter + theme, this emits
 * the small set of spans the classes tab needs. All output is HTML-escaped.
 */

import { findClosingParen } from "./logos-hook";

interface Token {
	text: string;
	cls?: string;
}

// From the Logos TextMate grammar (davidmurray/Sublime-Logos).
const LOGOS_DIRECTIVES = new Set([
	"init",
	"hookf",
	"hook",
	"subclass",
	"group",
	"class",
	"new",
	"ctor",
	"end",
	"config",
	"orig",
	"log",
	"dtor",
	"property",
	"c"
]);

const CODE_KEYWORDS = new Set([
	"return",
	"if",
	"else",
	"for",
	"while",
	"do",
	"switch",
	"case",
	"break",
	"continue",
	"goto",
	"sizeof",
	"typedef",
	"struct",
	"enum",
	"union",
	"static",
	"extern",
	"const",
	"void",
	"id",
	"BOOL",
	"SEL",
	"Class",
	"IMP",
	"int",
	"char",
	"short",
	"long",
	"float",
	"double",
	"unsigned",
	"signed",
	"self",
	"super",
	"nil",
	"Nil",
	"NULL",
	"YES",
	"NO"
]);

const IDENT_START = /[A-Za-z_$]/;
const IDENT_CHAR = /[A-Za-z0-9_$]/;

function escapeHtml(text: string): string {
	return text
		.replace(/&/g, "&amp;")
		.replace(/</g, "&lt;")
		.replace(/>/g, "&gt;")
		.replace(/"/g, "&quot;")
		.replace(/'/g, "&#39;");
}

function readWord(text: string, start: number): string {
	let end = start + 1;
	while (end < text.length && IDENT_CHAR.test(text[end]!)) end++;
	return text.slice(start, end);
}

function readNumber(text: string, start: number): string {
	let end = start + 1;
	while (end < text.length && /[0-9a-fA-FxX.]/.test(text[end]!)) end++;
	return text.slice(start, end);
}

function render(tokens: Token[]): string {
	let html = "";
	for (const token of tokens) {
		const text = escapeHtml(token.text);
		html += token.cls ? `<span class="${token.cls}">${text}</span>` : text;
	}
	return html;
}

function tokenizeObjCMethod(sig: string): Token[] {
	const tokens: Token[] = [];
	let i = 0;
	let seenReturnType = false;
	let typeIsArgument = false;

	while (i < sig.length) {
		const ch = sig[i]!;

		if (ch === "-" || ch === "+") {
			tokens.push({ text: ch, cls: "hl-sign" });
			i++;
			continue;
		}

		if (ch === "(") {
			const close = findClosingParen(sig, i);
			if (close !== -1) {
				tokens.push({ text: "(", cls: "hl-punct" });
				tokens.push({ text: sig.slice(i + 1, close), cls: "hl-type" });
				tokens.push({ text: ")", cls: "hl-punct" });
				// The first parenthesised group is the return type, the rest
				// are argument types.
				typeIsArgument = seenReturnType;
				seenReturnType = true;
				i = close + 1;
				continue;
			}
		}

		if (ch === ":") {
			tokens.push({ text: ch, cls: "hl-punct" });
			i++;
			continue;
		}

		if (ch === " " || ch === "\t") {
			let j = i;
			while (j < sig.length && (sig[j] === " " || sig[j] === "\t")) j++;
			tokens.push({ text: sig.slice(i, j) });
			i = j;
			continue;
		}

		if (IDENT_START.test(ch)) {
			const word = readWord(sig, i);
			const end = i + word.length;
			// A selector label is the identifier immediately before a colon;
			// otherwise an identifier after an argument type is the argument name.
			const isLabel = /^\s*:/.test(sig.slice(end));
			const cls = typeIsArgument && !isLabel ? "hl-arg" : "hl-selector";
			tokens.push({ text: word, cls });
			typeIsArgument = false;
			i = end;
			continue;
		}

		tokens.push({ text: ch, cls: "hl-punct" });
		i++;
	}

	return tokens;
}

function tokenizeCode(text: string): Token[] {
	const tokens: Token[] = [];
	let i = 0;

	while (i < text.length) {
		const ch = text[i]!;
		const next = text[i + 1];

		if (ch === "/" && next === "/") {
			tokens.push({ text: text.slice(i), cls: "hl-comment" });
			break;
		}

		if (ch === "/" && next === "*") {
			const end = text.indexOf("*/", i + 2);
			const stop = end === -1 ? text.length : end + 2;
			tokens.push({ text: text.slice(i, stop), cls: "hl-comment" });
			i = stop;
			continue;
		}

		if (ch === '"' || (ch === "@" && next === '"')) {
			const start = i;
			i += ch === "@" ? 2 : 1;
			while (i < text.length && text[i] !== '"') {
				if (text[i] === "\\") i++;
				i++;
			}
			i = Math.min(i + 1, text.length);
			tokens.push({ text: text.slice(start, i), cls: "hl-string" });
			continue;
		}

		if (ch === "'") {
			const start = i;
			i++;
			while (i < text.length && text[i] !== "'") {
				if (text[i] === "\\") i++;
				i++;
			}
			i = Math.min(i + 1, text.length);
			tokens.push({ text: text.slice(start, i), cls: "hl-string" });
			continue;
		}

		if (ch === "%") {
			let j = i + 1;
			while (j < text.length && /[A-Za-z]/.test(text[j]!)) j++;
			if (LOGOS_DIRECTIVES.has(text.slice(i + 1, j))) {
				tokens.push({ text: text.slice(i, j), cls: "hl-keyword" });
				i = j;
			} else {
				tokens.push({ text: ch, cls: "hl-punct" });
				i++;
			}
			continue;
		}

		if (ch >= "0" && ch <= "9") {
			const number = readNumber(text, i);
			tokens.push({ text: number, cls: "hl-number" });
			i += number.length;
			continue;
		}

		if (IDENT_START.test(ch)) {
			const word = readWord(text, i);
			const end = i + word.length;
			let cls: string | undefined;
			if (CODE_KEYWORDS.has(word)) cls = "hl-keyword";
			else if (text[end] === "(") cls = "hl-selector";
			else if (word === "orig" || /^arg\d+$/.test(word)) cls = "hl-arg";
			else if (/^[A-Z]/.test(word)) cls = "hl-type";
			tokens.push(cls ? { text: word, cls } : { text: word });
			i = end;
			continue;
		}

		if ("{}();,".includes(ch)) {
			tokens.push({ text: ch, cls: "hl-punct" });
			i++;
			continue;
		}

		tokens.push({ text: ch });
		i++;
	}

	return tokens;
}

function tokenizePropertyAttributes(text: string): Token[] {
	const tokens: Token[] = [];
	let i = 0;
	while (i < text.length) {
		const ch = text[i]!;
		if (IDENT_START.test(ch)) {
			const word = readWord(text, i);
			tokens.push({ text: word, cls: "hl-keyword" });
			i += word.length;
		} else if (",=:".includes(ch)) {
			tokens.push({ text: ch, cls: "hl-punct" });
			i++;
		} else {
			tokens.push({ text: ch });
			i++;
		}
	}
	return tokens;
}

/** Range of the declared variable name in a declaration from `declareVariable`. */
function findDeclaredName(text: string): { start: number; end: number } | null {
	const declarator = /\([*^]+\s*([A-Za-z_$][A-Za-z0-9_$]*)/.exec(text);
	if (declarator) {
		const end = declarator.index + declarator[0].length;
		return { start: end - declarator[1]!.length, end };
	}
	let result: { start: number; end: number } | null = null;
	let i = 0;
	while (i < text.length) {
		const ch = text[i]!;
		if (IDENT_START.test(ch)) {
			const word = readWord(text, i);
			let j = i + word.length;
			while (j < text.length && /\s/.test(text[j]!)) j++;
			if (";[:".includes(text[j] ?? "")) {
				result = { start: i, end: i + word.length };
			}
			i += word.length;
		} else {
			i++;
		}
	}
	return result;
}

function tokenizeObjCDeclaration(text: string): Token[] {
	const tokens: Token[] = [];
	const declaredName = findDeclaredName(text);
	let i = 0;
	let expectAttributes = false;

	while (i < text.length) {
		const ch = text[i]!;

		if (expectAttributes) {
			if (/\s/.test(ch)) {
				tokens.push({ text: ch });
				i++;
				continue;
			}
			expectAttributes = false;
			if (ch === "(") {
				const close = findClosingParen(text, i);
				if (close !== -1) {
					tokens.push({ text: "(", cls: "hl-punct" });
					tokens.push(...tokenizePropertyAttributes(text.slice(i + 1, close)));
					tokens.push({ text: ")", cls: "hl-punct" });
					i = close + 1;
					continue;
				}
			}
		}

		if (ch === "@" && text.startsWith("@property", i) && !IDENT_CHAR.test(text[i + 9] ?? "")) {
			tokens.push({ text: "@property", cls: "hl-keyword" });
			i += "@property".length;
			expectAttributes = true;
			continue;
		}

		if (ch >= "0" && ch <= "9") {
			const number = readNumber(text, i);
			tokens.push({ text: number, cls: "hl-number" });
			i += number.length;
			continue;
		}

		if (IDENT_START.test(ch)) {
			const word = readWord(text, i);
			const isName = declaredName?.start === i;
			const cls = !isName && (CODE_KEYWORDS.has(word) || /^[A-Z]/.test(word)) ? "hl-type" : undefined;
			tokens.push(cls ? { text: word, cls } : { text: word });
			i += word.length;
			continue;
		}

		if ("()[]{}<>,;*^:=".includes(ch)) {
			tokens.push({ text: ch, cls: "hl-punct" });
			i++;
			continue;
		}

		tokens.push({ text: ch });
		i++;
	}

	return tokens;
}

function isMethodSignature(text: string): boolean {
	const trimmed = text.trimStart();
	return (trimmed.startsWith("-") || trimmed.startsWith("+")) && trimmed.includes("(");
}

/** Highlight an Objective-C member: a method signature, property, or ivar declaration. */
export function highlightObjC(text: string): string {
	return render(isMethodSignature(text) ? tokenizeObjCMethod(text) : tokenizeObjCDeclaration(text));
}

/** Highlight an Objective-C method signature such as `-(void)doThing:(id)arg0`. */
export function highlightObjCMethod(signature: string): string {
	return render(tokenizeObjCMethod(signature));
}

/** Highlight a Logos hook block (directives, method declarations, ObjC body). */
export function highlightLogos(code: string): string {
	return code
		.split("\n")
		.map((line) => (isMethodSignature(line) ? highlightObjCMethod(line) : render(tokenizeCode(line))))
		.join("\n");
}
