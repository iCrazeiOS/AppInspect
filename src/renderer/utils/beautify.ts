/** Source formatting helpers for the file preview pane. */

import type { Plugin } from "prettier";
import * as babel from "prettier/plugins/babel";
import * as estree from "prettier/plugins/estree";
import * as html from "prettier/plugins/html";
import * as postcss from "prettier/plugins/postcss";
import * as typescript from "prettier/plugins/typescript";
import { format } from "prettier/standalone";

/** Prettier parser used to beautify a previewed file. */
export type BeautifyParser = "babel" | "typescript" | "json-stringify" | "css" | "scss" | "less" | "html";

const PARSERS: Record<string, BeautifyParser> = {
	json: "json-stringify",
	map: "json-stringify",
	webmanifest: "json-stringify",
	js: "babel",
	mjs: "babel",
	cjs: "babel",
	jsx: "babel",
	ts: "typescript",
	mts: "typescript",
	cts: "typescript",
	tsx: "typescript",
	css: "css",
	scss: "scss",
	less: "less",
	html: "html",
	htm: "html",
	xhtml: "html",
	svg: "html"
};

const PLUGINS: Plugin[] = [babel, estree, typescript, postcss, html];

/** Prettier parser for a file path, or null when the type is unsupported. */
export function beautifyParser(filePath: string): BeautifyParser | null {
	const name = filePath.slice(filePath.lastIndexOf("/") + 1);
	const dot = name.lastIndexOf(".");
	if (dot <= 0) return null;
	return PARSERS[name.slice(dot + 1).toLowerCase()] ?? null;
}

/** Index just past the JSON string literal that opens at `start`. */
function jsonStringEnd(text: string, start: number): number {
	let end = start;
	let backslashes: number;
	do {
		end = text.indexOf('"', end + 1);
		backslashes = 0;
		while (text[end - 1 - backslashes] === "\\") backslashes++;
	} while (backslashes % 2 === 1);
	return end + 1;
}

/**
 * Indent JSON text, or null when it does not parse. Works on the text rather than
 * the parsed value, which would round large numbers and drop duplicate keys.
 */
export function prettyPrintJson(text: string): string | null {
	const trimmed = text.trimStart();
	if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return null;
	try {
		JSON.parse(text);
	} catch {
		return null;
	}

	const out: string[] = [];
	let depth = 0;
	const newline = () => `\n${"    ".repeat(depth)}`;
	const tokens = /[{[]\s*[}\]]|[{}[\],:"]|[^\s{}[\],:"]+/g;
	for (let match = tokens.exec(text); match; match = tokens.exec(text)) {
		const token = match[0];
		if (token === '"') {
			const end = jsonStringEnd(text, match.index);
			const literal = text.slice(match.index, end);
			// Decode escapes such as \u4e2d so the text is readable.
			out.push(literal.includes("\\") ? JSON.stringify(JSON.parse(literal)) : literal);
			tokens.lastIndex = end;
		} else if (token === "{" || token === "[") {
			depth++;
			out.push(token, newline());
		} else if (token === "}" || token === "]") {
			depth--;
			out.push(newline(), token);
		} else if (token === ",") {
			out.push(token, newline());
		} else if (token === ":") {
			out.push(": ");
		} else {
			// A scalar, or an empty object or array
			out.push(token.replace(/\s+/g, ""));
		}
	}
	return out.join("");
}

/**
 * Format source text for display. Returns null when the input cannot be parsed;
 * Prettier's trailing newline is trimmed so the preview has no blank last line.
 */
export async function beautifyText(text: string, parser: BeautifyParser): Promise<string | null> {
	try {
		const formatted = await format(text, {
			parser,
			plugins: PLUGINS,
			tabWidth: 4,
			printWidth: 100,
			useTabs: false,
			endOfLine: "lf"
		});
		return formatted.endsWith("\n") ? formatted.slice(0, -1) : formatted;
	} catch {
		return null;
	}
}
