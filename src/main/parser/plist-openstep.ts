/**
 * Reader for old-style (OpenStep) text plists, the format Theos writes tweak filters in:
 * `{ Filter = { Bundles = ( "com.apple.UIKit" ); }; }`. As strict as CoreFoundation about
 * separators, but without its `<hex>` data values.
 */

import type { Result } from "./result";

export type OpenStepValue = string | OpenStepValue[] | { [key: string]: OpenStepValue };

/** Nesting allowed before the input is rejected, so hostile files can't overflow the stack */
const MAX_DEPTH = 100;

const SPACE_AND_COMMENTS = /(?:\s+|\/\/[^\n\r]*|\/\*[\s\S]*?\*\/)*/y;
const BARE_STRING = /[\w$/:.-]+/y;
const ESCAPE = /\\(?:U([\da-fA-F]{4})|([0-7]{1,3})|([\s\S]))/g;

const CONTROL_ESCAPES: Record<string, string> = { a: "\x07", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t", v: "\v" };

class OpenStepSyntaxError extends Error {}

/** Parse a whole old-style plist. */
export function parseOpenStepPlist(text: string): Result<OpenStepValue> {
	try {
		const reader = new OpenStepReader(text);
		const data = reader.readValue(0);
		reader.expectEnd();
		return { ok: true, data };
	} catch (err) {
		if (err instanceof OpenStepSyntaxError) return { ok: false, error: err.message };
		throw err;
	}
}

class OpenStepReader {
	private position = 0;

	constructor(private readonly text: string) {}

	readValue(depth: number): OpenStepValue {
		if (depth > MAX_DEPTH) this.fail("Nested too deeply");
		if (this.take("{")) return this.readDict(depth);
		if (this.take("(")) return this.readArray(depth);
		return this.readString();
	}

	expectEnd(): void {
		this.skip(SPACE_AND_COMMENTS);
		if (this.position < this.text.length) this.fail("Unexpected content after the plist");
	}

	private readDict(depth: number): OpenStepValue {
		const entries: [string, OpenStepValue][] = [];
		while (!this.take("}")) {
			const key = this.readString();
			this.expect("=");
			entries.push([key, this.readValue(depth + 1)]);
			this.expect(";");
		}
		return Object.fromEntries(entries);
	}

	private readArray(depth: number): OpenStepValue[] {
		const items: OpenStepValue[] = [];
		while (!this.take(")")) {
			items.push(this.readValue(depth + 1));
			if (!this.take(",")) {
				this.expect(")");
				break;
			}
		}
		return items;
	}

	private readString(): string {
		const quote = this.take('"') ? '"' : this.take("'") ? "'" : null;
		if (!quote) return this.skip(BARE_STRING) || this.fail("Expected a value");

		const { text, position } = this;
		let end = position;
		while (text[end] !== quote) {
			if (end >= text.length) this.fail("Unterminated string");
			end += text[end] === "\\" ? 2 : 1;
		}
		this.position = end + 1;
		return text.slice(position, end).replace(ESCAPE, (_, unicode?: string, octal?: string, char?: string) => {
			if (unicode) return String.fromCharCode(Number.parseInt(unicode, 16));
			if (octal) return String.fromCharCode(Number.parseInt(octal, 8));
			return CONTROL_ESCAPES[char!] ?? char!;
		});
	}

	/** Consume `char` if it comes next, after any whitespace and comments. */
	private take(char: string): boolean {
		this.skip(SPACE_AND_COMMENTS);
		if (this.text[this.position] !== char) return false;
		this.position++;
		return true;
	}

	private expect(char: string): void {
		if (!this.take(char)) this.fail(`Expected "${char}"`);
	}

	private skip(pattern: RegExp): string {
		pattern.lastIndex = this.position;
		const match = pattern.exec(this.text)?.[0] ?? "";
		this.position += match.length;
		return match;
	}

	private fail(message: string): never {
		const line = this.text.slice(0, this.position).split("\n").length;
		throw new OpenStepSyntaxError(`${message} on line ${line}`);
	}
}
