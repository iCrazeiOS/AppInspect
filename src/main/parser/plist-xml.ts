/**
 * Reader and writer for XML plists.
 *
 * Reads the format directly instead of through a DOM. Like Apple's own reader it does not check that
 * the XML around the values is valid, but it rejects values that are incomplete or not closed.
 */

/** Nesting allowed before the input is rejected, so hostile files can't overflow the stack */
const MAX_DEPTH = 500;

const HEADER = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">`;

const ENTITIES: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };
const ESCAPES: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", "\r": "&#xD;" };

// ── Reading ───────────────────────────────────────────────────────────

/** Parse an XML plist. Throws when it is malformed. */
export function parsePlistXml(xml: string): unknown {
	if (!xml.includes("<plist")) throw new Error("Not a plist");
	return new PlistReader(xml.replace(/\r\n?/g, "\n")).readDocument();
}

class PlistReader {
	private position = 0;

	constructor(private readonly xml: string) {}

	readDocument(): unknown {
		if (this.readTag() !== "plist") throw new Error("Not a plist");
		const value = this.readValue(this.readTag(), 0);
		this.expectTag("/plist");
		return value;
	}

	private readValue(tag: string, depth: number): unknown {
		if (depth > MAX_DEPTH) throw new Error("Plist is nested too deeply");
		switch (tag) {
			case "string":
			case "key":
				return this.readText(tag);
			case "string/":
			case "key/":
				return "";
			case "dict":
				return this.readDict(depth);
			case "dict/":
				return {};
			case "array":
				return this.readArray(depth);
			case "array/":
				return [];
			case "true":
			case "false":
				this.expectTag(`/${tag}`);
				return tag === "true";
			case "true/":
				return true;
			case "false/":
				return false;
			case "null/":
				return null;
			case "integer":
				return Number.parseInt(this.readNonEmptyText(tag), 10);
			case "real":
				return Number.parseFloat(this.readNonEmptyText(tag));
			case "date":
				return new Date(this.readNonEmptyText(tag));
			case "data":
				return Buffer.from(this.readText(tag), "base64");
			case "data/":
				return Buffer.alloc(0);
			default:
				throw new Error(`Unexpected <${tag}> in plist`);
		}
	}

	private readDict(depth: number): Record<string, unknown> {
		const entries: [string, unknown][] = [];
		for (let tag = this.readTag(); tag !== "/dict"; tag = this.readTag()) {
			if (tag !== "key" && tag !== "key/") throw new Error(`Expected a <key> in plist, found <${tag}>`);
			const key = tag === "key" ? this.readText(tag) : "";
			const valueTag = this.readTag();
			if (valueTag === "/dict") {
				entries.push([key, ""]);
				break;
			}
			if (valueTag === "key" || valueTag === "key/") throw new Error(`Plist has no value for "${key}"`);
			entries.push([key, this.readValue(valueTag, depth + 1)]);
		}
		// Unlike an assignment, this keeps `__proto__` as an ordinary key
		return Object.fromEntries(entries);
	}

	private readArray(depth: number): unknown[] {
		const array: unknown[] = [];
		for (let tag = this.readTag(); tag !== "/array"; tag = this.readTag()) {
			array.push(this.readValue(tag, depth + 1));
		}
		return array;
	}

	private readNonEmptyText(tag: string): string {
		const text = this.readText(tag);
		if (text === "") throw new Error(`Plist has an empty <${tag}>`);
		return text;
	}

	/** Read the text up to the closing `tag`. */
	private readText(tag: string): string {
		const { xml } = this;
		let text = "";
		for (;;) {
			const end = this.find("<", this.position);
			text += decodeEntities(xml.slice(this.position, end));
			this.position = end;
			if (xml.startsWith("<![CDATA[", end)) {
				this.position = this.find("]]>", end) + 3;
				text += xml.slice(end + 9, this.position - 3);
			} else if (!this.skipMarkup()) {
				this.expectTag(`/${tag}`);
				return text;
			}
		}
	}

	private expectTag(expected: string): void {
		const tag = this.readTag();
		if (tag !== expected) throw new Error(`Expected <${expected}> in plist, found <${tag}>`);
	}

	/** Read the next tag without its attributes, such as `dict`, `/dict` or `true/`. */
	private readTag(): string {
		do this.position = this.find("<", this.position);
		while (this.skipMarkup());
		const end = this.find(">", this.position);
		const tag = this.xml.slice(this.position + 1, end);
		this.position = end + 1;
		const space = tag.search(/\s/);
		if (space === -1) return tag;
		return tag.endsWith("/") ? `${tag.slice(0, space)}/` : tag.slice(0, space);
	}

	/** Skip a comment, CDATA section, processing instruction or document type at the current position. */
	private skipMarkup(): boolean {
		const { xml, position } = this;
		const next = xml[position + 1];
		if (next !== "!" && next !== "?") return false;
		if (xml.startsWith("<!--", position)) {
			this.position = this.find("-->", position + 4) + 3;
		} else if (xml.startsWith("<![CDATA[", position)) {
			this.position = this.find("]]>", position) + 3;
		} else {
			let end = this.find(">", position);
			// A document type can hold declarations in brackets
			if (next === "!" && xml.slice(position, end).includes("[")) end = this.find(">", this.find("]", position));
			this.position = end + 1;
		}
		return true;
	}

	private find(text: string, from: number): number {
		const at = this.xml.indexOf(text, from);
		if (at === -1) throw new Error("Plist ends early");
		return at;
	}
}

/** Replace character references. Those that are not valid stay as they are. */
function decodeEntities(text: string): string {
	if (!text.includes("&")) return text;
	return text.replace(/&(?:(amp|lt|gt|quot|apos)|#(\d+)|#x([\da-fA-F]+));/g, (match, name, decimal, hex) => {
		if (name) return ENTITIES[name]!;
		const code = decimal ? Number.parseInt(decimal, 10) : Number.parseInt(hex, 16);
		return code <= 0x10ffff ? String.fromCodePoint(code) : match;
	});
}

// ── Writing ───────────────────────────────────────────────────────────

/** Write a value as an XML plist. */
export function buildPlistXml(value: unknown): string {
	const lines = [HEADER];
	writeValue(value, "  ", lines);
	lines.push("</plist>");
	return lines.join("\n");
}

function writeValue(value: unknown, indent: string, lines: string[]): void {
	const writeText = (tag: string, text: string) =>
		lines.push(text === "" ? `${indent}<${tag}/>` : `${indent}<${tag}>${escapeText(text)}</${tag}>`);

	if (value === null || typeof value === "boolean") {
		lines.push(`${indent}<${value}/>`);
	} else if (typeof value === "string") {
		writeText("string", value);
	} else if (typeof value === "number") {
		writeText(value % 1 === 0 ? "integer" : "real", String(value));
	} else if (typeof value === "bigint") {
		writeText("integer", String(value));
	} else if (value instanceof Date) {
		writeText("date", Number.isNaN(value.getTime()) ? "" : value.toISOString().replace(/\.\d+Z$/, "Z"));
	} else if (Buffer.isBuffer(value)) {
		writeText("data", value.toString("base64"));
	} else if (Array.isArray(value)) {
		if (value.length === 0) return void lines.push(`${indent}<array/>`);
		lines.push(`${indent}<array>`);
		for (const item of value) writeValue(item, `${indent}  `, lines);
		lines.push(`${indent}</array>`);
	} else if (typeof value === "object") {
		const entries = Object.entries(value as object).filter(([, item]) => item !== undefined);
		if (entries.length === 0) return void lines.push(`${indent}<dict/>`);
		lines.push(`${indent}<dict>`);
		for (const [key, item] of entries) {
			lines.push(key === "" ? `${indent}  <key/>` : `${indent}  <key>${escapeText(key)}</key>`);
			writeValue(item, `${indent}  `, lines);
		}
		lines.push(`${indent}</dict>`);
	}
}

function escapeText(text: string): string {
	return text.replace(/[&<>\r]/g, (char) => ESCAPES[char]!);
}
