/**
 * Fast reader for the XML plists tools write: no comments, CDATA, custom entities or unusual tags.
 * Anything else is left to the `plist` package, which builds a DOM and is many times slower.
 */

const PROLOGUE = /^(?:<\?xml[^>]*\?>)?\s*(?:<!DOCTYPE plist[^>[]*>)?\s*<plist(?: version="[^"<&]*")?>/;
const EPILOGUE = /^\s*<\/plist>\s*$/;
const UNUSUAL = /[\r\0\u0085\u2028]|<!--|<!\[|\]\]>/;

const ENTITIES: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };

/** Thrown for anything the reader does not handle exactly as the `plist` package does. */
class UnusualPlist extends Error {}

/** The value of an XML plist, or undefined when it needs the full parser. */
export function parseSimplePlistXml(xml: string): unknown {
	const prologue = PROLOGUE.exec(xml);
	if (!prologue || UNUSUAL.test(xml)) return undefined;
	try {
		const reader = new PlistReader(xml, prologue[0].length);
		const value = reader.readValue(reader.readTag());
		return EPILOGUE.test(xml.slice(reader.position)) ? value : undefined;
	} catch (err) {
		if (err instanceof UnusualPlist) return undefined;
		throw err;
	}
}

class PlistReader {
	constructor(
		readonly xml: string,
		public position: number
	) {}

	/** Skip whitespace and read a tag without attributes, such as `dict`, `/dict` or `true/`. */
	readTag(): string {
		const { xml } = this;
		let at = this.position;
		while (isSpace(xml.charCodeAt(at))) at++;
		const end = xml.indexOf(">", at);
		if (xml[at] !== "<" || end === -1) throw new UnusualPlist();
		this.position = end + 1;
		return xml.slice(at + 1, end);
	}

	readValue(tag: string): unknown {
		switch (tag) {
			case "string":
				return this.readText(tag);
			case "string/":
				return "";
			case "dict":
				return this.readDict();
			case "dict/":
				return {};
			case "array":
				return this.readArray();
			case "array/":
				return [];
			case "true/":
				return true;
			case "false/":
				return false;
			case "integer":
				return Number.parseInt(this.readNonEmptyText(tag), 10);
			case "real":
				return Number.parseFloat(this.readNonEmptyText(tag));
			case "date":
				return new Date(this.readNonEmptyText(tag));
			case "data":
				return Buffer.from(this.readText(tag).replace(/\s+/g, ""), "base64");
			default:
				throw new UnusualPlist();
		}
	}

	private readDict(): Record<string, unknown> {
		const dict: Record<string, unknown> = {};
		for (let tag = this.readTag(); tag !== "/dict"; tag = this.readTag()) {
			if (tag !== "key") throw new UnusualPlist();
			const key = this.readText(tag);
			if (key === "__proto__") throw new UnusualPlist();
			dict[key] = this.readValue(this.readTag());
		}
		return dict;
	}

	private readArray(): unknown[] {
		const array: unknown[] = [];
		for (let tag = this.readTag(); tag !== "/array"; tag = this.readTag()) array.push(this.readValue(tag));
		return array;
	}

	private readNonEmptyText(tag: string): string {
		const text = this.readText(tag);
		if (text === "") throw new UnusualPlist();
		return text;
	}

	/** Read the text up to the closing `tag`. */
	private readText(tag: string): string {
		const { xml, position } = this;
		const end = xml.indexOf("<", position);
		if (end === -1 || !xml.startsWith(`/${tag}>`, end + 1)) throw new UnusualPlist();
		this.position = end + tag.length + 3;
		const text = xml.slice(position, end);
		if (!text.includes("&")) return text;
		return text.replace(/&([^;]*);?/g, (match, name: string) => {
			const value = match.endsWith(";") && Object.hasOwn(ENTITIES, name) ? ENTITIES[name] : undefined;
			if (value === undefined) throw new UnusualPlist();
			return value;
		});
	}
}

function isSpace(code: number): boolean {
	return code === 0x20 || code === 0x0a || code === 0x09;
}
