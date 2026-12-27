/** Array items serialised at a time. */
const ITEMS_PER_CHUNK = 500;

/** Objects nested deeper than this are serialised whole. */
const MAX_CHUNK_DEPTH = 4;

function isPlainObject(value: unknown): value is Record<string, unknown> {
	if (typeof value !== "object" || value === null || "toJSON" in value) return false;
	const prototype: unknown = Object.getPrototypeOf(value);
	return prototype === Object.prototype || prototype === null;
}

/** `JSON.stringify` with `bigintReplacer`, which is only used when needed: it is called for every value. */
function stringify(value: unknown, isPretty: boolean): string {
	const indent = isPretty ? 2 : 0;
	try {
		return JSON.stringify(value, null, indent);
	} catch {
		return JSON.stringify(value, bigintReplacer, indent);
	}
}

/**
 * The text of `JSON.stringify(value, bigintReplacer, isPretty ? 2 : 0)` in pieces, so a large
 * result never has to exist as one string. `value` must be a plain object.
 */
export function* jsonChunks(value: unknown, isPretty: boolean, depth = 0): Generator<string> {
	const newline = isPretty ? `\n${"  ".repeat(depth)}` : "";
	const itemNewline = isPretty ? `${newline}  ` : "";
	let separator = "";

	if (Array.isArray(value) && value.length > ITEMS_PER_CHUNK) {
		yield "[";
		for (let i = 0; i < value.length; i += ITEMS_PER_CHUNK) {
			const text = stringify(value.slice(i, i + ITEMS_PER_CHUNK), isPretty);
			// Drop the brackets and the line breaks inside them. JSON escapes line breaks in
			// strings, so any others are indentation.
			const items = isPretty ? text.slice(2, -2).replaceAll("\n", newline) : text.slice(1, -1);
			yield `${separator}${newline}${items}`;
			separator = ",";
		}
		yield `${newline}]`;
	} else if (depth < MAX_CHUNK_DEPTH && isPlainObject(value)) {
		for (const key of Object.keys(value)) {
			const item = value[key];
			if (item === undefined || typeof item === "function" || typeof item === "symbol") continue;
			yield `${separator || "{"}${itemNewline}${JSON.stringify(key)}:${isPretty ? " " : ""}`;
			yield* jsonChunks(item, isPretty, depth + 1);
			separator = ",";
		}
		yield separator ? `${newline}}` : "{}";
	} else {
		const text = stringify(value, isPretty);
		yield isPretty && depth > 0 ? text.replaceAll("\n", newline) : text;
	}
}

/**
 * JSON.stringify replacer for BigInt values: safe integers become numbers,
 * anything larger becomes a decimal string.
 */
export function bigintReplacer(_key: string, value: unknown): unknown {
	if (typeof value !== "bigint") return value;
	const number = Number(value);
	return Number.isSafeInteger(number) ? number : value.toString();
}
