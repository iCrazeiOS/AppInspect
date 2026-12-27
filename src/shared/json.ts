/** Array items serialised at a time. */
const ITEMS_PER_CHUNK = 500;

/** Array items in one text of `splitJson`. Many short texts take longer to reach the window. */
const ITEMS_PER_TEXT = 2000;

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

/** Items for the array in a value that the keys of `path` lead to. */
type ArrayPart = [path: string[], items: unknown[]];

/**
 * `value` as JSON texts for `joinJson`: one without the items of its long arrays, then those, some at a
 * time. A single text can get too long for a string, and takes twice the memory if just one character is
 * not Latin.
 */
export function* splitJson(value: unknown): Generator<string> {
	const arrays: ArrayPart[] = [];
	const shorten = (item: unknown, path: string[]): unknown => {
		if (Array.isArray(item) && item.length > ITEMS_PER_TEXT) {
			arrays.push([path, item]);
			return [];
		}
		if (path.length >= MAX_CHUNK_DEPTH || !isPlainObject(item)) return item;
		return Object.fromEntries(Object.entries(item).map(([key, child]) => [key, shorten(child, [...path, key])]));
	};
	yield stringify(shorten(value, []), false);
	for (const [path, items] of arrays) {
		for (let i = 0; i < items.length; i += ITEMS_PER_TEXT) {
			const part: ArrayPart = [path, items.slice(i, i + ITEMS_PER_TEXT)];
			yield stringify(part, false);
		}
	}
}

/** The value that `splitJson` wrote. */
export function joinJson<T>([first, ...parts]: readonly string[]): T {
	const value = JSON.parse(first!);
	for (const text of parts) {
		const [path, items]: ArrayPart = JSON.parse(text);
		path.reduce((parent, key) => parent[key], value).push(...items);
	}
	return value;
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
