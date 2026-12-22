import { describe, expect, it } from "bun:test";
import { parseOpenStepPlist } from "../plist-openstep";

function parse(text: string): unknown {
	const result = parseOpenStepPlist(text);
	if (!result.ok) throw new Error(result.error);
	return result.data;
}

describe("parseOpenStepPlist", () => {
	it("parses nested dictionaries and arrays, bare strings and comments", () => {
		const text = `// Written by hand
{
	Filter = { /* a "quoted" } brace */
		Bundles = ( "com.apple.UIKit", com.example.my-app, );
		Classes = ();
		Mode = Any; // either
		CoreFoundationVersion = ( 1000.5, ( 2000, {} ) );
	};
	"quoted key" = 'single "quoted"';
	path = /usr//lib;
}
`;
		expect(parse(text)).toEqual({
			Filter: {
				Bundles: ["com.apple.UIKit", "com.example.my-app"],
				Classes: [],
				Mode: "Any",
				CoreFoundationVersion: ["1000.5", ["2000", {}]]
			},
			"quoted key": 'single "quoted"',
			path: "/usr//lib"
		});
	});

	it("decodes escapes and leaves comment markers and separators inside strings alone", () => {
		expect(parse(String.raw`("a\"b\\", "tab\there", "\U00e9\101\q", "http://x; /* y */ )")`)).toEqual([
			'a"b\\',
			"tab\there",
			"éAq",
			"http://x; /* y */ )"
		]);
	});

	it("keeps __proto__ as an ordinary key", () => {
		const data = parse("{ __proto__ = { Filter = x; }; }") as Record<string, unknown>;
		expect(Object.keys(data)).toEqual(["__proto__"]);
		expect(data.Filter).toBeUndefined();
	});

	it.each([
		["empty input", " // nothing\n"],
		["a missing semicolon", "{ a = b }"],
		["a missing value", "{ a = ; }"],
		["a missing comma", "( a b )"],
		["an unclosed dictionary", "{ a = b;"],
		["an unclosed array", "( a,"],
		["an unterminated string", '{ a = "b; }'],
		["a string ending in a backslash", '"abc\\'],
		["an unterminated comment", "{ a = b; /* }"],
		["trailing content", "{ a = b; } }"],
		["hostile nesting", "(".repeat(200_000)]
	])("rejects %s", (_, text) => {
		expect(parseOpenStepPlist(text).ok).toBe(false);
	});
});
