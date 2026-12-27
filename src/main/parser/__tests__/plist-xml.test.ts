import { describe, expect, it } from "bun:test";
import { buildPlistXml, parsePlistXml } from "../plist-xml";

const document = (body: string): string =>
	`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
${body}
</plist>
`;

const parse = (body: string): unknown => parsePlistXml(document(body));

describe("parsePlistXml", () => {
	it("reads every value type", () => {
		const xml = `<dict>
	<key>text</key><string>a &amp; b &lt;c&gt;
second line </string>
	<key>empty</key><string></string>
	<key>closed</key><string/>
	<key>list</key><array><integer>-42</integer><real>1.5</real><true/><false/><array/><dict/></array>
	<key>when</key><date>2020-01-02T03:04:05Z</date>
	<key>data</key><data>
	AAEC
	Aw==
	</data>
	<key></key><string>no name</string>
</dict>`;
		expect(parse(xml)).toEqual({
			text: "a & b <c>\nsecond line ",
			empty: "",
			closed: "",
			list: [-42, 1.5, true, false, [], {}],
			when: new Date("2020-01-02T03:04:05Z"),
			data: Buffer.from([0, 1, 2, 3]),
			"": "no name"
		});
	});

	it.each([
		["a comment between values", "<dict><!-- <key>x</key> --><key>a</key><true/></dict>", { a: true }],
		["a comment inside text", "<string>a<!-- c -->b</string>", "ab"],
		["CDATA", "<string>a<![CDATA[<b> & ]]>c</string>", "a<b> & c"],
		["numeric references", "<string>&#65;&#x1F600;</string>", "A😀"],
		["unknown and impossible references", "<string>&custom; & &#x110000;</string>", "&custom; & &#x110000;"],
		["Windows line endings", "<string>a\r\nb\rc</string>", "a\nb\nc"],
		["attributes and spaces in tags", '<dict ><key id="1">a</key ><true /></dict >', { a: true }],
		["long forms of empty tags", "<array><true></true><false></false></array>", [true, false]],
		["a key without a value", "<dict><key>a</key></dict>", { a: "" }]
	])("reads %s", (_, body, expected) => {
		expect(parse(body)).toEqual(expected);
	});

	it("reads a document type with declarations", () => {
		expect(parsePlistXml('<!DOCTYPE plist [<!ENTITY a "b">]><plist><string>&a;</string></plist>')).toBe("&a;");
	});

	it("keeps __proto__ as an ordinary key", () => {
		const data = parse("<dict><key>__proto__</key><dict><key>x</key><true/></dict></dict>") as { x?: unknown };
		expect(Object.keys(data)).toEqual(["__proto__"]);
		expect(data.x).toBeUndefined();
	});

	it.each([
		["another document", "<html></html>"],
		["no value", document("")],
		["an unknown element", document("<other/>")],
		["an empty integer", document("<integer></integer>")],
		["a value without a key", document("<dict><string>a</string></dict>")],
		["two keys in a row", document("<dict><key>a</key><key>b</key><true/></dict>")],
		["an unclosed dictionary", document("<dict><key>a</key><true/>")],
		["an unclosed string", document("<string>a")],
		["elements inside text", document("<string>a<true/></string>")],
		["an unterminated comment", document("<!-- a")],
		["hostile nesting", document("<array>".repeat(200_000))]
	])("rejects %s", (_, xml) => {
		expect(() => parsePlistXml(xml)).toThrow(/plist|<plist>/i);
	});
});

describe("buildPlistXml", () => {
	it("writes every value type", () => {
		const value = {
			text: "<a> & b\r",
			empty: "",
			list: [1, 1.5, 2n ** 63n - 1n, true, null],
			none: [],
			nothing: {},
			when: new Date(0),
			data: Buffer.from("hello"),
			"": "no name"
		};
		expect(buildPlistXml(value)).toBe(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
  <dict>
    <key>text</key>
    <string>&lt;a&gt; &amp; b&#xD;</string>
    <key>empty</key>
    <string/>
    <key>list</key>
    <array>
      <integer>1</integer>
      <real>1.5</real>
      <integer>9223372036854775807</integer>
      <true/>
      <null/>
    </array>
    <key>none</key>
    <array/>
    <key>nothing</key>
    <dict/>
    <key>when</key>
    <date>1970-01-01T00:00:00Z</date>
    <key>data</key>
    <data>aGVsbG8=</data>
    <key/>
    <string>no name</string>
  </dict>
</plist>`);
	});

	it("writes text that reads back the same", () => {
		const value = { "a & <b>": ["]]>", "\r\n", "&amp;", "é😀"], nested: { data: Buffer.from([0, 255]) } };
		expect(parsePlistXml(buildPlistXml(value))).toEqual(value);
	});
});
