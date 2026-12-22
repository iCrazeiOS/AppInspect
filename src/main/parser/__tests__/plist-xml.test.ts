import { describe, expect, it } from "bun:test";
import plist from "plist";
import { parseSimplePlistXml } from "../plist-xml";

const document = (body: string): string =>
	`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
${body}
</plist>
`;

describe("parseSimplePlistXml", () => {
	it("reads every value type as the full parser does", () => {
		const xml = document(`<dict>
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
</dict>`);
		const value = parseSimplePlistXml(xml);
		expect(value).toEqual(plist.parse(xml));
		expect(value).toMatchObject({ text: "a & b <c>\nsecond line ", data: Buffer.from([0, 1, 2, 3]) });
	});

	it("leaves anything unusual to the full parser", () => {
		const unusual = [
			"<dict><!-- note --><key>a</key><true/></dict>",
			"<string><![CDATA[a]]></string>",
			"<string>&custom;</string>",
			"<string>&#65;</string>",
			"<string>a & b</string>",
			"<string>a\r\nb</string>",
			'<string id="1">a</string>',
			"<integer></integer>",
			"<dict><key>a</key></dict>",
			"<dict><key>__proto__</key><dict/></dict>",
			"<dict><key>a</key><true/>",
			"<string>a</string><string>b</string>",
			"<other/>"
		];
		for (const body of unusual) expect(parseSimplePlistXml(document(body)), body).toBeUndefined();
		expect(parseSimplePlistXml("not a plist")).toBeUndefined();
	});
});
