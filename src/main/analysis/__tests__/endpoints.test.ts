import { afterAll, describe, expect, it } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import type { AnalysisResult } from "../../../shared/types";
import { collectFileUrls, type FileUrl, findEndpoints, findUrls } from "../endpoints";
import { AnalysisSession } from "../session";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appinspect-endpoints-"));
afterAll(() => fs.rmSync(root, { recursive: true, force: true }));

const urlsIn = (text: string): string[] => findUrls(text).map(({ url }) => url);

describe("findUrls", () => {
	it("finds every URL in a text and leaves out the punctuation around it", () => {
		expect(urlsIn("See https://a.test/x_(y). Or (http://b.test:8080/?q=1), [c](wss://c.test/ws)!")).toEqual([
			"https://a.test/x_(y)",
			"http://b.test:8080/?q=1",
			"wss://c.test/ws"
		]);
		expect(urlsIn("（https://a.test/docs）。")).toEqual(["https://a.test/docs"]);
		expect(urlsIn('{"url":"https:\\/\\/a.test\\/v1"}')).toEqual(["https://a.test/v1"]);
	});

	it("reads the host without the port and credentials", () => {
		const hosts = findUrls(
			"https://user:pw@API.a.test:8443/x http://127.0.0.1:80 http://[::1]:9/ http://localhost"
		);
		expect(hosts.map(({ host }) => host)).toEqual(["api.a.test", "127.0.0.1", "[::1]", "localhost"]);
	});

	it("keeps hosts that are set when the app runs only if something else is known", () => {
		expect(
			urlsIn("https://%@/v1/login https://{region}.a.test/x https://%@ https://%1$@/%d https://{host}")
		).toEqual(["https://%@/v1/login", "https://{region}.a.test/x"]);
	});

	it("ignores namespaces, licences, placeholders and what is not a host", () => {
		expect(
			urlsIn(
				"http://www.w3.org/2000/svg http://www.apple.com/DTDs/PropertyList-1.0.dtd https://api.example.com/v1 " +
					"http://schemas.microsoft.com/x http://www.apache.org/licenses/LICENSE-2.0 https://foo http:// myhttp://a.test"
			)
		).toEqual([]);
		// Only their formats and terms are
		expect(urlsIn("https://www.apple.com/legal https://notexample.com/")).toHaveLength(2);
	});
});

describe("findEndpoints", () => {
	const result = {
		strings: [
			{ value: "https://cdn.b.test/1", sectionSource: "__cstring", offset: 16 },
			{ value: "GET https://a.test/", sectionSource: "__cstring", offset: 32 }
		],
		infoPlist: { CFBundleURLTypes: [{ CFBundleURLSchemes: ["myapp", "myapp"] }, {}, "malformed"] },
		entitlements: [{ key: "com.apple.developer.associated-domains", value: ["applinks:b.test?mode=developer"] }]
	} as unknown as AnalysisResult;

	it("lists each URL once with the hosts of a domain together, then schemes and associated domains", () => {
		const fileUrls = new Map<string, FileUrl>();
		collectFileUrls(fileUrls, "config.json", "https://api.b.test https://a.test/ https://c.test");
		collectFileUrls(fileUrls, "other.json", "https://api.b.test");
		collectFileUrls(fileUrls, "Acknowledgements.plist", "https://credits.test");
		collectFileUrls(fileUrls, "app.asar/node_modules/x/package.json", "https://dependency.test");
		expect(findEndpoints(result, fileUrls)).toEqual([
			{ kind: "url", value: "https://a.test/", host: "a.test", offset: 32 },
			{ kind: "url", value: "https://api.b.test", host: "api.b.test", source: "config.json" },
			{ kind: "url", value: "https://cdn.b.test/1", host: "cdn.b.test", offset: 16 },
			{ kind: "url", value: "https://c.test", host: "c.test", source: "config.json" },
			{ kind: "scheme", value: "myapp://", source: "Info.plist" },
			{ kind: "domain", value: "applinks:b.test?mode=developer", host: "b.test", source: "Entitlements" }
		]);
	});
});

describe("AnalysisSession.getEndpoints", () => {
	it("includes the files that are scanned for secrets, with their place in the bundle", async () => {
		const contents = path.join(root, "App.app", "Contents");
		fs.mkdirSync(path.join(contents, "MacOS"), { recursive: true });
		fs.mkdirSync(path.join(contents, "Resources"));
		const header = new Uint8Array(new Uint32Array([0xfeedfacf, 0x0100000c, 0, 2, 0, 0, 0, 0]).buffer);
		fs.writeFileSync(path.join(contents, "MacOS", "App"), header);
		fs.writeFileSync(path.join(contents, "Resources", "config.json"), '{"api":"https://api.a.test"}');
		const session = new AnalysisSession();
		await session.analyseFile(path.join(root, "App.app"), () => {});
		expect(session.getEndpoints()).toMatchObject([
			{ kind: "url", value: "https://api.a.test", path: "Contents/Resources/config.json" }
		]);
		// Which is how to read them
		expect(session.readWorkspaceFile("Contents/Resources/config.json", 1024)?.text).toContain("api.a.test");
		fs.writeFileSync(path.join(root, "outside.json"), "{}");
		expect(session.readWorkspaceFile("../outside.json", 1024)).toBeNull();
	});
});
