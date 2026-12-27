/** Finds the servers and links an app knows of: URLs in its strings and files, its URL schemes and associated domains. */

import type { AnalysisResult, Endpoint, PlistValue } from "../../shared/types";

/** Longest scheme that is looked for, and the character before it. */
const SCHEME_WINDOW = 6;
const SCHEME = /(?:^|[^\w+.-])(https?|wss?|ftps?)$/i;
/** Printable ASCII, without what cannot be in a URL as it is. */
const REST = /(?:(?!["'`<>\\^|])[!-~])+/y;
const MAX_URL_LENGTH = 2048;

/** What takes the place of a value that is only known when the app runs. */
const PLACEHOLDER = /%(?:\d+\$)?(?:@|[a-z]+)|\$?\{[^}]*\}?/gi;
const DOMAIN = /^(?:[a-z0-9_-]+\.)+[a-z][a-z0-9-]*[a-z0-9]$/i;
const ADDRESS = /^(?:\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-f:.]+\]|localhost)$/i;

/** Names of formats, licences and placeholders, which are written as URLs but never opened. */
const BOILERPLATE =
	/^(?:(?:[\w-]+\.)?w3\.org|schemas\.[^/]+|(?:www\.)?purl\.org|ns\.adobe\.com|(?:www\.)?xmlpull\.org|(?:www\.)?json-schema\.org|sodipodi\.sourceforge\.net|(?:[\w-]+\.)*example\.(?:com|net|org)|(?:www\.)?opensource\.org\/licenses?|(?:www\.)?apache\.org\/licenses|(?:www\.)?gnu\.org\/(?:licenses|copyleft)|(?:www\.)?mozilla\.org\/mpl|creativecommons\.org\/(?:licenses|publicdomain|ns)|scripts\.sil\.org\/ofl|(?:www\.)?inkscape\.org\/namespaces|(?:www\.)?apple\.com\/(?:dtds|appleca|certificateauthority)|(?:crl|ocsp|certs)\.apple\.com)(?:[/:?#]|$)/i;

/** Files that credit others or describe a dependency, whose links say nothing about the app. */
const CREDITS_FILE = /licen[cs]e|acknowledge?ment|credits|third.?party|notices?\b|node_modules\/.*package\.json$/i;

const CLOSING_BRACKETS: Record<string, string> = { ")": "(", "]": "[", "}": "{" };

/** Leave out punctuation of the text around a URL. */
function trimEnd(url: string): string {
	let end = url.length;
	for (; end > 0; end--) {
		const last = url[end - 1]!;
		if (".,;:!?*".includes(last)) continue;
		const opening = CLOSING_BRACKETS[last];
		if (!opening) break;
		const rest = url.slice(0, end - 1);
		if (rest.split(opening).length > rest.split(last).length) break;
	}
	return url.slice(0, end);
}

/** The host of what follows `://`, or null when it names none or is boilerplate. */
function readHost(rest: string): string | null {
	const host = /^[^/?#]*/
		.exec(rest)![0]
		.replace(/^[^%@]*@/, "")
		.replace(/:\d+$/, "");
	if (BOILERPLATE.test(rest)) return null;
	if (DOMAIN.test(host) || ADDRESS.test(host)) return host.toLowerCase();
	// Set when the app runs, which is worth knowing if the rest of the URL is not
	const isDynamic = host.search(PLACEHOLDER) !== -1;
	const fixedText = rest.replace(PLACEHOLDER, "");
	return isDynamic && /[a-z]{2}/i.test(fixedText) ? host : null;
}

export function findUrls(text: string): { url: string; host: string }[] {
	const urls: { url: string; host: string }[] = [];
	// JSON may escape its slashes
	const content = text.includes(":\\/\\/") ? text.replaceAll("\\/", "/") : text;
	for (let at = content.indexOf("://"); at !== -1; at = content.indexOf("://", at + 3)) {
		const scheme = SCHEME.exec(content.slice(Math.max(0, at - SCHEME_WINDOW), at))?.[1];
		if (!scheme) continue;
		REST.lastIndex = at + 3;
		const rest = trimEnd(REST.exec(content)?.[0].slice(0, MAX_URL_LENGTH) ?? "");
		const host = readHost(rest);
		if (host) urls.push({ url: `${scheme.toLowerCase()}://${rest}`, host });
	}
	return urls;
}

/** A URL in a file of the bundle. `path` is where that is, when `source` is not from the root of the bundle. */
export type FileUrl = Pick<Endpoint, "host" | "source" | "path">;

/** Add the URLs of a file to those of the others, by URL. */
export function collectFileUrls(urls: Map<string, FileUrl>, source: string, content: string): void {
	if (CREDITS_FILE.test(source)) return;
	for (const { url, host } of findUrls(content)) {
		if (!urls.has(url)) urls.set(url, { host, source });
	}
}

function urlSchemes(infoPlist: AnalysisResult["infoPlist"]): string[] {
	const types = infoPlist.CFBundleURLTypes;
	if (!Array.isArray(types)) return [];
	return types.flatMap((type) => {
		const schemes = (type as { [key: string]: PlistValue } | null)?.CFBundleURLSchemes;
		return Array.isArray(schemes) ? schemes.filter((scheme) => typeof scheme === "string") : [];
	});
}

/** Orders hosts by domain, so that those of one company are together. */
function domainKey(host: string): string {
	return ADDRESS.test(host) ? host : host.split(".").reverse().join(".");
}

/** Everything the active binary and the files beside it can reach or be reached by. URLs come first, by host. */
export function findEndpoints(result: AnalysisResult, fileUrls: ReadonlyMap<string, FileUrl>): Endpoint[] {
	const urls = new Map<string, Endpoint>();
	for (const { value, offset } of result.strings) {
		for (const { url, host } of findUrls(value)) {
			if (!urls.has(url)) urls.set(url, { kind: "url", value: url, host, offset });
		}
	}
	for (const [url, file] of fileUrls) {
		if (!urls.has(url)) urls.set(url, { kind: "url", value: url, ...file });
	}
	const compare = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
	const sorted = [...urls.values()]
		.map((endpoint) => ({ endpoint, key: domainKey(endpoint.host!) }))
		.sort((a, b) => compare(a.key, b.key) || compare(a.endpoint.value, b.endpoint.value))
		.map(({ endpoint }) => endpoint);

	const schemes = [...new Set(urlSchemes(result.infoPlist))].map(
		(scheme): Endpoint => ({ kind: "scheme", value: `${scheme}://`, source: "Info.plist" })
	);
	const domains = result.entitlements.find(({ key }) => key === "com.apple.developer.associated-domains")?.value;
	const associated = (Array.isArray(domains) ? domains : [domains])
		.filter((domain) => typeof domain === "string")
		.map(
			(domain): Endpoint => ({
				kind: "domain",
				value: domain,
				host: domain.replace(/^[^:]*:/, "").replace(/\?.*$/, ""),
				source: "Entitlements"
			})
		);
	return [...sorted, ...schemes, ...associated];
}
