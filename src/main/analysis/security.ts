/**
 * Security Scan Engine
 *
 * Pattern-matching and binary-hardening checks for Mach-O binaries.
 * Findings are emitted only when they are actionable or non-obvious; the
 * current-state hardening summary lives in the Overview tab.
 * No ML, no network requests — regex patterns only.
 */

import * as path from "node:path";

import { formatCount } from "../../shared/format";
import type { BinaryHardening, EncryptionInfo, SecurityFinding, StringEntry, SymbolEntry } from "../../shared/types";
import { MH_EXECUTE, MH_OBJECT, MH_PIE } from "../parser/macho";
import { loadSettings } from "../settings";
import { checkDebugArtifacts } from "./debug-artifacts";
import { collectFileUrls, type FileUrl } from "./endpoints";
import type { HijackableLibraries } from "./library-hijack";

// ── Constants ──

/** Sections listing the ObjC classes and categories a binary implements, so code that ARC applies to. */
const OBJC_CODE_SECTIONS = new Set(["__objc_classlist", "__objc_nlclslist", "__objc_catlist"]);

// ── Credential / secret patterns ──

interface SecretPattern {
	name: string;
	/** Text every match contains, for patterns slower to look for than it is. */
	literal?: string;
	/** Global, so every match on a line can be tried. */
	pattern: RegExp;
	severity?: SecurityFinding["severity"];
	message: string;
	/** Goes by the name a value is assigned to, not its format. Gives way to a pattern that recognises the value. */
	generic?: boolean;
	/** Characters of the match kept as evidence. Default 500. */
	maxEvidence?: number;
	/** Reject a candidate match as a false positive. Called for each match in turn. */
	validate?: (match: RegExpExecArray, text: string) => boolean;
}

const BASE64_RUN_RE = /[A-Za-z0-9+/=]/;

/** True when the match sits inside a contiguous base64-ish run of 32+ chars. */
function inLongBase64Run(text: string, index: number, length: number): boolean {
	let start = index;
	while (start > 0 && BASE64_RUN_RE.test(text[start - 1]!)) start--;
	let end = index + length;
	while (end < text.length && BASE64_RUN_RE.test(text[end]!)) end++;
	return end - start >= 32;
}

/** AWS keys have mixed characters; leaked base64 substrings are usually one repeated char. */
function isPlausibleAwsKey(match: RegExpExecArray, text: string): boolean {
	const key = match[0];
	if (inLongBase64Run(text, match.index, key.length)) return false;
	const counts = new Map<string, number>();
	for (const char of key) counts.set(char, (counts.get(char) ?? 0) + 1);
	const mostCommon = Math.max(...counts.values());
	return mostCommon * 2 <= key.length;
}

/** Leet-normalised, lowercased alphanumerics for dictionary-ish comparisons. */
function normalizeLeet(value: string): string {
	return value
		.toLowerCase()
		.replace(/[@4]/g, "a")
		.replace(/3/g, "e")
		.replace(/[1!|]/g, "i")
		.replace(/0/g, "o")
		.replace(/[5$]/g, "s")
		.replace(/7/g, "t")
		.replace(/8/g, "b")
		.replace(/9/g, "g")
		.replace(/[^a-z0-9]/g, "");
}

const PASSWORD_PLACEHOLDER_RE = /^(?:test|example|sample|changeme|secret|admin|letmein|qwerty)\d*$/;

function isCommentPrefix(prefix: string): boolean {
	const trimmed = prefix.trimStart();
	if (trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*")) return true;
	// Unclosed block comment before the match.
	if (prefix.lastIndexOf("/*") > prefix.lastIndexOf("*/")) return true;
	// Inline line comment, ignoring URL schemes such as "https://".
	const lineComment = prefix.lastIndexOf("//");
	return lineComment !== -1 && !prefix.slice(0, lineComment).endsWith(":");
}

/** A user name and password that stand for real ones: `user:pass`, or a template's `${name}:${key}`. */
const CREDENTIAL_PLACEHOLDER_RE =
	/\/\/(?:[^@]*[{}<>][^@]*|(?:user(?:name)?|login|name):(?:pass(?:word|wd)?|pwd?|secret))@/i;

function isPlausibleUrlCredential(match: RegExpExecArray): boolean {
	return !CREDENTIAL_PLACEHOLDER_RE.test(match[0]);
}

/** The quoted value at the end of an assignment match. */
function assignedValue(match: RegExpExecArray): string {
	return /['"]([^'"]*)$/.exec(match[0])?.[1] ?? "";
}

function isPlausiblePasswordAssignment(match: RegExpExecArray, text: string): boolean {
	const value = assignedValue(match);
	if (!value) return false;
	// CSS selectors / bracket expressions, e.g. "[type=password]".
	if (value.startsWith("[") || value.startsWith(".") || value.startsWith("#")) return false;
	if (value.includes("[") && value.includes("]")) return false;
	// The character an icon font uses for an icon named "password", e.g. "\\E827".
	if (/^\\+[eu]?[0-9a-f]{3,6}$/i.test(value)) return false;

	const normalized = normalizeLeet(value);
	// Property names, enum members and documentation that merely mention a password.
	if (/password|passwd|passphrase/.test(normalized)) return false;
	const alnum = value.toLowerCase().replace(/[^a-z0-9]/g, "");
	if (PASSWORD_PLACEHOLDER_RE.test(normalized) || PASSWORD_PLACEHOLDER_RE.test(alnum)) return false;

	const lineStart = text.lastIndexOf("\n", Math.max(0, match.index - 1)) + 1;
	return !isCommentPrefix(text.slice(lineStart, match.index));
}

/** Keys are unbroken ASCII. Spaces, other letters or a `%@` placeholder make it text about a key, such as a label. */
function isPlausibleKeyAssignment(match: RegExpExecArray): boolean {
	const value = assignedValue(match).trim();
	return /^[\x21-\x7e]+$/.test(value) && !value.includes("%@");
}

const SECRET_PATTERNS: SecretPattern[] = [
	{
		name: "AWS Access Key",
		pattern: /AKIA[0-9A-Z]{16}/g,
		message: "AWS access key found in binary strings",
		maxEvidence: 32,
		validate: isPlausibleAwsKey
	},
	{
		name: "API Key assignment",
		pattern: /[aA][pP][iI][-_]?[kK][eE][yY]['"]?\s*[:=]\s*['"][^'"]{8,}/g,
		message: "Possible API key assignment found",
		generic: true,
		validate: isPlausibleKeyAssignment
	},
	{
		name: "Bearer token",
		pattern: /[Bb]earer\s+[A-Za-z0-9\-._~+/]{20,}/g,
		message: "Bearer token found in binary strings",
		maxEvidence: 64
	},
	{
		name: "MongoDB URI",
		pattern: /mongodb(\+srv)?:\/\/[^\s'"]+/g,
		message: "MongoDB connection URI found"
	},
	{
		name: "PostgreSQL URI",
		pattern: /postgres(ql)?:\/\/[^\s'"]+/g,
		message: "PostgreSQL connection URI found"
	},
	{
		name: "MySQL URI",
		pattern: /mysql:\/\/[^\s'"]+/g,
		message: "MySQL connection URI found"
	},
	{
		name: "Secret Key assignment",
		pattern: /[sS]ecret[-_]?[kK]ey['"]?\s*[:=]\s*['"][^'"]{8,}/g,
		message: "Possible secret key assignment found",
		generic: true,
		validate: isPlausibleKeyAssignment
	},
	{
		name: "Password assignment",
		literal: "assword",
		pattern: /[pP]assword\s*[:=]\s*['"][^'"]{4,}/g,
		message: "Possible hardcoded password found",
		generic: true,
		validate: isPlausiblePasswordAssignment
	},
	{
		name: "URL with credentials",
		literal: "://",
		pattern: /https?:\/\/[^\s/:@'"]{1,64}:[^\s/@'"]{1,64}@[^\s'"]+/g,
		message: "URL with embedded credentials found",
		validate: isPlausibleUrlCredential
	},
	{
		name: "Google/Firebase API Key",
		pattern: /AIza[0-9A-Za-z\-_]{35}/g,
		severity: "warning",
		message: "Google/Firebase/Gemini API key found",
		maxEvidence: 48
	},
	{
		name: "Slack token",
		literal: "xox",
		pattern: /xox[bapcrsd]-[0-9A-Za-z-]{10,}/g,
		message: "Slack token found in binary strings",
		maxEvidence: 64
	},
	{
		name: "OpenAI API Key",
		pattern: /sk-[A-Za-z0-9]{20,}|(?<![A-Za-z0-9])sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}/g,
		message: "OpenAI API key found in binary strings",
		maxEvidence: 64
	},
	{
		name: "Anthropic API Key",
		pattern: /sk-ant-[A-Za-z0-9-]{20,}/g,
		message: "Anthropic API key found in binary strings",
		maxEvidence: 72
	},
	{
		name: "GitHub token",
		pattern: /(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,255})/g,
		message: "GitHub token found in binary strings",
		maxEvidence: 64
	},
	{
		name: "Stripe live key",
		pattern: /[sr]k_live_[A-Za-z0-9]{24,99}/g,
		message: "Stripe live API key found",
		maxEvidence: 64
	},
	{
		name: "SendGrid API key",
		literal: "SG.",
		pattern: /SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}/g,
		message: "SendGrid API key found",
		maxEvidence: 72
	},
	{
		name: "Twilio API key SID",
		literal: "SK",
		pattern: /\bSK[0-9a-fA-F]{32}\b/g,
		severity: "warning",
		message: "Twilio API key SID found (the signing secret is stored separately)",
		maxEvidence: 40
	},
	{
		name: "Discord webhook",
		pattern: /https:\/\/(?:discord(?:app)?)\.com\/api\/webhooks\/\d{17,20}\/[A-Za-z0-9_-]{60,90}/g,
		message: "Discord webhook URL found",
		maxEvidence: 96
	},
	{
		name: "JWT",
		pattern: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*/g,
		severity: "warning",
		message: "JWT found in binary strings (may be a public anonymous key)",
		maxEvidence: 96
	},
	{
		name: "Azure Storage account key",
		pattern: /AccountKey=[A-Za-z0-9+/]{86}==/g,
		message: "Azure Storage account key found",
		maxEvidence: 48
	}
];

/** Documentation snippets that quote a real-looking prefix without a usable body. */
const PLACEHOLDER_RE = /x{8,}|0{8,}|example|placeholder|your[-_]?(?:token|key)/i;

function isPlaceholderToken(value: string): boolean {
	return PLACEHOLDER_RE.test(value);
}

function secretEvidence(def: SecretPattern, match: string): string {
	const max = def.maxEvidence ?? 500;
	if (match.length <= max) return match;
	return `${match.slice(0, max)}... (${match.length} chars)`;
}

function readJwtRole(token: string): string | null {
	const payload = token.split(".")[1];
	// Untrusted input: do not decode/parse arbitrarily large claims.
	if (!payload || payload.length > 8192) return null;
	try {
		const claims: unknown = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
		if (typeof claims !== "object" || claims === null) return null;
		const role = (claims as { role?: unknown }).role;
		return typeof role === "string" ? role : null;
	} catch {
		return null;
	}
}

function classifySecret(def: SecretPattern, match: string): { severity: SecurityFinding["severity"]; message: string } {
	if (def.name === "JWT" && readJwtRole(match) === "service_role") {
		return {
			severity: "critical",
			message: "JWT with service_role claim found (Supabase service key)"
		};
	}
	return { severity: def.severity ?? "critical", message: def.message };
}

// ── Insecure API patterns ──

interface ApiGroup {
	names: string[];
	category: string;
	severity: SecurityFinding["severity"];
	message: string;
	/** Severity on iOS, where it differs. */
	iosSeverity?: SecurityFinding["severity"];
	/** Unremarkable elsewhere. */
	isIOSOnly?: boolean;
}

/** Functions worth knowing about. Each group is reported once, naming the ones that are used. */
const API_GROUPS: ApiGroup[] = [
	{
		names: ["_gets"],
		category: "unsafe-api",
		severity: "warning",
		message: "Reads input without any length limit"
	},
	{
		names: ["_strcpy", "_strcat", "_sprintf", "_scanf", "_vsprintf"],
		category: "unsafe-api",
		severity: "info",
		message: "Memory-unsafe functions used"
	},
	{
		names: ["_CC_MD5", "_CC_SHA1", "_MD5_Init", "_SHA1_Init"],
		category: "weak-crypto",
		severity: "info",
		message: "Weak hash functions used"
	},
	{
		names: ["_system", "_popen"],
		category: "dangerous-api",
		severity: "warning",
		iosSeverity: "info",
		message: "Runs commands through the shell"
	},
	{
		names: ["_fork", "_execve"],
		category: "dangerous-api",
		severity: "info",
		isIOSOnly: true,
		message: "Uses process functions that the iOS sandbox blocks"
	}
];

// ── Jailbreak detection patterns ──

const JAILBREAK_PATTERNS: RegExp[] = [
	/cydia:\/\//,
	/\/Applications\/Cydia\.app/,
	/(?<![A-Za-z])frida(?![A-Za-z])/i,
	/substrate/,
	/MobileSubstrate/
];

// ── Bundle file scanning (React Native, Flutter, configs) ──

export interface BundleFileEntry {
	/** Path relative to the app bundle root */
	relativePath: string;
	/** File content as text */
	content: string;
}

/** File extensions to scan inside app bundles */
const SCANNABLE_EXTENSIONS = new Set([
	".js",
	".jsbundle",
	".bundle",
	".json",
	".xml",
	".yaml",
	".yml",
	".env",
	".html",
	".htm",
	".mjs",
	".cjs",
	".txt",
	".strings",
	".plist",
	".config",
	".cfg",
	".ini",
	".properties",
	".pem",
	".key",
	".p8"
]);

/** Whether to scan a bundled file for secrets, by name: a scannable extension or a dotenv file (`.env.production`). */
export function isScannableFile(fileName: string): boolean {
	return SCANNABLE_EXTENSIONS.has(path.extname(fileName).toLowerCase()) || /^\.env(\.|$)/i.test(fileName);
}

/**
 * Quick heuristic to check if a JSON file is a Lottie animation or asset
 * data that won't contain secrets. Avoids scanning large asset files.
 */
function isAssetJSON(content: string): boolean {
	// Lottie animations start with {"v":"... or have common Lottie keys
	const head = content.slice(0, 200);
	if (/"v"\s*:\s*"[\d.]+"/.test(head) && (/"fr"\s*:/.test(head) || /"ip"\s*:/.test(head) || /"op"\s*:/.test(head))) {
		return true;
	}
	return false;
}

/**
 * Scan text file contents from the app bundle for credential leaks
 * and jailbreak detection strings. Used for React Native JS bundles,
 * config files, and other non-binary content.
 *
 * Scans line-by-line to prevent greedy patterns (e.g. URL-with-credentials)
 * from spanning across unrelated content and producing false positives.
 *
 * Adds the URLs of the files to `urls`, as this is the one time they are read.
 */
export function scanBundleFileContents(
	files: Iterable<BundleFileEntry>,
	urls: Map<string, FileUrl> = new Map()
): SecurityFinding[] {
	const findings: SecurityFinding[] = [];
	const seen = new Set<string>(); // dedupe by category+message+evidence+source
	const budget: SecretScanBudget = { base64Decodes: MAX_BUNDLE_BASE64_DECODES };
	const maxFileSize = loadSettings().maxFileSizeMB * 1024 * 1024;

	for (const file of files) {
		// Skip very large files
		if (file.content.length > maxFileSize) continue;

		// Skip Lottie/animation JSON files (large, never contain secrets)
		if (file.relativePath.endsWith(".json") && isAssetJSON(file.content)) continue;

		// Skip package manager metadata (npm registry URLs trigger false positives)
		const baseName = file.relativePath.split("/").pop() ?? "";
		if (baseName === "package-lock.json" || baseName === "yarn.lock") continue;

		collectFileUrls(urls, file.relativePath, file.content);

		const scope = secretScanScope(file.content);
		const jailbreakPatterns = JAILBREAK_PATTERNS.filter((pattern) => pattern.test(file.content));
		if (scope === null && jailbreakPatterns.length === 0) continue;

		const lines = file.content.split("\n");

		for (let li = 0; li < lines.length; li++) {
			const line = lines[li]!;
			const source = file.relativePath;

			// PEM private key reassembly across consecutive lines
			const pem = scope?.pem ? collectPemBlock(line, (index) => lines[index], li) : null;
			if (pem) {
				const finding = pemFinding(pem, { source, suffix: BUNDLE_SUFFIX });
				if (finding && !seen.has(findingKey(finding))) {
					seen.add(findingKey(finding));
					findings.push(finding);
				}
				// Resume at the footer: other code may share its line
				if (pem.foundEnd) li = pem.end - 1;
			}

			const secrets = scope ? scanTextForSecrets(line, { source, suffix: BUNDLE_SUFFIX }, budget, scope) : [];
			for (const finding of secrets) {
				const key = findingKey(finding);
				if (seen.has(key)) continue;
				seen.add(key);
				findings.push(finding);
			}

			// Check jailbreak detection patterns
			for (const jbPattern of jailbreakPatterns) {
				const match = jbPattern.exec(line);
				if (match) {
					const finding: SecurityFinding = {
						severity: "info",
						category: "jailbreak-detection",
						message: "Jailbreak detection string found (in bundle file)",
						evidence: truncate(match[0]),
						source
					};
					const key = findingKey(finding);
					if (seen.has(key)) continue;
					seen.add(key);
					findings.push(finding);
				}
			}
		}
	}

	return findings;
}

// ── Public API ──

// iOS-family platforms (from LC_BUILD_VERSION)
export const IOS_PLATFORMS = new Set([2, 3, 4, 7, 8, 9, 11, 12]); // iOS, tvOS, watchOS, simulators, visionOS

export interface SecurityScanParams {
	strings: StringEntry[];
	symbols: SymbolEntry[];
	headerFlags: number;
	encryption: EncryptionInfo | null;
	/** Libraries that could be loaded from somewhere other than the app or the system. */
	hijackableLibraries: HijackableLibraries[];
	/** Platform from LC_BUILD_VERSION (2 = iOS, 1 = macOS, etc.) */
	platform?: number;
	segmentNames: string[];
	sectionNames: string[];
	debugSymbolCount: number;
	/** Mach-O filetype; PIE applies to executables only, and an unlinked object skips every hardening check */
	fileType: number;
	/** Receives 0–100 as the individual checks run. */
	onProgress?: (percent: number) => void;
}

/**
 * Run all security checks and return an array of findings.
 */
export function runSecurityScan(params: SecurityScanParams): SecurityFinding[] {
	const findings: SecurityFinding[] = [];
	const isIOS = params.platform != null && IOS_PLATFORMS.has(params.platform);
	let lastReported = -1;
	const report = (percent: number): void => {
		const rounded = Math.round(Math.max(0, Math.min(100, percent)));
		if (rounded === lastReported) return;
		lastReported = rounded;
		params.onProgress?.(rounded);
	};

	report(0);
	findings.push(...checkBinaryHardeningFindings(params));
	report(3);
	findings.push(...checkSecretPatterns(params.strings, (percent) => report(3 + percent * 0.42)));
	report(45);
	findings.push(...checkInsecureAPIs(params.symbols, isIOS));
	report(47);
	findings.push(...checkJailbreakDetection(params.strings, (percent) => report(47 + percent * 0.11)));
	report(58);
	findings.push(
		...checkDebugArtifacts({
			segmentNames: params.segmentNames,
			sectionNames: params.sectionNames,
			strings: params.strings,
			debugSymbolCount: params.debugSymbolCount,
			isObjectFile: params.fileType === MH_OBJECT,
			onProgress: (percent) => report(58 + percent * 0.42)
		})
	);
	report(100);

	return findings;
}

/**
 * Return a compact summary of binary hardening features.
 */
export function getBinaryHardening(
	params: Pick<SecurityScanParams, "symbols" | "headerFlags" | "encryption" | "fileType" | "sectionNames">
): BinaryHardening {
	const symbolNames = new Set(params.symbols.map((s) => s.name));

	return {
		pie: pieStatus(params),
		arc: arcStatus(params, symbolNames),
		stackCanaries: hasStackCanaries(symbolNames),
		encrypted: params.encryption !== null && params.encryption.cryptid !== 0,
		// Imports and exports have to stay for dyld, so only local symbols tell. Objects keep theirs for the linker.
		stripped: params.fileType !== MH_OBJECT && !params.symbols.some((symbol) => symbol.type === "local")
	};
}

// ── Internal helpers ──

function hasStackCanaries(symbolNames: Set<string>): boolean {
	return symbolNames.has("___stack_chk_guard") || symbolNames.has("___stack_chk_fail");
}

/** Whether PIE is enabled, or null when it does not apply: only the main executable sets the flag. */
function pieStatus({ fileType, headerFlags }: Pick<SecurityScanParams, "fileType" | "headerFlags">): boolean | null {
	return fileType === MH_EXECUTE ? (headerFlags & MH_PIE) !== 0 : null;
}

function hasARC(symbolNames: Set<string>): boolean {
	return (
		symbolNames.has("_objc_release") || symbolNames.has("_objc_autorelease") || symbolNames.has("_objc_storeStrong")
	);
}

/**
 * Whether ARC is used, or null when its absence means nothing: the binary implements no ObjC classes or
 * categories. Code without either can still use ARC, as a tweak's hook functions do.
 */
function arcStatus(
	{ sectionNames }: Pick<SecurityScanParams, "sectionNames">,
	symbolNames: Set<string>
): boolean | null {
	if (hasARC(symbolNames)) return true;
	return sectionNames.some((name) => OBJC_CODE_SECTIONS.has(name)) ? false : null;
}

function truncate(s: string, max = 500): string {
	return s.length > max ? `${s.slice(0, max)}...` : s;
}

function checkBinaryHardeningFindings(params: SecurityScanParams): SecurityFinding[] {
	const findings: SecurityFinding[] = [];
	// An object only references the canary symbols when its own functions need them,
	// so their absence says nothing about an unlinked object (or static library member).
	if (params.fileType === MH_OBJECT) return findings;

	const symbolNames = new Set(params.symbols.map((s) => s.name));
	const isIOS = params.platform != null && IOS_PLATFORMS.has(params.platform);

	// PIE (skip on iOS — always required by App Store)
	if (!isIOS && pieStatus(params) === false) {
		findings.push({
			severity: "warning",
			category: "binary-hardening",
			message: "PIE (Position Independent Executable) is not enabled",
			evidence: `headerFlags=0x${params.headerFlags.toString(16)}`
		});
	}

	// Compilers leave canaries out of code without stack buffers, so only code that could overflow one counts
	const unsafe = API_GROUPS.filter((group) => group.category === "unsafe-api")
		.flatMap((group) => group.names)
		.filter((name) => symbolNames.has(name));
	if (unsafe.length > 0 && !hasStackCanaries(symbolNames)) {
		findings.push({
			severity: "warning",
			category: "binary-hardening",
			message: "Stack canaries not detected in code that uses memory-unsafe functions",
			evidence: unsafe.join(", ")
		});
	}

	for (const { directory, libraries } of params.hijackableLibraries) {
		findings.push({
			severity: "warning",
			category: "binary-hardening",
			message: "Libraries can be loaded from a folder outside the app",
			evidence: `${directory}: ${libraries.join(", ")}`
		});
	}

	return findings;
}

// ── Shared secret matching ──

const MIN_BASE64_CANDIDATE = 40;
const BASE64_CHARS = new Uint8Array(128);
for (const char of "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") {
	BASE64_CHARS[char.charCodeAt(0)] = 1;
}
const MAX_BASE64_CANDIDATE = 8192;
const MAX_BASE64_CANDIDATES_PER_TEXT = 4;
const MAX_BINARY_BASE64_DECODES = 250;
const MAX_BUNDLE_BASE64_DECODES = 500;
/** Binary strings are narrowed to the checks that can match in groups of this size. */
const STRING_BATCH = 1000;
const HEX_ONLY_RE = /^[0-9a-fA-F]+$/;

const BUNDLE_SUFFIX = " (in bundle file)";

interface SecretContext {
	source?: string;
	location?: string;
	/** Appended to the message, e.g. " (in bundle file)". */
	suffix?: string;
}

interface SecretScanBudget {
	base64Decodes: number;
}

/**
 * Every match of `/[A-Za-z0-9+/]{40,}={0,2}/g`. Checking each window from its far end
 * skips most of the text, where the regex restarts at every character.
 */
function* base64Candidates(text: string): Generator<string> {
	let start = 0;
	while (start + MIN_BASE64_CANDIDATE <= text.length) {
		let at = start + MIN_BASE64_CANDIDATE - 1;
		while (at >= start && BASE64_CHARS[text.charCodeAt(at)]) at--;
		if (at >= start) {
			start = at + 1;
			continue;
		}
		let end = start + MIN_BASE64_CANDIDATE;
		while (BASE64_CHARS[text.charCodeAt(end)]) end++;
		for (let padding = 0; padding < 2 && text[end] === "="; padding++) end++;
		yield text.slice(start, end);
		start = end;
	}
}

function decodeBase64Text(value: string): string | null {
	try {
		const decoded = Buffer.from(value, "base64").toString("utf8");
		// Sanity check: decoded content should be mostly printable ASCII
		const printable = decoded.replace(/[^\x20-\x7e]/g, "");
		if (printable.length < decoded.length * 0.7) return null;
		return decoded;
	} catch {
		return null;
	}
}

/** The checks worth running on a piece of a larger text. */
interface SecretScanScope {
	patterns: SecretPattern[];
	pem: boolean;
	base64: boolean;
}

const FULL_SCOPE: SecretScanScope = { patterns: SECRET_PATTERNS, pem: true, base64: true };

/**
 * Checks that can match somewhere in `text`, or null when none can. Texts are scanned line by
 * line, and a check that fails on the whole text fails on each line, so one pass here saves
 * running every pattern on every line. That relies on the patterns having no `^` or `$`.
 */
function secretScanScope(text: string): SecretScanScope | null {
	const patterns = SECRET_PATTERNS.filter(
		(def) => (!def.literal || text.includes(def.literal)) && text.search(def.pattern) !== -1
	);
	const pem = text.includes("-----BEGIN ");
	const base64 = !base64Candidates(text).next().done;
	return patterns.length > 0 || pem || base64 ? { patterns, pem, base64 } : null;
}

/**
 * Find the first match that survives placeholder and validator checks and `skip`.
 * Every candidate is examined, not only the first one on the line.
 */
function findSecretMatch(
	def: SecretPattern,
	text: string,
	skip?: (match: RegExpExecArray) => boolean
): RegExpExecArray | null {
	def.pattern.lastIndex = 0;
	for (;;) {
		const match = def.pattern.exec(text);
		if (!match) return null;
		// Zero-length matches would loop forever; advance and skip them.
		if (match[0].length === 0) {
			def.pattern.lastIndex++;
			continue;
		}
		if (isPlaceholderToken(match[0])) continue;
		if (def.validate && !def.validate(match, text)) continue;
		if (skip?.(match)) continue;
		return match;
	}
}

/**
 * Match the secret-pattern table against one text, then optionally against
 * bounded base64 candidates. `depth` bounds base64-of-base64 recursion.
 */
function scanTextForSecrets(
	text: string,
	context: SecretContext,
	budget: SecretScanBudget,
	scope: SecretScanScope,
	depth = 0
): SecurityFinding[] {
	const findings: SecurityFinding[] = [];
	const report = (def: SecretPattern, value: string): void => {
		const { severity, message } = classifySecret(def, value);
		findings.push({
			severity,
			category: "credential-leak",
			message: `${message}${context.suffix ?? ""}`,
			evidence: secretEvidence(def, value),
			...(context.location ? { location: context.location } : {}),
			...(context.source ? { source: context.source } : {})
		});
	};

	// Values skipped by a generic pattern, with the pattern that recognises each one.
	const recognised = new Map<string, SecretPattern>();
	const reported = new Set<string>();
	const skipRecognised = (match: RegExpExecArray): boolean => {
		const value = assignedValue(match).trim();
		// The whole value has to match: a key inside a longer value doesn't explain the rest of it.
		const def = scope.patterns.find((d) => !d.generic && findSecretMatch(d, value)?.[0] === value);
		if (def) recognised.set(value, def);
		return def !== undefined;
	};
	for (const def of scope.patterns) {
		const match = findSecretMatch(def, text, def.generic ? skipRecognised : undefined);
		if (!match) continue;
		report(def, match[0]);
		reported.add(match[0]);
	}
	// A pattern reports only its first match, so a skipped value further along still needs reporting.
	for (const [value, def] of recognised) {
		if (!reported.has(value)) report(def, value);
	}

	if (scope.pem) {
		for (const pem of inlinePemBlocks(text)) {
			const finding = pemFinding(pem, context);
			if (finding) findings.push(finding);
		}
	}

	if (depth >= 2 || !scope.base64) return findings;

	let inspected = 0;
	for (const encoded of base64Candidates(text)) {
		if (inspected >= MAX_BASE64_CANDIDATES_PER_TEXT || budget.base64Decodes <= 0) break;
		inspected++;
		if (encoded.length > MAX_BASE64_CANDIDATE) continue;
		// SHA-1/SHA-256 hex digests are valid base64 and decode to binary; skip
		// them to preserve budget for real candidates.
		if (HEX_ONLY_RE.test(encoded)) continue;
		budget.base64Decodes--;
		const decoded = decodeBase64Text(encoded);
		if (!decoded || decoded.length < 8) continue;
		findings.push(
			...scanTextForSecrets(
				decoded,
				{ ...context, suffix: `${context.suffix ?? ""} (base64 encoded)` },
				budget,
				FULL_SCOPE,
				depth + 1
			)
		);
	}

	return findings;
}

// ── PEM blocks ──

/** A header that ends its line; anything after it on the line is handled as an inline block. */
const PEM_BEGIN_RE = /-----BEGIN ((?:[A-Z0-9]+ )*)PRIVATE KEY( BLOCK)?-----\s*$/;
const PEM_END_RE = /-----END ((?:[A-Z0-9]+ )*)PRIVATE KEY( BLOCK)?-----/;
/** Lines between a PGP or `Proc-Type: 4,ENCRYPTED` header and its key. */
const PEM_ATTRIBUTE_RE = /^(?:Version|Comment|Hash|Charset|MessageID|Proc-Type|DEK-Info):/;
/** Checksum line that ends a PGP key. */
const PGP_CHECKSUM_RE = /^=[A-Za-z0-9+/]{4}$/;
/** A whole block in one text, with real, escaped or no line breaks (C literals, JSON, minified JS). */
const PEM_INLINE_RE =
	/(-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----)(?:(?:\s|\\+[nr])*(?:Version|Comment|Hash|Charset|MessageID|Proc-Type|DEK-Info):[^\r\n\\]*)*((?:[A-Za-z0-9+/=\s]|\\+[nr])+)-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/g;
/** The smallest real key (Ed25519 PKCS#8) has 64 characters; shorter bodies are placeholders. */
const MIN_PEM_BODY_CHARS = 60;
const PEM_BASE64_LINE_RE = /^[A-Za-z0-9+/]{1,76}={0,2}$/;

interface PemContent {
	header: string;
	body: string[];
	foundEnd: boolean;
}

interface PemBlock extends PemContent {
	/** Footer index when found; last body index otherwise. */
	end: number;
}

function collectPemBlock(
	headerLine: string,
	lineAt: (index: number) => string | undefined,
	start: number
): PemBlock | null {
	const match = PEM_BEGIN_RE.exec(headerLine);
	if (!match) return null;
	// Keep only the header itself; bundles put unrelated code before it.
	const header = match[0].trimEnd();
	const body: string[] = [];
	let end = start;
	let foundEnd = false;
	for (let i = start + 1; i < start + 200; i++) {
		const next = lineAt(i)?.trim();
		if (next === undefined) break;
		if (PEM_END_RE.test(next)) {
			end = i;
			foundEnd = true;
			break;
		}
		if (body.length === 0 && (next === "" || PEM_ATTRIBUTE_RE.test(next))) continue;
		if (!PEM_BASE64_LINE_RE.test(next) && !PGP_CHECKSUM_RE.test(next)) break;
		body.push(next);
		end = i;
	}
	return { header, body, end, foundEnd };
}

function inlinePemBlocks(text: string): PemContent[] {
	return [...text.matchAll(PEM_INLINE_RE)].map((match) => {
		const body = match[2]!.replace(/\\+[nr]|\s/g, "").match(/.{1,64}/g) ?? [];
		return { header: match[1]!, body, foundEnd: true };
	});
}

function pemEvidence(pem: PemContent): string {
	const preview = pem.body.slice(0, 3).join("\n");
	const tail =
		pem.body.length > 0
			? `\n... ${formatCount(pem.body.length, "base64 line")}${pem.foundEnd ? "" : " (no footer)"}`
			: "";
	return truncate(`${pem.header}${preview ? `\n${preview}` : ""}${tail}`, 320);
}

function pemFinding(pem: PemContent, context: SecretContext): SecurityFinding | null {
	// A header without a key body (format string, doc snippet, placeholder) is not key material.
	if (pem.body.join("").length < MIN_PEM_BODY_CHARS) return null;
	const message = pem.foundEnd ? "Private key embedded (full PEM block)" : "Private key header found";
	return {
		severity: "critical",
		category: "credential-leak",
		message: `${message}${context.suffix ?? ""}`,
		evidence: pemEvidence(pem),
		...(context.location ? { location: context.location } : {}),
		...(context.source ? { source: context.source } : {})
	};
}

// ── Dedupe and cap ──

export const MAX_FINDINGS_PER_CATEGORY = 50;

const SEVERITY_RANK: Record<SecurityFinding["severity"], number> = {
	critical: 3,
	warning: 2,
	info: 1
};

function normalizeEvidence(evidence: string): string {
	return evidence
		.trim()
		.replace(/\s+/g, " ")
		.replace(/^['"]|['"]$/g, "");
}

function findingKey(finding: SecurityFinding): string {
	return `${finding.category}|${finding.message}|${normalizeEvidence(finding.evidence)}|${finding.source ?? ""}`;
}

/**
 * Collapse duplicate findings and cap each category, keeping the highest
 * severities. Credentials dedupe across sources; other categories keep the
 * source in the key because their evidence is per-file.
 */
export function dedupeAndCapFindings(findings: SecurityFinding[]): SecurityFinding[] {
	const seen = new Set<string>();
	const unique: SecurityFinding[] = [];
	for (const finding of findings) {
		// The bundle suffix is presentation only; the same match in a binary and
		// a bundle file is one remediation item.
		const message = finding.message.replace(/ \(in bundle file\)/g, "");
		// Cross-file collapse is only safe for credentials: the same token is the
		// same remediation. Electron/webPreferences/debug findings are per-file
		// evidence, so keep their source in the key.
		const source = finding.category === "credential-leak" ? "" : (finding.path ?? finding.source ?? "");
		const key = `${finding.category}|${message}|${normalizeEvidence(finding.evidence)}|${source}`;
		if (seen.has(key)) continue;
		seen.add(key);
		unique.push(finding);
	}

	const byCategory = new Map<string, SecurityFinding[]>();
	for (const finding of unique) {
		const group = byCategory.get(finding.category);
		if (group) group.push(finding);
		else byCategory.set(finding.category, [finding]);
	}

	const result: SecurityFinding[] = [];
	for (const [category, group] of byCategory) {
		const sorted = group
			.map((finding, index) => ({ finding, index }))
			.sort((a, b) => SEVERITY_RANK[b.finding.severity] - SEVERITY_RANK[a.finding.severity] || a.index - b.index)
			.map((entry) => entry.finding);
		result.push(...sorted.slice(0, MAX_FINDINGS_PER_CATEGORY));
		const omitted = sorted.length - MAX_FINDINGS_PER_CATEGORY;
		if (omitted > 0) {
			result.push({
				severity: "info",
				category,
				message: `${formatCount(omitted, "finding")} omitted (category limit ${MAX_FINDINGS_PER_CATEGORY})`,
				evidence: `truncated=${omitted}`
			});
		}
	}
	return result;
}

function checkSecretPatterns(strings: StringEntry[], onProgress?: (percent: number) => void): SecurityFinding[] {
	const findings: SecurityFinding[] = [];
	const budget: SecretScanBudget = { base64Decodes: MAX_BINARY_BASE64_DECODES };
	let scope: SecretScanScope | null = null;
	let batchEnd = 0;

	for (let i = 0; i < strings.length; i++) {
		if (i >= batchEnd) {
			const batch = strings.slice(i, i + STRING_BATCH);
			batchEnd = i + batch.length;
			scope = secretScanScope(batch.map((entry) => entry.value).join("\n"));
			onProgress?.((i / strings.length) * 100);
		}
		if (scope === null) {
			i = batchEnd - 1;
			continue;
		}
		if ((i & 0x3f) === 0) onProgress?.((i / strings.length) * 100);
		const entry = strings[i]!;

		// ── PEM private key reassembly ──
		// The header, base64 lines, and footer are separate null-terminated strings
		// in the binary. Collect adjacent strings to reconstruct the full PEM block.
		const pem = scope.pem ? collectPemBlock(entry.value, (index) => strings[index]?.value, i) : null;
		if (pem) {
			const finding = pemFinding(pem, {
				location: `offset=0x${entry.offset.toString(16)}`
			});
			if (finding) findings.push(finding);
			// Resume at the footer, past the body strings we consumed
			if (pem.foundEnd) i = pem.end - 1;
		}

		findings.push(
			...scanTextForSecrets(entry.value, { location: `offset=0x${entry.offset.toString(16)}` }, budget, scope)
		);
	}

	onProgress?.(100);
	return findings;
}

function checkInsecureAPIs(symbols: SymbolEntry[], isIOS: boolean): SecurityFinding[] {
	const symbolNames = new Set(symbols.map((symbol) => symbol.name));
	return API_GROUPS.flatMap(({ names, category, severity, iosSeverity, isIOSOnly, message }) => {
		const used = names.filter((name) => symbolNames.has(name));
		if (used.length === 0 || (isIOSOnly && !isIOS)) return [];
		return [{ severity: (isIOS && iosSeverity) || severity, category, message, evidence: used.join(", ") }];
	});
}

function checkJailbreakDetection(strings: StringEntry[], onProgress?: (percent: number) => void): SecurityFinding[] {
	const findings: SecurityFinding[] = [];

	for (let i = 0; i < strings.length; i++) {
		const entry = strings[i]!;
		if ((i & 0x3f) === 0) onProgress?.((i / strings.length) * 100);
		for (const pattern of JAILBREAK_PATTERNS) {
			const match = pattern.exec(entry.value);
			if (match) {
				findings.push({
					severity: "info",
					category: "jailbreak-detection",
					message: "Jailbreak detection string found",
					evidence: truncate(match[0]),
					location: `offset=0x${entry.offset.toString(16)}`
				});
			}
		}
	}

	onProgress?.(100);
	return findings;
}
