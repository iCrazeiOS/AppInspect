import { describe, expect, it } from "bun:test";
import { MH_DYLIB, MH_EXECUTE, MH_OBJECT, MH_PIE } from "../../../shared/macho";
import type { SecurityFinding, StringEntry, SymbolEntry } from "../../../shared/types";
import {
	dedupeAndCapFindings,
	getBinaryHardening,
	isScannableFile,
	MAX_FINDINGS_PER_CATEGORY,
	runSecurityScan,
	type SecurityScanParams,
	scanBundleFileContents
} from "../security";

// ── Helpers ──

function makeStr(value: string, offset = 0): StringEntry {
	return { value, sectionSource: "__cstring", offset };
}

function makeSym(name: string, type: SymbolEntry["type"] = "imported"): SymbolEntry {
	return { name, type, address: 0n, sectionIndex: 0 };
}

function baseParams(overrides?: Partial<SecurityScanParams>): SecurityScanParams {
	return {
		strings: [],
		symbols: [],
		headerFlags: MH_PIE,
		encryption: null,
		hijackableLibraries: [],
		segmentNames: [],
		sectionNames: [],
		debugSymbolCount: 0,
		fileType: MH_EXECUTE,
		...overrides
	};
}

// ── Tests ──

describe("Security Scan Engine", () => {
	// ── Credential patterns ──

	it("detects AWS access keys", () => {
		const findings = runSecurityScan(
			baseParams({
				strings: [makeStr("key=AKIA1234567890ABCDEF")]
			})
		);
		const critical = findings.filter((f) => f.severity === "critical" && f.category === "credential-leak");
		expect(critical.length).toBeGreaterThanOrEqual(1);
		expect(critical.some((f) => f.evidence.includes("AKIA"))).toBe(true);
	});

	it("detects MongoDB connection URIs", () => {
		const findings = runSecurityScan(
			baseParams({
				strings: [makeStr("mongodb://user:pass@host/db")]
			})
		);
		const critical = findings.filter((f) => f.severity === "critical" && f.category === "credential-leak");
		// Should match both MongoDB URI and URL-with-credentials patterns
		expect(critical.length).toBeGreaterThanOrEqual(1);
		expect(critical.some((f) => f.evidence.includes("mongodb"))).toBe(true);
	});

	it("detects PostgreSQL URIs", () => {
		const findings = runSecurityScan(
			baseParams({
				strings: [makeStr("postgresql://admin:secret@db.host:5432/mydb")]
			})
		);
		const dbFindings = findings.filter((f) => f.severity === "critical" && f.evidence.includes("postgresql"));
		expect(dbFindings.length).toBeGreaterThanOrEqual(1);
	});

	it("does not report a lone private key header", () => {
		const findings = runSecurityScan(
			baseParams({
				strings: [makeStr("-----BEGIN RSA PRIVATE KEY-----")]
			})
		);
		expect(findings.filter((f) => f.evidence.includes("PRIVATE KEY"))).toEqual([]);
	});

	it("detects Slack tokens", () => {
		const findings = runSecurityScan(
			baseParams({
				strings: [makeStr("xoxb-1234-5678-abcdef")]
			})
		);
		expect(findings.some((f) => f.severity === "critical" && f.evidence.includes("xoxb-"))).toBe(true);
	});

	// ── PIE ──

	// baseParams() already defaults to headerFlags: MH_PIE, so every other test in
	// this file exercises the PIE-set branch. Only the negative case needs stating.
	it("skips link-time hardening checks for object files", () => {
		const findings = runSecurityScan(baseParams({ headerFlags: 0, fileType: MH_OBJECT }));
		expect(findings.filter((f) => f.category === "binary-hardening")).toEqual([]);
	});

	it("does not report PIE when MH_PIE flag is set", () => {
		const findings = runSecurityScan(baseParams({ headerFlags: MH_PIE }));
		expect(findings.find((f) => f.message.includes("PIE"))).toBeUndefined();
	});

	it("reports missing PIE as warning", () => {
		const findings = runSecurityScan(baseParams({ headerFlags: 0 }));
		const pie = findings.find((f) => f.message.includes("PIE"));
		expect(pie).toBeDefined();
		expect(pie!.severity).toBe("warning");
		expect(pie!.message).toContain("not enabled");
	});

	it("treats PIE as not applicable to anything but an executable", () => {
		const MH_BUNDLE = 8;
		for (const fileType of [MH_DYLIB, MH_BUNDLE]) {
			const params = baseParams({ headerFlags: 0, fileType });
			expect(runSecurityScan(params).filter((f) => f.message.includes("PIE"))).toEqual([]);
			expect(getBinaryHardening(params).pie).toBeNull();
		}
	});

	// ── ARC ──

	it("judges ARC only when the binary implements ObjC classes or categories", () => {
		const arc = (sectionNames: string[]) => getBinaryHardening(baseParams({ sectionNames })).arc;
		for (const section of ["__objc_classlist", "__objc_nlclslist", "__objc_catlist"]) {
			expect(arc(["__text", section]), section).toBe(false);
		}
		// Selector references and image info come with any code that sends a message
		expect(arc(["__text", "__objc_selrefs", "__objc_imageinfo"])).toBeNull();
		// A tweak's hook functions use ARC without the tweak having classes of its own
		expect(getBinaryHardening(baseParams({ symbols: [makeSym("_objc_release")] })).arc).toBe(true);
	});

	// ── Stack canaries ──

	it("reports missing stack canaries only in code that uses memory-unsafe functions", () => {
		const canary = (...names: string[]) => {
			const params = baseParams({ symbols: names.map((name) => makeSym(name)) });
			return {
				status: getBinaryHardening(params).stackCanaries,
				evidence: runSecurityScan(params).find((f) => f.message.includes("Stack canaries"))?.evidence
			};
		};
		expect(canary("_strcpy", "_sprintf")).toEqual({ status: false, evidence: "_strcpy, _sprintf" });
		expect(canary("_strlen")).toEqual({ status: false, evidence: undefined });
		expect(canary("_strcpy", "___stack_chk_guard")).toEqual({ status: true, evidence: undefined });
	});

	// ── Insecure APIs ──

	const functionFindings = (platform: number, ...names: string[]) =>
		runSecurityScan(baseParams({ platform, symbols: names.map((name) => makeSym(name)) }))
			.filter((f) => f.category !== "binary-hardening")
			.map(({ severity, category, evidence }) => ({ severity, category, evidence }));
	const MACOS = 1;
	const IOS = 2;

	it("reports functions of one kind together", () => {
		expect(functionFindings(MACOS, "_CC_MD5", "_strcat", "_strcpy")).toEqual([
			{ severity: "info", category: "unsafe-api", evidence: "_strcpy, _strcat" },
			{ severity: "info", category: "weak-crypto", evidence: "_CC_MD5" }
		]);
	});

	it("warns about gets, which cannot be used safely", () => {
		expect(functionFindings(IOS, "_gets")).toEqual([
			{ severity: "warning", category: "unsafe-api", evidence: "_gets" }
		]);
	});

	it("weighs functions that run programs by platform", () => {
		expect(functionFindings(MACOS, "_system", "_fork")).toEqual([
			{ severity: "warning", category: "dangerous-api", evidence: "_system" }
		]);
		expect(functionFindings(IOS, "_system", "_fork")).toEqual([
			{ severity: "info", category: "dangerous-api", evidence: "_system" },
			{ severity: "info", category: "dangerous-api", evidence: "_fork" }
		]);
	});

	// ── Jailbreak detection ──

	it("detects jailbreak-detection strings", () => {
		const findings = runSecurityScan(
			baseParams({
				strings: [makeStr("cydia://"), makeStr("/Applications/Cydia.app"), makeStr("frida-server")]
			})
		);
		const jb = findings.filter((f) => f.category === "jailbreak-detection");
		expect(jb.length).toBe(3);
		expect(jb.every((f) => f.severity === "info")).toBe(true);
	});

	it("does not flag Frida as a substring of an English word", () => {
		const findings = runSecurityScan(
			baseParams({
				strings: [makeStr("Friday the 13th")]
			})
		);
		expect(findings.filter((f) => f.category === "jailbreak-detection")).toHaveLength(0);

		// Underscore-separated identifiers are still Frida references.
		const detected = runSecurityScan(
			baseParams({
				strings: [makeStr("frida_server")]
			})
		);
		expect(detected.filter((f) => f.category === "jailbreak-detection")).toHaveLength(1);
	});

	// ── No false positives ──

	it("does not flag common English words", () => {
		const findings = runSecurityScan(
			baseParams({
				strings: [
					makeStr("application"),
					makeStr("password-reset-flow"),
					makeStr("the system is running"),
					makeStr("substring copy complete")
				]
			})
		);
		const critical = findings.filter((f) => f.severity === "critical");
		expect(critical.length).toBe(0);
	});

	// ── Binary hardening summary ──

	it("returns correct BinaryHardening summary", () => {
		const h = getBinaryHardening(
			baseParams({
				symbols: [makeSym("_objc_release"), makeSym("___stack_chk_fail"), makeSym("_main", "local")],
				sectionNames: ["__objc_classlist"],
				encryption: { cryptoff: 0, cryptsize: 0, cryptid: 0 }
			})
		);

		expect(h.pie).toBe(true);
		expect(h.arc).toBe(true);
		expect(h.stackCanaries).toBe(true);
		expect(h.encrypted).toBe(false); // cryptid == 0
		expect(h.stripped).toBe(false);
	});

	it("takes a binary without local symbols as stripped, whatever it imports and exports", () => {
		const stripped = (fileType: number, ...types: SymbolEntry["type"][]) =>
			getBinaryHardening(baseParams({ fileType, symbols: types.map((type, i) => makeSym(`_${i}`, type)) }))
				.stripped;
		expect(stripped(MH_EXECUTE, ...Array(50).fill("imported"), "exported")).toBe(true);
		expect(stripped(MH_EXECUTE, "imported", "local")).toBe(false);
		expect(stripped(MH_OBJECT, "exported")).toBe(false);
	});

	it("emits no binary-hardening findings for a fully hardened binary", () => {
		const findings = runSecurityScan(
			baseParams({
				symbols: [makeSym("_objc_release"), makeSym("___stack_chk_guard")],
				sectionNames: ["__objc_classlist"],
				encryption: { cryptoff: 0, cryptsize: 0, cryptid: 0 }
			})
		);
		expect(findings.filter((f) => f.category === "binary-hardening")).toHaveLength(0);
	});

	it("names the folder and the libraries that could be hijacked", () => {
		const hijackableLibraries = [{ directory: "/opt/kit", libraries: ["@rpath/A.dylib", "@rpath/B.dylib"] }];
		const [finding] = runSecurityScan(baseParams({ hijackableLibraries }));
		expect(finding).toMatchObject({ severity: "warning", evidence: "/opt/kit: @rpath/A.dylib, @rpath/B.dylib" });
	});

	it("does not report missing PIE on iOS, which requires it", () => {
		expect(runSecurityScan(baseParams({ headerFlags: 0, platform: IOS }))).toEqual([]);
	});

	// ── Google/Firebase key severity ──

	it("reports Google/Firebase API key as warning not critical", () => {
		const findings = runSecurityScan(
			baseParams({
				strings: [makeStr("AIzaSyA1234567890abcdefghijklmnopqrstuv")]
			})
		);
		const google = findings.filter((f) => f.category === "credential-leak" && f.evidence.includes("AIza"));
		expect(google.length).toBeGreaterThanOrEqual(1);
		expect(google[0]!.severity).toBe("warning");
	});
});

describe("isScannableFile", () => {
	it("treats modern module extensions as scannable", () => {
		expect(isScannableFile("file.mjs")).toBe(true);
		expect(isScannableFile("file.cjs")).toBe(true);
	});

	it("treats key material extensions as scannable, but not certificates", () => {
		expect(isScannableFile("file.pem")).toBe(true);
		expect(isScannableFile("file.key")).toBe(true);
		expect(isScannableFile("file.p8")).toBe(true);
		expect(isScannableFile("file.p12")).toBe(false);
		expect(isScannableFile("file.crt")).toBe(false);
		expect(isScannableFile("file.cer")).toBe(false);
	});

	it("accepts plists such as GoogleService-Info.plist", () => {
		expect(isScannableFile("GoogleService-Info.plist")).toBe(true);
	});

	it("accepts dotenv files, whose name has no extension", () => {
		expect(isScannableFile(".env")).toBe(true);
		expect(isScannableFile(".env.production")).toBe(true);
		expect(isScannableFile(".environment")).toBe(false);
	});
});

// ── G4: expanded key/credential coverage ──

const ALNUM = "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5hI7";

function fill(len: number, alphabet = ALNUM): string {
	return alphabet.repeat(Math.ceil(len / alphabet.length)).slice(0, len);
}

function b64(value: string): string {
	return Buffer.from(value).toString("base64");
}

function jwt(payload: object): string {
	const enc = (value: object): string => Buffer.from(JSON.stringify(value)).toString("base64url");
	return `${enc({ alg: "HS256", typ: "JWT" })}.${enc(payload)}.${fill(43)}`;
}

function credentialFindings(strings: string[]): SecurityFinding[] {
	return runSecurityScan(baseParams({ strings: strings.map((s) => makeStr(s)) })).filter(
		(f) => f.category === "credential-leak"
	);
}

describe("expanded credential patterns", () => {
	it("detects GitHub classic and fine-grained tokens", () => {
		for (const token of [`ghp_${fill(36)}`, `github_pat_${fill(22)}_${fill(59, "L2mN4pQ6rS8tU0vW")}`]) {
			const [finding] = credentialFindings([token]).filter((f) => f.message.includes("GitHub token"));
			expect(finding?.severity).toBe("critical");
			// The retained prefix is capped; a "… (N chars)" note may follow.
			expect((finding?.evidence ?? "").length).toBeLessThanOrEqual(64 + 20);
		}
	});

	it("detects live Stripe keys but not test keys", () => {
		for (const token of [`sk_live_${fill(24)}`, `rk_live_${fill(24)}`]) {
			const [finding] = credentialFindings([token]).filter((f) => f.message.includes("Stripe live"));
			expect(finding?.severity).toBe("critical");
		}
		expect(credentialFindings([`sk_test_${fill(24)}`]).filter((f) => f.message.includes("Stripe"))).toEqual([]);
	});

	it("detects OpenAI project and service account keys", () => {
		const openAi = (text: string) => credentialFindings([text]).filter((f) => f.message.includes("OpenAI"));
		for (const kind of ["", "proj-", "svcacct-"]) {
			expect(openAi(`sk-${kind}${fill(30)}`), kind).toHaveLength(1);
		}
		expect(openAi(`sk-ant-api03-${fill(12)}-${fill(12)}`)).toEqual([]);
		expect(openAi("disk-admin-volume-settings-panel-title")).toEqual([]);
	});

	it("detects API and secret keys assigned to quoted names, as in JSON", () => {
		const messages = credentialFindings([`{"apiKey": "${fill(20)}", "secretKey": "${fill(20)}"}`]).map(
			(f) => f.message
		);
		expect(messages).toEqual(["Possible API key assignment found", "Possible secret key assignment found"]);
	});

	it("ignores labels that talk about a key", () => {
		const labels = ["words with spaces", "nön-äscii-lábel", "%@-placeholder"];
		expect(credentialFindings(labels.map((label) => `"apiKey": "${label}"`))).toEqual([]);
		// A label must not hide a key later in the same text
		expect(credentialFindings([`{"apiKey": "${labels[0]}", "api_key": "${fill(20)}"}`])).toHaveLength(1);
	});

	it("detects a SendGrid API key", () => {
		const token = `SG.${fill(22)}.${fill(43, "wXyZ0aBcD")}`;
		const [finding] = credentialFindings([token]).filter((f) => f.message.includes("SendGrid"));
		expect(finding?.severity).toBe("critical");
		expect(credentialFindings(["SG.abc.def"]).filter((f) => f.message.includes("SendGrid"))).toEqual([]);
	});

	it("reports a Twilio SID as a warning", () => {
		const token = `SK${fill(32, "0123456789abcdef")}`;
		const [finding] = credentialFindings([token]).filter((f) => f.message.includes("Twilio"));
		expect(finding?.severity).toBe("warning");

		// Account SIDs are public identifiers.
		expect(
			credentialFindings([`AC${fill(32, "0123456789abcdef")}`]).filter((f) => f.message.includes("Twilio"))
		).toEqual([]);
	});

	it("detects Discord webhook URLs", () => {
		const token = `https://discord.com/api/webhooks/${fill(19, "123456789")}/${fill(68)}`;
		const [finding] = credentialFindings([token]).filter((f) => f.message.includes("Discord"));
		expect(finding?.severity).toBe("critical");
		expect(
			credentialFindings(["https://discord.com/api/webhooks/123"]).filter((f) => f.message.includes("Discord"))
		).toEqual([]);
	});

	it("classifies JWTs, escalating a Supabase service_role claim", () => {
		const generic = credentialFindings([jwt({ sub: "user-123" })]).filter((f) => f.message.includes("JWT"));
		expect(generic[0]?.severity).toBe("warning");

		const service = credentialFindings([jwt({ role: "service_role" })]).filter((f) =>
			f.message.includes("service_role")
		);
		expect(service[0]?.severity).toBe("critical");
	});

	it("detects an Azure Storage account key", () => {
		const token = `AccountKey=${fill(86, "aBcDeFgHiJkLmNoP")}==`;
		const [finding] = credentialFindings([token]).filter((f) => f.message.includes("Azure"));
		expect(finding?.severity).toBe("critical");
		expect(credentialFindings(["AccountKey=short"]).filter((f) => f.message.includes("Azure"))).toEqual([]);
	});

	it("suppresses placeholder tokens", () => {
		expect(credentialFindings([`ghp_${"x".repeat(36)}`])).toEqual([]);
		expect(credentialFindings(["AKIAIOSFODNN7EXAMPLE"]).filter((f) => f.message.includes("AWS"))).toEqual([]);
	});
});

describe("assignments whose value a specific pattern recognises", () => {
	const google = (seed: number) => `AIza${fill(35, ALNUM.slice(seed))}`;
	const summary = (text: string) => credentialFindings([text]).map((f) => [f.severity, f.message, f.evidence]);

	it("reports the value once, at the specific pattern's severity", () => {
		const key = google(0);
		const warning = ["warning", "Google/Firebase/Gemini API key found", key];
		expect(summary(`"API_KEY": "${key}"`)).toEqual([warning]);
		expect(summary(`secretKey = '${key}'`)).toEqual([warning]);
		expect(summary(`password = "${key}"`)).toEqual([warning]);
		expect(
			scanBundleFileContents([
				{ relativePath: "GoogleService-Info.plist", content: `{\n"API_KEY": "${key}"\n}` }
			]).map((f) => f.severity)
		).toEqual(["warning"]);
		// AWS is matched before the assignment patterns, Google after them
		expect(summary('apiKey: "AKIAQ3EGR7TB5XWZ2LMN"').map(([, message]) => message)).toEqual([
			"AWS access key found in binary strings"
		]);
	});

	it("keeps looking for an unrecognised key later on the line", () => {
		const other = `client-${fill(24)}`;
		expect(summary(`{"apiKey": "${google(0)}", "api_key": "${other}"}`)).toEqual([
			["critical", "Possible API key assignment found", `api_key": "${other}`],
			["warning", "Google/Firebase/Gemini API key found", google(0)]
		]);
	});

	it("reports every recognised value it skips, though a pattern reports only its first match", () => {
		const text = `{ios: {apiKey: "${google(0)}"}, android: {apiKey: "${google(3)}"}}`;
		expect(summary(text).map(([severity, , evidence]) => [severity, evidence])).toEqual([
			["warning", google(0)],
			["warning", google(3)]
		]);
	});

	it("keeps the assignment when the specific pattern rejects the value or matches only part of it", () => {
		const generic = ["Possible API key assignment found"];
		const messages = (text: string) => summary(text).map(([, message]) => message);
		// Mostly one repeated character, so not an AWS key
		expect(messages(`apiKey: "AKIA${"A".repeat(13)}7QZ"`)).toEqual(generic);
		expect(messages(`apiKey: "${google(0)}.${fill(20)}"`)).toEqual([
			...generic,
			"Google/Firebase/Gemini API key found"
		]);
	});
});

describe("password assignment precision", () => {
	function passwordFindings(text: string): SecurityFinding[] {
		return credentialFindings([text]).filter((f) => f.message.includes("password"));
	}

	it("ignores property names, enums, selectors, docs and fixtures", () => {
		const falsePositives = [
			'ChooseFirstPassword:"choose-first-password"',
			'SignInKind = { MainPassword: "mainPassword" }',
			'password="ourp@ssword456"',
			'password:"password"',
			'discardPassword: "discardPassword"',
			'Password: "mainPassword"',
			'password: "[type=password]"',
			'password: "ourPassword"',
			'password = "test1234"',
			'password = "qwerty123"',
			'{"password":"text"}',
			'type = visible ? "password" : "username"'
		];
		for (const text of falsePositives) {
			expect(passwordFindings(text), text).toEqual([]);
		}
	});

	it("ignores the character of an icon named password", () => {
		expect(credentialFindings([String.raw`password: '\\E827'`])).toEqual([]);
	});

	it("keeps real-looking hardcoded passwords", () => {
		for (const text of ['password = "Tr0ub4dor&3"', "password='S3cr3t!Value'"]) {
			const [finding] = passwordFindings(text);
			expect(finding?.severity, text).toBe("critical");
			expect(finding?.evidence, text).toContain("password");
		}
	});

	it("ignores password assignments inside comments", () => {
		for (const text of [
			'// password = "Tr0ub4dor&3"',
			'/* password = "Tr0ub4dor&3" */',
			' * password = "Tr0ub4dor&3"'
		]) {
			expect(passwordFindings(text), text).toEqual([]);
		}
	});
});

describe("credentials in URLs", () => {
	it("ignores placeholders and templates", () => {
		const urls = ["https://user:pass@host/", "https://username:password@host/", "https://{name}:{key}@host/"];
		expect(credentialFindings(urls)).toEqual([]);
		expect(credentialFindings(["https://deploy:hG83kd02@host/"])).toHaveLength(1);
	});
});

describe("AWS key precision", () => {
	function awsFindings(text: string): SecurityFinding[] {
		return credentialFindings([text]).filter((f) => f.message.includes("AWS"));
	}

	it("ignores AKIA substrings inside base64 data", () => {
		// Runs of zero bytes encode to mostly "A"
		for (const text of ["AKIAAAAECAAAA9AAAADF", "AKIAAAAD0AAAAAAAAAQB"]) {
			expect(awsFindings(text), text).toEqual([]);
		}
	});

	it("keeps real-looking AWS access keys", () => {
		for (const text of ["key=AKIAZ7Q2M4X8P1L5K9R3", "key=AKIA1234567890ABCDEF"]) {
			expect(awsFindings(text).length, text).toBeGreaterThanOrEqual(1);
		}
	});
});

describe("PEM variants", () => {
	function pemStrings(begin: string, lines: string[], end: string): string[] {
		return [begin, ...lines, end];
	}

	it("reassembles OpenSSH and PKCS#8 private keys", () => {
		const variants: Array<[string, string]> = [
			["-----BEGIN OPENSSH PRIVATE KEY-----", "-----END OPENSSH PRIVATE KEY-----"],
			["-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"]
		];
		for (const [begin, end] of variants) {
			const findings = credentialFindings(pemStrings(begin, [fill(70), fill(70)], end));
			const [finding] = findings.filter((f) => f.message.includes("full PEM block"));
			expect(finding?.severity).toBe("critical");
			expect(finding?.evidence).toContain(begin);
		}
	});

	it("does not report lone encrypted and PGP headers", () => {
		for (const header of ["-----BEGIN ENCRYPTED PRIVATE KEY-----", "-----BEGIN PGP PRIVATE KEY BLOCK-----"]) {
			expect(credentialFindings([header]), header).toEqual([]);
		}
	});

	it("ignores a private key header used as a regex literal", () => {
		const findings = credentialFindings(["const re = /-----BEGIN ENCRYPTED PRIVATE KEY-----/;"]);
		expect(findings).toEqual([]);
	});

	it("reassembles a full PEM block in bundle content and evidences only the header", () => {
		const prefix = 'const key = "not-evidence";';
		const content = [
			`${prefix}-----BEGIN RSA PRIVATE KEY-----`,
			fill(64),
			fill(64),
			"-----END RSA PRIVATE KEY-----"
		].join("\n");
		const findings = scanBundleFileContents([{ relativePath: "app/key.js", content }]).filter((f) =>
			f.message.includes("full PEM block")
		);
		expect(findings).toHaveLength(1);
		expect(findings[0]!.evidence.startsWith("-----BEGIN RSA PRIVATE KEY-----")).toBe(true);
		expect(findings[0]!.evidence).not.toContain(prefix);
	});

	it("finds a whole key held in one string or line", () => {
		const [begin, end] = ["-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"];
		const lines = [begin, fill(64), fill(64), end];
		const isPem = (f: SecurityFinding) => f.message.includes("full PEM block");

		// A C literal, a service-account JSON, JSON quoted inside JS, and an env var without line breaks
		expect(credentialFindings([`${lines.join("\n")}\n`]).filter(isPem)).toHaveLength(1);
		for (const content of [
			JSON.stringify({ private_key: lines.join("\n") }),
			JSON.stringify(JSON.stringify({ private_key: lines.join("\r\n") })),
			`KEY=${lines.join("")}`
		]) {
			const findings = scanBundleFileContents([{ relativePath: "key.json", content }]).filter(isPem);
			expect(findings, content).toHaveLength(1);
			expect(findings[0]!.evidence).toContain("2 base64 lines");
		}
	});

	it("finds PGP and passphrase-protected keys, whose body follows attribute lines", () => {
		const pgp = ["-----BEGIN PGP PRIVATE KEY BLOCK-----", "Version: GnuPG v2", "", fill(64), fill(64), "=aB3d"];
		const rsa = ["-----BEGIN RSA PRIVATE KEY-----", "Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-128-CBC,0A1B", ""];
		for (const lines of [
			[...pgp, "-----END PGP PRIVATE KEY BLOCK-----"],
			[...rsa, fill(64), fill(64), "-----END RSA PRIVATE KEY-----"]
		]) {
			for (const content of [lines.join("\n"), JSON.stringify({ key: lines.join("\n") })]) {
				const findings = scanBundleFileContents([{ relativePath: "key.json", content }]);
				expect(
					findings.filter((f) => f.message.includes("full PEM block")),
					content
				).toHaveLength(1);
			}
		}
	});

	it("ignores PEM labels and templates in crypto libraries", () => {
		const content = [
			'if(k.indexOf("-----BEGIN PRIVATE KEY-----")<0)throw 1;',
			'return "-----BEGIN RSA PRIVATE KEY-----\\n"+e+"\\n-----END RSA PRIVATE KEY-----";',
			'"-----BEGIN PRIVATE KEY-----\\nabc\\n-----END PRIVATE KEY-----"'
		].join("\n");
		expect(scanBundleFileContents([{ relativePath: "forge.js", content }])).toEqual([]);
		expect(credentialFindings(["-----BEGIN EC PRIVATE KEY-----", "error", "init"])).toEqual([]);
	});

	it("still finds other secrets on a line that mentions a PEM header", () => {
		const key = "AKIAZ7Q2M4X8P1L5K9R3";
		for (const content of [
			`var h="-----BEGIN PRIVATE KEY-----",k="${key}";`,
			`var k="${key}",h=\`-----BEGIN PRIVATE KEY-----\n${fill(64)}\n-----END PRIVATE KEY-----\`;`,
			`var h=\`-----BEGIN PRIVATE KEY-----\n${fill(64)}\n-----END PRIVATE KEY-----\`,k="${key}";`
		]) {
			const findings = scanBundleFileContents([{ relativePath: "main.jsbundle", content }]);
			expect(
				findings.filter((f) => f.evidence === key),
				content
			).toHaveLength(1);
		}
	});

	it("ignores public keys and certificates", () => {
		expect(
			credentialFindings([
				"-----BEGIN PUBLIC KEY-----",
				"-----BEGIN CERTIFICATE-----",
				"-----BEGIN PGP PUBLIC KEY BLOCK-----"
			])
		).toEqual([]);
	});
});

describe("base64-encoded secrets", () => {
	const SECRET_JSON = '{"api_key":"AKIAZ7Q2M4X8P1L5K9R3"}';

	it("finds a secret inside an embedded base64 blob", () => {
		const [finding] = credentialFindings([`config={"blob":"${b64(SECRET_JSON)}"}`]).filter((f) =>
			f.message.includes("base64 encoded")
		);
		expect(finding?.severity).toBe("critical");
		expect(finding?.evidence).toContain("AKIA");
	});

	it("finds a double-encoded secret", () => {
		const findings = credentialFindings([b64(b64(SECRET_JSON))]).filter((f) =>
			f.message.includes("base64 encoded")
		);
		expect(findings.some((f) => f.evidence.includes("AKIA"))).toBe(true);
	});

	it("decodes a secret nested in a larger blob", () => {
		const blob = b64(JSON.stringify({ nested: { api_key: "AKIAZ7Q2M4X8P1L5K9R3" } }));
		const findings = credentialFindings([blob]).filter((f) => f.message.includes("base64 encoded"));
		expect(findings.some((f) => f.evidence.includes("AKIA"))).toBe(true);
	});

	it("ignores harmless and non-printable base64", () => {
		expect(credentialFindings([b64(JSON.stringify({ hello: "world" }))])).toEqual([]);
		const binary = Buffer.from(Array.from({ length: 60 }, (_, i) => i + 1)).toString("base64");
		expect(credentialFindings([binary])).toEqual([]);
	});

	it("skips long hex digests", () => {
		expect(credentialFindings([fill(40, "abcdef0123456789")])).toEqual([]);
	});

	it("applies the same decoding to bundle files", () => {
		const findings = scanBundleFileContents([
			{ relativePath: "app/index.js", content: `const blob = "${b64(SECRET_JSON)}";` }
		]).filter((f) => f.message.includes("base64 encoded"));
		expect(findings.some((f) => f.evidence.includes("AKIA"))).toBe(true);
		expect(findings[0]?.message).toContain("(in bundle file)");
	});
});

describe("narrowing checks to texts that can match", () => {
	const token = `ghp_${fill(36)}`;
	const filler = (count: number): string[] => Array.from({ length: count }, (_, i) => `text ${i}`);

	it("finds secrets on either side of a string group boundary", () => {
		for (const before of [0, 998, 999, 1000, 1001, 2500]) {
			expect(credentialFindings([...filler(before), token, ...filler(5)]), String(before)).toHaveLength(1);
		}
	});

	it("reassembles a private key split across a string group boundary", () => {
		const pem = ["-----BEGIN PRIVATE KEY-----", fill(64), fill(64), "-----END PRIVATE KEY-----"];
		for (const before of [997, 998, 999, 1000]) {
			const findings = credentialFindings([...filler(before), ...pem, ...filler(5)]);
			expect(
				findings.map((f) => f.message),
				String(before)
			).toEqual(["Private key embedded (full PEM block)"]);
		}
	});

	it("finds secrets at the edges of any line in a file", () => {
		for (const lines of [
			[token, "a", "b"],
			["a", token, "b"],
			["a", "b", token],
			["a", `SK${"0123456789abcdef".repeat(2)}`, "b"]
		]) {
			const findings = scanBundleFileContents([{ relativePath: "config.js", content: lines.join("\n") }]);
			expect(findings, lines.join()).toHaveLength(1);
		}
	});

	it("decodes base64 from 40 characters, wherever it sits in a line", () => {
		const secret = b64(`AKIAZ7Q2M4X8P1L5K9R3 ${"x".repeat(9)}`);
		expect(secret).toHaveLength(40);
		for (const text of [secret, `a ${secret}`, `${"b".repeat(39)} ${secret};`, `=${secret}=`]) {
			expect(credentialFindings([text]), text).toHaveLength(1);
		}
		expect(credentialFindings([secret.slice(0, 39)])).toEqual([]);
	});
});

describe("dedupeAndCapFindings", () => {
	function finding(overrides: Partial<SecurityFinding>): SecurityFinding {
		return {
			severity: "critical",
			category: "credential-leak",
			message: "Secret found",
			evidence: "SECRET",
			...overrides
		};
	}

	it("collapses the same credential across sources", () => {
		const result = dedupeAndCapFindings([finding({ source: "a.js" }), finding({ source: "b.js" })]);
		expect(result).toHaveLength(1);
	});

	it("ignores the bundle suffix when collapsing", () => {
		const result = dedupeAndCapFindings([
			finding({ message: "AWS access key found in binary strings" }),
			finding({ message: "AWS access key found in binary strings (in bundle file)" })
		]);
		expect(result).toHaveLength(1);
	});

	it("keeps per-file source for non-credential categories", () => {
		const result = dedupeAndCapFindings([
			finding({ category: "Electron", source: "a.js" }),
			finding({ category: "Electron", source: "b.js" })
		]);
		expect(result).toHaveLength(2);
	});

	it("keeps distinct patterns with the same evidence", () => {
		const result = dedupeAndCapFindings([
			finding({ message: "MongoDB URI" }),
			finding({ message: "PostgreSQL URI" })
		]);
		expect(result).toHaveLength(2);
	});

	it("caps a category after keeping the highest severities", () => {
		const many: SecurityFinding[] = Array.from({ length: 60 }, (_, index) =>
			finding({
				severity: index < 10 ? "critical" : "info",
				evidence: `SECRET-${index}`
			})
		);
		const result = dedupeAndCapFindings(many);
		expect(result).toHaveLength(MAX_FINDINGS_PER_CATEGORY + 1);
		expect(result.filter((f) => f.severity === "critical")).toHaveLength(10);
		const note = result.find((f) => f.message.includes("omitted"));
		expect(note?.severity).toBe("info");
		expect(note?.message).toContain("10 findings omitted");
	});
});
