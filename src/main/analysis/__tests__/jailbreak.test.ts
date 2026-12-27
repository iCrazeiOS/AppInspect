import { describe, expect, it } from "bun:test";
import type { StringEntry } from "../../../shared/types";
import { runSteps } from "../../util/steps";
import { checkJailbreakStrings, checkJailbreakText, findRelatedCalls, isJailbreakSoftware } from "../jailbreak";

const strings = (...values: string[]): StringEntry[] =>
	values.map((value, i) => ({ value, sectionSource: "__cstring", offset: 16 * (i + 1) }));
const evidenceOf = (...values: string[]): string | undefined =>
	runSteps(checkJailbreakStrings(strings(...values)))[0]?.evidence;

describe("checkJailbreakStrings", () => {
	it("puts everything a check looks for in one finding, at the first of them", () => {
		expect(
			runSteps(checkJailbreakStrings(strings("hello", "cydia://package/a", "/Applications/Sileo.app", "/var/jb")))
		).toEqual([
			{
				severity: "info",
				category: "jailbreak-detection",
				message: "Looks for signs of a jailbreak",
				evidence: "cydia://package/a, /Applications/Sileo.app, /var/jb",
				location: "offset=0x20"
			}
		]);
	});

	it("knows the apps, folders and libraries of current jailbreaks", () => {
		const signs = [
			"sileo://",
			"zbra://",
			"/Applications/Zebra.app",
			"/private/var/jb/usr/lib",
			"/usr/lib/libellekit.dylib",
			"/usr/lib/libhooker.dylib",
			"/Library/MobileSubstrate/MobileSubstrate.dylib",
			"/.installed_unc0ver",
			"/private/var/lib/cydia",
			"FridaGadget",
			"frida_server"
		];
		for (const sign of signs) expect(evidenceOf(sign)).toBe(sign);
	});

	it("does not take ordinary words and paths for signs", () => {
		const words = ["Friday the 13th", "silicon substrate", "/var/jbod", "activator", "/Applications/Loader.app"];
		expect(evidenceOf(...words)).toBeUndefined();
	});

	it("mentions paths that other systems have too only beside a clear sign", () => {
		expect(evidenceOf("/bin/bash", "/usr/sbin/sshd")).toBeUndefined();
		expect(evidenceOf("/bin/bash", "/etc/apt", "/var/jb", "run /bin/bash")).toBe("/var/jb, /bin/bash, /etc/apt");
	});

	it("shows the sign alone when it is part of a longer text", () => {
		expect(evidenceOf("Could not open cydia://home on this device")).toBe("cydia://");
	});
});

describe("checkJailbreakText", () => {
	it("gives one finding per file", () => {
		const found = checkJailbreakText("a = 'cydia://'\nb = '/var/jb'\nc = 'cydia://'", "main.jsbundle");
		expect(found).toMatchObject([{ evidence: "cydia://, /var/jb", source: "main.jsbundle" }]);
		expect(checkJailbreakText("nothing", "a.js")).toEqual([]);
	});
});

describe("isJailbreakSoftware", () => {
	it("goes by the hooking libraries a tweak is linked with", () => {
		const isTweak = (...names: string[]) => isJailbreakSoftware(names.map((name) => ({ name })));
		expect(isTweak("/usr/lib/libSystem.B.dylib", "@rpath/CydiaSubstrate.framework/CydiaSubstrate")).toBe(true);
		expect(isTweak("@rpath/libellekit.dylib")).toBe(true);
		expect(isTweak("/usr/lib/libSystem.B.dylib")).toBe(false);
	});
});

describe("findRelatedCalls", () => {
	it("only counts calls from functions that use a sign of a jailbreak", () => {
		const xrefs = new Map([
			[16, ["_isJailbroken"]],
			[32, ["_showHelp"]]
		]);
		const calls = [
			{ symbol: "_sysctl", caller: "_isJailbroken" },
			{ symbol: "_fork", caller: "_isJailbroken" },
			{ symbol: "_fork", caller: "_isJailbroken" },
			{ symbol: "_ptrace", caller: "_showHelp" },
			{ symbol: "_getppid", caller: null }
		];
		expect(runSteps(findRelatedCalls(strings("/var/jb", "Help"), xrefs, calls))).toEqual(["fork()", "sysctl()"]);
	});
});
