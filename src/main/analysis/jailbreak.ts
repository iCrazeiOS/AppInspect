/** Finds the strings an app looks for to tell whether a device is jailbroken, and the calls that go with them. */

import type { SecurityFinding, StringEntry } from "../../shared/types";
import type { Steps } from "../util/steps";

/**
 * What only a jailbreak brings along: its apps, folders and libraries, and tools to change how apps run.
 * Spells out the capitals in use, as ignoring case takes several times as long on a large script.
 */
const INDICATORS = new RegExp(
	[
		"\\b(?:cydia|sileo|zbra|filza|undecimus|activator)://",
		"/Applications/(?:Cydia|Sileo|Zebra|Filza|unc0ver|checkra1n|palera1n(?:Loader)?|Dopamine|blackra1n|FlyJB|TrollStore" +
			"|WinterBoard|SBSettings|MxTube|RockApp|Icy|IntelliScreen|FakeCarrier)\\.app",
		"(?<![\\w.-])(?:/private)?/var/jb(?![\\w-])",
		"(?<![\\w.-])(?:/private)?/var/(?:lib|cache|tmp)/cydia",
		"/\\.(?:installed_(?:unc0ver|dopamine|palera1n)|bootstrapped_electra|cydia_no_stash)",
		"(?:lib|[Cc]ydia|[Mm]obile)[Ss]ubstrate|Substrate(?:Loader|Inserter|Bootstrap)|libsubstitute|SubstituteLoader",
		"[Ee]lle[Kk]it|libhooker|TweakInject|libcycript|cynject|SSLKillSwitch",
		"FridaGadget|(?<![A-Za-z])(?:frida|Frida|FRIDA)(?![A-Za-z])"
	].join("|")
);

/** Paths that jailbreak checks look for too, but that say nothing by themselves. */
const SUPPORTING =
	/^(?:\/private)?\/(?:bin\/(?:ba)?sh|usr\/(?:sbin\/sshd|bin\/sshd?|libexec\/(?:sftp-server|ssh-keysign))|etc\/(?:apt|ssh\/sshd_config)|var\/(?:lib|cache)\/apt|var\/lib\/dpkg\/info)\/?$/;

/** Functions that can reveal a jailbreak or debugger, though most calls to them do something else. */
export const CHECK_FUNCTIONS: ReadonlySet<string> = new Set([
	"_ptrace",
	"_sysctl",
	"_sysctlbyname",
	"__dyld_get_image_name",
	"_fork",
	"_getppid"
]);

/** Libraries that change how other apps run, which only jailbreak software itself is built with. */
const HOOKING_LIBRARY = /(?:cydia|lib)substrate|ellekit|libhooker|libsubstitute|\/var\/jb\//i;

const MAX_INDICATORS = 40;
const MAX_INDICATOR_LENGTH = 80;

/** True for tweaks and the like, which use the paths of a jailbreak rather than look for them. */
export function isJailbreakSoftware(libraries: readonly { name: string }[]): boolean {
	return libraries.some(({ name }) => HOOKING_LIBRARY.test(name));
}

function buildFinding(indicators: ReadonlySet<string>, place: Partial<SecurityFinding>): SecurityFinding {
	const shown = [...indicators].slice(0, MAX_INDICATORS);
	const omitted = indicators.size - shown.length;
	return {
		severity: "info",
		category: "jailbreak-detection",
		message: "Looks for signs of a jailbreak",
		evidence: shown.join(", ") + (omitted > 0 ? ` and ${omitted} more` : ""),
		...place
	};
}

/** The string itself when it is a name or path, and otherwise the part that gives it away. */
function describeIndicator(value: string, match: string): string {
	return value.length <= MAX_INDICATOR_LENGTH && !/\s/.test(value) ? value : match;
}

/** The strings that give a jailbreak check away, with those that support it. Empty when there are only the latter. */
function* findIndicators(strings: readonly StringEntry[]): Steps<{ entry: StringEntry; text: string }[]> {
	const found: { entry: StringEntry; text: string }[] = [];
	const supporting: { entry: StringEntry; text: string }[] = [];
	for (const [i, entry] of strings.entries()) {
		if ((i & 0xff) === 0) yield;
		const match = INDICATORS.exec(entry.value)?.[0];
		if (match) found.push({ entry, text: describeIndicator(entry.value, match) });
		else if (entry.value.length < 40 && SUPPORTING.test(entry.value)) {
			supporting.push({ entry, text: entry.value });
		}
	}
	return found.length > 0 ? [...found, ...supporting] : [];
}

export function* checkJailbreakStrings(strings: readonly StringEntry[]): Steps<SecurityFinding[]> {
	const found = yield* findIndicators(strings);
	if (found.length === 0) return [];
	const location = `offset=0x${found[0]!.entry.offset.toString(16)}`;
	return [buildFinding(new Set(found.map(({ text }) => text)), { location })];
}

/** Check a text file. Gives one finding for all that is in it. */
export function checkJailbreakText(content: string, source: string): SecurityFinding[] {
	if (!INDICATORS.test(content)) return [];
	const matches = content.matchAll(new RegExp(INDICATORS, "g"));
	return [buildFinding(new Set(Array.from(matches, ([match]) => match)), { source })];
}

/** The calls to `CHECK_FUNCTIONS` from functions that also use one of the strings, by name. */
export function* findRelatedCalls(
	strings: readonly StringEntry[],
	xrefs: ReadonlyMap<number, readonly string[]>,
	calls: readonly { symbol: string; caller: string | null }[]
): Steps<string[]> {
	const checks = new Set((yield* findIndicators(strings)).flatMap(({ entry }) => xrefs.get(entry.offset) ?? []));
	const related = calls.filter(({ caller }) => caller !== null && checks.has(caller));
	return [...new Set(related.map(({ symbol }) => `${symbol.slice(1)}()`))].sort();
}
