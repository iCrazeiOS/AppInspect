/**
 * Hook detection for jailbreak tweaks.
 *
 * Scans symbols, classes, and strings for evidence of hooking frameworks
 * (Substrate, Libhooker, Dobby, fishhook, Substitute) and ObjC runtime swizzling.
 */

import type { HookInfo, ObjCClass, StringEntry, SymbolEntry } from "../../shared/types";

/** Known hook framework symbols → framework name */
const HOOK_SYMBOLS: Record<string, string> = {
	"_MSHookMessageEx": "Substrate",
	"_MSHookFunction": "Substrate",
	"_MSHookClassPair": "Substrate",
	"_MSGetImageByName": "Substrate",
	"_MSFindSymbol": "Substrate",
	"_LHHookMessageEx": "Libhooker",
	"_LHHookFunction": "Libhooker",
	"_LHOpenImage": "Libhooker",
	"_LBHookMessage": "Libhooker",
	"_substitute_hook_functions": "Substitute",
	"_SubHookMessageEx": "Substitute",
	// ObjC runtime swizzling APIs (used by compiled Logos/Theos tweaks)
	"_class_replaceMethod": "ObjC Runtime",
	"_method_setImplementation": "ObjC Runtime",
	"_method_exchangeImplementations": "ObjC Runtime"
};

/** Symbols of C function hooking libraries, which are usually linked statically and so not imported */
const STATIC_HOOK_SYMBOLS = new Map([
	["_DobbyHook", "Dobby"],
	["_DobbyInstrument", "Dobby"],
	["_rebind_symbols", "fishhook"],
	["_rebind_symbols_image", "fishhook"]
]);

/**
 * A method hook compiled by Logos, `_logos_method$<group>$<class>$<selector>`, or the original it saves.
 * Found anywhere in the symbol, since C++ mangling and blocks add text around it.
 */
const LOGOS_SYMBOL = /_logos_(?:meta_)?(?:method|orig)\$[^$]+\$([^$]+)\$/;

/** System class prefixes (unlikely to be defined by a tweak) */
const SYSTEM_CLASS_PREFIXES = [
	"UI",
	"NS",
	"CA",
	"CK",
	"AV",
	"MF",
	"WK",
	"SK",
	"SB",
	"SF",
	"MP",
	"PH",
	"CL",
	"MK",
	"SC",
	"GK",
	"HK",
	"CN",
	"EK",
	"AS",
	"CT",
	"NW",
	"ST",
	"TI",
	"AB",
	"MB",
	"LS",
	"BS",
	"FBS",
	"RBS",
	"CSP",
	"SSB",
	"SFL",
	"SPT",
	"NCN",
	"BLT",
	"WiFi",
	"CarPlay",
	"Spring",
	"Web",
	"WAK",
	"DOM"
];

export function detectHooks(symbols: SymbolEntry[], classes: ObjCClass[], strings: StringEntry[]): HookInfo {
	const frameworks = new Set<string>();
	const hookSymbols: string[] = [];
	const hookedClasses = new Set<string>();

	// 1. Check symbols for hook framework functions and Logos hooks
	let importsFramework = false;
	for (const sym of symbols) {
		const logosClass = LOGOS_SYMBOL.exec(sym.name)?.[1];
		if (logosClass) hookedClasses.add(logosClass);

		const imported = sym.type === "imported";
		const framework = STATIC_HOOK_SYMBOLS.get(sym.name) ?? (imported ? HOOK_SYMBOLS[sym.name] : undefined);
		if (framework) {
			frameworks.add(framework);
			hookSymbols.push(sym.name);
			importsFramework ||= imported;
		}
	}

	// 2. Without Logos symbols, guess from the system classes the binary names.
	//    Only when a hook framework is imported: regular apps also reference system
	//    classes via objc_getClass, and may link fishhook to hook C functions.
	if (hookedClasses.size === 0 && importsFramework) {
		const tweakClassNames = new Set(classes.map((c) => c.name));

		for (const str of strings) {
			// The binary's own classes and protocols, and the protocols those adopt
			if (str.sectionSource === "__objc_classname") continue;
			const val = str.value;
			if (val.length < 3 || val.length > 80 || !/^[A-Z]/.test(val)) continue;
			if (/[\s@#$%^&*(){}[\]|\\<>,]/.test(val)) continue;
			if (tweakClassNames.has(val)) continue;

			for (const prefix of SYSTEM_CLASS_PREFIXES) {
				if (val.startsWith(prefix) && val.length > prefix.length && /^[A-Z]/.test(val[prefix.length]!)) {
					hookedClasses.add(val);
					break;
				}
			}
		}
	}

	return {
		frameworks: [...frameworks],
		targetBundles: [],
		hookedClasses: [...hookedClasses].sort(),
		hookSymbols
	};
}
