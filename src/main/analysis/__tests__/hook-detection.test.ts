import { describe, expect, it } from "bun:test";
import type { StringEntry, SymbolEntry } from "../../../shared/types";
import { detectHooks } from "../hook-detection";

function symbol(name: string, type: SymbolEntry["type"] = "local"): SymbolEntry {
	return { name, type, address: 0n, sectionIndex: 0 };
}

function string(value: string, sectionSource = "__cstring"): StringEntry {
	return { value, sectionSource, offset: 0 };
}

const SUBSTRATE = symbol("_MSHookMessageEx", "imported");

describe("Logos symbols", () => {
	it.each([
		["a method", "__logos_method$_ungrouped$CameraFeed$begin", "CameraFeed"],
		["a class method", "__logos_meta_method$_ungrouped$PhotoSink$make$with$", "PhotoSink"],
		["a saved original", "__logos_orig$_ungrouped$LampControl$brighten", "LampControl"],
		["a saved class original", "__logos_meta_orig$_ungrouped$LampControl$shared", "LampControl"],
		["a named group", "__logos_method$iOS_17$SBIconView$setIcon$", "SBIconView"],
		["underscores in the class", "__logos_method$_ungrouped$_UIStatus_Bar$layout", "_UIStatus_Bar"],
		[
			"C++ mangling",
			"__ZL45_logos_method$_ungrouped$MeterPanel$readLevelP10MeterPanelP13objc_selector",
			"MeterPanel"
		],
		["a block in a hook", "____logos_method$_ungrouped$Player$play$_block_invoke_3.17", "Player"]
	])("names the hooked class from %s", (_, name, expected) => {
		expect(detectHooks([symbol(name)], [], []).hookedClasses).toEqual([expected]);
	});

	it("prefers classes found at hook call sites over the string guess", () => {
		const hooks = detectHooks([SUBSTRATE], [], [string("SpringBoard"), string("NSBundle")], ["Bomb", "Player"]);
		expect(hooks.hookedClasses).toEqual(["Bomb", "Player"]);
	});

	it("replaces the guess from strings", () => {
		const symbols = [
			SUBSTRATE,
			symbol("__logos_method$_ungrouped$UIDevice$name"),
			symbol("__logos_orig$_ungrouped$UIDevice$name"),
			symbol("__logos_static_class_lookup$AVLampController._klass")
		];
		expect(detectHooks(symbols, [], [string("UIDevice"), string("NSBundle")]).hookedClasses).toEqual(["UIDevice"]);
	});
});

describe("hooked classes guessed from strings", () => {
	it("ignores names that only occur as the binary's own class and protocol names", () => {
		const strings = [
			string("UINavigationControllerDelegate", "__objc_classname"),
			string("UIDevice", "__cstring, __objc_classname"),
			string("SBLampControl", "__cstring, __cfstring")
		];
		expect(detectHooks([SUBSTRATE], [], strings).hookedClasses).toEqual(["SBLampControl", "UIDevice"]);
	});

	it("does not guess for an app that only links fishhook statically", () => {
		const hooks = detectHooks([symbol("_rebind_symbols")], [], [string("UIDevice")]);
		expect(hooks.frameworks).toEqual(["fishhook"]);
		expect(hooks.hookedClasses).toEqual([]);
	});
});

describe("hook frameworks", () => {
	it("finds Dobby and fishhook linked statically, but only imports of the others", () => {
		const hooks = detectHooks(
			[
				symbol("_DobbyHook", "exported"),
				symbol("_DobbyInstrument", "exported"),
				symbol("_rebind_symbols"),
				symbol("_MSHookFunction", "exported"),
				symbol("_method_setImplementation")
			],
			[],
			[]
		);
		expect(hooks.frameworks).toEqual(["Dobby", "fishhook"]);
		expect(hooks.hookSymbols).toEqual(["_DobbyHook", "_DobbyInstrument", "_rebind_symbols"]);
	});
});
