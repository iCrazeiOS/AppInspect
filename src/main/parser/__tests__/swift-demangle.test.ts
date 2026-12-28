import { describe, expect, it } from "bun:test";
import { demangleSwiftSymbol, initSwiftDemangler, isSwiftMangled } from "../swift-demangle";

describe("isSwiftMangled", () => {
	it("matches Swift mangling prefixes", () => {
		expect(isSwiftMangled("$s4main5helloyyF")).toBe(true);
		expect(isSwiftMangled("_$s4main5helloyyF")).toBe(true);
		expect(isSwiftMangled("_TtC4main3Foo")).toBe(true);
		expect(isSwiftMangled("__T04main3FooC")).toBe(true);
	});

	it("rejects non-Swift names", () => {
		expect(isSwiftMangled("_objc_msgSend")).toBe(false);
		expect(isSwiftMangled("main")).toBe(false);
		expect(isSwiftMangled("_TIFFOpen")).toBe(false);
		expect(isSwiftMangled("_ZN3foo3barEv")).toBe(false);
	});
});

describe("demangleSwiftSymbol", () => {
	it("returns null for non-Swift names", () => {
		expect(demangleSwiftSymbol("_objc_msgSend")).toBeNull();
	});

	it("demangles a Swift symbol once initialised", async () => {
		expect(await initSwiftDemangler()).toBe(true);
		expect(demangleSwiftSymbol("$s4main5helloyyF")).toBe("main.hello() -> ()");
	});

	it("demangles metadata caches and mangled name references", async () => {
		await initSwiftDemangler();
		const type = "Swift._DictionaryStorage<Swift.String, Swift.Int>";
		expect(demangleSwiftSymbol("_$ss18_DictionaryStorageCySSSiGMd")).toBe(
			`demangling cache variable for type metadata for ${type}`
		);
		expect(demangleSwiftSymbol("_$ss18_DictionaryStorageCySSSiGMR")).toBe(
			`mangled name ref for type metadata for ${type}`
		);
	});

	it("demangles the closure in a specialized function", async () => {
		await initSwiftDemangler();
		const name =
			"_$sSTsE7forEachyyy7ElementQzKXEKFSaySo7CALayerCG_Tg5041$s10Wetterglas6ScreenC11metalLayersSaySo7D16CGvg4walkL_yyAFFAFz_XxTf1cn_nTf0ns_n";
		expect(demangleSwiftSymbol(name)).toContain(
			"[Closure Propagated : walk #1 (__C.CALayer) -> () in Wetterglas.Screen.metalLayers.getter"
		);
	});

	it("demangles names from before Swift 4.2", async () => {
		await initSwiftDemangler();
		expect(demangleSwiftSymbol("_TtC4main3Foo")).toBe("main.Foo");
		expect(demangleSwiftSymbol("__T04main3FooC")).toBe("main.Foo");
		expect(demangleSwiftSymbol("__TF4main5helloFT_T_")).toBe("main.hello() -> ()");
	});

	it("returns null when the demangler leaves the name unchanged", async () => {
		await initSwiftDemangler();
		expect(demangleSwiftSymbol("$s4main5hel")).toBeNull();
	});
});
