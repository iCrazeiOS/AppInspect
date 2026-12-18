import { describe, expect, it } from "bun:test";
import { swiftClassObjCName } from "../swift-objc-name";

// Expected names are the class_ro_t names swiftc 6.4 emitted for each class
describe("swiftClassObjCName", () => {
	it("spells top-level and nested classes in legacy form", () => {
		expect(swiftClassObjCName("_$s3Kit3TopCN")).toBe("_TtC3Kit3Top");
		expect(swiftClassObjCName("_$s3Kit5OuterC5InnerCN")).toBe("_TtCC3Kit5Outer5Inner");
		expect(swiftClassObjCName("_$s3Kit6HolderV5InnerCN")).toBe("_TtCV3Kit6Holder5Inner");
		expect(swiftClassObjCName("_$s3Kit8DefaultsO4KeysCN")).toBe("_TtCO3Kit8Defaults4Keys");
	});

	it("expands word substitutions", () => {
		expect(swiftClassObjCName("_$s3Kit0A4ViewCN")).toBe("_TtC3Kit7KitView");
		expect(swiftClassObjCName("_$s3Kit6RepeatC0bB0C0bbB0CABCN")).toBe(
			"_TtCCCC3Kit6Repeat12RepeatRepeat18RepeatRepeatRepeat6Repeat"
		);
	});

	it("resolves repeated names through the substitution table", () => {
		expect(swiftClassObjCName("_$s3KitAACN")).toBe("_TtC3Kit3Kit");
		expect(swiftClassObjCName("_$s3KitAAC3MidCAACN")).toBe("_TtCCC3Kit3Kit3Mid3Kit");
		// Index 3: Kit, Outer3, the Outer3 type, then Mid
		expect(swiftClassObjCName("_$s3Kit6Outer3C3MidCADCN")).toBe("_TtCCC3Kit6Outer33Mid3Mid");
	});

	it("keeps private discriminators, which also take a substitution slot", () => {
		expect(swiftClassObjCName("_$s3Kit1Q33_94C4F8CE3C404656705ABBD2958DDDB8LLC1RCAECN")).toBe(
			"_TtCCC3KitP33_94C4F8CE3C404656705ABBD2958DDDB81Q1R1R"
		);
	});

	it("spells classes declared in extensions of other modules' types", () => {
		expect(swiftClassObjCName("_$sSo6NSViewC3KitE7WrapperCAACN")).toBe("_TtCCE3KitCSo6NSView7Wrapper6NSView");
		expect(swiftClassObjCName("_$s10Foundation3URLV3KitE6HelperCAECN")).toBe(
			"_TtCCE3KitV10Foundation3URL6Helper6Helper"
		);
		expect(swiftClassObjCName("_$sSS3KitE6HelperCN")).toBe("_TtCE3KitSS6Helper");
		expect(swiftClassObjCName("_$sSs3KitE6HelperCN")).toBe("_TtCE3KitVs9Substring6Helper");
	});

	it("decodes Punycode names and counts their UTF-8 bytes", () => {
		expect(swiftClassObjCName("_$s3Kit007Caf_dmaCN")).toBe("_TtC3Kit5Café");
		expect(swiftClassObjCName("_$s3Kit006wgvHBaCN")).toBe("_TtC3Kit6日本");
		expect(swiftClassObjCName("_$sSo8NSObjectC3KitE009Thing_DHdCN")).toBe("_TtCE3KitCSo8NSObject7ThingΩ");
	});

	it("rejects symbols that are not plain class metadata", () => {
		expect(swiftClassObjCName("_OBJC_CLASS_$_NSView")).toBeNull();
		// Struct metadata, a generic context and an out-of-range substitution
		expect(swiftClassObjCName("_$s3Kit6HolderVN")).toBeNull();
		expect(swiftClassObjCName("_$s3Kit3BoxCySiG5InnerCN")).toBeNull();
		expect(swiftClassObjCName("_$s3KitAZCN")).toBeNull();
	});
});
