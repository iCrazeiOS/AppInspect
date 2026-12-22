import { describe, expect, it } from "bun:test";
import type { SwiftType } from "../../../shared/types";
import { findSwiftType } from "../swift";

describe("findSwiftType", () => {
	const types = [
		{ fullName: "App.Other", descriptorAddress: "0x1" },
		{ fullName: "App.State", descriptorAddress: "0x2" },
		{ fullName: "App.State", descriptorAddress: "0x3" }
	] as SwiftType[];
	const find = (match: string, descriptorAddress?: string) =>
		findSwiftType(types, { binaryIndex: 0, binaryName: "App", binaryType: "main", match, descriptorAddress });

	it("opens the type the result stands for when others share its name", () => {
		expect(find("App.State", "0x3")).toBe(types[2]!);
	});

	it("falls back to the name when the address belongs to another slice", () => {
		expect(find("App.State", "0x1")).toBe(types[1]!);
		expect(find("App.Missing", "0x1")).toBeUndefined();
	});
});
