import { describe, expect, it } from "bun:test";
import { MH_DYLIB, MH_EXECUTE, MH_OBJECT } from "../../../shared/macho";
import { type CodeSignatureResult, CS_RUNTIME } from "../../parser/codesign";
import type { MobileprovisionData } from "../../parser/plist";
import { describeSigning } from "../signing";

const MACOS = 1;
const IOS = 2;

function signature(signer: string | null, flags = 0): CodeSignatureResult {
	return { signer, codeDirectory: { flags } } as CodeSignatureResult;
}

describe("describeSigning", () => {
	it("tells what kind of certificate signed", () => {
		const typeOf = (signer: string | null) => describeSigning(signature(signer), null, MH_EXECUTE, IOS)!.type;
		expect(
			[
				"Developer ID Application: Example (ABCDE12345)",
				"Apple Distribution: Example (ABCDE12345)",
				"iPhone Distribution: Example",
				"iPhone Developer: Someone (ABCDE12345)",
				"Apple iPhone OS Application Signing",
				"Apple Mac OS Application Signing",
				"macOS Software Signing",
				"My own certificate",
				null
			].map(typeOf)
		).toEqual([
			"Developer ID",
			"Distribution",
			"Distribution",
			"Development",
			"App Store",
			"App Store",
			"Apple system software",
			"Other certificate",
			"Ad hoc"
		]);
	});

	it("only mentions the hardened runtime for macOS executables", () => {
		const runtime = (flags: number, filetype: number, platform: number) =>
			describeSigning(signature(null, flags), null, filetype, platform)!.hardenedRuntime;
		expect(runtime(CS_RUNTIME, MH_EXECUTE, MACOS)).toBe(true);
		expect(runtime(0, MH_EXECUTE, MACOS)).toBe(false);
		expect(runtime(CS_RUNTIME, MH_DYLIB, MACOS)).toBeUndefined();
		expect(runtime(0, MH_EXECUTE, IOS)).toBeUndefined();
		const system = describeSigning(signature("macOS Software Signing"), null, MH_EXECUTE, MACOS)!;
		expect(system.hardenedRuntime).toBeUndefined();
	});

	it("tells unsigned binaries from object files, which cannot be signed", () => {
		expect(describeSigning(null, null, MH_EXECUTE, MACOS)).toEqual({ type: "Unsigned" });
		expect(describeSigning(null, null, MH_OBJECT, MACOS)).toBeNull();
	});

	it("works out what a provisioning profile is for", () => {
		const profileOf = (profile: Partial<MobileprovisionData>, platform = IOS) =>
			describeSigning(null, profile as MobileprovisionData, MH_EXECUTE, platform)!.profile;
		const ProvisionedDevices = ["a", "b"];
		expect(profileOf({ ProvisionedDevices, Entitlements: { "get-task-allow": true } })).toEqual({
			type: "Development",
			deviceCount: 2
		});
		expect(profileOf({ ProvisionedDevices, Entitlements: {} })!.type).toBe("Ad hoc");
		expect(profileOf({ ProvisionsAllDevices: true })!.type).toBe("Enterprise");
		expect(profileOf({ ProvisionsAllDevices: true }, MACOS)!.type).toBe("Developer ID");
		expect(profileOf({ ExpirationDate: new Date("2030-01-02T03:04:05Z") })).toEqual({
			type: "App Store",
			expires: "2030-01-02T03:04:05.000Z"
		});
		expect(profileOf({ ExpirationDate: new Date("nonsense") })).toEqual({ type: "App Store" });
	});
});
