/** Sums up how a binary is signed: by whom, for what kind of distribution, and with which provisioning profile. */

import { isMacOSPlatform, MH_EXECUTE, MH_OBJECT } from "../../shared/macho";
import type { ProvisioningProfile, SigningInfo } from "../../shared/types";
import { type CodeSignatureResult, CS_RUNTIME } from "../parser/codesign";
import type { MobileprovisionData } from "../parser/plist";

const SYSTEM_SOFTWARE = "Apple system software";

/** What Apple names the certificates of each kind. */
const CERTIFICATE_TYPES: [name: RegExp, type: string][] = [
	[/^Developer ID Application:/, "Developer ID"],
	[/^(Apple|iPhone) Distribution:|^3rd Party Mac Developer Application:/, "Distribution"],
	[/^(Apple Development|(iPhone|Mac) Developer):/, "Development"],
	[/^TestFlight Beta Distribution$/, "TestFlight"],
	[/^Apple .*Application Signing$/, "App Store"],
	[/^(macOS )?Software Signing$/, SYSTEM_SOFTWARE]
];

function signingType(signer: string | null): string {
	if (signer === null) return "Ad hoc";
	return CERTIFICATE_TYPES.find(([name]) => name.test(signer))?.[1] ?? "Other certificate";
}

function describeProfile(profile: MobileprovisionData, isMacOS: boolean): ProvisioningProfile {
	const { ExpirationDate, ProvisionedDevices, ProvisionsAllDevices, Entitlements } = profile;
	let type = "App Store";
	if (ProvisionsAllDevices) type = isMacOS ? "Developer ID" : "Enterprise";
	else if (ProvisionedDevices) {
		// Mac profiles do not say whether an app can be debugged, and only development ones list devices
		type = isMacOS || Entitlements?.["get-task-allow"] === true ? "Development" : "Ad hoc";
	}
	const isDated = ExpirationDate instanceof Date && !Number.isNaN(ExpirationDate.getTime());
	return {
		type,
		...(isDated ? { expires: ExpirationDate.toISOString() } : {}),
		...(ProvisionedDevices ? { deviceCount: ProvisionedDevices.length } : {})
	};
}

/** `signature` is null for a binary without one. Returns null for object files, which are never signed. */
export function describeSigning(
	signature: CodeSignatureResult | null,
	profile: MobileprovisionData | null,
	filetype: number,
	platform: number | undefined
): SigningInfo | null {
	if (filetype === MH_OBJECT) return null;
	const isMacOS = isMacOSPlatform(platform);
	const type = signature ? signingType(signature.signer) : "Unsigned";
	// Only takes effect for the executable of a process. Apple's own have other protections, and iOS always enforces it
	const hasRuntimeOption = isMacOS && filetype === MH_EXECUTE && type !== SYSTEM_SOFTWARE;
	return {
		type,
		...(signature?.signer ? { signer: signature.signer } : {}),
		...(signature?.codeDirectory && hasRuntimeOption
			? { hardenedRuntime: (signature.codeDirectory.flags & CS_RUNTIME) !== 0 }
			: {}),
		...(profile ? { profile: describeProfile(profile, isMacOS) } : {})
	};
}
