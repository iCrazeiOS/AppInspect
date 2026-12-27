/**
 * Overview tab renderer — app summary, binary hardening, hooks.
 */

import type { AnalysisResult, HookInfo } from "../../shared/types";
import {
	buildBadge,
	buildCard,
	buildCheck,
	buildEmptyState,
	buildKV,
	buildRows,
	buildTagList,
	type Tone
} from "../components";
import { announce, takePendingTarget } from "../navigation";
import { el, revealJump } from "../utils/dom";
import { countTitle, formatCount, formatSize, plural } from "../utils/format";
import { decodeCpuType, decodeFileType, decodePlatform, isMacOSPlatform, MH_DYLIB, MH_OBJECT } from "../utils/macho";

type OverviewData = AnalysisResult["overview"] & {
	hooks?: HookInfo;
	electron?: AnalysisResult["electron"];
};

/** Display names for XCFramework Info.plist SupportedPlatform / SupportedPlatformVariant */
const XCF_PLATFORM_NAMES: Record<string, string> = {
	ios: "iOS",
	macos: "macOS",
	tvos: "tvOS",
	watchos: "watchOS",
	xros: "visionOS",
	driverkit: "DriverKit"
};
const XCF_VARIANT_NAMES: Record<string, string> = {
	simulator: "Simulator",
	maccatalyst: "Mac Catalyst"
};

// ── Card builders ──

function buildHardeningCard({ header, hardening }: OverviewData): HTMLElement {
	// PIE is a property of linked images; an object file (static library member) has none yet
	const isObjectFile = header.filetype === MH_OBJECT;
	const checks: { key: string; element: HTMLElement }[] = [
		{
			key: "arc",
			element: buildCheck(
				"ARC (Automatic Reference Counting)",
				hardening.arc,
				hardening.arc === null
					? "Only checked when the binary has Objective-C classes or categories"
					: isObjectFile
						? "Not referenced by this object file's code"
						: undefined
			)
		},
		{
			key: "stackCanaries",
			element: buildCheck(
				"Stack canaries",
				hardening.stackCanaries,
				isObjectFile ? "Not needed by any function in this object file" : undefined
			)
		},
		{
			key: "stripped",
			element: buildCheck(
				"Stripped",
				hardening.stripped,
				isObjectFile ? "Object files keep their symbols for the linker" : undefined
			)
		}
	];
	if (!isObjectFile) {
		checks.unshift({
			key: "pie",
			element: buildCheck(
				"PIE (Position Independent)",
				hardening.pie,
				hardening.pie === null ? "Only checked for executables" : undefined
			)
		});
	}
	for (const { key, element } of checks) element.dataset.hardening = key;
	return buildCard("Binary hardening", ...checks.map(({ element }) => element));
}

function buildElectronCard(info: NonNullable<OverviewData["electron"]>): HTMLElement {
	const fuses = info.fuses ?? [];
	const enabled = fuses.filter((fuse) => fuse.state === "enabled");
	let integrity: [string, Tone] | null = null;
	if (info.integrity) {
		const isEnforced = enabled.some((fuse) => fuse.name === "EnableEmbeddedAsarIntegrityValidation");
		if (!info.integrity.valid) integrity = ["Mismatch", "red"];
		else integrity = isEnforced ? ["Verified", "green"] : ["Match (fuse off)", "yellow"];
	}
	const addons = info.nativeAddons ?? [];
	return buildCard(
		"Electron",
		...buildRows({
			Version: info.electronVersion ?? "N/A",
			"ASAR size": info.asarSize != null ? formatSize(info.asarSize) : "N/A",
			Files: formatCount(info.fileCount, "file"),
			Integrity: integrity && buildBadge(...integrity),
			"Fuses enabled": fuses.length > 0 ? `${enabled.length} of ${fuses.length}` : "N/A",
			"Source maps": String(info.sourceMaps?.length ?? 0),
			"Native addons":
				addons.length === 0
					? "None"
					: addons.length <= 3
						? addons.join(", ")
						: formatCount(addons.length, "addon")
		})
	);
}

/** Cards about the file, which depend on what kind of file it is. */
function buildSourceCards(data: OverviewData): HTMLElement[] {
	const sourceType = data.sourceType ?? "ipa";
	const { header, buildVersion, encryptionInfo, ipa, infoPlist, appFrameworks } = data;
	const platform = buildVersion?.platform ?? 0;
	const platformName = platform ? decodePlatform(platform) : "";
	const isMacOS = sourceType === "app" || isMacOSPlatform(platform);
	const minOSLabel = isMacOS ? "Min macOS" : `Min ${platformName || "iOS"}`;
	const minOS = buildVersion?.minos ?? "N/A";
	const isEncrypted = encryptionInfo ? encryptionInfo.cryptid !== 0 : false;
	const fileName = data.filePath?.split(/[\\/]/).pop() ?? "N/A";
	const binaries = ipa?.binaries ?? [];

	const platformRow = { Platform: platformName || null };
	const encryptionRow = {
		Encryption: isEncrypted ? buildBadge("Encrypted", "red") : buildBadge("Not encrypted", "green")
	};
	const teamRow = { "Team ID": data.teamId ?? "N/A" };
	const imageRows = {
		Architecture: decodeCpuType(header.cputype),
		"File type": decodeFileType(header.filetype),
		UUID: data.uuid ?? "N/A"
	};
	const plistText = (value: unknown): string => String(value ?? "N/A");

	switch (sourceType) {
		case "deb": {
			const control = data.debControl;
			const optional = (value: unknown): string | null => (value ? String(value) : null);
			return [
				buildCard(
					"Package info",
					...(control
						? buildRows({
								Package: control.package || "N/A",
								Name: control.name || "N/A",
								Version: control.version || "N/A",
								Architecture: control.architecture || "N/A",
								Author: optional(control.author),
								Maintainer: optional(control.maintainer),
								Section: optional(control.section),
								Depends: optional(control.depends),
								Description: optional(control.description),
								"Installed size": control.installedSize
									? formatSize(Number(control.installedSize) * 1024)
									: null
							})
						: [])
				),
				buildCard(
					"Binary details",
					...buildRows({ ...imageRows, [minOSLabel]: minOS, ...encryptionRow, ...teamRow })
				)
			];
		}
		case "macho":
			return [
				buildCard(
					"Binary info",
					...buildRows({
						"File name": fileName,
						...imageRows,
						"File size": binaries[0] ? formatSize(binaries[0].size) : null,
						...platformRow,
						[minOSLabel]: minOS,
						...teamRow
					})
				)
			];
		case "xcframework": {
			const libraries = data.xcframeworkLibraries ?? [];
			const slices = libraries.map((lib) => {
				const platformLabel = XCF_PLATFORM_NAMES[lib.platform] ?? lib.platform;
				const variant = lib.platformVariant
					? ` ${XCF_VARIANT_NAMES[lib.platformVariant] ?? lib.platformVariant}`
					: "";
				const value = buildTagList(
					el("span", "kv-value", `${platformLabel}${variant} \u00B7 ${lib.architectures.join(", ")}`)
				);
				if (lib.isStatic) value.appendChild(buildBadge("Static", "yellow"));
				return buildKV(lib.identifier, value);
			});
			return [
				buildCard(
					"XCFramework summary",
					...buildRows({
						Name: plistText(ipa?.appName),
						"Bundle ID": plistText(infoPlist?.CFBundleIdentifier),
						Version: plistText(infoPlist?.CFBundleShortVersionString),
						Build: plistText(infoPlist?.CFBundleVersion),
						...platformRow,
						[minOSLabel]: minOS,
						...imageRows,
						...teamRow
					})
				),
				buildCard(countTitle(libraries.length, "Slice"), ...slices)
			];
		}
		case "staticlib": {
			const architectures = data.staticLibraryArchitectures ?? [];
			return [
				buildCard(
					"Static library",
					...buildRows({
						Library: plistText(ipa?.appName),
						[plural(binaries.length, "Object file")]: String(binaries.length),
						[plural(architectures.length, "Architecture")]: architectures.join(", ") || "N/A",
						...platformRow,
						[minOSLabel]: minOS
					})
				)
			];
		}
		case "dyldcache":
			return [
				buildCard(
					"Shared cache",
					...buildRows({
						"File name": fileName,
						[plural(binaries.length, "Open image")]: String(binaries.length),
						...imageRows,
						...platformRow,
						[minOSLabel]: minOS
					})
				)
			];
		case "folder":
			return [
				buildCard(
					"Folder summary",
					...buildRows({
						Folder: fileName,
						[plural(binaries.length, "Binary", "Binaries")]: String(binaries.length),
						...imageRows,
						...encryptionRow,
						...teamRow
					})
				)
			];
		default: {
			const isApp = sourceType === "app";
			const frameworks = appFrameworks ?? [];
			return [
				buildCard(
					"App summary",
					...buildRows({
						"Bundle ID": plistText(infoPlist?.CFBundleIdentifier),
						"Display name": plistText(
							infoPlist?.CFBundleDisplayName ?? infoPlist?.CFBundleName ?? ipa?.appName
						),
						Version: plistText(infoPlist?.CFBundleShortVersionString),
						Build: plistText(infoPlist?.CFBundleVersion),
						...platformRow,
						[minOSLabel]: isApp ? String(infoPlist?.LSMinimumSystemVersion || minOS) : minOS,
						...imageRows,
						Category:
							isApp && infoPlist?.LSApplicationCategoryType
								? String(infoPlist.LSApplicationCategoryType)
								: null,
						[plural(frameworks.length, "Framework")]:
							frameworks.length > 0
								? buildTagList(...frameworks.map((framework) => buildBadge(framework, "yellow")))
								: null,
						...(isApp ? {} : encryptionRow),
						...teamRow
					})
				),
				...(isApp && data.electron ? [buildElectronCard(data.electron)] : [])
			];
		}
	}
}

// ── Main render ──

export function renderOverview(container: HTMLElement, data: OverviewData | null, sessionId: string = ""): void {
	container.innerHTML = "";

	if (!data) {
		container.appendChild(buildEmptyState({ icon: "\u{1F4CA}", message: "No overview data available." }));
		return;
	}

	const wrapper = el("div", "card-grid");
	const hardeningCard = buildHardeningCard(data);
	wrapper.append(...buildSourceCards(data), hardeningCard);

	// Compact: the Hooks tab has the full detail, and hooks only apply to dylibs
	const { hooks, header } = data;
	if (
		header.filetype === MH_DYLIB &&
		hooks &&
		(hooks.frameworks?.length || hooks.hookedClasses?.length || hooks.targetBundles?.length)
	) {
		wrapper.appendChild(
			buildCard(
				"Hooks",
				...buildRows({
					"Hook framework": hooks.frameworks?.join(", ") || null,
					"Target bundles": hooks.targetBundles?.join(", ") || null,
					"Hooked classes": hooks.hookedClasses?.length ? String(hooks.hookedClasses.length) : null
				})
			)
		);
	}

	container.appendChild(wrapper);

	// ── Cross-tab jump from a Security hardening finding ──
	const target = takePendingTarget(sessionId, "overview");
	if (target?.kind === "hardening") {
		requestAnimationFrame(() => {
			revealJump(hardeningCard.querySelector<HTMLElement>(`[data-hardening="${target.key}"]`) ?? hardeningCard);
			announce("Opened binary hardening in Overview");
		});
	}
}
