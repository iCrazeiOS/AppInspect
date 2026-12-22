/**
 * Overview tab renderer — app summary, binary hardening, provisioning.
 */

import type { AnalysisResult, HookInfo } from "../../shared/types";
import { EmptyState } from "../components";
import { announce, takePendingTarget } from "../navigation";
import { makeCopyable } from "../utils/clipboard";
import { el } from "../utils/dom";
import { formatCount, formatSize, plural } from "../utils/format";
import { decodeCpuType, decodeFileType, decodePlatform, isMacOSPlatform } from "../utils/macho";

interface ProvisioningProfileSummary {
	teamName?: string;
	expirationDate?: string | number;
	deviceCount?: number;
	devices?: unknown[];
}

type OverviewData = AnalysisResult["overview"] & {
	hooks?: HookInfo;
	provisioningProfile?: ProvisioningProfileSummary;
	electron?: AnalysisResult["electron"];
};

const MH_OBJECT = 1;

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

function buildKV(label: string, value: string, extraClass?: string): HTMLElement {
	const row = el("div", "ov-kv");
	row.appendChild(el("span", "ov-kv-label", label));
	const valEl = el("span", extraClass ? `ov-kv-value ${extraClass}` : "ov-kv-value", value);
	if (value !== "N/A") makeCopyable(valEl, () => value);
	row.appendChild(valEl);
	return row;
}

function buildBadge(text: string, variant: "green" | "red" | "yellow"): HTMLElement {
	return el("span", `ov-badge ov-badge--${variant}`, text);
}

function buildHardeningRow(
	label: string,
	/** Null when the check does not apply */
	enabled: boolean | null,
	key?: "pie" | "arc" | "stackCanaries" | "rpath",
	/** Shown instead of a failure mark when absence is not a weakness */
	neutralNote?: string
): HTMLElement {
	const row = el("div", "ov-hardening-row");
	if (key) row.dataset.hardening = key;
	const neutral = enabled === null || (!enabled && neutralNote !== undefined);
	const indicator = el(
		"span",
		enabled ? "ov-check ov-check--pass" : neutral ? "ov-check ov-check--na" : "ov-check ov-check--fail"
	);
	indicator.textContent = enabled ? "\u2713" : neutral ? "\u2013" : "\u2717";
	if (neutral && neutralNote) row.title = neutralNote;
	row.appendChild(indicator);
	row.appendChild(el("span", "ov-hardening-label", enabled === null ? `${label}: N/A` : label));
	return row;
}

function buildCard(title: string, ...children: HTMLElement[]): HTMLElement {
	const card = el("div", "ov-card");
	card.appendChild(el("h3", "ov-card-title", title));
	const body = el("div", "ov-card-body");
	for (const child of children) body.appendChild(child);
	card.appendChild(body);
	return card;
}

// ── Main render ──

export function renderOverview(container: HTMLElement, data: OverviewData | null, sessionId: string = ""): void {
	container.innerHTML = "";

	if (!data) {
		const empty = new EmptyState({
			icon: "\u{1F4CA}",
			message: "No overview data available."
		});
		empty.mount(container);
		return;
	}

	const wrapper = el("div", "ov-grid");

	// ── Summary card (adapts to source type) ──
	const sourceType = data.sourceType ?? "ipa";
	const { header, buildVersion, encryptionInfo, hardening, ipa } = data;

	const infoPlist = data.infoPlist;
	const minOS = buildVersion?.minos ?? "N/A";
	const platform = buildVersion?.platform ?? 0;
	const platformName = platform ? decodePlatform(platform) : "";
	const isMacOS = sourceType === "app" || isMacOSPlatform(platform);
	const minOSLabel = isMacOS ? "Min macOS" : `Min ${platformName || "iOS"}`;
	const arch = decodeCpuType(header.cputype);
	const fileType = decodeFileType(header.filetype);

	const encrypted = encryptionInfo ? encryptionInfo.cryptid !== 0 : false;
	const encBadge = encrypted ? buildBadge("Encrypted", "red") : buildBadge("Not encrypted", "green");

	const teamId = data.teamId ?? "N/A";
	const uuid = data.uuid ?? "N/A";

	if (sourceType === "deb") {
		// ── DEB Package Info card ──
		const debControl = data.debControl;
		const debItems: HTMLElement[] = [];
		if (debControl) {
			debItems.push(buildKV("Package", String(debControl.package || "N/A")));
			debItems.push(buildKV("Name", String(debControl.name || "N/A")));
			debItems.push(buildKV("Version", String(debControl.version || "N/A")));
			debItems.push(buildKV("Architecture", String(debControl.architecture || "N/A")));
			if (debControl.author) debItems.push(buildKV("Author", String(debControl.author)));
			if (debControl.maintainer) debItems.push(buildKV("Maintainer", String(debControl.maintainer)));
			if (debControl.section) debItems.push(buildKV("Section", String(debControl.section)));
			if (debControl.depends) debItems.push(buildKV("Depends", String(debControl.depends)));
			if (debControl.description) debItems.push(buildKV("Description", String(debControl.description)));
			if (debControl.installedSize) {
				debItems.push(buildKV("Installed size", formatSize(Number(debControl.installedSize) * 1024)));
			}
		}
		wrapper.appendChild(buildCard("Package info", ...debItems));
	} else if (sourceType === "macho") {
		// ── Bare Mach-O Binary Info card ──
		const filePath = data.filePath ?? "N/A";
		const fileName = filePath.split(/[\\/]/).pop() ?? "N/A";
		const binarySize = ipa?.binaries?.[0]?.size;

		const machoItems: HTMLElement[] = [
			buildKV("File name", fileName),
			buildKV("Architecture", arch),
			buildKV("File type", fileType),
			buildKV("UUID", String(uuid))
		];
		if (binarySize != null) {
			machoItems.push(buildKV("File size", formatSize(binarySize)));
		}
		if (platformName) machoItems.push(buildKV("Platform", platformName));
		machoItems.push(buildKV(minOSLabel, minOS));
		machoItems.push(buildKV("Team ID", String(teamId)));
		wrapper.appendChild(buildCard("Binary info", ...machoItems));
	} else if (sourceType === "app") {
		// ── macOS .app Bundle Summary card ──
		const bundleId = infoPlist?.CFBundleIdentifier ?? "N/A";
		const displayName = infoPlist?.CFBundleDisplayName ?? infoPlist?.CFBundleName ?? ipa?.appName ?? "N/A";
		const version = infoPlist?.CFBundleShortVersionString ?? "N/A";
		const buildNumber = infoPlist?.CFBundleVersion ?? "N/A";
		const lsMinSys = infoPlist?.LSMinimumSystemVersion;
		const displayMinOS = lsMinSys ? String(lsMinSys) : minOS;
		const category = infoPlist?.LSApplicationCategoryType;

		const appFrameworks = data.appFrameworks;

		const summaryItems: HTMLElement[] = [
			buildKV("Bundle ID", String(bundleId)),
			buildKV("Display name", String(displayName)),
			buildKV("Version", String(version)),
			buildKV("Build", String(buildNumber))
		];
		if (platformName) summaryItems.push(buildKV("Platform", platformName));
		summaryItems.push(buildKV(minOSLabel, String(displayMinOS)));
		summaryItems.push(buildKV("Architecture", arch));
		summaryItems.push(buildKV("File type", fileType));
		summaryItems.push(buildKV("UUID", String(uuid)));

		if (category) {
			summaryItems.push(buildKV("Category", String(category)));
		}

		// Show detected frameworks
		if (appFrameworks && appFrameworks.length > 0) {
			const fwRow = el("div", "ov-kv");
			fwRow.appendChild(el("span", "ov-kv-label", appFrameworks.length > 1 ? "Frameworks" : "Framework"));
			const badgeWrap = el("span", "ov-badge-group");
			for (const fw of appFrameworks) {
				badgeWrap.appendChild(buildBadge(fw, "yellow"));
			}
			fwRow.appendChild(badgeWrap);
			summaryItems.push(fwRow);
		}

		summaryItems.push(buildKV("Team ID", String(teamId)));

		wrapper.appendChild(buildCard("App summary", ...summaryItems));

		// ── Electron bundle card ──
		if (data.electron) {
			const info = data.electron;
			const electronItems: HTMLElement[] = [
				buildKV("Version", String(info.electronVersion ?? "N/A")),
				buildKV("ASAR size", info.asarSize != null ? formatSize(info.asarSize) : "N/A"),
				buildKV("Files", formatCount(info.fileCount, "file"))
			];

			if (info.integrity) {
				const enforced = (info.fuses ?? []).some(
					(fuse) => fuse.name === "EnableEmbeddedAsarIntegrityValidation" && fuse.state === "enabled"
				);
				const integrityRow = el("div", "ov-kv");
				integrityRow.appendChild(el("span", "ov-kv-label", "Integrity"));
				integrityRow.appendChild(
					!info.integrity.valid
						? buildBadge("Mismatch", "red")
						: enforced
							? buildBadge("Verified", "green")
							: buildBadge("Match (fuse off)", "yellow")
				);
				electronItems.push(integrityRow);
			}

			const fuses = info.fuses ?? [];
			const enabled = fuses.filter((fuse) => fuse.state === "enabled").length;
			electronItems.push(buildKV("Fuses enabled", fuses.length > 0 ? `${enabled} of ${fuses.length}` : "N/A"));
			electronItems.push(buildKV("Source maps", String(info.sourceMaps?.length ?? 0)));

			const addons = info.nativeAddons ?? [];
			const addonValue =
				addons.length === 0
					? "None"
					: addons.length <= 3
						? addons.join(", ")
						: formatCount(addons.length, "addon");
			electronItems.push(buildKV("Native addons", addonValue));

			wrapper.appendChild(buildCard("Electron", ...electronItems));
		}
	} else if (sourceType === "xcframework") {
		// ── XCFramework Summary + Slices cards ──
		const summaryItems: HTMLElement[] = [
			buildKV("Name", String(ipa?.appName ?? "N/A")),
			buildKV("Bundle ID", String(infoPlist?.CFBundleIdentifier ?? "N/A")),
			buildKV("Version", String(infoPlist?.CFBundleShortVersionString ?? "N/A")),
			buildKV("Build", String(infoPlist?.CFBundleVersion ?? "N/A"))
		];
		if (platformName) summaryItems.push(buildKV("Platform", platformName));
		summaryItems.push(
			buildKV(minOSLabel, String(minOS)),
			buildKV("Architecture", arch),
			buildKV("File type", fileType),
			buildKV("UUID", String(uuid)),
			buildKV("Team ID", String(teamId))
		);
		wrapper.appendChild(buildCard("XCFramework summary", ...summaryItems));

		const libraries = data.xcframeworkLibraries ?? [];
		const sliceItems = libraries.map((lib) => {
			const row = el("div", "ov-kv");
			row.appendChild(el("span", "ov-kv-label", lib.identifier));
			const value = el("span", "ov-badge-group");
			const variant = lib.platformVariant
				? ` ${XCF_VARIANT_NAMES[lib.platformVariant] ?? lib.platformVariant}`
				: "";
			const platformLabel = XCF_PLATFORM_NAMES[lib.platform] ?? lib.platform;
			value.appendChild(
				el("span", "ov-kv-value", `${platformLabel}${variant} · ${lib.architectures.join(", ")}`)
			);
			if (lib.isStatic) value.appendChild(buildBadge("Static", "yellow"));
			row.appendChild(value);
			return row;
		});
		wrapper.appendChild(buildCard(`${plural(libraries.length, "Slice")} (${libraries.length})`, ...sliceItems));
	} else if (sourceType === "staticlib") {
		// ── Static Library card ──
		const memberCount = ipa?.binaries?.length ?? 0;
		const architectures = data.staticLibraryArchitectures ?? [];
		const libraryItems: HTMLElement[] = [
			buildKV("Library", String(ipa?.appName ?? "N/A")),
			buildKV(plural(memberCount, "Object file"), String(memberCount)),
			buildKV(
				plural(architectures.length, "Architecture"),
				architectures.length > 0 ? architectures.join(", ") : "N/A"
			)
		];
		if (platformName) libraryItems.push(buildKV("Platform", platformName));
		libraryItems.push(buildKV(minOSLabel, minOS));
		wrapper.appendChild(buildCard("Static library", ...libraryItems));
	} else if (sourceType === "folder") {
		// ── Folder Summary card ──
		const folderName = (data.filePath ?? "").split(/[\\/]/).pop() ?? "N/A";
		const folderItems: HTMLElement[] = [
			buildKV("Folder", folderName),
			buildKV(plural(ipa?.binaries?.length ?? 0, "Binary", "Binaries"), String(ipa?.binaries?.length ?? 0)),
			buildKV("Architecture", arch),
			buildKV("File type", fileType),
			buildKV("UUID", String(uuid))
		];

		const encRow = el("div", "ov-kv");
		encRow.appendChild(el("span", "ov-kv-label", "Encryption"));
		encRow.appendChild(encBadge);
		folderItems.push(encRow);
		folderItems.push(buildKV("Team ID", String(teamId)));

		wrapper.appendChild(buildCard("Folder summary", ...folderItems));
	} else {
		// ── IPA App Summary card (existing) ──
		const bundleId = infoPlist?.CFBundleIdentifier ?? "N/A";
		const displayName = infoPlist?.CFBundleDisplayName ?? infoPlist?.CFBundleName ?? ipa?.appName ?? "N/A";
		const version = infoPlist?.CFBundleShortVersionString ?? "N/A";
		const buildNumber = infoPlist?.CFBundleVersion ?? "N/A";

		const appFrameworks = data.appFrameworks;

		const summaryItems: HTMLElement[] = [
			buildKV("Bundle ID", String(bundleId)),
			buildKV("Display name", String(displayName)),
			buildKV("Version", String(version)),
			buildKV("Build", String(buildNumber))
		];
		if (platformName) summaryItems.push(buildKV("Platform", platformName));
		summaryItems.push(buildKV(minOSLabel, String(minOS)));
		summaryItems.push(buildKV("Architecture", arch), buildKV("File type", fileType), buildKV("UUID", String(uuid)));

		// Show detected frameworks
		if (appFrameworks && appFrameworks.length > 0) {
			const fwRow = el("div", "ov-kv");
			fwRow.appendChild(el("span", "ov-kv-label", appFrameworks.length > 1 ? "Frameworks" : "Framework"));
			const badgeWrap = el("span", "ov-badge-group");
			for (const fw of appFrameworks) {
				badgeWrap.appendChild(buildBadge(fw, "yellow"));
			}
			fwRow.appendChild(badgeWrap);
			summaryItems.push(fwRow);
		}

		// Encryption row with badge
		const encRow = el("div", "ov-kv");
		encRow.appendChild(el("span", "ov-kv-label", "Encryption"));
		encRow.appendChild(encBadge);
		summaryItems.push(encRow);

		summaryItems.push(buildKV("Team ID", String(teamId)));

		wrapper.appendChild(buildCard("App summary", ...summaryItems));
	}

	// ── Binary Details card (for DEB/Mach-O — show architecture/header info) ──
	if (sourceType === "deb") {
		const binDetails: HTMLElement[] = [
			buildKV("Architecture", arch),
			buildKV("File type", fileType),
			buildKV("UUID", String(uuid)),
			buildKV(minOSLabel, minOS),
			buildKV("Team ID", String(teamId))
		];

		// Encryption row
		const encRow = el("div", "ov-kv");
		encRow.appendChild(el("span", "ov-kv-label", "Encryption"));
		encRow.appendChild(encBadge);
		binDetails.push(encRow);

		wrapper.appendChild(buildCard("Binary details", ...binDetails));
	}

	// ── Binary Hardening card ──
	// PIE is a property of linked images; an object file (static library member) has none yet
	const isObjectFile = header.filetype === MH_OBJECT;
	const hardeningItems = [
		...(isObjectFile
			? []
			: [
					buildHardeningRow(
						"PIE (Position Independent)",
						hardening.pie,
						"pie",
						hardening.pie === null ? "Only checked for executables" : undefined
					)
				]),
		buildHardeningRow(
			"ARC (Automatic Reference Counting)",
			hardening.arc,
			"arc",
			hardening.arc === null
				? "Only checked when the binary has Objective-C classes or categories"
				: isObjectFile
					? "Not referenced by this object file's code"
					: undefined
		),
		buildHardeningRow(
			"Stack canaries",
			hardening.stackCanaries,
			"stackCanaries",
			isObjectFile ? "Not needed by any function in this object file" : undefined
		),
		buildHardeningRow(
			"Stripped",
			hardening.stripped,
			undefined,
			isObjectFile ? "Object files keep their symbols for the linker" : undefined
		)
	];
	const hardeningCard = buildCard("Binary hardening", ...hardeningItems);
	hardeningCard.id = "ov-card-hardening";
	wrapper.appendChild(hardeningCard);

	// ── Hooks summary (compact — full detail in Hooks tab) ──
	const hooks = data.hooks;

	if (hooks && (hooks.frameworks?.length || hooks.hookedClasses?.length || hooks.targetBundles?.length)) {
		const hookItems: HTMLElement[] = [];

		if (hooks.frameworks?.length) {
			hookItems.push(buildKV("Hook framework", hooks.frameworks.join(", ")));
		}

		if (hooks.targetBundles?.length) {
			hookItems.push(buildKV("Target bundles", hooks.targetBundles.join(", ")));
		}

		if (hooks.hookedClasses?.length) {
			hookItems.push(buildKV("Hooked classes", String(hooks.hookedClasses.length)));
		}

		wrapper.appendChild(buildCard("Hooks", ...hookItems));
	}

	// ── Provisioning Profile card (if available) ──
	const profile = data.provisioningProfile;
	if (profile) {
		const provItems: HTMLElement[] = [];
		if (profile.teamName) provItems.push(buildKV("Team name", String(profile.teamName)));
		if (profile.expirationDate) provItems.push(buildKV("Expiration", String(profile.expirationDate)));
		if (profile.deviceCount != null) provItems.push(buildKV("Device count", String(profile.deviceCount)));
		if (profile.devices) provItems.push(buildKV("Device count", String(profile.devices.length)));
		if (provItems.length > 0) {
			wrapper.appendChild(buildCard("Provisioning profile", ...provItems));
		}
	}

	container.appendChild(wrapper);

	// ── Cross-tab jump from a Security hardening finding ──
	const target = takePendingTarget(sessionId, "overview");
	if (target?.kind === "hardening") {
		requestAnimationFrame(() => {
			const card = wrapper.querySelector<HTMLElement>("#ov-card-hardening");
			if (!card) return;
			card.scrollIntoView({ block: "center" });
			const row = target.key ? card.querySelector<HTMLElement>(`[data-hardening="${target.key}"]`) : null;
			const highlight = row ?? card;
			highlight.classList.add("ov-jump");
			setTimeout(() => highlight.classList.remove("ov-jump"), 1600);
			announce("Opened binary hardening in Overview");
		});
	}
}
