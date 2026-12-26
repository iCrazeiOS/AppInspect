/**
 * Electron tab: browse the app.asar virtual filesystem and inspect the
 * package metadata, fuses and ASAR integrity recorded for the bundle.
 */

import type {
	AsarEntry,
	ElectronFuse,
	ElectronFuseState,
	ElectronInfo,
	ElectronIntegrityIssue,
	PlistValue
} from "../../shared/types";
import {
	buildBadge,
	buildButton,
	buildCard,
	buildEmptyState,
	buildKV,
	buildStats,
	copyItems,
	FileBrowser,
	Segmented,
	selectFile,
	type Tone
} from "../components";
import { showToast } from "../components/toast";
import { announce, takePendingTarget } from "../navigation";
import { getTabState, setTabState } from "../tab-state";
import { el, revealJump } from "../utils/dom";
import type { FileBadge } from "../utils/file-browser";
import { countTitle, formatCount, formatSize, plural } from "../utils/format";

type ElectronView = "files" | "package";

const FUSE_STATES: Record<ElectronFuseState, { label: string; tone?: Tone }> = {
	enabled: { label: "Enabled", tone: "green" },
	disabled: { label: "Disabled", tone: "yellow" },
	removed: { label: "Removed" }
};

const INTEGRITY_FUSE = "EnableEmbeddedAsarIntegrityValidation";

/** The header hash does not cover entry data, so never imply content verification. */
const HEADER_ONLY_NOTE = "Only the ASAR header hash is compared; file contents are not re-hashed.";

/** The hash only proves tamper-resistance when the integrity fuse enforces it. */
function integrityEnforced(info: ElectronInfo): boolean {
	return info.fuses.some((fuse) => fuse.name === INTEGRITY_FUSE && fuse.state === "enabled");
}

function integrityBadge(info: ElectronInfo): HTMLElement | null {
	if (!info.integrity) return null;
	if (!info.integrity.valid) return buildBadge("Header hash mismatch", "red");
	return integrityEnforced(info)
		? buildBadge("Header hash verified", "green")
		: buildBadge("Header hash matches (not enforced)", "yellow");
}

// ── Value formatting ──

/** Render a package.json/PlistValue scalar, including npm's object-shaped author. */
function textValue(value: PlistValue | undefined): string | undefined {
	if (value === undefined) return undefined;
	if (typeof value === "string") return value;
	if (typeof value === "number" || typeof value === "boolean") return String(value);
	if (Array.isArray(value)) {
		const parts = value.map((item) => textValue(item)).filter((item) => item !== undefined);
		return parts.length > 0 ? parts.join(", ") : undefined;
	}
	const name = value.name;
	if (typeof name === "string") {
		const email = value.email;
		return typeof email === "string" ? `${name} <${email}>` : name;
	}
	return undefined;
}

// ── Card builders ──

function buildPackageCard(info: ElectronInfo): HTMLElement | null {
	const pkg = info.packageJson;
	if (!pkg) return null;

	const items: HTMLElement[] = [];
	const add = (label: string, value: string | undefined): void => {
		if (value !== undefined && value !== "") items.push(buildKV(label, value));
	};

	add("Name", textValue(pkg.name));
	add("Version", textValue(pkg.version));
	add("License", textValue(pkg.license));
	add("Author", textValue(pkg.author));
	add("Main", textValue(pkg.main));
	add("Description", textValue(pkg.description));
	add("Electron version", info.electronVersion);
	add("ASAR size", info.asarSize != null ? formatSize(info.asarSize) : undefined);
	add("Files", String(info.fileCount));

	return buildCard("Package", ...items);
}

function buildFusesCard(fuses: ElectronFuse[]): HTMLElement {
	const rows = fuses.map((fuse) => {
		const row = buildKV(fuse.name, buildBadge(FUSE_STATES[fuse.state].label, FUSE_STATES[fuse.state].tone));
		row.dataset.jump = fuse.name;
		return row;
	});
	if (rows.length === 0) rows.push(el("p", "note", "No fuse wire found."));
	return buildCard(countTitle(fuses.length, "Fuse"), ...rows);
}

function buildIntegrityCard(...rows: HTMLElement[]): HTMLElement {
	const card = buildCard("ASAR integrity", ...rows, el("p", "note", HEADER_ONLY_NOTE));
	card.dataset.jump = "integrity";
	return card;
}

/** What is known of the archive's integrity: the comparison, or why there is none. */
function buildIntegrityCards(info: ElectronInfo): HTMLElement[] {
	const { integrity, integrityIssue } = info;
	const isEnforced = integrityEnforced(info);
	return [
		...(integrity
			? [
					buildIntegrityCard(
						buildKV("Algorithm", integrity.algorithm),
						buildKV("Expected", integrity.expected),
						buildKV("Actual", integrity.actual),
						buildKV(
							"Status",
							integrity.valid
								? buildBadge("Header matches", "green")
								: buildBadge("Header mismatch", "red")
						),
						buildKV(
							"Enforced",
							isEnforced ? buildBadge("Yes", "green") : buildBadge("No (fuse disabled)", "yellow")
						)
					)
				]
			: []),
		...(integrityIssue ? [buildIntegrityCard(el("p", "note", integrityIssueLabel(integrityIssue)))] : [])
	];
}

/** Describe why the Info.plist entry could not be compared with the header hash. */
function integrityIssueLabel(issue: ElectronIntegrityIssue): string {
	switch (issue.kind) {
		case "missing":
			return "No ElectronAsarIntegrity entry";
		case "unsupported-algorithm":
			return `Unsupported integrity algorithm: ${issue.algorithm || "unknown"}`;
		case "malformed":
			return "Malformed ElectronAsarIntegrity entry";
	}
}

function buildDependencyCard(singular: string, pluralForm: string, value: PlistValue | undefined): HTMLElement | null {
	if (!value || typeof value !== "object" || Array.isArray(value)) return null;
	const entries = Object.entries(value);
	if (entries.length === 0) return null;
	const rows = entries.map(([name, version]) => buildKV(name, textValue(version) ?? "—"));
	return buildCard(countTitle(entries.length, singular, pluralForm), ...rows);
}

function buildPathCard(title: string, paths: string[], onOpen: (path: string) => void): HTMLElement {
	const rows = paths.map((path) => {
		const link = el("button", "link mono", path);
		link.type = "button";
		link.title = path;
		link.dataset.jump = path;
		link.addEventListener("click", () => onOpen(path));
		return link;
	});
	return buildCard(countTitle(paths.length, title), ...(rows.length > 0 ? rows : [el("p", "note", "None.")]));
}

// ── Package view ──

function buildPackageView(info: ElectronInfo, onOpenPath: (path: string) => void): HTMLElement {
	const cards = el("div", "card-grid");
	const pkg = info.packageJson;
	const present = (card: HTMLElement | null): HTMLElement[] => (card ? [card] : []);

	cards.append(
		...present(buildPackageCard(info)),
		...present(buildDependencyCard("Dependency", "Dependencies", pkg?.dependencies)),
		...present(buildDependencyCard("Optional dependency", "Optional dependencies", pkg?.optionalDependencies)),
		...present(buildDependencyCard("Dev dependency", "Dev dependencies", pkg?.devDependencies)),
		buildFusesCard(info.fuses),
		...buildIntegrityCards(info),
		buildPathCard("Source map", info.sourceMaps, onOpenPath),
		buildPathCard("Native addon", info.nativeAddons, onOpenPath)
	);
	const view = el("div", "tab-view el-package");
	if (!pkg) view.appendChild(el("p", "note", "No package.json found in app.asar."));
	view.appendChild(cards);
	return view;
}

function buildMissingArchive(info: ElectronInfo): HTMLElement[] {
	const cards = el("div", "card-grid");
	const packageCard = buildPackageCard(info);
	if (packageCard) cards.appendChild(packageCard);
	if (info.fuses.length > 0) cards.appendChild(buildFusesCard(info.fuses));
	cards.append(...buildIntegrityCards(info));
	return [
		buildEmptyState({
			icon: "\u{1F4E6}",
			message: info.appPath
				? "This Electron bundle ships an unpacked app directory instead of app.asar. " +
					"Security checks ran against the directory, but the archive file browser is unavailable."
				: "No readable app.asar was found in this Electron bundle. The archive may be missing or malformed."
		}),
		cards
	];
}

// ── Main render ──

export function renderElectron(
	container: HTMLElement,
	data: { info: ElectronInfo; files: AsarEntry[] } | null,
	sessionId: string = ""
): void {
	container.innerHTML = "";

	if (!data?.info) {
		container.appendChild(
			buildEmptyState({ icon: "\u{1F4E6}", message: "No Electron data available for this bundle." })
		);
		return;
	}

	const { info, files } = data;

	// ── Summary ──
	const stats = buildStats(
		{ value: info.fileCount, label: plural(info.fileCount, "File") },
		{ value: info.asarSize != null ? formatSize(info.asarSize) : "Unknown", label: "Archive size" },
		{ value: info.unpackedCount, label: plural(info.unpackedCount, "Unpacked file") },
		{ value: info.sourceMaps.length, label: plural(info.sourceMaps.length, "Source map") }
	);
	const badge = integrityBadge(info);
	if (info.electronVersion) stats.appendChild(buildBadge(`Electron ${info.electronVersion}`, "accent"));
	if (badge) stats.appendChild(badge);

	const wrapper = el("div", "tab-view");
	wrapper.appendChild(stats);
	container.appendChild(wrapper);

	if (!info.asarPath) {
		wrapper.append(...buildMissingArchive(info));
		return;
	}

	// ── Views ──
	const exportBtn = buildButton(
		"Export archive",
		async () => {
			exportBtn.disabled = true;
			exportBtn.textContent = "Exporting\u2026";
			try {
				const result = await window.api.exportAsar(sessionId);
				if (result.success) {
					const skipped = result.skipped ?? 0;
					showToast(
						`Exported ${formatCount(result.files ?? 0, "file")} to ${result.path}` +
							(skipped > 0 ? ` (${formatCount(skipped, "entry", "entries")} skipped)` : ""),
						skipped > 0 ? "warning" : "success"
					);
				}
			} catch (err) {
				console.error("[AppInspect] ASAR export failed:", err);
				showToast("ASAR export failed", "error");
			} finally {
				exportBtn.disabled = false;
				exportBtn.textContent = "Export archive";
			}
		},
		{ variant: "accent", title: "Extract every file in app.asar to a folder" }
	);
	exportBtn.classList.add("spacer");

	const content = el("div");
	const views = new Segmented<ElectronView>(
		[
			{ value: "files", label: "Files" },
			{ value: "package", label: "Package" }
		],
		"files",
		show
	);
	const toolbar = el("div", "toolbar");
	toolbar.append(views.element, exportBtn);
	wrapper.append(toolbar, content);

	function openFile(path: string): void {
		selectFile(sessionId, "electron", path);
		show("files");
	}

	let browser: FileBrowser<AsarEntry> | null = null;

	function show(view: ElectronView): void {
		views.select(view);
		setTabState(sessionId, "electron", "view", view);
		const isFiles = view === "files";
		// The file browser fills the panel; the cards are as long as they need to be
		wrapper.classList.toggle("tab-view--fill", isFiles);
		content.classList.toggle("fill", isFiles);
		content.replaceChildren();
		if (isFiles) {
			browser = buildBrowser();
			browser.mount(content);
		} else {
			content.appendChild(buildPackageView(info, openFile));
		}
	}

	function buildBrowser(): FileBrowser<AsarEntry> {
		return new FileBrowser<AsarEntry>({
			entries: files,
			sessionId,
			stateKey: "electron",
			widthKey: "electron-tree",
			readPreview: (path, maxBytes, includeImage) =>
				window.api.readAsarFile(sessionId, path, maxBytes, includeImage),
			onOpen: (entry) => window.api.openAsarFile(sessionId, entry.path),
			badges: (entry) => {
				const entryBadges: FileBadge[] = [];
				if (entry.unpacked) entryBadges.push({ label: "Unpacked", tone: "yellow" });
				if (entry.link) entryBadges.push({ label: "Link", tone: "purple", title: `Links to ${entry.link}` });
				if (entry.executable) entryBadges.push({ label: "Executable", tone: "green" });
				return entryBadges;
			},
			contextMenu: (entry) => [
				...copyItems(["path", entry.path], ["name", entry.name]),
				...(entry.isDirectory
					? []
					: [{ label: "Open file", action: () => window.api.openAsarFile(sessionId, entry.path) }])
			],
			emptyMessage: "This archive is empty."
		});
	}

	// ── Cross-tab jump from a Security finding ──
	const target = takePendingTarget(sessionId, "electron");
	if (target?.kind !== "electron") {
		show(getTabState<ElectronView>(sessionId, "electron", "view") ?? "files");
		return;
	}

	if (target.path) {
		openFile(target.path);
		requestAnimationFrame(() => {
			browser?.revealSelection();
			announce("Opened file in Electron");
		});
		return;
	}

	show("package");
	requestAnimationFrame(() => {
		const [key, name] = target.fuse
			? [target.fuse, `fuse ${target.fuse}`]
			: target.sourceMap
				? [target.sourceMap, "source map"]
				: ["integrity", "ASAR integrity"];
		const element = Array.from(content.querySelectorAll<HTMLElement>("[data-jump]")).find(
			(node) => node.dataset.jump === key
		);
		if (element) revealJump(element);
		announce(element ? `Opened ${name} in Electron` : `Could not find ${name}`);
	});
}
