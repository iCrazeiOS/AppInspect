/**
 * Version diff between two loaded files.
 *
 * Matches up the binaries of two sessions and compares them one pair at a time, then the
 * package around them. The comparison itself is in `diff.ts`.
 */

import * as path from "node:path";
import { type ArchPreference, archMatches, CPU_TYPE_ARM64, formatArch } from "../../shared/arch";
import {
	type BinaryDiff,
	type DiffBinary,
	type DiffItem,
	type DiffSection,
	type DiffSide,
	emptyCounts,
	sumCounts,
	totalCount,
	type VersionDiff
} from "../../shared/diff";
import { SECTION_NAMES, type SectionName } from "../../shared/ipc-types";
import type { AnalysisResult, BinaryInfo, ElectronInfo, PlistValue, SourceType } from "../../shared/types";
import { parseFatHeader, parseMachOHeader } from "../parser/macho";
import { readFileRange } from "../util/read-range";
import { yieldToEventLoop } from "./binary-pipeline";
import { bundleRelativePath } from "./containers/shared";
import {
	binaryDiffSections,
	type DiffEntry,
	diffBinarySnapshots,
	diffEntries,
	diffInfoPlist,
	diffPlist,
	findingEntries,
	jsonValue,
	sectionOf,
	sectionsToAnalyse,
	snapshotBinary,
	sortItems
} from "./diff";
import { diffAsar, diffFiles, isSameFile, placeOf } from "./diff-files";
import type { AnalysisSession } from "./session";

export interface DiffOptions {
	/** Sections to compare; all of them when omitted. */
	sections?: readonly SectionName[];
	/** Slice to compare. By default arm64, or else the first one that both versions have. */
	arch?: ArchPreference;
}

/**
 * Sections a session has to be analysed with to be diffed on `sections`. Only needed for sessions
 * restricted with `setRequestedSections`; a full analysis covers everything.
 */
export function sectionsForDiff(sections: readonly SectionName[]): SectionName[] {
	// The versions named in the result come from Info.plist
	return [...new Set<SectionName>([...sectionsToAnalyse(sections), "infoPlist"])];
}

// ── Pairing binaries ──────────────────────────────────────────────────

interface PairingSide {
	sourceType: SourceType;
	/** `path` as in `DiffBinary`. */
	binaries: readonly { path: string; type: BinaryInfo["type"] }[];
}

/** Packages whose first binary is the main executable, whatever it is called. */
const HAS_MAIN_EXECUTABLE = new Set<SourceType>(["ipa", "app", "macho"]);

/**
 * Match up binaries by index: the main executables with each other, then by type and path. A binary
 * that moved is found by its path without version numbers, or else by a file name that only it has.
 */
export function pairBinaries(old: PairingSide, next: PairingSide): [number | null, number | null][] {
	const pairs: [number, number][] = [];
	const openOld = new Set(old.binaries.keys());
	const openNew = new Set(next.binaries.keys());
	const pair = (a: number, b: number) => {
		pairs.push([a, b]);
		openOld.delete(a);
		openNew.delete(b);
	};
	const uniqueBy = (side: PairingSide, open: ReadonlySet<number>, keyOf: (path: string) => string) => {
		const found = new Map<string, number | null>();
		for (const index of open) {
			const { type, path: file } = side.binaries[index]!;
			const key = `${type} ${keyOf(file)}`;
			found.set(key, found.has(key) ? null : index);
		}
		return found;
	};

	const isSingle = openOld.size === 1 && openNew.size === 1;
	if (isSingle || (HAS_MAIN_EXECUTABLE.has(old.sourceType) && HAS_MAIN_EXECUTABLE.has(next.sourceType))) pair(0, 0);
	for (const keyOf of [(file: string) => file, placeOf, path.posix.basename]) {
		const candidates = uniqueBy(next, openNew, keyOf);
		for (const [key, a] of uniqueBy(old, openOld, keyOf)) {
			const b = candidates.get(key);
			if (a !== null && b !== null && b !== undefined) pair(a, b);
		}
	}

	const all: [number | null, number | null][] = [
		...pairs,
		...[...openOld].map((index): [number, null] => [index, null]),
		...[...openNew].map((index): [null, number] => [null, index])
	];
	const pathOf = ([a, b]: (typeof all)[number]) => (b === null ? old.binaries[a!]! : next.binaries[b]!).path;
	const isMain = ([a, b]: (typeof all)[number]) => (a ?? 0) === 0 && (b ?? 0) === 0;
	return all.sort((x, y) => Number(isMain(y)) - Number(isMain(x)) || (pathOf(x) < pathOf(y) ? -1 : 1));
}

// ── Choosing a slice ──────────────────────────────────────────────────

interface Slice {
	cputype: number;
	cpusubtype: number;
}

function readSlices(file: string): Slice[] {
	try {
		// Enough for a fat header with 200 slices, or any Mach-O header
		const head = readFileRange(file, 0, 4096);
		const fat = parseFatHeader(head);
		if (fat.ok && fat.data[0]?.cputype !== 0) return fat.data;
		const thin = parseMachOHeader(head);
		return thin.ok ? [thin.data.header] : [];
	} catch {
		return [];
	}
}

const sliceName = (slice: Slice) => formatArch(slice.cputype, slice.cpusubtype);

/** Same architecture, where arm64 and arm64v8 are one but arm64 and arm64e are not. */
function isSameSlice(a: Slice, b: Slice): boolean {
	if (a.cputype !== b.cputype) return false;
	const isPlain = (slice: Slice) => archMatches(slice, { cpuType: slice.cputype });
	return (isPlain(a) && isPlain(b)) || (a.cpusubtype & 0xffffff) === (b.cpusubtype & 0xffffff);
}

/**
 * The slice to compare from each side: `arch` if given, else one that both have, preferring arm64.
 * Failing that, two of the same processor family, such as arm64 and arm64e.
 */
export function chooseSlices(
	old: readonly Slice[],
	next: readonly Slice[],
	arch?: ArchPreference
): { old: Slice; new: Slice } | null {
	if (arch) {
		const oldSlice = old.find((slice) => archMatches(slice, arch));
		const newSlice = next.find((slice) => archMatches(slice, arch));
		return oldSlice && newSlice ? { old: oldSlice, new: newSlice } : null;
	}
	const rank = (slice: Slice) =>
		slice.cputype !== CPU_TYPE_ARM64 ? 2 : archMatches(slice, { cpuType: CPU_TYPE_ARM64 }) ? 0 : 1;
	const preferred = [...old].sort(
		(a, b) => rank(a) - rank(b) || a.cputype - b.cputype || a.cpusubtype - b.cpusubtype
	);
	const candidates = [...next].sort((a, b) => rank(a) - rank(b));
	for (const isMatch of [isSameSlice, (a: Slice, b: Slice) => a.cputype === b.cputype]) {
		for (const slice of preferred) {
			const match = candidates.find((candidate) => isMatch(slice, candidate));
			if (match) return { old: slice, new: match };
		}
	}
	return null;
}

const toPreference = (slice: Slice): ArchPreference => ({ cpuType: slice.cputype, cpuSubtype: slice.cpusubtype });

// ── The package around the binaries ───────────────────────────────────

function appVersion({ infoPlist, overview }: AnalysisResult): string | undefined {
	const text = (value: PlistValue | undefined) => (typeof value === "string" && value.trim() ? value : undefined);
	const short = text(infoPlist.CFBundleShortVersionString);
	const build = text(infoPlist.CFBundleVersion);
	if (short && build && short !== build) return `${short} (${build})`;
	return short ?? build ?? overview.debControl?.version;
}

function packageEntries({ overview }: AnalysisResult): DiffEntry[] {
	const { sourceType, ipa, debControl, appFrameworks, xcframeworkLibraries, staticLibraryArchitectures } = overview;
	const entries: DiffEntry[] = [{ kind: "package", name: "File type", value: sourceType }];
	// Elsewhere the name is just that of the file
	if (sourceType === "ipa" || sourceType === "app") {
		entries.push({ kind: "package", name: "App name", value: ipa.appName });
	}
	for (const [name, value] of Object.entries(debControl ?? {})) {
		if (value !== undefined) entries.push({ kind: "control field", name, value });
	}
	for (const name of appFrameworks ?? []) entries.push({ kind: "app framework", name });
	for (const { identifier, ...library } of xcframeworkLibraries ?? []) {
		entries.push({ kind: "slice", name: identifier, value: jsonValue(library) });
	}
	for (const name of staticLibraryArchitectures ?? []) entries.push({ kind: "architecture", name });
	return entries;
}

function electronEntries(info: ElectronInfo | null): DiffEntry[] {
	if (!info) return [];
	const { electronVersion, integrity, integrityIssue, fuses, sourceMaps, nativeAddons } = info;
	const integrityState = integrity ? (integrity.valid ? "valid" : "mismatch") : integrityIssue?.kind;
	return [
		...(electronVersion ? [{ kind: "electron", name: "Version", value: electronVersion }] : []),
		...(integrityState ? [{ kind: "electron", name: "ASAR integrity", value: integrityState }] : []),
		...fuses.map(({ name, state }) => ({ kind: "fuse", name, value: state })),
		...sourceMaps.map((name) => ({ kind: "source map", name })),
		...nativeAddons.map((name) => ({ kind: "native addon", name }))
	];
}

/** Sections that describe the package, in display order. */
const CONTAINER_SECTIONS = [
	"overview",
	"infoPlist",
	"electron",
	"strings",
	"security",
	"files"
] as const satisfies SectionName[];

async function diffContainer(
	section: (typeof CONTAINER_SECTIONS)[number],
	old: LoadedSide,
	next: LoadedSide
): Promise<DiffItem[]> {
	switch (section) {
		case "overview":
			return diffEntries(packageEntries(old.result), packageEntries(next.result));
		case "infoPlist":
			return diffInfoPlist(old.result.infoPlist, next.result.infoPlist);
		case "electron":
			return sortItems([
				...diffEntries(electronEntries(old.result.electron), electronEntries(next.result.electron)),
				...diffPlist(
					jsonValue(old.result.electron?.packageJson ?? {}),
					jsonValue(next.result.electron?.packageJson ?? {}),
					"package.json"
				),
				...(await diffAsar(old.session.getAsarArchive(), next.session.getAsarArchive()))
			]);
		case "strings": {
			const entries = ({ result }: LoadedSide) =>
				result.localisationStrings.map(({ key, value, file }) => ({
					kind: "localisation",
					name: key,
					value,
					source: file
				}));
			return diffEntries(entries(old), entries(next));
		}
		case "security":
			return diffEntries(
				findingEntries(old.session.getContainerFindings()),
				findingEntries(next.session.getContainerFindings())
			);
		case "files": {
			const listing = ({ result, binaries }: LoadedSide) => ({
				files: result.files,
				root: result.overview.ipa.bundlePath,
				excluded: new Set(binaries.map((binary) => binary.file))
			});
			return sortItems(await diffFiles(listing(old), listing(next)));
		}
	}
}

// ── Diff ──────────────────────────────────────────────────────────────

interface LoadedBinary {
	/** Absolute path. */
	file: string;
	slices: Slice[];
	info: DiffBinary;
}

interface LoadedSide {
	session: AnalysisSession;
	result: AnalysisResult;
	binaries: LoadedBinary[];
}

async function loadSide(session: AnalysisSession): Promise<LoadedSide> {
	await session.ensureComplete();
	const result = session.getResult();
	if (!result) throw new Error("Both files have to be analysed before they can be compared");
	const { bundlePath, binaries } = result.overview.ipa;
	return {
		session,
		result,
		binaries: binaries.map(({ name, path: file, type, size }, index) => {
			const relative = bundleRelativePath(bundlePath, file);
			// Binaries from an archive inside the package are in the cache; their names say where they came from
			const isInside = !relative.startsWith("../") && !path.isAbsolute(relative);
			const slices = readSlices(file);
			return {
				file,
				slices,
				info: {
					index,
					name,
					path: isInside ? relative : name,
					type,
					size,
					architectures: slices.map(sliceName)
				}
			};
		})
	};
}

function describeSide({ result }: LoadedSide): DiffSide {
	const version = appVersion(result);
	return {
		filePath: result.overview.filePath,
		appName: result.overview.ipa.appName,
		sourceType: result.overview.sourceType,
		...(version === undefined ? {} : { version })
	};
}

/** Whether the package can hold a tweak, whose hooks are described by a file next to the binary. */
const CAN_HOLD_TWEAKS = new Set<SourceType>(["deb", "folder"]);

async function diffPair(
	old: LoadedSide,
	next: LoadedSide,
	oldBinary: LoadedBinary,
	newBinary: LoadedBinary,
	sections: readonly SectionName[],
	arch: ArchPreference | undefined
): Promise<BinaryDiff> {
	const diff: BinaryDiff = {
		name: newBinary.info.name,
		status: "compared",
		old: { ...oldBinary.info },
		new: { ...newBinary.info },
		isIdentical: isSameFile(oldBinary.file, newBinary.file),
		notes: [],
		counts: emptyCounts(),
		sections: []
	};
	if (sections.length === 0) return diff;
	// The package can add to what is known of the main binary, and a tweak's filter to its hooks
	const isSelfContained =
		oldBinary.info.index !== 0 &&
		newBinary.info.index !== 0 &&
		!CAN_HOLD_TWEAKS.has(next.result.overview.sourceType);
	if (diff.isIdentical && isSelfContained) return diff;

	const slices = chooseSlices(oldBinary.slices, newBinary.slices, arch);
	if (!slices) {
		diff.status = "incomparable";
		const missing = arch
			? `${formatArch(arch.cpuType, arch.cpuSubtype)} is not in both versions`
			: "No architecture in common";
		diff.notes.push(`${missing}: the old one has ${archList(oldBinary)}, the new one ${archList(newBinary)}.`);
		return diff;
	}
	diff.arch = { old: sliceName(slices.old), new: sliceName(slices.new) };
	if (!isSameSlice(slices.old, slices.new)) {
		diff.notes.push(
			`Compares ${diff.arch.old} code with ${diff.arch.new}, which can differ even when built from the same source.`
		);
	}

	const needed = sectionsToAnalyse(sections);
	const load = async (side: LoadedSide, binary: LoadedBinary, info: DiffBinary, slice: Slice) => {
		const result = await side.session.analyseForDiff(info.index, toPreference(slice), needed);
		if (result.overview.uuid) info.uuid = result.overview.uuid;
		return snapshotBinary(result, sections, binary.info.architectures);
	};
	const oldSnapshot = await load(old, oldBinary, diff.old!, slices.old);
	const newSnapshot = await load(next, newBinary, diff.new!, slices.new);
	for (const [name, { isEncrypted }] of [
		["old", oldSnapshot],
		["new", newSnapshot]
	] as const) {
		if (isEncrypted) {
			diff.notes.push(
				`The ${name} version is encrypted, so its strings and Objective-C and Swift types can't be compared.`
			);
		}
	}
	for (const section of diffBinarySnapshots(oldSnapshot, newSnapshot, sections)) {
		diff.sections.push(section);
		await yieldToEventLoop();
	}
	diff.counts = sumCounts(diff.sections.map((section) => section.counts));
	return diff;
}

const archList = ({ info }: LoadedBinary) => info.architectures.join(", ") || "none that can be read";

/**
 * Compare two analysed files, neither of which is changed by it. Sessions restricted to some
 * sections must cover `sectionsForDiff` of those compared. Throws when no binary can be compared
 * for want of a common architecture.
 */
export async function diffSessions(
	oldSession: AnalysisSession,
	newSession: AnalysisSession,
	options: DiffOptions = {},
	progressCallback: (phase: string, percent: number) => void = () => {}
): Promise<VersionDiff> {
	const requested = options.sections?.length ? options.sections : SECTION_NAMES;
	const sections = SECTION_NAMES.filter((section) => requested.includes(section));
	const old = await loadSide(oldSession);
	const next = await loadSide(newSession);

	const side = ({ result, binaries }: LoadedSide): PairingSide => ({
		sourceType: result.overview.sourceType,
		binaries: binaries.map((binary) => binary.info)
	});
	const pairs = pairBinaries(side(old), side(next));
	const binarySections = binaryDiffSections(sections);
	const binaries: BinaryDiff[] = [];
	for (const [index, [a, b]] of pairs.entries()) {
		const oldBinary = a === null ? null : old.binaries[a]!;
		const newBinary = b === null ? null : next.binaries[b]!;
		if (oldBinary && newBinary) {
			progressCallback(`Comparing ${newBinary.info.name}...`, Math.round((index / pairs.length) * 90));
			await yieldToEventLoop();
			binaries.push(await diffPair(old, next, oldBinary, newBinary, binarySections, options.arch));
			continue;
		}
		binaries.push({
			name: (newBinary ?? oldBinary)!.info.name,
			status: newBinary ? "added" : "removed",
			old: oldBinary?.info ?? null,
			new: newBinary?.info ?? null,
			isIdentical: false,
			notes: [],
			counts: emptyCounts(),
			sections: []
		});
	}
	const paired = binaries.filter((binary) => binary.old && binary.new);
	if (paired.length > 0 && paired.every((binary) => binary.status === "incomparable")) {
		throw new Error(`Nothing to compare. ${paired[0]!.notes[0]}`);
	}

	const container: DiffSection[] = [];
	for (const section of CONTAINER_SECTIONS) {
		if (!sections.includes(section)) continue;
		progressCallback(section === "files" ? "Comparing files..." : "Comparing package...", 90);
		await yieldToEventLoop();
		container.push(sectionOf(section, await diffContainer(section, old, next)));
	}

	const counts = sumCounts([...container, ...binaries].map((part) => part.counts));
	progressCallback("Comparison complete", 100);
	return {
		old: describeSide(old),
		new: describeSide(next),
		sections,
		hasDifferences:
			totalCount(counts) > 0 || binaries.some(({ status }) => status === "added" || status === "removed"),
		counts,
		container,
		binaries
	};
}
