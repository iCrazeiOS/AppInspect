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
import { formatCount, plural } from "../../shared/format";
import { SECTION_NAMES, type SectionName } from "../../shared/ipc-types";
import type {
	AnalysisResult,
	BinaryInfo,
	ElectronInfo,
	PlistValue,
	SourceType,
	XCFrameworkLibrary
} from "../../shared/types";
import { ImageChoiceError } from "../dyld-cache/extractor";
import { parseFatHeader, parseMachOHeader } from "../parser/macho";
import { readFileRange } from "../util/read-range";
import { yieldToEventLoop } from "../util/steps";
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
import { compareBytes, diffAsar, diffFiles, type FileDiff, type FileListing, isSameFile, placeOf } from "./diff-files";
import type { AnalysisSession } from "./session";

export interface DiffOptions {
	/** Sections to compare; all of them when omitted. */
	sections?: readonly SectionName[];
	/** Slice to compare. By default arm64, or else the first one that both versions have. */
	arch?: ArchPreference;
	/** Stops the comparison, which then throws, when aborted. */
	signal?: AbortSignal;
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
	/** `path` as in `DiffBinary`. `place` is what identifies one whose path says too much or too little. */
	binaries: readonly { path: string; type: BinaryInfo["type"]; place?: string }[];
}

/** Packages whose first binary is the main executable, whatever it is called. */
const HAS_MAIN_EXECUTABLE = new Set<SourceType>(["ipa", "app", "macho"]);

/**
 * Match up binaries by index: the main executables with each other, then by type and path. A binary
 * that moved is found by its path without version numbers, or else by a file name that no other
 * binary in its version has. Between two XCFrameworks a slice only ever pairs with one for the same
 * platform, whose name matters only when that leaves a choice.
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
	type Binary = PairingSide["binaries"][number];
	const uniqueBy = (side: PairingSide, indices: Iterable<number>, keyOf: (binary: Binary) => string) => {
		const found = new Map<string, number | null>();
		for (const index of indices) {
			const binary = side.binaries[index]!;
			const key = `${binary.type} ${keyOf(binary)}`;
			found.set(key, found.has(key) ? null : index);
		}
		return found;
	};

	// A place says nothing next to a version that has none
	const hasPlaces = [old, next].every((side) => side.binaries.some((binary) => binary.place !== undefined));
	const isSingle = openOld.size === 1 && openNew.size === 1 && !hasPlaces;
	if (isSingle || (HAS_MAIN_EXECUTABLE.has(old.sourceType) && HAS_MAIN_EXECUTABLE.has(next.sourceType))) pair(0, 0);
	const exact = ({ path: file, place }: Binary) => (hasPlaces && place) || file;
	for (const keyOf of [exact, (binary: Binary) => placeOf(exact(binary))]) {
		const candidates = uniqueBy(next, openNew, keyOf);
		for (const [key, a] of uniqueBy(old, openOld, keyOf)) {
			const b = candidates.get(key);
			if (a !== null && b !== null && b !== undefined) pair(a, b);
		}
	}
	if (hasPlaces) {
		const platform = (binary: Binary) => exact(binary).split("/", 1)[0]!;
		// One object file replacing another is no rename, unless there never were others
		const choices = (side: PairingSide, open: ReadonlySet<number>) =>
			[...side.binaries.keys()].filter((index) => open.has(index) || side.binaries[index]!.type === "object");
		const candidates = uniqueBy(next, choices(next, openNew), platform);
		for (const [key, a] of uniqueBy(old, choices(old, openOld), platform)) {
			const b = candidates.get(key);
			if (a !== null && b !== null && b !== undefined && openOld.has(a) && openNew.has(b)) pair(a, b);
		}
	} else {
		const fileName = (binary: Binary) => path.posix.basename(binary.path);
		const candidates = uniqueBy(next, next.binaries.keys(), fileName);
		for (const [key, a] of uniqueBy(old, old.binaries.keys(), fileName)) {
			const b = candidates.get(key);
			if (a !== null && b !== null && b !== undefined && openOld.has(a) && openNew.has(b)) pair(a, b);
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
	/** Where it is in the file; absent for a thin binary, which is all of it. */
	offset?: number;
	size?: number;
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

/** Architectures both files have whose code differs, other than the one compared. */
function otherChangedSlices(old: LoadedBinary, next: LoadedBinary, compared: Slice): string[] {
	const changed: string[] = [];
	for (const slice of old.slices) {
		const match = next.slices.find((candidate) => isSameSlice(slice, candidate));
		if (!match || isSameSlice(slice, compared)) continue;
		const at = ({ file }: LoadedBinary, { offset = 0 }: Slice) => ({ path: file, offset });
		const isSame =
			slice.size !== undefined &&
			slice.size === match.size &&
			compareBytes(at(old, slice), at(next, match), slice.size) === "same";
		if (!isSame) changed.push(sliceName(slice));
	}
	return changed;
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

/** What an XCFramework slice is for. Its identifier also lists architectures, which can change. */
function platformOf({ platform, platformVariant }: XCFrameworkLibrary): string {
	return platformVariant ? `${platform}-${platformVariant}` : platform;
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
	for (const library of xcframeworkLibraries ?? []) {
		entries.push({ kind: "slice", name: platformOf(library), value: jsonValue(library) });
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
	next: LoadedSide,
	isListedAsFile: (binary: LoadedBinary) => boolean,
	signal: AbortSignal | undefined
): Promise<FileDiff> {
	const only = (items: DiffItem[]): FileDiff => ({ items, unreadable: [] });
	switch (section) {
		case "overview":
			return only(diffEntries(packageEntries(old.result), packageEntries(next.result)));
		case "infoPlist":
			return only(diffInfoPlist(old.result.infoPlist, next.result.infoPlist));
		case "electron": {
			const files = await diffAsar(old.session.getAsarArchive(), next.session.getAsarArchive(), signal);
			const items = sortItems([
				...diffEntries(electronEntries(old.result.electron), electronEntries(next.result.electron)),
				...diffPlist(
					jsonValue(old.result.electron?.packageJson ?? {}),
					jsonValue(next.result.electron?.packageJson ?? {}),
					"package.json"
				),
				...files.items
			]);
			return { ...files, items };
		}
		case "strings": {
			const entries = ({ result }: LoadedSide) =>
				result.localisationStrings.map(({ key, value, file }) => ({
					kind: "localisation",
					name: key,
					value,
					source: file
				}));
			return only(diffEntries(entries(old), entries(next)));
		}
		case "security":
			return only(
				diffEntries(
					findingEntries(old.session.getContainerFindings()),
					findingEntries(next.session.getContainerFindings())
				)
			);
		case "files": {
			const listing = ({ result, binaries }: LoadedSide): FileListing => {
				const libraries = result.overview.xcframeworkLibraries;
				return {
					files: result.files,
					root: result.overview.ipa.bundlePath,
					excluded: new Set(
						binaries.filter((binary) => !isListedAsFile(binary)).map((binary) => binary.file)
					),
					...(libraries && { place: (file: string) => slicePlace(libraries, file) })
				};
			};
			const files = await diffFiles(listing(old), listing(next), signal);
			return { ...files, items: sortItems(files.items) };
		}
	}
}

// ── Diff ──────────────────────────────────────────────────────────────

interface LoadedBinary {
	/** Absolute path. */
	file: string;
	/** See `PairingSide`. */
	place?: string;
	slices: Slice[];
	info: DiffBinary;
}

interface LoadedSide {
	session: AnalysisSession;
	result: AnalysisResult;
	binaries: LoadedBinary[];
}

/** A path in an XCFramework with the platform of its slice in place of the slice's folder. */
function slicePlace(libraries: readonly XCFrameworkLibrary[], file: string): string {
	const [folder, ...rest] = file.split("/");
	const library = libraries.find(({ identifier }) => identifier === folder);
	return library ? [platformOf(library), ...rest].join("/") : file;
}

/** The place of a slice's binary, or of an object file from its static library. */
function binaryPlace(libraries: readonly XCFrameworkLibrary[], file: string, name: string): string {
	const library = libraries.find(({ identifier }) => name.endsWith(` (${identifier})`));
	// Object files are extracted elsewhere, so all there is to go by is a name like "Foo.o (ios-arm64)"
	if (library && file === name) return `${platformOf(library)}/${name.slice(0, -library.identifier.length - 3)}`;
	return slicePlace(libraries, file);
}

/** An image can be new, or gone, but not missing from both versions. */
function checkImages(sides: readonly LoadedSide[]): void {
	const caches = sides.filter(({ result }) => result.overview.sourceType === "dyldcache");
	const missing = (name: string) => caches.every(({ session }) => session.getUnknownImages().includes(name));
	for (const name of sides.flatMap(({ session }) => session.getImages())) {
		if (caches.length === 0) throw new Error("Neither file is a dyld_shared_cache with images to choose");
		if (missing(name)) throw new ImageChoiceError(`Neither dyld_shared_cache has an image called "${name}"`);
	}
}

async function loadSide(session: AnalysisSession): Promise<LoadedSide> {
	await session.ensureComplete();
	const result = session.getResult();
	if (!result) throw new Error("Both files have to be analysed before they can be compared");
	const { ipa, xcframeworkLibraries } = result.overview;
	const { bundlePath, binaries } = ipa;
	return {
		session,
		result,
		binaries: binaries.map(({ name, path: file, type, size }, index) => {
			const relative = bundleRelativePath(bundlePath, file);
			// Binaries from an archive inside the package are in the cache; their names say where they came from
			const isInside = !relative.startsWith("../") && !path.isAbsolute(relative);
			const slices = readSlices(file);
			const shownPath = isInside ? relative : name;
			return {
				file,
				slices,
				...(xcframeworkLibraries && { place: binaryPlace(xcframeworkLibraries, shownPath, name) }),
				info: {
					index,
					name,
					path: shownPath,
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
	{ arch, signal }: DiffOptions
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

	const others = diff.isIdentical ? [] : otherChangedSlices(oldBinary, newBinary, slices.old);
	if (others.length > 0) {
		diff.notes.push(
			`The ${others.join(" and ")} ${plural(others.length, "slice")}, not compared here, ${plural(others.length, "differs", "differ")} too.`
		);
	}

	const needed = sectionsToAnalyse(sections);
	const load = async (side: LoadedSide, binary: LoadedBinary, info: DiffBinary, slice: Slice) => {
		const result = await side.session.analyseForDiff(info.index, toPreference(slice), needed, signal);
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
		await yieldToEventLoop(signal);
	}
	diff.counts = sumCounts(diff.sections.map((section) => section.counts));
	return diff;
}

/** Files named in a note. */
const MAX_NAMES = 5;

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
	const { signal } = options;
	const report = (phase: string, percent: number) => {
		signal?.throwIfAborted();
		progressCallback(phase, percent);
	};
	const requested = options.sections?.length ? options.sections : SECTION_NAMES;
	const sections = SECTION_NAMES.filter((section) => requested.includes(section));
	const old = await loadSide(oldSession);
	const next = await loadSide(newSession);
	checkImages([old, next]);

	const side = ({ result, binaries }: LoadedSide): PairingSide => ({
		sourceType: result.overview.sourceType,
		binaries: binaries.map(({ info, place }) => ({ ...info, place }))
	});
	const pairs = pairBinaries(side(old), side(next));
	const binarySections = binaryDiffSections(sections);
	const binaries: BinaryDiff[] = [];
	for (const [index, [a, b]] of pairs.entries()) {
		const oldBinary = a === null ? null : old.binaries[a]!;
		const newBinary = b === null ? null : next.binaries[b]!;
		if (oldBinary && newBinary) {
			report(`Comparing ${newBinary.info.name}...`, Math.round((index / pairs.length) * 90));
			await yieldToEventLoop(signal);
			binaries.push(await diffPair(old, next, oldBinary, newBinary, binarySections, options));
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

	// Binaries are only files where nothing else is said about what is in them
	const undescribed = new Set<LoadedBinary>();
	for (const { status, old: a, new: b } of binaries) {
		if (status === "incomparable") undescribed.add(old.binaries[a!.index]!).add(next.binaries[b!.index]!);
	}
	const isListedAsFile = (binary: LoadedBinary) => binarySections.length === 0 || undescribed.has(binary);

	const container: DiffSection[] = [];
	for (const section of CONTAINER_SECTIONS) {
		if (!sections.includes(section)) continue;
		report(section === "files" ? "Comparing files..." : "Comparing package...", 90);
		await yieldToEventLoop(signal);
		const { items, unreadable } = await diffContainer(section, old, next, isListedAsFile, signal);
		const names = `${unreadable.slice(0, MAX_NAMES).join(", ")}${unreadable.length > MAX_NAMES ? ", …" : ""}`;
		const folders = unreadable.filter((name) => name.endsWith("/")).length;
		const amounts = [
			...(unreadable.length > folders ? [formatCount(unreadable.length - folders, "file")] : []),
			...(folders > 0 ? [formatCount(folders, "folder")] : [])
		];
		const note = `${amounts.join(" and ")} could not be read, so may or may not differ: ${names}.`;
		container.push({ ...sectionOf(section, items), ...(unreadable.length > 0 && { notes: [note] }) });
	}

	const counts = sumCounts([...container, ...binaries].map((part) => part.counts));
	report("Comparison complete", 100);
	return {
		old: describeSide(old),
		new: describeSide(next),
		sections,
		hasDifferences: totalCount(counts) > 0 || binaries.some((binary) => !binary.isIdentical),
		counts,
		container,
		binaries
	};
}
