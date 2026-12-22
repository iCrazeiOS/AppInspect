/**
 * Library dependency graph helpers.
 *
 * Classification and naming utilities plus the cross-binary dependency graph
 * builder displayed in the Libraries tab graph view.
 */

import * as path from "node:path";
import { type ArchPreference, archMatches, CPU_TYPE_ARM64 } from "../../shared/arch";
import type {
	AnalysisResult,
	LibraryGraphData,
	LibraryGraphEdge,
	LibraryGraphNode,
	LinkedLibrary
} from "../../shared/types";
import type { BinaryInfo } from "../ipa/extractor";
import type { LoadCommandsResult } from "../parser/load-commands";
import { parseLoadCommands } from "../parser/load-commands";
import type { MachOFile } from "../parser/macho";
import { parseFatHeader, parseMachOHeader, readForFatHeader } from "../parser/macho";
import { readFileRange } from "../util/read-range";

function classifyLib(name: string): "system" | "framework" | "swift" | "embedded" {
	if (name.startsWith("/usr/lib/swift") || name.includes("libswift")) return "swift";
	if (name.includes(".framework/")) return "framework";
	if (name.startsWith("/") || name.startsWith("@rpath/libswift")) return "system";
	return "embedded";
}

function libBasename(fullPath: string): string {
	const parts = fullPath.split("/");
	let name = parts[parts.length - 1] ?? fullPath;
	if (fullPath.includes(".framework")) {
		const pre = fullPath.split(".framework")[0]!.split("/");
		name = pre[pre.length - 1] ?? name;
	}
	return name;
}

/** Hooking framework library names that indicate a jailbreak tweak */
const TWEAK_DEPS = ["substrate", "ellekit", "libhooker", "substitute"];

function isTweakDep(libName: string): boolean {
	const lower = libName.toLowerCase();
	return TWEAK_DEPS.some((d) => lower.includes(d));
}

/**
 * Lightweight: read one slice of a binary and parse only its load commands.
 * Skips strings, symbols, ObjC, signatures, etc. Null when it is not a Mach-O;
 * throws when the file cannot be read.
 */
export function readLoadCommands(
	binaryPath: string,
	preferredArch?: ArchPreference
): { buffer: ArrayBuffer; machO: MachOFile; loadCommands: LoadCommandsResult } | null {
	let { buffer, isHeaderOnly } = readForFatHeader(binaryPath);

	// Handle fat binary — use the requested slice, else arm64, else first arch
	const fatResult = parseFatHeader(buffer);
	if (fatResult.ok) {
		const requested = preferredArch ? fatResult.data.find((a) => archMatches(a, preferredArch)) : undefined;
		const arm64 = fatResult.data.find((a) => a.cputype === CPU_TYPE_ARM64);
		const arch = requested ?? arm64 ?? fatResult.data[0];
		if (arch && arch.offset > 0) {
			buffer = readFileRange(binaryPath, arch.offset, arch.size);
		} else if (isHeaderOnly) {
			buffer = readFileRange(binaryPath);
		}
	}

	const headerResult = parseMachOHeader(buffer, 0);
	if (!headerResult.ok) return null;

	const machO = headerResult.data;
	const headerSize = machO.is64Bit ? 32 : 28;
	const lcOffset = machO.offset + headerSize;
	const loadCommands = parseLoadCommands(
		buffer,
		lcOffset,
		machO.header.ncmds,
		machO.header.sizeofcmds,
		machO.littleEndian
	);
	return { buffer, machO, loadCommands };
}

/** The libraries a binary links; empty when it cannot be parsed. */
function parseLibrariesOnly(binaryPath: string, preferredArch?: ArchPreference): LinkedLibrary[] {
	try {
		return (readLoadCommands(binaryPath, preferredArch)?.loadCommands.libraries ?? []).map((lib) => ({
			name: lib.name,
			currentVersion: lib.currentVersion,
			compatVersion: lib.compatVersion,
			weak: lib.weak
		}));
	} catch {
		return [];
	}
}

/** Whether `libName` refers to `binary`: same file name, and in a framework of that name or not. */
function isLinkTarget(binary: BinaryInfo, libName: string): boolean {
	const fileName = path.posix.basename(libName);
	const framework = `${fileName}.framework`;
	return path.basename(binary.path) === fileName && binary.path.includes(framework) === libName.includes(framework);
}

/** How many leading path components two paths share. */
function sharedDepth(a: string, b: string): number {
	const parts = a.split(/[\\/]/);
	const other = b.split(/[\\/]/);
	let shared = 0;
	while (shared < parts.length && shared < other.length && parts[shared] === other[shared]) shared++;
	return shared;
}

/**
 * The binary `libName` refers to. An embedded app can ship a framework of the same
 * name as its host's, so the one nearest to `from` wins.
 */
function findLinkTarget(binaries: BinaryInfo[], from: BinaryInfo, libName: string): BinaryInfo | undefined {
	return binaries
		.filter((b) => b !== from && isLinkTarget(b, libName))
		.sort((a, b) => sharedDepth(b.path, from.path) - sharedDepth(a.path, from.path))[0];
}

/**
 * Build a dependency graph across all binaries in the container. For each
 * binary, parses only its load commands (lightweight) to extract linked
 * libraries, then merges into a single graph. The active binary reuses its
 * already-parsed libraries from `activeResult`.
 */
export function buildLibraryGraph(
	binaries: BinaryInfo[],
	activeResult: AnalysisResult | null,
	activeBinaryIndex: number,
	preferredArch?: ArchPreference
): LibraryGraphData {
	const nodes = new Map<string, LibraryGraphNode>();
	const edges: LibraryGraphEdge[] = [];

	// Names repeat (an app and its framework); fall back to the path where they do
	const nameCounts = new Map<string, number>();
	for (const { name } of binaries) nameCounts.set(name, (nameCounts.get(name) ?? 0) + 1);
	const nodeId = (binary: BinaryInfo): string => (nameCounts.get(binary.name)! > 1 ? binary.path : binary.name);

	for (let i = 0; i < binaries.length; i++) {
		const bin = binaries[i]!;
		const binId = nodeId(bin);

		let libs: LinkedLibrary[] = [];
		if (i === activeBinaryIndex && activeResult) {
			libs = activeResult.libraries;
		} else {
			libs = parseLibrariesOnly(bin.path, preferredArch);
		}

		// Detect if this binary is a tweak (links a hooking framework)
		const isTweak = bin.type !== "main" && libs.some((l) => isTweakDep(l.name));
		const binaryType = isTweak ? ("tweak" as const) : bin.type;
		nodes.set(binId, { id: binId, label: bin.name, type: "binary", binaryType });

		for (const lib of libs) {
			const matchedBinary = findLinkTarget(binaries, bin, lib.name);

			if (matchedBinary) {
				edges.push({ source: binId, target: nodeId(matchedBinary), weak: lib.weak });
			} else {
				const cat = classifyLib(lib.name);
				if (!nodes.has(lib.name)) {
					nodes.set(lib.name, {
						id: lib.name,
						label: libBasename(lib.name),
						type: "library",
						category: cat,
						weak: lib.weak,
						version: lib.currentVersion
					});
				}
				edges.push({ source: binId, target: lib.name, weak: lib.weak });
			}
		}
	}

	return { nodes: Array.from(nodes.values()), edges };
}
