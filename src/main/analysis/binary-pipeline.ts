/**
 * Per-binary analysis pipeline.
 *
 * Sequences the parser modules (steps 4-13) to turn a single Mach-O file into a
 * BinaryAnalysisResult, then assembles it into a full AnalysisResult. Gracefully
 * continues when individual parsers fail.
 */

import * as path from "node:path";
import { type ArchPreference, archMatches, describeArchs, formatArch, selectSlice } from "../../shared/arch";
import { errorMessage } from "../../shared/error";
import type { SectionName } from "../../shared/ipc-types";
import { isMacOSPlatform, MH_DYLIB_IN_CACHE } from "../../shared/macho";
import type {
	AnalysisFailure,
	AnalysisResult,
	BinaryHardening,
	BuildVersion,
	ElectronInfo,
	EncryptionInfo,
	Entitlement,
	FatArch,
	FileEntry,
	HookInfo,
	LinkedLibrary,
	LocalisationString,
	MachOHeader,
	ObjCCategory,
	ObjCClass,
	ObjCProtocol,
	PlistValue,
	SecurityFinding,
	LoadCommand as SharedLoadCommand,
	SigningInfo,
	SizeBreakdown,
	StringEntry,
	SwiftMetadata,
	SymbolEntry
} from "../../shared/types";
import { buildFixupMap } from "../parser/chained-fixups";
import type { BindEntry } from "../parser/classic-fixups";
import { buildClassicBindMap } from "../parser/classic-fixups";
import { parseCodeSignature } from "../parser/codesign";
import { findHookedObjCClasses } from "../parser/hook-targets";
import { findDenyAttach, findImportedCalls, type ImportedCall } from "../parser/imported-calls";
import type { LoadCommandsResult, Section64 } from "../parser/load-commands";
import { parseLoadCommands } from "../parser/load-commands";
import type { MachOFile } from "../parser/macho";
import { MH_OBJECT, parseFatHeader, parseMachOHeader, readForFatHeader } from "../parser/macho";
import {
	buildMsgSendSelectorMap,
	describeUnnamedMethod,
	enrichMethodsFromSymbols,
	extractObjCMetadata,
	refineMethodTypes
} from "../parser/objc";
import { buildObjectImage, objectSizeSegments } from "../parser/object-relocations";
import { parseMobileprovision } from "../parser/plist";
import { extractStrings } from "../parser/strings";
import { extractSwiftMetadata } from "../parser/swift";
import { demangleSwiftSymbol, initSwiftDemangler } from "../parser/swift-demangle";
import { type SmallStringHit, scanSwiftSmallStrings } from "../parser/swift-small-strings";
import type { SymbolEntry as ParserSymbol } from "../parser/symbols";
import { countStabsSymbols, parseExportTrie, parseSymbolTable } from "../parser/symbols";
import { buildStringXrefMap, createFunctionLookup, parseFunctionStarts } from "../parser/xrefs";
import { readFileRange } from "../util/read-range";
import { runStepsInSlices, type Steps, yieldToEventLoop } from "../util/steps";
import { cachedSwiftSmallStrings } from "./cache";
import {
	convertEntitlements,
	convertLibraries,
	convertLoadCommands,
	convertStrings,
	convertSymbols,
	mergeSwiftSmallStringHits
} from "./conversion";
import { detectHooks, MESSAGE_HOOK_SYMBOLS } from "./hook-detection";
import { CHECK_FUNCTIONS, findRelatedCalls } from "./jailbreak";
import { findHijackableLibraries } from "./library-hijack";
import type { ProgressCallback } from "./progress";
import { dedupeAndCapFindings, getBinaryHardening, runSecurityScan } from "./security";
import { describeSigning } from "./signing";
import { buildSizeBreakdown, EMPTY_SIZE_BREAKDOWN } from "./size-breakdown";
import { functionDisplayName } from "./string-references";

export interface BinaryAnalysisResult {
	header: MachOHeader;
	fatArchs: FatArch[];
	loadCommands: SharedLoadCommand[];
	libraries: LinkedLibrary[];
	buildVersion: BuildVersion | null;
	encryptionInfo: EncryptionInfo | null;
	strings: StringEntry[];
	symbols: SymbolEntry[];
	classes: ObjCClass[];
	categories: ObjCCategory[];
	protocols: string[];
	protocolDetails: ObjCProtocol[];
	swift: SwiftMetadata;
	entitlements: Entitlement[];
	entitlementsRaw: string | null;
	signing: SigningInfo | null;
	uuid: string | null;
	teamId: string | null;
	security: { findings: SecurityFinding[]; hardening: BinaryHardening };
	hooks: HookInfo;
	size: SizeBreakdown;
	/** Functions that use each string, by its offset; null when nothing needed to know. */
	stringXrefs: Map<number, string[]> | null;
	/** What could not be read */
	errors: AnalysisFailure[];
	fatSliceOffset: number;
	/** Byte length of the selected fat slice; undefined when it runs to the end of the file. */
	fatSliceSize: number | undefined;
}

/** What to leave out of an analysis. A step that is skipped yields its empty default. */
export interface ScanOptions {
	skipStrings?: boolean; // string extraction
	skipSymbols?: boolean; // symbol table + Swift demangling
	skipObjC?: boolean; // ObjC classes, categories, protocols
	skipSwift?: boolean; // Swift 5 metadata
	skipCodesign?: boolean; // code signature + entitlements + teamId
	skipSecurity?: boolean; // security findings + hardening
	skipHooks?: boolean; // hook detection
	skipSize?: boolean; // size breakdown
	/** Find which functions use each string. The security scan may do so by itself, when it has use for it. */
	withStringXrefs?: boolean;
	/** Read the default slice when the binary lacks the requested architecture, instead of throwing. */
	isArchOptional?: boolean;
	/** Stops the analysis and what it deferred, which then throw, when aborted. */
	signal?: AbortSignal;
}

/** Progress of deferred binary work: inline string hits and how far the scan has got. */
export interface DeferredProgress {
	/** Scan progress from 0 to 100. */
	percent: number;
	/** Strings added or changed since the previous update. */
	strings: StringEntry[];
}

/** Work deferred by `analyseBinaryFileWithDeferred` (currently inline Swift string scanning). */
export interface DeferredBinaryWork {
	/** Finish the deferred work and update `result` in place. Idempotent. */
	complete(): Promise<void>;
	/** Called as hits arrive; absent when nobody wants progress. */
	onProgress?: (progress: DeferredProgress) => void;
}

export interface BinaryAnalysisOutcome {
	result: BinaryAnalysisResult;
	/** Null when analysis is already complete. */
	deferred: DeferredBinaryWork | null;
}

export async function analyseBinaryFile(
	binaryPath: string,
	progressCallback: ProgressCallback,
	preferredCpuType?: number,
	preferredCpuSubtype?: number,
	options: ScanOptions = {}
): Promise<BinaryAnalysisResult> {
	const { result } = await runBinaryAnalysis(
		binaryPath,
		progressCallback,
		preferredCpuType,
		preferredCpuSubtype,
		options,
		false
	);
	return result;
}

/**
 * Analyse a binary, optionally leaving the expensive inline Swift small-string
 * scan pending. The returned `deferred.complete()` scans and merges those
 * strings, then refreshes the string-dependent security findings and hooks on
 * `result`. Callers must await completion before exposing strings/security.
 */
export async function analyseBinaryFileWithDeferred(
	binaryPath: string,
	progressCallback: ProgressCallback,
	preferredCpuType?: number,
	preferredCpuSubtype?: number,
	options: ScanOptions = {}
): Promise<BinaryAnalysisOutcome> {
	return runBinaryAnalysis(binaryPath, progressCallback, preferredCpuType, preferredCpuSubtype, options, true);
}

type SmallStringScan = (onProgress?: (percent: number, hits: SmallStringHit[]) => void) => Steps<SmallStringHit[]>;

function* demangle(symbols: SymbolEntry[]): Steps<void> {
	for (const [i, symbol] of symbols.entries()) {
		if ((i & 0xff) === 0) yield;
		const demangled = demangleSwiftSymbol(symbol.name);
		if (demangled) symbol.demangled = demangled;
	}
}

/** Everything that comes from the binary itself. */
const BINARY_SECTIONS: SectionName[] = [
	"overview",
	"strings",
	"headers",
	"libraries",
	"symbols",
	"objc",
	"swift",
	"entitlements",
	"security",
	"size"
];

async function runBinaryAnalysis(
	binaryPath: string,
	progressCallback: ProgressCallback,
	preferredCpuType: number | undefined,
	preferredCpuSubtype: number | undefined,
	options: ScanOptions,
	deferInlineStrings: boolean
): Promise<BinaryAnalysisOutcome> {
	const { signal } = options;
	const errors: AnalysisFailure[] = [];
	const fail = (message: string, sections: SectionName[], err: unknown): void => {
		// Nothing is wrong with the binary then
		signal?.throwIfAborted();
		// The security scan runs twice when inline strings come later
		if (errors.some((failure) => failure.message === message)) return;
		errors.push({ message, detail: errorMessage(err), sections });
	};
	let lastPhase = "Reading binary...";
	const progress = (phase: string, percent: number): void => {
		signal?.throwIfAborted();
		lastPhase = phase;
		progressCallback(phase, percent);
	};

	// Defaults
	let header: MachOHeader = {
		magic: 0,
		cputype: 0,
		cpusubtype: 0,
		filetype: 0,
		ncmds: 0,
		sizeofcmds: 0,
		flags: 0,
		reserved: 0
	};
	let fatArchs: FatArch[] = [];
	let sharedLoadCommands: SharedLoadCommand[] = [];
	let libraries: LinkedLibrary[] = [];
	let buildVersion: BuildVersion | null = null;
	let encryptionInfo: EncryptionInfo | null = null;
	let strings: StringEntry[] = [];
	let symbols: SymbolEntry[] = [];
	let classes: ObjCClass[] = [];
	let categories: ObjCCategory[] = [];
	let protocols: string[] = [];
	let protocolDetails: ObjCProtocol[] = [];
	let swift: SwiftMetadata = {
		types: [],
		protocols: [],
		conformances: [],
		present: false,
		unresolvedConformances: 0
	};
	let entitlements: Entitlement[] = [];
	let entitlementsRaw: string | null = null;
	let signing: SigningInfo | null = null;
	let uuid: string | null = null;
	let teamId: string | null = null;
	let findings: SecurityFinding[] = [];
	let hooks: HookInfo = { frameworks: [], targetBundles: [], hookedClasses: [], hookSymbols: [] };
	let codeHookedClasses: string[] = [];
	let hardening: BinaryHardening = {
		pie: null,
		arc: null,
		stackCanaries: false,
		encrypted: false,
		stripped: true
	};
	let size: SizeBreakdown = EMPTY_SIZE_BREAKDOWN;
	let fatSliceOffset = 0;
	let fatSliceSize: number | undefined;
	let stringXrefs: Map<number, string[]> | null = null;

	const result = (): BinaryAnalysisResult => ({
		header,
		fatArchs,
		loadCommands: sharedLoadCommands,
		libraries,
		buildVersion,
		encryptionInfo,
		strings,
		symbols,
		classes,
		categories,
		protocols,
		protocolDetails,
		swift,
		entitlements,
		entitlementsRaw,
		signing,
		uuid,
		teamId,
		security: { findings, hardening },
		hooks,
		size,
		stringXrefs,
		errors,
		fatSliceOffset,
		fatSliceSize
	});

	// Step 4: Read binary
	progress("Reading binary...", 0);
	await yieldToEventLoop();
	let buffer: ArrayBuffer;
	let isHeaderOnly: boolean;
	try {
		({ buffer, isHeaderOnly } = readForFatHeader(binaryPath));
	} catch (err) {
		fail("This binary could not be read", BINARY_SECTIONS, err);
		return { result: result(), deferred: null };
	}

	// Step 5: Parse fat header / select arm64 slice / parse Mach-O header
	progress("Parsing Mach-O header...", 3);
	await yieldToEventLoop();
	let machoFile: MachOFile | null = null;
	let archError: string | null = null;
	const preference: ArchPreference | null =
		preferredCpuType != null ? { cpuType: preferredCpuType, cpuSubtype: preferredCpuSubtype } : null;
	const requiredArch = options.isArchOptional ? null : preference;

	try {
		const fatResult = parseFatHeader(buffer);
		if (fatResult.ok) {
			// parseFatHeader reports a thin binary as a single cputype-0 placeholder.
			// It only locates the Mach-O header below; it is not a fat slice list, so
			// the result advertises no fat architectures for a thin binary.
			const parsedSlices = fatResult.data;
			const isThinPlaceholder = parsedSlices.length === 1 && parsedSlices[0]!.cputype === 0;
			fatArchs = isThinPlaceholder ? [] : parsedSlices;

			const selectedArch = selectSlice(parsedSlices, preference);
			if (requiredArch && !isThinPlaceholder && !(selectedArch && archMatches(selectedArch, requiredArch))) {
				archError = `Requested architecture ${formatArch(
					requiredArch.cpuType,
					requiredArch.cpuSubtype
				)} not present; available: ${describeArchs(parsedSlices)}`;
			}

			if (selectedArch && !archError) {
				// Read only the selected architecture, so all internal offsets
				// (symoff, stroff, section offsets, etc.) are correct.
				// Thin binaries (offset=0, size=full) are already in the buffer.
				fatSliceOffset = selectedArch.offset;
				fatSliceSize = selectedArch.size;
				if (selectedArch.offset > 0) {
					buffer = readFileRange(binaryPath, selectedArch.offset, selectedArch.size);
				} else if (isHeaderOnly) {
					buffer = readFileRange(binaryPath);
				}

				const headerResult = parseMachOHeader(buffer, 0);
				if (headerResult.ok) {
					machoFile = headerResult.data;
					header = machoFile.header;
					if (requiredArch && !archMatches(header, requiredArch)) {
						archError = `Requested architecture ${formatArch(
							requiredArch.cpuType,
							requiredArch.cpuSubtype
						)} not present; binary is ${formatArch(header.cputype, header.cpusubtype)}`;
					}
				} else {
					fail("This binary could not be read", BINARY_SECTIONS, headerResult.error);
				}
			}
		} else {
			// Not a fat binary — try parsing as a thin Mach-O directly
			const headerResult = parseMachOHeader(buffer, 0);
			if (headerResult.ok) {
				machoFile = headerResult.data;
				header = machoFile.header;
				if (requiredArch && !archMatches(header, requiredArch)) {
					archError = `Requested architecture ${formatArch(
						requiredArch.cpuType,
						requiredArch.cpuSubtype
					)} not present; binary is ${formatArch(header.cputype, header.cpusubtype)}`;
				}
			} else {
				fail("This binary could not be read", BINARY_SECTIONS, headerResult.error);
			}
		}
	} catch (err) {
		fail("This binary could not be read", BINARY_SECTIONS, err);
	}

	// An explicit architecture that does not exist is a caller error, not a
	// partially parseable binary — fail instead of silently analysing another slice.
	if (archError) throw new Error(archError);

	if (!machoFile) {
		return { result: result(), deferred: null };
	}

	// Step 6: Parse load commands
	progress("Parsing load commands...", 5);
	let lcResult: LoadCommandsResult | null = null;
	try {
		const headerSize = machoFile.is64Bit ? 32 : 28;
		const lcOffset = machoFile.offset + headerSize;
		lcResult = parseLoadCommands(buffer, lcOffset, header.ncmds, header.sizeofcmds, machoFile.littleEndian);
		sharedLoadCommands = convertLoadCommands(lcResult);
		libraries = convertLibraries(lcResult);

		if (lcResult.buildVersion) {
			buildVersion = {
				platform: lcResult.buildVersion.platform,
				minos: lcResult.buildVersion.minos,
				sdk: lcResult.buildVersion.sdk,
				ntools: lcResult.buildVersion.ntools
			};
		}

		if (lcResult.uuid) {
			uuid = lcResult.uuid;
		}

		if (lcResult.encryption) {
			encryptionInfo = {
				cryptoff: lcResult.encryption.cryptoff,
				cryptsize: lcResult.encryption.cryptsize,
				cryptid: lcResult.encryption.cryptid
			};
		}
	} catch (err) {
		fail("The load commands could not be read", BINARY_SECTIONS, err);
	}

	if (!lcResult) {
		return { result: result(), deferred: null };
	}

	// FairPlay encrypts the __TEXT payload, which holds every string, class name,
	// selector, type encoding and Swift type descriptor. Parsing it yields
	// ciphertext, so leave those sections empty instead of presenting gibberish.
	// The symbol table lives in __LINKEDIT and stays readable.
	const isEncrypted = encryptionInfo !== null && encryptionInfo.cryptid !== 0;

	// Strings (CFString resolution), ObjC and Swift need the fixup maps.
	// Header/symbol/size-only scans can skip them.
	const needsFixups =
		!isEncrypted && (!(options.skipStrings && options.skipObjC && options.skipSwift) || !!options.withStringXrefs);
	const needsObjectImage = header.filetype === MH_OBJECT && (needsFixups || !options.skipSize);

	// Step 7: Build chained fixup map
	if (needsFixups || needsObjectImage) {
		progress("Building fixup map...", 8);
	}
	let rebaseMap = new Map<number, bigint>();
	let bindMap = new Map<number, BindEntry>();
	// Segments the parsers walk. A relocatable object keeps every section in one
	// unnamed segment, so it is regrouped (and its relocations applied) first.
	let segments = lcResult.segments;
	let sizeLayout = lcResult;
	const fileSize = buffer.byteLength;
	try {
		if (needsObjectImage) {
			const image = buildObjectImage(buffer, lcResult, header.cputype, machoFile.littleEndian, machoFile.is64Bit);
			buffer = image.buffer;
			segments = image.segments;
			sizeLayout = {
				...lcResult,
				segments: objectSizeSegments(lcResult, image.sectionSegments, fileSize)
			};
			rebaseMap = image.rebaseMap;
			bindMap = image.bindMap;
		} else if (needsFixups && lcResult.chainedFixupsInfo) {
			const fixups = await runStepsInSlices(
				buildFixupMap(
					buffer,
					lcResult.chainedFixupsInfo.offset,
					lcResult.chainedFixupsInfo.size,
					lcResult.segments,
					machoFile.littleEndian
				),
				signal
			);
			rebaseMap = fixups.rebaseMap;
			bindMap = fixups.bindMap;
		} else if (needsFixups && lcResult.bindInfo) {
			// Classic LC_DYLD_INFO binaries (older or dual-arch tweaks) describe external
			// pointer binds with opcodes instead of chained fixups.
			bindMap = buildClassicBindMap(buffer, lcResult.bindInfo, lcResult.segments, machoFile.is64Bit);
		}
	} catch (err) {
		fail("Pointers could not be resolved, so names may be missing", ["strings", "objc", "swift"], err);
	}

	// Flatten all sections for convenience
	const allSections: Section64[] = segments.flatMap((seg) => seg.sections);

	// Step 7b: Function starts (feed inline strings, size attribution and string xrefs)
	const textSeg = segments.find((s) => s.segname.trim() === "__TEXT");
	let funcStarts: bigint[] = [];
	if (
		(!options.skipStrings || !options.skipSize || !options.skipSecurity || options.withStringXrefs) &&
		textSeg &&
		lcResult.functionStartsInfo
	) {
		funcStarts = parseFunctionStarts(
			buffer,
			lcResult.functionStartsInfo.offset,
			lcResult.functionStartsInfo.size,
			textSeg.vmaddr
		);
	}

	// Step 8: Extract strings (inline Swift small strings may be deferred)
	let deferredScan: SmallStringScan | null = null;
	if (!options.skipStrings && !isEncrypted) {
		progress("Extracting strings...", 18);
		await yieldToEventLoop();
		try {
			const slice = {
				offset: fatSliceOffset,
				size: fatSliceSize ?? buffer.byteLength,
				cputype: header.cputype,
				cpusubtype: header.cpusubtype
			};
			const scanSmallStrings: SmallStringScan = (onProgress) =>
				cachedSwiftSmallStrings(binaryPath, slice, buffer, () =>
					scanSwiftSmallStrings(buffer, segments, header.cputype, machoFile.is64Bit, funcStarts, onProgress)
				);
			const smallStrings = deferInlineStrings ? [] : await runStepsInSlices(scanSmallStrings(), signal);
			const rawStrings = await runStepsInSlices(
				extractStrings(buffer, segments, rebaseMap, machoFile.littleEndian, machoFile.is64Bit, smallStrings),
				signal
			);
			strings = convertStrings(rawStrings);
			if (deferInlineStrings) deferredScan = scanSmallStrings;
		} catch (err) {
			fail("Strings could not be read", ["strings", "security"], err);
		}
	}

	// Swift metadata and size attribution demangle names too, so the wasm
	// demangler has to be ready even when the symbol table is skipped.
	if (!options.skipSymbols || !options.skipSwift || !options.skipSize) {
		await initSwiftDemangler();
	}

	// Step 9: Parse symbols
	let rawSymbols: ParserSymbol[] = [];
	if (!options.skipSymbols || options.withStringXrefs) {
		progress("Parsing symbols...", 26);
		await yieldToEventLoop();
		try {
			rawSymbols = await runStepsInSlices(
				parseSymbolTable(
					buffer,
					lcResult.symtabInfo
						? {
								symoff: lcResult.symtabInfo.symoff,
								nsyms: lcResult.symtabInfo.nsyms,
								stroff: lcResult.symtabInfo.stroff,
								strsize: lcResult.symtabInfo.strsize
							}
						: null,
					machoFile.littleEndian,
					machoFile.is64Bit
				),
				signal
			);
			if (!options.skipSymbols) {
				symbols = convertSymbols(rawSymbols);
				await runStepsInSlices(demangle(symbols), signal);
			}
		} catch (err) {
			fail("The symbol table could not be read", ["symbols", "security"], err);
		}
	}

	// Step 10: Extract ObjC metadata
	if (!options.skipObjC && !isEncrypted) {
		progress("Extracting ObjC metadata...", 30);
		await yieldToEventLoop();
		try {
			const objcMeta = await runStepsInSlices(
				extractObjCMetadata(
					buffer,
					allSections,
					segments,
					rebaseMap,
					machoFile.littleEndian,
					machoFile.is64Bit,
					bindMap,
					lcResult.libraries.map((library) => library.name),
					rawSymbols
				),
				signal
			);
			classes = objcMeta.classes;
			categories = objcMeta.categories;
			protocols = objcMeta.protocols;
			protocolDetails = objcMeta.protocolDetails;
		} catch (err) {
			fail("Objective-C metadata could not be read", ["objc"], err);
		}

		// Step 10b: Recover method selectors from the symbol table when the method
		// list left them empty (common with dyld_shared_cache extracted binaries).
		// Shared-cache protocols and categories carry no symbols; passing them in lets the
		// selector offsets the recovered class methods resolve flow through to them too.
		const msgSendSelectors = buildMsgSendSelectorMap(
			new DataView(buffer),
			allSections,
			segments,
			rawSymbols,
			machoFile.littleEndian,
			machoFile.is64Bit
		);
		await runStepsInSlices(
			enrichMethodsFromSymbols(classes, rawSymbols, categories, protocolDetails, msgSendSelectors),
			signal
		);
		await runStepsInSlices(refineMethodTypes(classes, categories, protocolDetails), signal);
	}

	// Step 10a: Extract Swift 5 metadata (nominal types, fields, protocols)
	if (!options.skipSwift && !isEncrypted) {
		progress("Extracting Swift metadata...", 38);
		await yieldToEventLoop();
		try {
			swift = await runStepsInSlices(
				extractSwiftMetadata(
					buffer,
					segments,
					machoFile.littleEndian,
					machoFile.is64Bit,
					bindMap,
					rebaseMap,
					symbols,
					(percent) => progress("Extracting Swift metadata...", 38 + percent * 0.16)
				),
				signal
			);
		} catch (err) {
			fail("Swift metadata could not be read", ["swift"], err);
		}
	}

	// Step 10c: Size breakdown by segment/section and module
	if (!options.skipSize) {
		progress("Building size breakdown...", 54);
		await yieldToEventLoop();
		try {
			// Export-trie entries are offsets from the image base (the __TEXT vmaddr)
			const imageBase = textSeg?.vmaddr ?? 0n;
			const exports = lcResult.exportTrieInfo
				? parseExportTrie(buffer, lcResult.exportTrieInfo.offset, lcResult.exportTrieInfo.size).map((e) => ({
						...e,
						address: e.address + imageBase
					}))
				: [];
			// ObjC method lists name implementations even in fully stripped binaries
			const methodSymbols: ParserSymbol[] = classes.flatMap((cls) =>
				cls.methods.flatMap((m) =>
					m._imp
						? [
								{
									name: `${m._isClassMethod ? "+" : "-"}[${cls.name} ${m.selector}]`,
									address: m._imp,
									type: "local" as const,
									sectionIndex: 0
								}
							]
						: []
				)
			);
			size = await runStepsInSlices(
				buildSizeBreakdown(
					sizeLayout,
					[...rawSymbols, ...exports, ...methodSymbols],
					funcStarts,
					fileSize,
					machoFile.is64Bit,
					header.cputype,
					(percent) => progress("Building size breakdown...", 54 + percent * 0.08)
				),
				signal
			);
		} catch (err) {
			fail("The size breakdown could not be worked out", ["size"], err);
		}
	}
	// Give any method whose selector survived unresolved (shared-cache selector pool
	// absent) a readable prototype decoded from its type encoding, and drop internals.
	// Class methods are already filtered to named-only by enrichment, so only categories
	// and protocols still carry unnamed entries.
	const describeIfUnnamed = (m: (typeof classes)[number]["methods"][number], isInstance: boolean) => {
		if (m.selector === "") m.signature = describeUnnamedMethod(m.signature, isInstance);
		delete m._imp;
		delete m._nameOffset;
		delete m._plainTypes;
	};
	for (const cls of classes) {
		for (const m of cls.methods) {
			delete m._imp;
			delete m._nameOffset;
		}
	}
	for (const cat of categories) {
		for (const m of cat.methods) describeIfUnnamed(m, !m._isClassMethod);
	}
	for (const proto of protocolDetails) {
		for (const m of proto.instanceMethods) describeIfUnnamed(m, true);
		for (const m of proto.classMethods) describeIfUnnamed(m, false);
		for (const m of proto.optionalInstanceMethods) describeIfUnnamed(m, true);
		for (const m of proto.optionalClassMethods) describeIfUnnamed(m, false);
	}

	const isFromSharedCache = (header.flags & MH_DYLIB_IN_CACHE) !== 0;

	// Step 11: Parse code signature + entitlements
	if (!options.skipCodesign) {
		progress("Parsing code signature...", 62);
		await yieldToEventLoop();
		const profileResult = parseMobileprovision(path.dirname(binaryPath));
		if (profileResult && !profileResult.ok) {
			fail("The provisioning profile could not be read", ["entitlements"], profileResult.error);
		}
		const profile = profileResult?.ok ? profileResult.data : null;
		if (lcResult.codeSignatureInfo) {
			const csResult = parseCodeSignature(
				buffer,
				lcResult.codeSignatureInfo.offset,
				lcResult.codeSignatureInfo.size
			);
			if (csResult.ok) {
				signing = describeSigning(csResult.data, profile, header.filetype, buildVersion?.platform);
				if (csResult.data.entitlements) {
					entitlements = convertEntitlements(csResult.data.entitlements);
					entitlementsRaw = csResult.data.entitlementsRaw;
				}
				if (csResult.data.codeDirectory?.teamID) {
					teamId = csResult.data.codeDirectory.teamID;
				}
			} else {
				fail("The code signature could not be read", ["entitlements"], csResult.error);
			}
		} else if (!isFromSharedCache) {
			// A dyld_shared_cache is signed as a whole, which says nothing about a library taken from it
			signing = describeSigning(null, profile, header.filetype, buildVersion?.platform);
		}
		// What an iOS app without entitlements of its own may be given when it is signed again
		if (entitlements.length === 0 && profile?.Entitlements && !isMacOSPlatform(buildVersion?.platform)) {
			entitlements = convertEntitlements(profile.Entitlements);
		}
	}

	// Inline strings change the findings but not the code or tables this map comes from,
	// so it is only ever built once.
	const findStringXrefs = async (onProgress?: (percent: number) => void): Promise<Map<number, string[]>> => {
		stringXrefs ??= await runStepsInSlices(
			buildStringXrefMap(
				buffer,
				segments,
				funcStarts,
				rawSymbols,
				machoFile!.littleEndian,
				rebaseMap,
				machoFile!.header.cputype,
				machoFile!.is64Bit,
				onProgress
			),
			signal
		);
		return stringXrefs;
	};

	// The same goes for what is found in the code
	const arm64Image = { buffer, segments, bindMap, cputype: machoFile.header.cputype };
	let denyAttach: Omit<ImportedCall, "symbol"> | null | undefined;
	let relatedCalls: { symbol: string; caller: string | null }[] | undefined;
	let functionLookup: ReturnType<typeof createFunctionLookup> | undefined;
	const findFunction = (address: bigint): string | null => {
		functionLookup ??= createFunctionLookup(funcStarts, rawSymbols, segments);
		return functionLookup(address);
	};
	const nameFunction = (address: bigint): string | undefined => {
		const name = findFunction(address);
		return name === null ? undefined : functionDisplayName(name);
	};

	// Steps 12-12b: Security scan, then function-name attribution for string findings.
	// Run again after deferred inline strings are merged so findings stay complete.
	const runSecurityPass = async (reportProgress: boolean): Promise<void> => {
		if (options.skipSecurity) return;
		const report = reportProgress ? progress : () => {};
		report("Running security scan...", 64);
		await yieldToEventLoop();
		try {
			const hardeningInput = {
				symbols: rawSymbols,
				headerFlags: header.flags,
				encryption: encryptionInfo,
				fileType: header.filetype,
				sectionNames: allSections.map((s) => s.sectname)
			};
			findings = await runStepsInSlices(
				runSecurityScan({
					...hardeningInput,
					strings,
					libraries,
					hijackableLibraries: isMacOSPlatform(buildVersion?.platform)
						? findHijackableLibraries(binaryPath, header.filetype, lcResult!)
						: [],
					platform: buildVersion?.platform,
					segmentNames: segments.map((s) => s.segname),
					debugSymbolCount: countStabsSymbols(buffer, lcResult!.symtabInfo, machoFile!.is64Bit),
					onProgress: reportProgress
						? (percent) => report("Running security scan...", 64 + percent * 0.16)
						: undefined
				}),
				signal
			);

			if (denyAttach === undefined) {
				denyAttach = isEncrypted ? null : await runStepsInSlices(findDenyAttach(arm64Image), signal);
			}
			if (denyAttach) {
				findings.push({
					severity: "info",
					category: "anti-debugging",
					message: "Stops debuggers from attaching",
					evidence: "ptrace(PT_DENY_ATTACH)",
					location: `offset=0x${denyAttach.offset.toString(16)}`,
					functionName: nameFunction(denyAttach.address)
				});
			}

			hardening = getBinaryHardening(hardeningInput);
		} catch (err) {
			fail("The security scan failed", ["security"], err);
		}

		if (fatSliceOffset > 0) {
			for (const finding of findings) {
				if (finding.location) finding.sliceOffset = fatSliceOffset;
			}
		}

		// Enrich findings with function names (only if there are string-based
		// findings that benefit from attribution)
		const stringFindings = findings.filter(
			(f) => f.category === "credential-leak" || f.category === "jailbreak-detection"
		);
		if (stringFindings.length > 0) {
			report("Resolving function references...", 82);
			await yieldToEventLoop();
			try {
				if (textSeg) {
					const xrefs = await findStringXrefs(
						reportProgress
							? (percent) => report("Resolving function references...", 82 + percent * 0.16)
							: undefined
					);

					const jailbreakFinding = findings.find((f) => f.category === "jailbreak-detection");
					if (jailbreakFinding) {
						relatedCalls ??= findImportedCalls(arm64Image, CHECK_FUNCTIONS).map(({ symbol, address }) => ({
							symbol,
							caller: findFunction(address)
						}));
						const related = await runStepsInSlices(findRelatedCalls(strings, xrefs, relatedCalls), signal);
						if (related.length > 0) jailbreakFinding.evidence += `, ${related.join(", ")}`;
					}

					// Annotate findings with function names
					for (const finding of stringFindings) {
						if (finding.location) {
							const match = finding.location.match(/offset=0x([0-9a-f]+)/);
							if (match) {
								const offset = parseInt(match[1]!, 16);
								const names = xrefs.get(offset);
								if (names && names.length > 0) {
									finding.functionName = functionDisplayName(names[0]!);
								}
							}
						}
					}
				}
			} catch (err) {
				fail("The functions behind findings could not be looked up", ["security"], err);
			}
		}
	};

	await runSecurityPass(true);
	if (options.withStringXrefs && !isEncrypted) await findStringXrefs();

	// Step 13: Detect hooks. A library Apple put in its dyld_shared_cache is no tweak
	const skipHooks = options.skipHooks || isFromSharedCache;
	if (!skipHooks) {
		if (symbols.some((symbol) => symbol.type === "imported" && MESSAGE_HOOK_SYMBOLS.has(symbol.name))) {
			try {
				codeHookedClasses = findHookedObjCClasses(
					buffer,
					segments,
					bindMap,
					machoFile.littleEndian,
					header.cputype,
					MESSAGE_HOOK_SYMBOLS,
					funcStarts
				);
			} catch (err) {
				fail("Hooked classes could not be looked up", ["hooks"], err);
			}
		}
		hooks = detectHooks(symbols, classes, strings, codeHookedClasses);
	}

	const out = result();
	let deferred: DeferredBinaryWork | null = null;
	if (deferredScan) {
		const scanSmallStrings = deferredScan;
		let completion: Promise<void> | null = null;
		let percent = 0;
		let lastNotify = 0;
		let lastPercent = -1;
		const pending = new Map<string, StringEntry>();
		const flush = (force: boolean): void => {
			const listener = deferred?.onProgress;
			if (!listener) {
				pending.clear();
				return;
			}
			const now = performance.now();
			if (!force && now - lastNotify < 100) return;
			if (!force && pending.size === 0 && Math.abs(percent - lastPercent) < 1) return;
			lastNotify = now;
			lastPercent = percent;
			const strings = [...pending.values()];
			pending.clear();
			listener({ percent, strings });
		};
		const mergeHits = (hits: SmallStringHit[]): void => {
			if (hits.length === 0) return;
			const changed: StringEntry[] = [];
			mergeSwiftSmallStringHits(strings, hits, changed);
			if (changed.length === 0 || !deferred?.onProgress) return;
			for (const entry of changed) pending.set(entry.value, { ...entry });
		};
		const deferredWork: DeferredBinaryWork = {
			complete: () => {
				if (completion) return completion;
				completion = (async () => {
					let hits: SmallStringHit[];
					try {
						const scan = scanSmallStrings((scanPercent, newHits) => {
							mergeHits(newHits);
							percent = Math.max(percent, scanPercent);
							flush(false);
						});
						hits = await runStepsInSlices(scan, signal);
					} catch (err) {
						// Everything else is already complete, so keep it
						fail("Short Swift strings in code could not be read", ["strings", "security"], err);
						console.error("[AppInspect] Inline string scan failed:", err);
						return;
					}
					mergeHits(hits);
					percent = 100;
					flush(true);
					await runSecurityPass(false);
					if (!skipHooks) {
						hooks = detectHooks(symbols, classes, strings, codeHookedClasses);
					}
					out.stringXrefs = stringXrefs;
					out.strings = strings;
					out.security = { findings, hardening };
					if (!skipHooks) out.hooks = hooks;
				})();
				return completion;
			}
		};
		deferred = deferredWork;
	}

	progress(lastPhase, 100);
	return { result: out, deferred };
}

// ── Result builder ────────────────────────────────────────────────

/** Common overview fields that come directly from a BinaryAnalysisResult. */
export function binaryOverviewFields(br: BinaryAnalysisResult) {
	return {
		header: br.header,
		fatArchs: br.fatArchs,
		buildVersion: br.buildVersion,
		encryptionInfo: br.encryptionInfo,
		hardening: br.security.hardening,
		uuid: br.uuid ?? undefined,
		teamId: br.teamId ?? undefined
	};
}

/**
 * Assemble an AnalysisResult from a BinaryAnalysisResult plus overview and
 * optional overrides. Eliminates the repeated result-construction pattern
 * across analyseIPA / analyseMachO / analyseDEB / analyseApp.
 */
export function buildAnalysisResult(
	br: BinaryAnalysisResult,
	overview: AnalysisResult["overview"],
	opts: {
		localisationStrings?: LocalisationString[];
		infoPlist?: Record<string, PlistValue>;
		hooks?: HookInfo;
		security?: AnalysisResult["security"];
		files?: FileEntry[];
		electron?: ElectronInfo | null;
		/** What could not be read of the container */
		errors?: AnalysisFailure[];
	} = {}
): AnalysisResult {
	const security = opts.security ?? br.security;
	return {
		overview,
		strings: br.strings,
		localisationStrings: opts.localisationStrings ?? [],
		headers: {
			machO: br.header,
			fatArchs: br.fatArchs,
			loadCommands: br.loadCommands
		},
		libraries: br.libraries,
		symbols: br.symbols,
		objc: {
			classes: br.classes,
			categories: br.categories,
			protocols: br.protocols,
			protocolDetails: br.protocolDetails
		},
		swift: br.swift,
		entitlements: br.entitlements,
		entitlementsRaw: br.entitlementsRaw,
		signing: br.signing,
		infoPlist: opts.infoPlist ?? {},
		security: { ...security, findings: dedupeAndCapFindings(security.findings) },
		hooks: opts.hooks ?? br.hooks,
		size: br.size,
		files: opts.files ?? [],
		electron: opts.electron ?? null,
		errors: [...br.errors, ...(opts.errors ?? [])]
	};
}
