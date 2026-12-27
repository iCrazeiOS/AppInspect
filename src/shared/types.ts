import type { SectionName } from "./ipc-types";

// ── Shared analysis data types for AppInspect ──

/** What kind of input was loaded */
export type SourceType = "ipa" | "macho" | "deb" | "app" | "xcframework" | "staticlib" | "folder" | "dyldcache";

/** One platform slice declared in an .xcframework's Info.plist (AvailableLibraries) */
export interface XCFrameworkLibrary {
	/** Slice directory name, e.g. "ios-arm64_x86_64-simulator" */
	identifier: string;
	/** e.g. "ios", "macos", "tvos" */
	platform: string;
	/** e.g. "simulator", "maccatalyst"; undefined for device builds */
	platformVariant?: string;
	architectures: string[];
	/** Path to the slice binary relative to the slice directory */
	binaryPath: string;
	/** False when the slice's binary is missing or neither a Mach-O image nor a static library */
	analysable: boolean;
	/** True when the slice ships a static library (an archive of object files) */
	isStatic?: boolean;
}

/** DEB package control metadata */
export interface DEBControlInfo {
	package: string;
	name: string;
	version: string;
	architecture: string;
	description: string;
	author?: string;
	maintainer?: string;
	section?: string;
	depends?: string;
	installedSize?: number;
}

/** Top-level info extracted from the IPA container */
export interface IPAInfo {
	bundlePath: string;
	appName: string;
	binaries: BinaryInfo[];
}

/** Describes a single binary found inside the IPA */
export interface BinaryInfo {
	name: string;
	path: string;
	/** "app" is an embedded Watch app or App Clip; "object" is a relocatable object file, e.g. a static library member */
	type: "main" | "app" | "framework" | "extension" | "object";
	size: number;
}

// ── Mach-O Header & Fat Binary ──

export interface MachOHeader {
	magic: number;
	cputype: number;
	cpusubtype: number;
	filetype: number;
	ncmds: number;
	sizeofcmds: number;
	flags: number;
	reserved: number;
}

export interface FatArch {
	cputype: number;
	cpusubtype: number;
	offset: number;
	size: number;
	align: number;
}

// ── Sections & Segments ──

export interface Section {
	sectname: string;
	segname: string;
	addr: bigint;
	size: bigint;
	offset: number;
	align: number;
	reloff: number;
	nreloc: number;
	flags: number;
	reserved1: number;
	reserved2: number;
	reserved3: number;
}

export interface Segment {
	name: string;
	vmaddr: bigint;
	vmsize: bigint;
	fileoff: number;
	filesize: number;
	sections: Section[];
	maxprot: number;
	initprot: number;
	flags: number;
}

// ── Load Commands (discriminated union) ──

export interface LCSegment {
	type: "segment";
	cmd: number;
	cmdsize: number;
	segment: Segment;
}

export interface LCDylib {
	type: "dylib";
	cmd: number;
	cmdsize: number;
	library: LinkedLibrary;
}

export interface LCSymtab {
	type: "symtab";
	cmd: number;
	cmdsize: number;
	symtab: SymtabInfo;
}

export interface LCEncryptionInfo {
	type: "encryption_info";
	cmd: number;
	cmdsize: number;
	encryption: EncryptionInfo;
}

export interface LCBuildVersion {
	type: "build_version";
	cmd: number;
	cmdsize: number;
	buildVersion: BuildVersion;
}

export interface LCGeneric {
	type: "generic";
	cmd: number;
	cmdsize: number;
	cmdName: string;
}

export interface LCUUID {
	type: "uuid";
	cmd: number;
	cmdsize: number;
	uuid: string;
}

export interface LCMain {
	type: "main";
	cmd: number;
	cmdsize: number;
	entryoff: number;
	stacksize: number;
}

export interface LCRpath {
	type: "rpath";
	cmd: number;
	cmdsize: number;
	path: string;
}

export interface LCLinkerOption {
	type: "linker_option";
	cmd: number;
	cmdsize: number;
	options: string[];
}

export interface LCSourceVersion {
	type: "source_version";
	cmd: number;
	cmdsize: number;
	version: string;
}

export interface LCDyldInfo {
	type: "dyld_info";
	cmd: number;
	cmdsize: number;
	exportSize: number;
	bindSize: number;
	rebaseSize: number;
}

export interface LCIdDylib {
	type: "id_dylib";
	cmd: number;
	cmdsize: number;
	name: string;
	currentVersion: string;
	compatVersion: string;
}

export type LoadCommand =
	| LCSegment
	| LCDylib
	| LCSymtab
	| LCEncryptionInfo
	| LCBuildVersion
	| LCUUID
	| LCMain
	| LCRpath
	| LCLinkerOption
	| LCSourceVersion
	| LCDyldInfo
	| LCIdDylib
	| LCGeneric;

// ── Strings ──

export interface StringEntry {
	value: string;
	sectionSource: string;
	offset: number;
}

/** Something that could not be read, which leaves the sections it is for empty or incomplete. */
export interface AnalysisFailure {
	/** Says what, as a sentence without its full stop. */
	message: string;
	/** The error itself */
	detail: string;
	sections: SectionName[];
}

/** Which functions use each string of a binary. */
export interface StringReferences {
	functions: {
		name: string;
		/** Its entry in the symbol table. */
		symbol?: string;
		/** File offset of its code, for a function without a symbol. */
		offset?: number;
	}[];
	/** Indexes into `functions`, by the offset of the string. */
	byOffset: Map<number, number[]>;
}

/** A place an app connects or links to, or by which others can open it. */
export interface Endpoint {
	/** A URL, a scheme the app registers, or a domain that it is associated with. */
	kind: "url" | "scheme" | "domain";
	value: string;
	host?: string;
	/** The file it is in; not set for a string of the active binary. */
	source?: string;
	/** Path of `source` in the bundle, when they differ. */
	path?: string;
	/** Offset of the string it is in. */
	offset?: number;
}

export interface LocalisationString {
	key: string;
	value: string;
	file: string;
	language: string;
}

// ── Linked Libraries ──

export interface LinkedLibrary {
	name: string;
	currentVersion: string;
	compatVersion: string;
	weak: boolean;
}

// ── Symbols ──

export interface SymbolEntry {
	name: string;
	/** Human-readable name for Swift/mangled symbols; undefined when not applicable. */
	demangled?: string;
	type: "exported" | "imported" | "local";
	address: bigint;
	sectionIndex: number;
}

// ── Objective-C Classes ──

export interface ObjCMethod {
	selector: string;
	signature: string;
	/** @internal Set for metaclass (class-level) methods during parsing; used by enrichment. */
	_isClassMethod?: boolean;
	/** @internal Implementation address; feeds size attribution, then stripped before results leave the pipeline. */
	_imp?: bigint;
	/** @internal Raw shared-cache selector-pool offset; keys selector recovery, then stripped before results leave the pipeline. */
	_nameOffset?: number;
	/** @internal Plain encoding of an extended protocol method; matches implementations, then stripped before results leave the pipeline. */
	_plainTypes?: string;
}

export interface ObjCIvar {
	name: string;
	/** Decoded type, e.g. "NSString *". Empty when the type encoding was unavailable. */
	type: string;
	/** Byte offset of the ivar within the instance. */
	offset: number;
}

export interface ObjCProperty {
	name: string;
	/** Decoded declared type, e.g. "NSString *". */
	type: string;
	/** Raw attribute string from the binary, e.g. 'T@"NSString",&,N,V_name'. */
	attributes: string;
	/** Decoded attribute keywords in declaration order, e.g. ["copy", "nonatomic"]. */
	attributeList: string[];
	/** Backing instance variable name, when declared (V<name> attribute). */
	ivar?: string;
}

export interface ObjCClass {
	name: string;
	superclass?: string;
	/** System framework an external superclass comes from, e.g. `UIKit`. */
	superclassFramework?: string;
	methods: ObjCMethod[];
	protocols?: string[];
	properties?: ObjCProperty[];
	ivars?: ObjCIvar[];
}

export interface ObjCCategory {
	name: string;
	/** Name of the class this category extends. */
	className: string;
	/** System framework an external class comes from, e.g. `UIKit`. */
	classFramework?: string;
	methods: ObjCMethod[];
	properties: ObjCProperty[];
	protocols: string[];
}

export interface ObjCProtocol {
	name: string;
	/** Protocols this protocol inherits from (`@protocol Foo <Bar>`). */
	protocols?: string[];
	/** Properties declared by the protocol. */
	properties?: ObjCProperty[];
	instanceMethods: ObjCMethod[];
	classMethods: ObjCMethod[];
	optionalInstanceMethods: ObjCMethod[];
	optionalClassMethods: ObjCMethod[];
}

/** All Objective-C metadata recovered from a binary — the counterpart to {@link SwiftMetadata}. */
export interface ObjCMetadata {
	classes: ObjCClass[];
	categories: ObjCCategory[];
	protocols: string[];
	protocolDetails: ObjCProtocol[];
}

// ── Entitlements ──

/** Valid plist value types (recursive) */
export type PlistValue = string | number | boolean | PlistValue[] | { [key: string]: PlistValue };

export interface Entitlement {
	key: string;
	value: PlistValue;
}

export interface ProvisioningProfile {
	/** "Development", "Ad hoc", "Enterprise", "App Store" or "Developer ID" */
	type: string;
	/** ISO 8601 date */
	expires?: string;
	/** Devices it is limited to */
	deviceCount?: number;
}

/** How a binary is signed. Taken from the signature as it is, which is not verified. */
export interface SigningInfo {
	/** What the certificate is for, e.g. "App Store" or "Development", or else "Ad hoc" or "Unsigned". */
	type: string;
	/** Common name of the certificate. */
	signer?: string;
	/** Set for macOS executables. */
	hardenedRuntime?: boolean;
	profile?: ProvisioningProfile;
}

// ── Security ──

export interface SecurityFinding {
	severity: "critical" | "warning" | "info";
	category: string;
	message: string;
	evidence: string;
	location?: string;
	/** File offset of the fat slice that `location` is relative to; absent for thin binaries */
	sliceOffset?: number;
	functionName?: string;
	/** Source binary or file name (for multi-binary / bundle file scanning) */
	source?: string;
	/** File the finding is in, relative to `overview.ipa.bundlePath`, when `source` alone does not locate it */
	path?: string;
	/** True when the match was found in vendored code (node_modules, vendor bundles) */
	vendor?: boolean;
}

// ── App Settings ──

export interface AppSettings {
	/** When true, security scan runs on all binaries (frameworks, extensions), not just the main binary */
	scanAllBinaries: boolean;
	/** Maximum total size of bundle files to scan (MB) */
	maxBundleSizeMB: number;
	/** Maximum size of a single bundle file to scan (MB) */
	maxFileSizeMB: number;
}

export interface BinaryHardening {
	/** Null when the binary is not an executable. */
	pie: boolean | null;
	/** Null when the binary neither uses ARC nor has ObjC classes or categories that should. */
	arc: boolean | null;
	stackCanaries: boolean;
	encrypted: boolean;
	stripped: boolean;
}

// ── Build & Encryption ──

export interface EncryptionInfo {
	cryptoff: number;
	cryptsize: number;
	cryptid: number;
}

export interface BuildVersion {
	platform: number;
	minos: string;
	sdk: string;
	ntools: number;
}

// ── Symbol Table ──

export interface SymtabInfo {
	symoff: number;
	nsyms: number;
	stroff: number;
	strsize: number;
}

// ── File Tree ──

export interface FileEntry {
	name: string;
	path: string;
	/** Bytes; for a directory, the total size of the files it contains. */
	size: number;
	/** Epoch milliseconds; for a directory, the latest modification in its subtree. */
	mtimeMs: number;
	isDirectory: boolean;
	children?: FileEntry[];
}

// ── Hooks (jailbreak tweaks) ──

export interface HookInfo {
	/** Hook framework detected (e.g. "Substrate", "Dobby", "fishhook") */
	frameworks: string[];
	/** Target bundle filters from the tweak plist */
	targetBundles: string[];
	/** Classes named by Logos hook symbols, or else a guess: the system classes named in strings */
	hookedClasses: string[];
	/** Hook framework functions found, imported or statically linked (e.g. _MSHookMessageEx) */
	hookSymbols: string[];
}

// ── Library Dependency Graph ──

export interface LibraryGraphNode {
	/** Unique identifier: library name, or binary name (its path when several binaries share the name) */
	id: string;
	/** Short display label */
	label: string;
	/** 'binary' = analysable binary in the container; 'library' = external dependency */
	type: "binary" | "library";
	/** Only for binary nodes */
	binaryType?: "main" | "app" | "framework" | "extension" | "object" | "tweak";
	/** Only for library nodes */
	category?: "system" | "framework" | "swift" | "embedded";
	weak?: boolean;
	version?: string;
}

export interface LibraryGraphEdge {
	/** Binary node that links this library */
	source: string;
	/** Library or binary node being linked */
	target: string;
	weak: boolean;
}

export interface LibraryGraphData {
	nodes: LibraryGraphNode[];
	edges: LibraryGraphEdge[];
}

// ── Size Breakdown ──

export interface SizeSection {
	name: string;
	/** Bytes on disk (0 for zero-fill sections) */
	size: number;
}

export interface SizeSegment {
	name: string;
	fileSize: number;
	vmSize: number;
	sections: SizeSection[];
}

export type SizeModuleKind = "swift" | "objc" | "cpp" | "c" | "kotlin" | "unattributed";

export interface SizeModule {
	/** Swift module, C++ namespace, ObjC class prefix, Kotlin package, or C library */
	name: string;
	kind: SizeModuleKind;
	/** Total bytes attributed to the module (code + data) */
	size: number;
	/** Bytes in executable sections */
	codeSize: number;
	/** Bytes of unnamed (stripped) code assigned because both neighbours belong to this module */
	inferredSize: number;
	symbolCount: number;
	/** Largest named functions (code only — data symbol extents are unknown), demangled */
	topFunctions: { name: string; size: number }[];
}

/** Where the bytes of the active binary (architecture slice) go. */
export interface SizeBreakdown {
	/** Size of the analysed slice on disk */
	binarySize: number;
	segments: SizeSegment[];
	/** Sorted by size, descending. Includes an "Unattributed" entry for section bytes no symbol covers. */
	modules: SizeModule[];
	/** Section bytes attributed to a named module (directly or inferred) */
	attributedSize: number;
	/** Total bytes across all non-zero-fill sections */
	sectionSize: number;
}

/**
 * - directory / file: bundle filesystem entries
 * - mlmodel: a Core ML model (.mlmodelc / .mlpackage / .mlmodel), kept whole
 * - binary: a Mach-O file; split into module / overhead children when it is the active binary
 * - module: bytes the size breakdown attributes to one module
 * - overhead: binary bytes no module owns (unattributed section data, link-edit, headers, other slices)
 * - asar: an Electron app.asar archive, split into its packed contents
 */
export type SizeTreeKind = "directory" | "file" | "mlmodel" | "binary" | "module" | "overhead" | "asar";

/** Bundle contents for the treemap: files with the active binary split into its modules. */
export interface SizeTreeNode {
	name: string;
	size: number;
	kind: SizeTreeKind;
	/** Set on module nodes */
	moduleKind?: SizeModuleKind;
	/** Sorted by size, descending */
	children?: SizeTreeNode[];
	/** Root only: entries left out because they are not embedded in an app (paths relative to the root) */
	excluded?: { path: string; size: number }[];
}

// ── Swift Metadata ──

export type SwiftTypeKind = "class" | "struct" | "enum";

export type SwiftMethodKind = "method" | "init" | "getter" | "setter" | "modify" | "read";

export interface SwiftMethod {
	/** Demangled name, e.g. "Sample.Person.greet() -> Swift.String". */
	name: string;
	/** Mangled symbol when the implementation is in this image. */
	symbol?: string;
	/** Implementation address, e.g. "0x100000BDC". */
	address: string;
	/** Zero-based vtable slot for class vtable methods. */
	slot?: number;
	/** Decoded ABI kind for vtable entries. */
	kind?: SwiftMethodKind;
	/** True for instance members. */
	instance?: boolean;
	/** True for dynamically dispatched methods. */
	dynamic?: boolean;
	/** True for async implementations. */
	async?: boolean;
	/** True for static (type-level) methods. */
	static?: boolean;
	/** ODR discriminator from the method descriptor. */
	discriminator?: number;
	/** Where the implementation was recovered from. */
	source: "vtable" | "symbol";
}

export interface SwiftField {
	name: string;
	/** Demangled Swift type (e.g. "Swift.String"), when the mangled name resolves. */
	type?: string;
	/** Byte offset in the instance for class stored properties, when metadata is available. */
	offset?: number;
	/** True for heap-boxed enum cases. */
	indirect?: boolean;
}

export interface SwiftType {
	name: string;
	/** Module-qualified name including any nesting (e.g. "Sample.Foo.Bar"). */
	fullName: string;
	module: string;
	kind: SwiftTypeKind;
	/** Demangled superclass for classes, when resolvable. */
	superclass?: string;
	/** Protocols this type conforms to, resolved from __swift5_proto. */
	protocols: string[];
	fields: SwiftField[];
	generic: boolean;
	/** Number of fields declared in the field descriptor (may exceed fields.length if truncated). */
	fieldCount: number;
	/** Method implementations recovered from the class vtable and symbol table. */
	methods?: SwiftMethod[];
	/** Address of the nominal type descriptor, e.g. "0x1000014A8". */
	descriptorAddress?: string;
	/** Descriptor of the type this one is declared in; absent for types nested through an extension. */
	parentAddress?: string;
	/** Address point of the runtime metadata (the class object for classes). */
	metadataAddress?: string;
	/** Instance size in bytes for classes, when metadata is available. */
	instanceSize?: number;
	/** Total class object size in bytes for classes, when metadata is available. */
	classSize?: number;
}

export type SwiftRequirementKind =
	| "base-protocol"
	| "method"
	| "init"
	| "getter"
	| "setter"
	| "read"
	| "modify"
	| "associated-type"
	| "associated-conformance"
	| "unknown";

export interface SwiftProtocolRequirement {
	/** Position in the protocol's requirement list; also the witness-table slot. */
	index: number;
	/** Decoded requirement kind. */
	kind: SwiftRequirementKind;
	/** Raw ProtocolRequirementFlags value. */
	flags: number;
	/** True for instance members. */
	instance?: boolean;
	/** True for async requirements. */
	async?: boolean;
	/** ODR discriminator from the requirement flags. */
	discriminator?: number;
	/** Requirement name from the associated-type names list or a witness symbol. */
	name?: string;
	/** Default implementation address, when the protocol extension provides one. */
	defaultImplementation?: string;
	/** Mangled symbol at the default implementation. */
	symbol?: string;
}

export interface SwiftProtocol {
	name: string;
	fullName: string;
	module: string;
	/** Number of requirements declared in the protocol descriptor. */
	requirementCount: number;
	/** Requirements recovered from the protocol descriptor. */
	requirements?: SwiftProtocolRequirement[];
	/** Address of the protocol descriptor, e.g. "0x100001480". */
	descriptorAddress?: string;
	/** Full names of in-binary types that conform, resolved from __swift5_proto. */
	conformingTypes: string[];
}

export type SwiftTypeReferenceKind = "direct" | "indirect" | "objc-name" | "objc-class";

export interface SwiftWitnessEntry {
	/** Zero-based witness-table slot (after the conformance-descriptor header). */
	index: number;
	/** Implementation or metadata address, e.g. "0x100000CBC". */
	address?: string;
	/** Mangled symbol when the slot points into this image. */
	symbol?: string;
	/** Demangled symbol, associated type name, or foreign import name. */
	name?: string;
	/** Protocol requirement kind at this slot. */
	kind?: SwiftRequirementKind;
	/** True when the slot is satisfied by another image. */
	external?: boolean;
	/**
	 * True when the optimizer removed the witness (dead witness elimination)
	 * and filled the slot with `swift_deletedMethodError`, which traps if called.
	 */
	deleted?: boolean;
	/** True when the slot is a mangled type name rather than metadata. */
	mangledName?: boolean;
	/** True when the slot is a relative pointer rather than an absolute address. */
	relative?: boolean;
}

export interface SwiftWitnessTable {
	/** Address of a statically materialised witness table. */
	address?: string;
	/** Symbol at the witness table, e.g. "_$s…WP". */
	symbol?: string;
	/** Demangled witness-table symbol. */
	name?: string;
	/** True when only a lazy witness-table accessor exists. */
	lazy: boolean;
	/** Symbol of the lazy witness-table accessor. */
	accessor?: string;
	/** Address of the lazy witness-table accessor. */
	accessorAddress?: string;
	/** Demangled lazy witness-table accessor. */
	accessorName?: string;
	entries: SwiftWitnessEntry[];
}

export interface SwiftConformance {
	typeName: string;
	/** Descriptor of the conforming type when it is in this binary. Private and local types can share a name. */
	typeDescriptorAddress?: string;
	protocolName: string;
	/** Descriptor of the protocol when it is in this binary. */
	protocolDescriptorAddress?: string;
	/** Address of the conformance descriptor. */
	descriptorAddress?: string;
	/** Resolved witness table, when one is emitted or an accessor is present. */
	witnessTable?: SwiftWitnessTable;
	/** True for retroactive conformances. */
	retroactive?: boolean;
	/** True for conformances synthesized non-uniquely for a foreign type. */
	synthesized?: boolean;
	/** Number of conditional requirements. */
	conditionalRequirements?: number;
	/** True when the conformance carries resilient witnesses. */
	resilientWitnesses?: boolean;
	/** True when the conformance uses a generic witness table. */
	genericWitnessTable?: boolean;
	/** How the conforming type is referenced by the descriptor. */
	typeReferenceKind?: SwiftTypeReferenceKind;
}

export interface SwiftMetadata {
	types: SwiftType[];
	protocols: SwiftProtocol[];
	conformances: SwiftConformance[];
	/** True when __swift5_types was present. */
	present: boolean;
	/** Conformance records whose protocol descriptor lives outside this binary. */
	unresolvedConformances: number;
}

// ── Electron ──

export type ElectronFuseState = "enabled" | "disabled" | "removed";

export interface ElectronFuse {
	name: string;
	state: ElectronFuseState;
}

export interface ElectronAsarIntegrity {
	algorithm: string;
	expected: string;
	actual: string;
	valid: boolean;
}

export type ElectronIntegrityIssueKind = "missing" | "unsupported-algorithm" | "malformed";

export interface ElectronIntegrityIssue {
	kind: ElectronIntegrityIssueKind;
	/** Algorithm from Info.plist when kind is `unsupported-algorithm`. */
	algorithm?: string;
}

export interface AsarEntry {
	name: string;
	/** POSIX path relative to the archive root. */
	path: string;
	size: number;
	isDirectory: boolean;
	unpacked?: boolean;
	executable?: boolean;
	/** Symlink target, relative to the entry's directory. */
	link?: string;
	children?: AsarEntry[];
}

export interface ElectronInfo {
	electronVersion?: string;
	asarPath?: string;
	/** Unpacked app directory used when the bundle ships `Resources/app` instead of `app.asar`. */
	appPath?: string;
	asarSize?: number;
	/** Why the archive could not be read. */
	asarError?: string;
	fileCount: number;
	unpackedCount: number;
	packageJson?: { [key: string]: PlistValue };
	integrity?: ElectronAsarIntegrity;
	/** Set when app.asar was read but its Info.plist integrity entry was unusable. */
	integrityIssue?: ElectronIntegrityIssue;
	fuses: ElectronFuse[];
	/** Archive-relative paths of shipped .map files. */
	sourceMaps: string[];
	/** Archive-relative paths of .node addons. */
	nativeAddons: string[];
}

/** How a file can be previewed. */
export type FilePreviewKind = "text" | "image" | "binary";

export interface FilePreviewContent {
	path: string;
	/** Full uncompressed size of the file. */
	size: number;
	/** True when the returned data is only a prefix of the file. */
	truncated: boolean;
	kind: FilePreviewKind;
	/** Present only for `kind: "text"`. */
	text?: string;
	/** Data URL for `kind: "image"`; omitted when the image exceeds the preview cap. */
	image?: string;
}

// ── Top-level Analysis Result ──

export interface AnalysisResult {
	overview: {
		sourceType: SourceType;
		filePath: string;
		ipa: IPAInfo;
		header: MachOHeader;
		fatArchs: FatArch[];
		buildVersion: BuildVersion | null;
		encryptionInfo: EncryptionInfo | null;
		hardening: BinaryHardening;
		uuid?: string;
		teamId?: string;
		infoPlist?: { [key: string]: PlistValue };
		debControl?: DEBControlInfo;
		xcframeworkLibraries?: XCFrameworkLibrary[];
		/** Architectures of a static library (from its universal header, or its members) */
		staticLibraryArchitectures?: string[];
		/** Detected app frameworks (React Native, Flutter, etc.) — undefined means native */
		appFrameworks?: string[];
	};
	hooks: HookInfo;
	size: SizeBreakdown;
	strings: StringEntry[];
	localisationStrings: LocalisationString[];
	headers: {
		machO: MachOHeader;
		fatArchs: FatArch[];
		loadCommands: LoadCommand[];
	};
	libraries: LinkedLibrary[];
	symbols: SymbolEntry[];
	swift: SwiftMetadata;
	objc: ObjCMetadata;
	entitlements: Entitlement[];
	/** Raw entitlements XML plist from the code signature, when present. */
	entitlementsRaw: string | null;
	/** Null when it does not apply, or the signature could not be read. */
	signing: SigningInfo | null;
	infoPlist: { [key: string]: PlistValue };
	electron: ElectronInfo | null;
	security: {
		findings: SecurityFinding[];
		hardening: BinaryHardening;
	};
	files: FileEntry[];
	/** What could not be read. Malformed entries within a table are skipped without being listed. */
	errors: AnalysisFailure[];
}
