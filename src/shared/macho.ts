/**
 * Shared Mach-O constants used by both main process and renderer.
 */

// Complete LC_* mapping from Apple XNU mach-o/loader.h
const LC_NAMES: Record<number, string> = {
	1: "LC_SEGMENT",
	2: "LC_SYMTAB",
	3: "LC_SYMSEG",
	4: "LC_THREAD",
	5: "LC_UNIXTHREAD",
	6: "LC_LOADFVMLIB",
	7: "LC_IDFVMLIB",
	8: "LC_IDENT",
	9: "LC_FVMFILE",
	10: "LC_PREPAGE",
	11: "LC_DYSYMTAB",
	12: "LC_LOAD_DYLIB",
	13: "LC_ID_DYLIB",
	14: "LC_LOAD_DYLINKER",
	15: "LC_ID_DYLINKER",
	16: "LC_PREBOUND_DYLIB",
	17: "LC_ROUTINES",
	18: "LC_SUB_FRAMEWORK",
	19: "LC_SUB_UMBRELLA",
	20: "LC_SUB_CLIENT",
	21: "LC_SUB_LIBRARY",
	22: "LC_TWOLEVEL_HINTS",
	23: "LC_PREBIND_CKSUM",
	25: "LC_SEGMENT_64",
	26: "LC_ROUTINES_64",
	27: "LC_UUID",
	29: "LC_CODE_SIGNATURE",
	30: "LC_SEGMENT_SPLIT_INFO",
	32: "LC_LAZY_LOAD_DYLIB",
	33: "LC_ENCRYPTION_INFO",
	34: "LC_DYLD_INFO",
	36: "LC_VERSION_MIN_MACOSX",
	37: "LC_VERSION_MIN_IPHONEOS",
	38: "LC_FUNCTION_STARTS",
	39: "LC_DYLD_ENVIRONMENT",
	41: "LC_DATA_IN_CODE",
	42: "LC_SOURCE_VERSION",
	43: "LC_DYLIB_CODE_SIGN_DRS",
	44: "LC_ENCRYPTION_INFO_64",
	45: "LC_LINKER_OPTION",
	46: "LC_LINKER_OPTIMIZATION_HINT",
	47: "LC_VERSION_MIN_TVOS",
	48: "LC_VERSION_MIN_WATCHOS",
	49: "LC_NOTE",
	50: "LC_BUILD_VERSION",
	// LC_REQ_DYLD (0x80000000) variants
	2147483672: "LC_LOAD_WEAK_DYLIB",
	2147483676: "LC_RPATH",
	2147483679: "LC_REEXPORT_DYLIB",
	2147483682: "LC_DYLD_INFO_ONLY",
	2147483683: "LC_LOAD_UPWARD_DYLIB",
	2147483688: "LC_MAIN",
	2147483699: "LC_DYLD_EXPORTS_TRIE",
	2147483700: "LC_DYLD_CHAINED_FIXUPS",
	2147483701: "LC_FILESET_ENTRY"
};

export function decodeLCName(cmd: number): string {
	return LC_NAMES[cmd] ?? `LC_UNKNOWN(0x${cmd.toString(16)})`;
}

/** LC_BUILD_VERSION platform constants */
const PLATFORM_NAMES: Record<number, string> = {
	1: "macOS",
	2: "iOS",
	3: "tvOS",
	4: "watchOS",
	5: "bridgeOS",
	6: "Mac Catalyst",
	7: "iOS Simulator",
	8: "tvOS Simulator",
	9: "watchOS Simulator",
	10: "DriverKit",
	11: "visionOS",
	12: "visionOS Simulator"
};

export function decodePlatform(platform: number): string {
	return PLATFORM_NAMES[platform] ?? `Unknown (${platform})`;
}

/** Whether the platform is macOS or Mac Catalyst. */
export function isMacOSPlatform(platform: number | undefined): boolean {
	return platform === 1 || platform === 6;
}

export const MH_OBJECT = 1;
export const MH_EXECUTE = 2;
export const MH_DYLIB = 6;

/** Header flag of a position-independent executable. */
export const MH_PIE = 0x200000;
export const MH_DYLIB_IN_CACHE = 0x80000000;

const FILE_TYPE_NAMES: Record<number, string> = {
	[MH_OBJECT]: "MH_OBJECT",
	[MH_EXECUTE]: "MH_EXECUTE",
	5: "MH_CORE",
	[MH_DYLIB]: "MH_DYLIB",
	7: "MH_DYLINKER",
	8: "MH_BUNDLE",
	9: "MH_DYLIB_STUB",
	10: "MH_DSYM",
	11: "MH_KEXT_BUNDLE"
};

export function decodeFileType(filetype: number): string {
	return FILE_TYPE_NAMES[filetype] ?? `Unknown (${filetype})`;
}

/** MH_* flags from Apple XNU mach-o/loader.h, by bit */
const HEADER_FLAG_NAMES: (string | undefined)[] = [
	"MH_NOUNDEFS",
	"MH_INCRLINK",
	"MH_DYLDLINK",
	"MH_BINDATLOAD",
	"MH_PREBOUND",
	"MH_SPLIT_SEGS",
	"MH_LAZY_INIT",
	"MH_TWOLEVEL",
	"MH_FORCE_FLAT",
	"MH_NOMULTIDEFS",
	"MH_NOFIXPREBINDING",
	"MH_PREBINDABLE",
	"MH_ALLMODSBOUND",
	"MH_SUBSECTIONS_VIA_SYMBOLS",
	"MH_CANONICAL",
	"MH_WEAK_DEFINES",
	"MH_BINDS_TO_WEAK",
	"MH_ALLOW_STACK_EXECUTION",
	"MH_ROOT_SAFE",
	"MH_SETUID_SAFE",
	"MH_NO_REEXPORTED_DYLIBS",
	"MH_PIE",
	"MH_DEAD_STRIPPABLE_DYLIB",
	"MH_HAS_TLV_DESCRIPTORS",
	"MH_NO_HEAP_EXECUTION",
	"MH_APP_EXTENSION_SAFE",
	"MH_NLIST_OUTOFSYNC_WITH_DYLDINFO",
	"MH_SIM_SUPPORT",
	"MH_IMPLICIT_PAGEZERO",
	undefined,
	undefined,
	"MH_DYLIB_IN_CACHE"
];

export function decodeHeaderFlags(flags: number): string[] {
	const names: string[] = [];
	for (let bit = 0; bit < 32; bit++) {
		if ((flags >>> bit) & 1) names.push(HEADER_FLAG_NAMES[bit] ?? `0x${((1 << bit) >>> 0).toString(16)}`);
	}
	return names;
}
