/**
 * AppInspect MCP Server
 *
 * Lightweight Model Context Protocol server that exposes binary analysis
 * capabilities to AI agents over stdio. Imports the analysis orchestrator
 * directly — no Electron dependency required.
 *
 * Each analyse_file call creates an isolated AnalysisSession keyed by file
 * path, so multiple subagents can analyse different files in parallel.
 *
 * Security / trust model:
 *   This server runs with the privileges of the user who launched it and will
 *   read and parse any local path the connecting client names. Only run it on
 *   inputs and with agents you trust. To confine reads to a directory tree,
 *   set the APPINSPECT_ALLOW_ROOT environment variable (see below).
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { version } from "../../package.json";
import { MAX_HEX_MATCHES } from "../main/analysis/hex";
import {
	AnalysisSession,
	diffSessions,
	formatHexdump,
	ImageChoiceError,
	listCacheImages,
	pruneCache
} from "../main/analysis/orchestrator";
import { getSectionData, getSectionErrors } from "../main/analysis/section-data";
import { exportHeaderFolders } from "../main/export/header-folders";
import { fingerprint } from "../main/util/fingerprint";
import { isReallyInside } from "../main/util/safe-path";
import { ARCH_NAMES, type ArchPreference, parseArch } from "../shared/arch";
import { DIFF_CHANGES, type VersionDiff } from "../shared/diff";
import { FILE_PREVIEW_BYTES, FILE_PREVIEW_FULL_BYTES } from "../shared/file-preview";
import { SEARCHABLE_SECTIONS, SECTION_NAMES } from "../shared/ipc-types";
import { compileSafeRegex } from "../shared/safe-regex";
import type { AnalysisResult, AsarEntry, SizeTreeNode } from "../shared/types";
import {
	addStringUsers,
	buildDiffOverview,
	buildDiffSection,
	buildHexSearchResult,
	buildLibraryGraphResult,
	buildPaginatedResult,
	DEFAULT_DIFF_BINARIES,
	DEFAULT_LIMIT,
	DETAIL_SECTION_NAMES,
	DIFF_PACKAGE,
	isPaginatedSection,
	nonNegativeInt,
	ok,
	parseHexPattern
} from "./format";

// Keep stdout clean for MCP protocol — redirect console to stderr
console.log = console.error;
console.info = console.error;
console.warn = console.error;

// ── Optional path confinement ────────────────────────────────────────

const allowRoot = process.env.APPINSPECT_ALLOW_ROOT;

function assertAllowed(filePath: string): void {
	if (!allowRoot) return;
	// The same answer whether the file exists or not, which is not for the client to know
	if (!isReallyInside(allowRoot, filePath)) {
		throw new Error(`Path outside APPINSPECT_ALLOW_ROOT: ${filePath}`);
	}
}

// ── Session management ──────────────────────────────────────────────

const sessions = new Map<string, AnalysisSession>();
let lastPath: string | null = null;

function getSession(filePath?: string): AnalysisSession {
	const key = filePath ?? lastPath;
	if (!key) throw new Error("No file loaded. Call analyse_file first.");
	const session = sessions.get(key);
	if (!session) throw new Error(`No session for ${key}. Call analyse_file first.`);
	if (!session.isExtractionPresent()) {
		throw new Error(`Cached extraction for ${key} was removed. Call analyse_file again.`);
	}
	return session;
}

/** Resolve an analysis result, optionally targeting a specific binary by index. */
async function resolveResult(filePath?: string, binary?: number): Promise<AnalysisResult> {
	const session = getSession(filePath);
	if (binary !== undefined) return session.resolveBinary(binary);
	const cached = session.getResult();
	if (!cached) throw new Error("No analysis result available.");
	return cached;
}

/** What each session was created from, to tell whether it still describes the file. */
const origins = new WeakMap<AnalysisSession, { fingerprint: string | null; arch: string }>();

const archKey = (preference: ArchPreference | null) => JSON.stringify(preference);

/** The most recent diff, so that paging through it does not repeat it. Only one is kept: they can be large. */
let lastDiff: { key: string; diff: Promise<VersionDiff> } | null = null;

/** Adds how to choose images of a dyld_shared_cache to an error about that. */
async function withImageHint<T>(run: () => Promise<T>): Promise<T> {
	try {
		return await run();
	} catch (err) {
		if (!(err instanceof ImageChoiceError)) throw err;
		throw new Error(
			`${err.message}\nPass images, an array of install paths or names such as ["UIKitCore"]. ` +
				"Call list_cache_images with the path of the dyld_shared_cache to find them."
		);
	}
}

async function getDiff(
	oldPath: string,
	newPath: string,
	arch: ArchPreference | null,
	images: string[] | undefined
): Promise<VersionDiff> {
	const describe = async (filePath: string) => {
		const current = await fingerprint(filePath);
		if (current === null) throw new Error(`File not found or not readable: ${filePath}`);
		return { filePath, fingerprint: current };
	};
	const old = await describe(oldPath);
	const next = oldPath === newPath ? old : await describe(newPath);
	const key = JSON.stringify([old, next, arch, images]);
	if (lastDiff?.key === key) return lastDiff.diff;

	// Sessions made here are not registered, so later calls see only what analyse_file loaded
	const open = async (side: typeof old): Promise<AnalysisSession> => {
		const existing = sessions.get(side.filePath);
		const origin = existing && origins.get(existing);
		const isSameArch = origin?.arch === archKey(null) || origin?.arch === archKey(arch);
		const hasImages = !images || JSON.stringify(existing?.getImages()) === JSON.stringify(images);
		if (
			existing &&
			isSameArch &&
			hasImages &&
			origin?.fingerprint === side.fingerprint &&
			existing.isExtractionPresent()
		) {
			return existing;
		}
		const session = new AnalysisSession();
		// One of the versions may lack an image that the other has
		session.setImages(images ?? [], { isLenient: true });
		await session.analyseFile(side.filePath, noop);
		return session;
	};
	const run = async () => {
		const oldSession = await open(old);
		const newSession = next === old ? oldSession : await open(next);
		return diffSessions(oldSession, newSession, { arch: arch ?? undefined });
	};
	const entry = { key, diff: run() };
	lastDiff = entry;
	try {
		return await entry.diff;
	} catch (err) {
		if (lastDiff === entry) lastDiff = null;
		throw err;
	}
}

const pathParam = z
	.string()
	.optional()
	.describe(
		"Path of the file to query (optional — defaults to the last analysed file). " +
			"Required when multiple files have been analysed in parallel."
	);

const binaryParam = nonNegativeInt
	.optional()
	.describe(
		"Index of the binary to target (from overview.ipa.binaries; defaults to the active binary). " +
			"Query any binary directly without switch_binary."
	);

const archParam = z
	.string()
	.optional()
	.describe(
		"Architecture slice to analyse from a fat binary (e.g. arm64, arm64e, arm64e.x1, x86_64, x86_64h). " +
			`One of: ${ARCH_NAMES.join(", ")}. Defaults to arm64 when present, otherwise the first slice.`
	);

const imagesParam = z
	.array(z.string())
	.optional()
	.describe(
		"Only for a dyld_shared_cache, which needs it: the libraries to open, each by install path or the end of " +
			'one, e.g. ["UIKitCore", "/usr/lib/libobjc.A.dylib"]. Each becomes a binary. list_cache_images finds them.'
	);

/** Resolve an arch name, or throw a helpful error for an unknown one. */
function resolveArch(arch?: string): ArchPreference | null {
	if (!arch) return null;
	const preference = parseArch(arch);
	if (!preference) {
		throw new Error(`Unknown architecture "${arch}". Supported: ${ARCH_NAMES.join(", ")}`);
	}
	return preference;
}

const noop = () => {};

/** Flatten an ASAR entry tree into its files, sorted by archive path. */
function flattenAsar(entries: AsarEntry[]): AsarEntry[] {
	const files: AsarEntry[] = [];
	const walk = (nodes: AsarEntry[]): void => {
		for (const node of nodes) {
			if (node.isDirectory) {
				if (node.children) walk(node.children);
			} else {
				files.push(node);
			}
		}
	};
	walk(entries);
	return files.sort((a, b) => a.path.localeCompare(b.path));
}

// ── Server setup ─────────────────────────────────────────────────────

const server = new McpServer({ name: "appinspect", version });

const maxBytesParam = z
	.number()
	.optional()
	.describe(
		`Max bytes to read (default: ${FILE_PREVIEW_BYTES}; capped at ${FILE_PREVIEW_FULL_BYTES / (1024 * 1024)} MB)`
	);

server.registerTool(
	"analyse_file",
	{
		description:
			"Analyse an iOS/macOS input: an IPA, Mach-O, DEB, .app bundle, .xcframework, " +
			"static library (.a; each object file becomes a binary), " +
			"a folder (scanned for Mach-O binaries, static libraries and .deb packages), " +
			"or a dyld_shared_cache (iOS and macOS system libraries; pass images to choose which). " +
			"A macOS Electron .app is analysed down to its app.asar archive too " +
			"(use list_asar and read_asar_file for its files). " +
			"Must be called before any other tool except diff_files and list_cache_images. Returns an overview summary " +
			"including source type, Mach-O header, build version, hardening flags, " +
			"and available binaries. The result is cached for the session — call " +
			"this once, then use the other tools to query the data. Multiple files " +
			"can be analysed in parallel; pass the file path to query tools to " +
			"target a specific analysis. Set `arch` to pick a slice from a fat " +
			"binary (defaults to arm64 when present). By default this reads any " +
			"local path the " +
			"client requests, running with your privileges; set APPINSPECT_ALLOW_ROOT " +
			"to confine reads to a directory tree.",
		inputSchema: {
			path: z.string().describe("Absolute path to the file to analyse"),
			images: imagesParam,
			arch: archParam
		}
	},
	async ({ path, images, arch }) => {
		assertAllowed(path);
		const session = new AnalysisSession();
		const preference = resolveArch(arch);
		if (preference) session.setPreferredArch(preference);
		session.setImages(images ?? []);
		origins.set(session, { fingerprint: await fingerprint(path), arch: archKey(preference) });
		const result = await withImageHint(() => session.analyseFile(path, noop));
		sessions.set(path, session);
		lastPath = path;
		return ok({ ...getSectionData(result, "overview"), errors: result.errors });
	}
);

server.registerTool(
	"list_cache_images",
	{
		description:
			"List the libraries in a dyld_shared_cache by install path, to choose those to pass to analyse_file or " +
			"diff_files as images. A cache holds thousands, so use filter. For a cache in several files, pass the " +
			"one without a number at the end of its name.",
		inputSchema: {
			path: z.string().describe("Absolute path to the dyld_shared_cache"),
			filter: z.string().optional().describe("Case-insensitive substring filter on the install path"),
			offset: nonNegativeInt.optional().describe("Images to skip (default: 0)"),
			limit: nonNegativeInt.optional().describe(`Max images to return (default: ${DEFAULT_LIMIT})`)
		}
	},
	async ({ path, filter = "", offset = 0, limit = DEFAULT_LIMIT }) => {
		assertAllowed(path);
		const lower = filter.toLowerCase();
		const images = listCacheImages(path).filter((image) => image.toLowerCase().includes(lower));
		return ok({ total: images.length, offset, limit, images: images.slice(offset, offset + limit) });
	}
);

server.registerTool(
	"get_overview",
	{
		description:
			"Get the analysis overview for a loaded file. Includes source type, " +
			"Mach-O header, build version, encryption info, hardening flags (null = not applicable), " +
			"Info.plist summary, team ID, UUID, detected frameworks, and hook " +
			"detection.",
		inputSchema: { binary: binaryParam, path: pathParam }
	},
	async ({ binary, path }) => {
		const cached = await resolveResult(path, binary);
		return ok({ ...getSectionData(cached, "overview"), errors: cached.errors });
	}
);

server.registerTool(
	"get_section",
	{
		description:
			"Get detailed data for a specific analysis section. When part of it could not be read, a second text " +
			"block lists the errors, so an empty result is not proof that there is nothing. Use filter, offset, " +
			"and limit for large sections (strings, symbols, objc, swift, libraries): they " +
			"apply to every list in the section (e.g. objc classes, categories and " +
			"protocols), and `totals` gives the matches per list, so raise offset until it " +
			"passes the largest. Swift conformances cover the returned types only. " +
			"objc and swift entries are large: list them with namesOnly, then get the ones you " +
			"need with names. " +
			"Sections: strings (embedded binary strings + localisation), " +
			"headers (Mach-O header + load commands), libraries (linked dylibs/" +
			"frameworks), symbols (exported/imported/local), objc (ObjC classes " +
			"with superclasses, methods, instance variables, and properties, plus " +
			"categories and protocols), swift (Swift nominal types with stored " +
			"properties, superclasses, protocols, method implementations with " +
			"addresses, protocol requirements, and protocol witness tables), " +
			"entitlements (parsed code-signing entitlements as entries, the " +
			"raw XML plist in raw when embedded, and in signing who signed it, the kind of " +
			"certificate, hardened runtime and provisioning profile), infoPlist " +
			"(Info.plist), electron (Electron version, fuses, ASAR header integrity " +
			"status (header hash only), " +
			"package.json, source maps, native addons), security (findings + hardening), " +
			"files (bundle file " +
			"tree), hooks (jailbreak hook detection), size (bytes per " +
			"segment/section and per module — Swift module, C++ namespace, ObjC " +
			"class prefix, C library — attributed from symbols and function starts).",
		inputSchema: {
			section: z.enum(DETAIL_SECTION_NAMES).describe("Section to retrieve"),
			filter: z
				.string()
				.optional()
				.describe(
					"Case-insensitive substring filter on primary field: " +
						"value (strings), key or value (localisation), name or demangled name (symbols), " +
						"name (objc/libraries; categories also match their class name), " +
						"fullName, method name or method symbol (swift types), fullName (swift protocols)"
				),
			offset: nonNegativeInt
				.optional()
				.describe("Items to skip in each list (default: 0). strings/symbols/objc/swift/libraries only."),
			limit: nonNegativeInt
				.optional()
				.describe(
					`Max items to return from each list (default: ${DEFAULT_LIMIT}). ` +
						"strings/symbols/objc/swift/libraries only."
				),
			names: z
				.array(z.string())
				.optional()
				.describe(
					"Return only entries with exactly these names, as namesOnly lists them; a class name also " +
						"returns its categories. objc/swift only."
				),
			namesOnly: z
				.boolean()
				.optional()
				.describe(
					'Return names in place of full entries, categories as "Class (Category)" (default: false). ' +
						"objc/swift only."
				),
			references: z
				.boolean()
				.optional()
				.describe("Add usedBy to each string: the functions whose code refers to it (default: false)."),
			binary: binaryParam,
			path: pathParam
		}
	},
	async ({ section, filter, offset, limit, names, namesOnly, references, binary, path }) => {
		if ((names || namesOnly) && section !== "objc" && section !== "swift") {
			throw new Error(`names and namesOnly apply to the objc and swift sections, not ${section}.`);
		}
		const cached = await resolveResult(path, binary);
		const data = getSectionData(cached, section);
		const errors = getSectionErrors(cached, section);
		// Apart from the data, which is a list for some sections
		const withErrors = (result: unknown) => ({
			content: [...ok(result).content, ...(errors.length > 0 ? ok({ errors }).content : [])]
		});

		if (isPaginatedSection(section)) {
			const page = buildPaginatedResult(data, section, filter, offset, limit, { names, namesOnly });
			if (section !== "strings" || !references) return withErrors(page);
			return withErrors(addStringUsers(page, await getSession(path).getStringReferences(binary)));
		}

		return withErrors(data);
	}
);

server.registerTool(
	"search",
	{
		description:
			"Search across all binaries in the loaded container (main binary, " +
			"frameworks, extensions) for a query string. Returns an array of matches with " +
			"binary name and index, then a second text block with the total match count " +
			"and the offset and limit used.",
		inputSchema: {
			query: z.string().describe("Search query"),
			section: z
				.enum(SEARCHABLE_SECTIONS)
				.describe(
					"Section to search (objc matches class names and, from 2 characters, method selectors, given as " +
						"-[Class method:]; with a [ in the query, that whole name is matched)"
				),
			isRegex: z.boolean().optional().describe("Treat query as regex (default: false)"),
			caseSensitive: z.boolean().optional().describe("Case-sensitive match (default: false)"),
			offset: nonNegativeInt.optional().describe("Matches to skip (default: 0)"),
			limit: nonNegativeInt.optional().describe(`Max matches to return (default: ${DEFAULT_LIMIT})`),
			path: pathParam
		}
	},
	async ({ query, section, isRegex, caseSensitive, offset = 0, limit = DEFAULT_LIMIT, path }) => {
		const session = getSession(path);
		if (isRegex && !compileSafeRegex(query)) {
			throw new Error(
				"Regex is invalid or could backtrack catastrophically (e.g. a repeated group that itself repeats). " +
					"Simplify it, or search for a plain substring."
			);
		}
		const results = await session.searchAllBinaries(query, section, noop, isRegex, caseSensitive);
		const page = results.slice(offset, offset + limit);
		return {
			content: [
				...ok(page).content,
				...ok({ total: results.length, offset, limit, returned: page.length }).content
			]
		};
	}
);

server.registerTool(
	"get_endpoints",
	{
		description:
			"What the app connects or links to, and how others open it: URLs in the active binary's strings and in the " +
			"bundle's text files (JS, plists, configs, app.asar), sorted by host, then the URL schemes it registers " +
			"(kind 'scheme') and its associated domains (kind 'domain'). Each URL is listed once, with the offset of " +
			"its string or the file it is in as source. XML namespaces, licence links and the like are left out. " +
			"A host such as %@ is only known when the app runs.",
		inputSchema: {
			filter: z.string().optional().describe("Case-insensitive substring to match against the URL or host"),
			offset: nonNegativeInt.optional().describe("Endpoints to skip (default: 0)"),
			limit: nonNegativeInt.optional().describe(`Max endpoints to return (default: ${DEFAULT_LIMIT})`),
			path: pathParam
		}
	},
	async ({ filter = "", offset = 0, limit = DEFAULT_LIMIT, path }) => {
		const lower = filter.toLowerCase();
		const matching = getSession(path)
			.getEndpoints()
			.filter(({ value, host }) => value.toLowerCase().includes(lower) || host?.includes(lower));
		const endpoints = matching.slice(offset, offset + limit);
		return ok({ total: matching.length, offset, limit, returned: endpoints.length, endpoints });
	}
);

server.registerTool(
	"get_size_tree",
	{
		description:
			"Bundle contents as a size tree (what the desktop app's Size > Blocks treemap " +
			"shows): every file in the bundle — for XCFrameworks, the active slice's " +
			".framework as embedded in an app, so Headers, PrivateHeaders, Modules " +
			"(.swiftmodule/.modulemap) and .tbd stubs are left out and listed in the " +
			"root's `excluded` — with the active binary split into its modules (kind " +
			"'module') and the bytes no module owns (kind 'overhead'). Core ML models " +
			"(.mlmodelc/.mlpackage/.mlmodel) are single 'mlmodel' leaves. Children are " +
			"sorted by size, descending.",
		inputSchema: {
			maxDepth: nonNegativeInt.optional().describe("Levels of children to include below the root (default: 3)"),
			path: pathParam
		}
	},
	async ({ maxDepth = 3, path }) => {
		const prune = (node: SizeTreeNode, depth: number): SizeTreeNode => {
			if (!node.children) return node;
			if (depth >= maxDepth) {
				const { children, ...rest } = node;
				return { ...rest, childCount: children.length } as SizeTreeNode;
			}
			return { ...node, children: node.children.map((c) => prune(c, depth + 1)) };
		};
		return ok(prune(getSession(path).getSizeTree(), 0));
	}
);

server.registerTool(
	"export_headers",
	{
		description:
			"Write Objective-C headers (.h) for the classes, categories and protocols of every binary in the loaded " +
			"container, or of one, to a directory on disk, with a folder per binary. Creates the directory as needed " +
			"and overwrites existing files. Returns the headers written per binary; `skipped` says why a binary has " +
			"none, e.g. because it is encrypted. For single classes, use get_section with section objc and names.",
		inputSchema: {
			outputDir: z.string().describe("Absolute directory to write the folders into"),
			binary: nonNegativeInt
				.optional()
				.describe("Index of the only binary to export (from overview.ipa.binaries; default: all)"),
			path: pathParam
		}
	},
	async ({ outputDir, binary, path }) => {
		const binaries = await exportHeaderFolders(getSession(path), outputDir, noop, binary);
		return ok({ outputDir, headers: binaries.reduce((sum, { headers }) => sum + headers, 0), binaries });
	}
);

server.registerTool(
	"read_file",
	{
		description:
			"Read a file of the loaded container, such as a plist, script or configuration file, by its path from " +
			"the files section or relative to the bundle (as in the source of findings and endpoints). Only files " +
			"inside the opened file can be read. Text is returned as is and binary plists as XML; images and other " +
			"binary files return metadata only. For files in an app.asar, use read_asar_file.",
		inputSchema: {
			file: z.string().describe("Path of the file, absolute or relative to the bundle"),
			maxBytes: maxBytesParam,
			path: pathParam
		}
	},
	async ({ file, maxBytes = FILE_PREVIEW_BYTES, path }) => {
		const content = getSession(path).readWorkspaceFile(file, maxBytes);
		if (!content) throw new Error(`Could not read ${file}. It has to be a file inside the one that is open.`);
		return ok(content);
	}
);

server.registerTool(
	"list_asar",
	{
		description:
			"List the files inside an Electron app.asar archive (see the electron " +
			"section for fuses, integrity and package.json). Returns a flat list of " +
			"files sorted by archive path, with optional path filtering and pagination. " +
			"Empty when the analysed input is not an Electron bundle with a readable archive.",
		inputSchema: {
			filter: z.string().optional().describe("Case-insensitive substring filter on the archive path"),
			offset: nonNegativeInt.optional().describe("Files to skip (default: 0)"),
			limit: nonNegativeInt
				.max(1000)
				.optional()
				.describe(`Max files to return (default: ${DEFAULT_LIMIT}, max 1000)`),
			path: pathParam
		}
	},
	async ({ filter, offset = 0, limit = DEFAULT_LIMIT, path }) => {
		const all = flattenAsar(getSession(path).getAsarTree()).map((entry) => ({
			path: entry.path,
			size: entry.size,
			unpacked: entry.unpacked === true
		}));
		const lower = filter?.toLowerCase();
		const filtered = lower ? all.filter((file) => file.path.toLowerCase().includes(lower)) : all;
		return ok({ total: filtered.length, offset, limit, files: filtered.slice(offset, offset + limit) });
	}
);

server.registerTool(
	"read_asar_file",
	{
		description:
			"Read a file from an Electron app.asar archive by archive-relative path " +
			`(from list_asar). Text entries return their text (up to maxBytes, capped at ${
				FILE_PREVIEW_FULL_BYTES / (1024 * 1024)
			} MB); image ` +
			'entries return kind: "image" metadata without image bytes, and other ' +
			"binary entries return metadata only. Use extract_asar to write the whole " +
			"archive to disk.",
		inputSchema: {
			file: z.string().describe("Archive-relative path, e.g. from list_asar"),
			maxBytes: maxBytesParam,
			path: pathParam
		}
	},
	async ({ file, maxBytes = FILE_PREVIEW_BYTES, path }) => {
		const content = getSession(path).readAsarFile(file, maxBytes);
		if (!content) throw new Error(`Could not read ${file} from app.asar.`);
		return ok(content);
	}
);

server.registerTool(
	"extract_asar",
	{
		description:
			"Extract every file from an Electron app.asar archive into a directory on " +
			"disk, preserving the archive's paths. Packed entries are streamed from the " +
			"archive, unpacked entries are copied from the `.unpacked` sibling directory, " +
			"and links are written as regular files containing their target's data. " +
			"Creates the directory as needed and overwrites existing files. Entries that " +
			"cannot be written are reported in `skipped` rather than aborting.",
		inputSchema: {
			outputDir: z.string().describe("Absolute directory to extract the archive into"),
			path: pathParam
		}
	},
	async ({ outputDir, path }) => {
		const session = getSession(path);
		if (!session.hasAsarArchive()) {
			throw new Error("No readable app.asar archive in the analysed input.");
		}
		const result = session.exportAsar(outputDir);
		return ok({ outputDir, ...result });
	}
);

server.registerTool(
	"switch_binary",
	{
		description:
			"Switch the active binary within the loaded container (e.g. a framework " +
			"or app extension), so subsequent calls default to it. Use get_overview " +
			"to see available binaries and their indices in overview.ipa.binaries. " +
			"Pass `arch` to switch the architecture slice at the same time. " +
			"To query one binary without changing the active one, pass the `binary` " +
			"parameter to get_overview, get_section, read_hex, or search_hex instead.",
		inputSchema: {
			binaryIndex: nonNegativeInt.describe("Index of the binary (from overview.ipa.binaries)"),
			arch: archParam,
			path: pathParam
		}
	},
	async ({ binaryIndex, arch, path }) => {
		const session = getSession(path);
		const preference = resolveArch(arch);
		const result = await session.analyseBinary(binaryIndex, noop, preference?.cpuType, preference?.cpuSubtype);
		return ok({ ...getSectionData(result, "overview"), errors: result.errors });
	}
);

server.registerTool(
	"read_hex",
	{
		description:
			"Read raw hex bytes from a binary (the active one unless `binary` is set) at a given offset. " +
			"Returns formatted hex dump or raw byte array. Use for inspecting " +
			"raw binary content at specific offsets (e.g. segment/section data). " +
			"Max 65536 bytes per request.",
		inputSchema: {
			offset: nonNegativeInt.describe("Byte offset within the binary (e.g. segment fileoff or section offset)"),
			length: nonNegativeInt.max(65536).optional().describe("Number of bytes to read (max 65536, default 256)"),
			format: z
				.enum(["raw", "hexdump"])
				.optional()
				.describe("Output format: 'hexdump' returns formatted text (default), 'raw' returns byte array"),
			binary: binaryParam,
			path: pathParam
		}
	},
	async ({ offset, length, format, binary, path }) => {
		const session = getSession(path);
		const len = length ?? 256;
		const result =
			binary !== undefined ? await session.readHexForBinary(binary, offset, len) : session.readHex(offset, len);
		if (!result) throw new Error("No binary loaded or offset out of range.");

		if ((format ?? "hexdump") === "hexdump") {
			return ok({
				offset: result.offset,
				length: result.length,
				fileSize: result.fileSize,
				hexdump: formatHexdump(result.data, result.offset)
			});
		}

		return ok(result);
	}
);

server.registerTool(
	"get_library_graph",
	{
		description:
			"Dependency graph across all binaries in the loaded container: nodes (binaries " +
			"and the libraries they link) and edges (which binary links which library, " +
			"weak or strong). Optionally narrow to one library category.",
		inputSchema: {
			category: z
				.enum(["system", "framework", "swift", "embedded"])
				.optional()
				.describe(
					"Only keep library nodes in this category, plus the edges that touch them " +
						"and those edges' other endpoints"
				),
			path: pathParam
		}
	},
	async ({ category, path }) => {
		const graph = await getSession(path).getLibraryGraph();
		return ok(buildLibraryGraphResult(graph, category));
	}
);

server.registerTool(
	"search_hex",
	{
		description:
			"Search a binary for a byte pattern and return the file offsets of matches " +
			"(use read_hex to inspect them). Pattern is hex or an ASCII/UTF-8 string " +
			'with a "text:" prefix. Max 10000 matches.',
		inputSchema: {
			pattern: z
				.string()
				.describe(
					'Byte pattern as hex (e.g. "de ad be ef" or "deadbeef"; spaces allowed), max 256 ' +
						'bytes. Use "text:" prefix for an ASCII/UTF-8 string, e.g. "text:Bearer ".'
				),
			regionOffset: nonNegativeInt.optional().describe("Start offset of the region (default 0)"),
			regionSize: nonNegativeInt.optional().describe("Region size in bytes (default: whole file)"),
			caseInsensitive: z.boolean().optional().describe("Match ASCII letters case-insensitively (default false)"),
			binary: binaryParam,
			path: pathParam
		}
	},
	async ({ pattern, regionOffset = 0, regionSize, caseInsensitive, binary, path }) => {
		const bytes = parseHexPattern(pattern);
		const session = getSession(path);
		const index = binary ?? session.getActiveBinaryIndex();
		const result = await session.searchHexForBinary(index, regionOffset, regionSize, bytes, caseInsensitive);
		if (!result) throw new Error("No binary loaded.");
		return ok(
			buildHexSearchResult(
				{ index, name: result.binaryName },
				result.regionOffset,
				result.regionSize,
				bytes,
				result.matches,
				MAX_HEX_MATCHES
			)
		);
	}
);

server.registerTool(
	"diff_files",
	{
		description:
			"Compare two versions of an app or binary (any input analyse_file takes). Neither has to be " +
			"analysed first, and the file other tools default to stays the same. " +
			"Call it without section for an overview: both versions, the number of changes in each section " +
			"of the package and of each binary, what limits the comparison, and binaries added or removed. " +
			"Then pass a section to list its changes, grouped by binary. overview, strings " +
			`and security can describe both the package (shown as "${DIFF_PACKAGE}"; its strings are the localised ones) ` +
			"and each binary; infoPlist, electron and files describe the package only. " +
			"Each item has a change: added, removed, changed (before and after hold the values), " +
			"renamed (likely the same entry under another name, given in oldName) or unpaired (renamed, but which " +
			"of oldNames became which of newNames is unknown). members holds the differences inside a type. " +
			"An item with a count stands for that many entries: counts add those up, total is the number of items. " +
			"Items with isExpected differ in every build. Addresses, offsets and order are not compared. " +
			"hasDifferences is also true when nothing is counted but the bytes of a binary differ.",
		inputSchema: {
			oldPath: z.string().describe("Absolute path to the older version"),
			newPath: z.string().describe("Absolute path to the newer version"),
			images: imagesParam,
			section: z
				.enum(SECTION_NAMES)
				.optional()
				.describe("Section to list the changes of (omit for the overview)"),
			filter: z
				.string()
				.optional()
				.describe(
					"Case-insensitive substring filter on the names of items and their members, old and new, " +
						"and on mangled symbol names. Needs section."
				),
			change: z.enum(DIFF_CHANGES).optional().describe("Only items with this kind of change. Needs section."),
			binary: z
				.string()
				.optional()
				.describe(
					"Only this binary, by its path as the overview gives it (binary) or by a name only it has. " +
						`"${DIFF_PACKAGE}" for the package itself.`
				),
			offset: nonNegativeInt
				.optional()
				.describe("Items to skip, or binaries in the overview (default: 0). Continue from nextOffset."),
			limit: nonNegativeInt
				.optional()
				.describe(
					`Max items to return (default: ${DEFAULT_LIMIT}), or binaries in the overview (default: ` +
						`${DEFAULT_DIFF_BINARIES}). A page of large items ends sooner.`
				),
			arch: z
				.string()
				.optional()
				.describe(
					`Architecture slice to compare. One of: ${ARCH_NAMES.join(", ")}. ` +
						"Defaults to arm64 when both have it, otherwise one they share."
				)
		}
	},
	async ({ oldPath, newPath, images, section, filter, change, binary, offset, limit, arch }) => {
		assertAllowed(oldPath);
		assertAllowed(newPath);
		if (!section && (filter !== undefined || change)) {
			throw new Error("filter and change apply to the items of a section. Pass section too.");
		}
		const diff = await withImageHint(() => getDiff(oldPath, newPath, resolveArch(arch), images));
		return ok(
			section
				? buildDiffSection(diff, section, { filter, change, binary, offset, limit })
				: buildDiffOverview(diff, { binary, offset, limit })
		);
	}
);

// Clean up stale cache entries on startup and exit
pruneCache();
process.on("exit", () => pruneCache());

const transport = new StdioServerTransport();
await server.connect(transport);
