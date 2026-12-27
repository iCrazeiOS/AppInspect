import * as fs from "node:fs";
import * as path from "node:path";
import { errorMessage } from "../../shared/error";
import { isMachOFile } from "../parser/macho";
import { parsePlistBuffer } from "../parser/plist";
import { readDirSorted } from "../util/read-dir";
import { removeEscapingSymlinks, safeJoin } from "../util/safe-path";
import { runSystemTool } from "../util/system-exec";

export interface BinaryInfo {
	name: string;
	path: string;
	type: "main" | "app" | "framework" | "extension" | "object";
}

export interface ExtractionResult {
	success: true;
	extractedDir: string;
}

export interface ExtractionError {
	success: false;
	error: string;
}

/**
 * Extract an IPA file (ZIP archive) to a destination directory.
 * Uses async system tools so the main thread stays responsive. Fails once `signal` is aborted.
 */
export async function extractIPA(
	ipaPath: string,
	destDir: string,
	signal?: AbortSignal
): Promise<ExtractionResult | ExtractionError> {
	try {
		// Ensure destDir exists
		fs.mkdirSync(destDir, { recursive: true });

		const result = await extractWithSystem(ipaPath, destDir, signal);
		// Archive-supplied symlinks must not survive into the analysis phase,
		// where discovery reads paths that follow links. Remove any that escape
		// the extraction directory (broken ones included) and keep analysing.
		if (result.success && removeEscapingSymlinks(destDir) > 0) {
			console.warn("[IPA] Removed symlinks escaping the extraction directory");
		}
		return result;
	} catch (err) {
		const message = errorMessage(err);
		return { success: false, error: `Failed to extract IPA: ${message}` };
	}
}

/** Windows `tar.exe` receives argv through the ANSI code page, mangling non-ASCII paths. */
function hasNonAscii(p: string): boolean {
	return [...p].some((ch) => (ch.codePointAt(0) ?? 0) > 0x7f);
}

function psLiteral(value: string): string {
	return value.replace(/'/g, "''");
}

async function extractWithSystem(
	ipaPath: string,
	destDir: string,
	signal: AbortSignal | undefined
): Promise<ExtractionResult | ExtractionError> {
	const args: string[] = [];
	let cmd: string;
	let okExitCodes: number[] | undefined;

	// windows with non ascii paths
	if (process.platform === "win32" && (hasNonAscii(ipaPath) || hasNonAscii(destDir))) {
		// bsdtar's ANSI argv conversion cannot open Unicode paths. Fall back
		// to .NET's ZIP extractor, which handles them natively.
		cmd = path.join(
			process.env.SYSTEMROOT ?? "C:\\Windows",
			"System32",
			"WindowsPowerShell",
			"v1.0",
			"powershell.exe"
		);
		args.push(
			"-NoProfile",
			"-NonInteractive",
			"-Command",
			`Add-Type -AssemblyName System.IO.Compression.FileSystem; ` +
				`[System.IO.Compression.ZipFile]::ExtractToDirectory('${psLiteral(ipaPath)}', '${psLiteral(destDir)}')`
		);
	}
	// windows with ascii paths
	else if (process.platform === "win32") {
		// bsdtar ships in System32 (Windows 10 1803+) and reads ZIP archives
		// directly — no PowerShell startup or .NET decompression on the path.
		cmd = path.join(process.env.SYSTEMROOT ?? "C:\\Windows", "System32", "tar.exe");
		args.push("xf", ipaPath, "-C", destDir);
	}
	// normal operating systems
	else {
		cmd = "unzip";
		args.push("-o", "-q", ipaPath, "-d", destDir);
		// Extracted, with warnings such as junk before the first entry
		okExitCodes = [1];
	}

	try {
		await runSystemTool(cmd, args, { timeoutMs: 120000, okExitCodes, signal });
		return { success: true, extractedDir: destDir };
	} catch (err) {
		const message = errorMessage(err);
		return { success: false, error: `Failed to extract IPA: ${message}` };
	}
}

/**
 * Discover the .app bundle inside an extracted IPA's Payload directory.
 * Returns the absolute path to the .app directory, or null if not found.
 */
export function discoverAppBundle(extractedDir: string): string | null {
	const payloadDir = path.join(extractedDir, "Payload");

	if (!fs.existsSync(payloadDir)) {
		return null;
	}

	try {
		const entries = readDirSorted(payloadDir);
		for (const entry of entries) {
			if (entry.isDirectory() && entry.name.endsWith(".app")) {
				return path.join(payloadDir, entry.name);
			}
		}
	} catch {
		return null;
	}

	return null;
}

/** Add binary only if its real path hasn't been seen (skips symlink duplicates). */
function addBinary(info: BinaryInfo, binaries: BinaryInfo[], seenRealPaths: Set<string>): void {
	try {
		const realPath = fs.realpathSync(info.path);
		if (seenRealPaths.has(realPath)) return;
		seenRealPaths.add(realPath);
	} catch {
		/* add anyway if resolve fails */
	}
	binaries.push(info);
}

/**
 * Mach-O executable of a nested bundle, flat or with a macOS `Contents/`. Info.plist
 * names it; the folder name is the fallback. The plist is untrusted, so a name that
 * leaves the bundle is ignored.
 */
function findBundleExecutable(bundleDir: string): string | null {
	const contentsDir = path.join(bundleDir, "Contents");
	const isNested = fs.existsSync(contentsDir);
	const execName = readCFBundleExecutable(path.join(isNested ? contentsDir : bundleDir, "Info.plist"));
	const folderName = path.basename(bundleDir, path.extname(bundleDir));

	for (const name of [execName, folderName]) {
		if (name === null) continue;
		for (const relPath of isNested ? [path.join("Contents", "MacOS", name), name] : [name]) {
			const candidate = safeJoin(bundleDir, relPath);
			if (candidate !== null && isMachOFile(candidate)) return candidate;
		}
	}
	return null;
}

/** Add the plug-ins and app extensions (including ExtensionKit ones) under a bundle's contents directory. */
function addExtensions(contentsDir: string, binaries: BinaryInfo[], seenRealPaths: Set<string>): void {
	for (const dirName of ["PlugIns", "Extensions"]) {
		const extensionsDir = path.join(contentsDir, dirName);
		let entries: fs.Dirent[];
		try {
			entries = readDirSorted(extensionsDir);
		} catch {
			continue;
		}
		for (const entry of entries) {
			if (!entry.isDirectory() || !/\.(?:appex|bundle)$/.test(entry.name)) continue;
			const executable = findBundleExecutable(path.join(extensionsDir, entry.name));
			if (!executable) continue;
			const name = path.basename(entry.name, path.extname(entry.name));
			addBinary({ name, path: executable, type: "extension" }, binaries, seenRealPaths);
		}
	}
}

/** Add the Watch apps and App Clips embedded in an iOS app, each with its own frameworks and extensions. */
function addEmbeddedApps(appBundlePath: string, binaries: BinaryInfo[], seenRealPaths: Set<string>): void {
	for (const dirName of ["Watch", "AppClips"]) {
		const appsDir = path.join(appBundlePath, dirName);
		let entries: fs.Dirent[];
		try {
			entries = readDirSorted(appsDir);
		} catch {
			continue;
		}
		for (const entry of entries) {
			if (!entry.isDirectory() || !entry.name.endsWith(".app")) continue;
			const appName = path.basename(entry.name, ".app");
			for (const binary of discoverBinaries(path.join(appsDir, entry.name))) {
				const embedded: BinaryInfo =
					binary.type === "main"
						? { ...binary, name: appName, type: "app" }
						: { ...binary, name: `${appName}/${binary.name}` };
				addBinary(embedded, binaries, seenRealPaths);
			}
		}
	}
}

/**
 * Discover binaries in an app bundle: the main executable, frameworks in Frameworks/,
 * app extensions in PlugIns/ and Extensions/, and embedded Watch apps and App Clips.
 */
export function discoverBinaries(appBundlePath: string): BinaryInfo[] {
	const binaries: BinaryInfo[] = [];
	const seenRealPaths = new Set<string>();

	// Info.plist names the executable iOS launches; re-signed bundles rename it,
	// so the folder name is only a fallback.
	const appName = path.basename(appBundlePath, ".app");
	const execName = readCFBundleExecutable(path.join(appBundlePath, "Info.plist")) ?? appName;
	const mainBinaryPath =
		[execName, appName]
			.map((name) => safeJoin(appBundlePath, name))
			.find((candidate) => candidate !== null && isMachOFile(candidate)) ?? null;

	if (mainBinaryPath) {
		addBinary(
			{
				name: path.basename(mainBinaryPath),
				path: mainBinaryPath,
				type: "main"
			},
			binaries,
			seenRealPaths
		);
	}

	// Remaining Mach-O files at the bundle root — helper executables and dylibs
	// the Info.plist does not name (obfuscated bundles hide their payload there).
	try {
		for (const name of fs.readdirSync(appBundlePath).sort()) {
			const fullPath = path.join(appBundlePath, name);
			if (fullPath === mainBinaryPath || !isMachOFile(fullPath)) continue;
			addBinary(
				{
					name,
					path: fullPath,
					type: "framework"
				},
				binaries,
				seenRealPaths
			);
		}
	} catch {
		// Ignore errors reading the bundle root
	}

	// Discover frameworks and dylibs in Frameworks/
	const frameworksDir = path.join(appBundlePath, "Frameworks");
	if (fs.existsSync(frameworksDir)) {
		try {
			const entries = readDirSorted(frameworksDir);
			for (const entry of entries) {
				if (entry.isDirectory() && entry.name.endsWith(".framework")) {
					const frameworkBinaryPath = findBundleExecutable(path.join(frameworksDir, entry.name));
					if (!frameworkBinaryPath) continue;
					addBinary(
						{
							name: path.basename(entry.name, ".framework"),
							path: frameworkBinaryPath,
							type: "framework"
						},
						binaries,
						seenRealPaths
					);
				} else if (entry.isFile() && entry.name.endsWith(".dylib")) {
					const dylibPath = path.join(frameworksDir, entry.name);
					if (!isMachOFile(dylibPath)) continue;
					addBinary(
						{
							name: entry.name,
							path: dylibPath,
							type: "framework"
						},
						binaries,
						seenRealPaths
					);
				}
			}
		} catch {
			// Ignore errors reading frameworks directory
		}
	}

	addExtensions(appBundlePath, binaries, seenRealPaths);
	addEmbeddedApps(appBundlePath, binaries, seenRealPaths);

	return binaries;
}

/**
 * Detect whether a .app bundle uses macOS layout (Contents/MacOS/)
 * or iOS layout (flat, binary at root of .app).
 */
export function isMacOSAppBundle(appBundlePath: string): boolean {
	return fs.existsSync(path.join(appBundlePath, "Contents", "MacOS"));
}

/**
 * Resolve the real bundle inside the wrapper macOS creates when installing an
 * iOS app on Apple silicon: `Name.app/Wrapper/Name.app`, also reachable through
 * the `WrappedBundle` symlink. The outer directory holds no `Contents/` and no
 * binary of its own, so discovery has to look inside the wrapper.
 *
 * Returns the inner bundle, or null when `appBundlePath` is not a wrapper.
 */
export function resolveWrappedAppBundle(appBundlePath: string): string | null {
	// A flat iOS bundle or a macOS bundle has its own contents at the root.
	if (fs.existsSync(path.join(appBundlePath, "Contents"))) return null;

	let root: string;
	try {
		// Compare against the resolved root so /var vs /private/var (macOS) and
		// symlinked install locations do not look like escapes.
		root = fs.realpathSync(appBundlePath);
	} catch {
		return null;
	}

	const candidates: string[] = [];

	// `WrappedBundle` is a symlink pointing at the inner .app
	try {
		candidates.push(fs.realpathSync(path.join(appBundlePath, "WrappedBundle")));
	} catch {
		/* fall back to the Wrapper directory */
	}

	try {
		const wrapperDir = path.join(appBundlePath, "Wrapper");
		for (const entry of readDirSorted(wrapperDir)) {
			if (entry.isDirectory() && entry.name.endsWith(".app")) {
				candidates.push(path.join(wrapperDir, entry.name));
			}
		}
	} catch {
		/* no wrapper directory */
	}

	for (const candidate of candidates) {
		// Keep the resolved bundle inside the opened directory: the symlink and
		// directory names come from the bundle itself.
		let resolved: string;
		try {
			resolved = fs.realpathSync(candidate);
		} catch {
			continue;
		}
		const rel = path.relative(root, resolved);
		if (rel === "" || rel.startsWith("..") || path.isAbsolute(rel)) continue;
		if (!resolved.endsWith(".app")) continue;
		try {
			if (fs.statSync(resolved).isDirectory()) return resolved;
		} catch {
			/* missing or unreadable */
		}
	}

	return null;
}

/**
 * Read CFBundleExecutable from an Info.plist (handles both binary and XML format).
 */
function readCFBundleExecutable(plistPath: string): string | null {
	try {
		const buf = fs.readFileSync(plistPath);
		const parsed = parsePlistBuffer(buf);
		if (typeof parsed.CFBundleExecutable === "string") {
			return parsed.CFBundleExecutable;
		}
	} catch {
		// ignore
	}
	return null;
}

/**
 * Discover binaries in a macOS .app bundle.
 * macOS layout: Contents/MacOS/<binary>, Contents/Frameworks/, Contents/PlugIns/, Contents/Extensions/
 */
export function discoverMacOSBinaries(appBundlePath: string): BinaryInfo[] {
	const binaries: BinaryInfo[] = [];
	const seenRealPaths = new Set<string>();

	const contentsDir = path.join(appBundlePath, "Contents");
	const macosDir = path.join(contentsDir, "MacOS");

	// Get executable name from Info.plist (supports binary and XML plists)
	const plistPath = path.join(contentsDir, "Info.plist");
	const execName = readCFBundleExecutable(plistPath) ?? path.basename(appBundlePath, ".app");

	// All Mach-O files in Contents/MacOS/ — the main executable plus helpers
	if (fs.existsSync(macosDir)) {
		try {
			const entries = readDirSorted(macosDir);
			for (const entry of entries) {
				if (!entry.isFile()) continue;
				const fullPath = path.join(macosDir, entry.name);
				if (!isMachOFile(fullPath)) continue;

				addBinary(
					{
						name: entry.name,
						path: fullPath,
						type: entry.name === execName ? "main" : "framework"
					},
					binaries,
					seenRealPaths
				);
			}
		} catch {
			/* ignore */
		}

		// Ensure the main binary is first in the list
		const mainIdx = binaries.findIndex((b) => b.type === "main");
		if (mainIdx > 0) {
			const [main] = binaries.splice(mainIdx, 1);
			binaries.unshift(main!);
		}
	}

	// Frameworks in Contents/Frameworks/
	const frameworksDir = path.join(contentsDir, "Frameworks");
	if (fs.existsSync(frameworksDir)) {
		try {
			const entries = readDirSorted(frameworksDir);
			for (const entry of entries) {
				const fullEntryPath = path.join(frameworksDir, entry.name);

				if (entry.isDirectory() && entry.name.endsWith(".framework")) {
					const fwName = path.basename(entry.name, ".framework");
					// macOS frameworks: Versions/Current/<name>, Versions/A/<name>, or flat <name>
					const candidates = [
						path.join(fullEntryPath, "Versions", "Current", fwName),
						path.join(fullEntryPath, fwName)
					];
					// Also check Versions/<letter>/<name> for versioned frameworks
					try {
						const versionsDir = path.join(fullEntryPath, "Versions");
						if (fs.existsSync(versionsDir)) {
							const vEntries = fs.readdirSync(versionsDir).sort();
							for (const v of vEntries) {
								if (v !== "Current") {
									candidates.push(path.join(versionsDir, v, fwName));
								}
							}
						}
					} catch {
						/* ignore */
					}

					for (const candidate of candidates) {
						try {
							if (fs.existsSync(candidate) && fs.statSync(candidate).isFile() && isMachOFile(candidate)) {
								addBinary(
									{ name: fwName, path: candidate, type: "framework" },
									binaries,
									seenRealPaths
								);
								break;
							}
						} catch {
							/* ignore */
						}
					}
				} else if (entry.isFile() && entry.name.endsWith(".dylib")) {
					// Loose dylibs in Frameworks/
					if (isMachOFile(fullEntryPath)) {
						addBinary(
							{ name: entry.name, path: fullEntryPath, type: "framework" },
							binaries,
							seenRealPaths
						);
					}
				}
			}
		} catch {
			/* ignore */
		}
	}

	addExtensions(contentsDir, binaries, seenRealPaths);

	return binaries;
}
