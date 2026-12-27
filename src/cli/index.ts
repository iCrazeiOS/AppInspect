#!/usr/bin/env bun

/**
 * AppInspect CLI
 *
 * Standalone headless entry point. Analyses a file and emits the full result
 * as JSON or the security findings as SARIF 2.1.0, or compares two versions of
 * one. Imports the analysis layer directly — no Electron dependency.
 */

import * as fs from "node:fs";
import { version } from "../../package.json";
import {
	AnalysisSession,
	diffSessions,
	ImageChoiceError,
	listCacheImages,
	sectionsForDiff
} from "../main/analysis/orchestrator";
import { formatDiffLines } from "../main/export/diff-text";
import { exportHeaderFolders } from "../main/export/header-folders";
import { exportAnalysisChunks } from "../main/export/json";
import { exportSarif, findingsAtOrAbove } from "../main/export/sarif";
import { gatherChunks, writeFileChunks } from "../main/util/write-chunks";
import type { ArchPreference } from "../shared/arch";
import { ARCH_NAMES, parseArch } from "../shared/arch";
import { printable } from "../shared/diff-format";
import { errorMessage } from "../shared/error";
import { formatCount } from "../shared/format";
import { SECTION_NAMES, type SectionName } from "../shared/ipc-types";
import { jsonChunks } from "../shared/json";
import type { AnalysisResult } from "../shared/types";

const FAIL_ON_LEVELS = ["critical", "warning", "info", "none"] as const;

type FailOn = (typeof FAIL_ON_LEVELS)[number];
type OutputFormat = "json" | "sarif" | "text";

export interface CliOptions {
	file?: string;
	/** Newer version to compare `file` with; set for the diff command only. */
	newFile?: string;
	command: "analyse" | "diff" | "headers" | "images";
	format: OutputFormat;
	sections?: SectionName[];
	binary?: number;
	/** What to open from a dyld_shared_cache. */
	images: string[];
	arch?: ArchPreference;
	out?: string;
	noClobber: boolean;
	pretty: boolean;
	failOn: FailOn;
	quiet: boolean;
	version: boolean;
	help: boolean;
}

export class UsageError extends Error {}

const USAGE = `Usage: appinspect <file-or-folder> [options]
       appinspect diff <old> <new> [options]
       appinspect headers <file-or-folder> --out <folder> [options]
       appinspect images <dyld_shared_cache>

Analyse an iOS/macOS binary (IPA, DEB, .app bundle, .xcframework, Mach-O, dylib, or
static library), or scan a folder for binaries, static libraries and .deb packages.
A dyld_shared_cache needs --image to say which of its libraries to open.
With diff, compare two versions of one and print a summary. Accepts --json, --section,
--image, --arch, --out, --no-clobber, --no-pretty and --quiet.
With headers, write Objective-C headers for every binary in it, with a folder for each.
Accepts --binary, --image, --arch, --no-clobber and --quiet.
With images, list the libraries in a dyld_shared_cache by install path.
To analyse a file that is itself called like a command, write ./diff for example.

Options:
  --json                Emit the full analysis (default), or the full diff, as JSON
  --sarif               Emit a SARIF 2.1.0 report of the security findings
  --section <name>      Analyse and emit only a section (repeatable), running
                        just the parsers it needs. JSON and diff output only:
                        overview|strings|headers|libraries|symbols|objc|swift|
                        entitlements|infoPlist|electron|hooks|security|files|size
  --binary <index>      Analyse a specific binary index instead of the main one
  --image <name>        Open this library of a dyld_shared_cache (repeatable): its
                        install path or the end of one, such as UIKitCore
  --arch <name>         Analyse a specific architecture slice of fat binaries:
                        ${ARCH_NAMES.join("|")}
  --out <path>          Write output to a file (overwrites if it exists; default:
                        stdout), or headers to a folder
  --no-clobber          Refuse to write to an --out path that exists
  --pretty              Pretty-print JSON (default)
  --no-pretty           Minify JSON
  --fail-on <level>     Exit 3 when a finding at/above this severity exists:
                        critical|warning|info|none (default: none)
  --quiet               Suppress progress output on stderr
  --version             Print version
  --help, -h            Print this help`;

/** Options that make no sense for a command. */
const INAPPLICABLE_OPTIONS: Record<CliOptions["command"], string[]> = {
	analyse: [],
	diff: ["--sarif", "--binary", "--fail-on"],
	headers: ["--json", "--sarif", "--section", "--pretty", "--no-pretty", "--fail-on"],
	images: [
		...["--json", "--sarif", "--section", "--pretty", "--no-pretty", "--fail-on"],
		...["--binary", "--image", "--arch", "--out", "--no-clobber", "--quiet"]
	]
};

const COMMANDS = Object.keys(INAPPLICABLE_OPTIONS) as CliOptions["command"][];

/** Parse CLI arguments. Pure — throws UsageError on invalid input. */
export function parseArgs(argv: string[]): CliOptions {
	const command = COMMANDS.find((name) => name === argv[0] && name !== "analyse") ?? "analyse";
	const isDiff = command === "diff";
	const options: CliOptions = {
		command,
		format: isDiff ? "text" : "json",
		images: [],
		noClobber: false,
		pretty: true,
		failOn: "none",
		quiet: false,
		version: false,
		help: false
	};
	const sections: SectionName[] = [];

	for (let i = command === "analyse" ? 0 : 1; i < argv.length; i++) {
		const arg = argv[i]!;
		if (INAPPLICABLE_OPTIONS[command].includes(arg)) throw new UsageError(`${arg} does not apply to ${command}`);
		switch (arg) {
			case "--json":
				options.format = "json";
				break;
			case "--sarif":
				options.format = "sarif";
				break;
			case "--pretty":
				options.pretty = true;
				break;
			case "--no-pretty":
				options.pretty = false;
				break;
			case "--quiet":
				options.quiet = true;
				break;
			case "--version":
				options.version = true;
				break;
			case "--help":
			case "-h":
				options.help = true;
				break;
			case "--section": {
				const value = argv[++i];
				if (!value || !SECTION_NAMES.includes(value as SectionName)) {
					throw new UsageError(`--section requires one of: ${SECTION_NAMES.join(", ")}`);
				}
				sections.push(value as SectionName);
				break;
			}
			case "--binary": {
				const value = argv[++i];
				if (value === undefined || !/^\d+$/.test(value)) {
					throw new UsageError("--binary must be a non-negative integer");
				}
				options.binary = Number.parseInt(value, 10);
				break;
			}
			case "--image": {
				const value = argv[++i];
				if (!value) throw new UsageError("--image requires a name");
				options.images.push(value);
				break;
			}
			case "--arch": {
				const value = argv[++i];
				const arch = value ? parseArch(value) : null;
				if (!arch) {
					throw new UsageError(`--arch requires one of: ${ARCH_NAMES.join(", ")}`);
				}
				options.arch = arch;
				break;
			}
			case "--out": {
				const value = argv[++i];
				if (!value) throw new UsageError("--out requires a path");
				options.out = value;
				break;
			}
			case "--no-clobber":
				options.noClobber = true;
				break;
			case "--fail-on": {
				const value = argv[++i];
				if (!value || !FAIL_ON_LEVELS.includes(value as FailOn)) {
					throw new UsageError(`--fail-on requires one of: ${FAIL_ON_LEVELS.join(", ")}`);
				}
				options.failOn = value as FailOn;
				break;
			}
			default:
				if (arg.startsWith("-")) throw new UsageError(`Unknown option: ${arg}`);
				if (options.file === undefined) options.file = arg;
				else if (isDiff && options.newFile === undefined) options.newFile = arg;
				else throw new UsageError(`Unexpected argument: ${arg}`);
		}
	}

	if (sections.length > 0) {
		if (options.format === "sarif") {
			throw new UsageError("--section only applies to JSON output; --sarif always reports the security findings");
		}
		options.sections = sections;
	}
	return options;
}

/** Reports why there is no output. Returns the exit code. */
function reportError(err: unknown, ...files: string[]): number {
	process.stderr.write(`${printable(`error: ${errorMessage(err)}`)}\n`);
	if (!(err instanceof ImageChoiceError)) return 1;
	const lists = files.map((file) => `appinspect images ${JSON.stringify(file)}`).join(" or ");
	process.stderr.write(`Pass --image <name> for each image to open. To list them: ${printable(lists)}\n`);
	return 2;
}

/** Write the output where `options` say. Returns the exit code. */
async function writeOutput(output: Iterable<string>, options: CliOptions): Promise<number> {
	if (options.out) {
		try {
			writeFileChunks(options.out, output, options.noClobber ? "wx" : "w");
		} catch (err) {
			process.stderr.write(`error: ${errorMessage(err)}\n`);
			return 1;
		}
		return 0;
	}
	// Wait until the output is handed off: the caller exits the process
	// right after, which would otherwise cut a large write to a pipe short.
	for (const text of gatherChunks(output)) {
		await new Promise<void>((resolve) => process.stdout.write(text, () => resolve()));
	}
	return 0;
}

async function runDiff(
	oldFile: string,
	newFile: string,
	options: CliOptions,
	progress: (phase: string, percent: number) => void
): Promise<number> {
	const open = async (file: string, label: string) => {
		const session = new AnalysisSession();
		if (options.sections) session.setRequestedSections(sectionsForDiff(options.sections));
		// One of the versions may lack an image that the other has
		session.setImages(options.images, { isLenient: true });
		await session.analyseFile(file, (phase, percent) => progress(`${label}: ${phase}`, percent));
		return session;
	};
	let output: Iterable<string>;
	try {
		const sessions = [await open(oldFile, "Old"), await open(newFile, "New")] as const;
		const diff = await diffSessions(...sessions, { sections: options.sections, arch: options.arch }, progress);
		output = (function* () {
			if (options.format === "json") {
				yield* jsonChunks(diff, options.pretty);
				yield "\n";
			} else {
				for (const line of formatDiffLines(diff)) yield `${line}\n`;
			}
		})();
	} catch (err) {
		return reportError(err, oldFile, newFile);
	}
	return writeOutput(output, options);
}

async function runHeaders(
	file: string,
	outputDir: string,
	{ arch, binary, images }: CliOptions,
	progress: (phase: string, percent: number) => void
): Promise<number> {
	try {
		const session = new AnalysisSession();
		session.setRequestedSections(["objc"]);
		session.setImages(images);
		// With --binary, only that binary has to contain the --arch slice, not the main one.
		if (arch && binary === undefined) session.setPreferredArch(arch);
		await session.analyseFile(file, progress);
		if (binary !== undefined) await session.analyseBinary(binary, progress, arch?.cpuType, arch?.cpuSubtype);

		const folders = await exportHeaderFolders(session, outputDir, progress, binary);
		for (const { name, folder, headers, skipped } of folders) {
			const written = folder ? [`${formatCount(headers, "header")} in ${folder}`] : [];
			const outcome = [...written, ...(skipped ? [`skipped (${skipped})`] : [])].join(", ");
			process.stdout.write(`${printable(`${name}: ${outcome || "no Objective-C classes"}`)}\n`);
		}
		const total = folders.reduce((sum, { headers }) => sum + headers, 0);
		process.stdout.write(`Wrote ${formatCount(total, "header")} to ${outputDir}\n`);
		return total === 0 && folders.some(({ skipped }) => skipped) ? 1 : 0;
	} catch (err) {
		return reportError(err, file);
	}
}

async function main(argv: string[]): Promise<number> {
	let options: CliOptions;
	try {
		options = parseArgs(argv);
	} catch (err) {
		if (!(err instanceof UsageError)) throw err;
		process.stderr.write(`error: ${err.message}\n\n${USAGE}\n`);
		return 2;
	}

	if (options.help) {
		process.stdout.write(`${USAGE}\n`);
		return 0;
	}
	if (options.version) {
		process.stdout.write(`${version}\n`);
		return 0;
	}

	const { file, newFile } = options;
	if (!file || (options.command === "diff" && !newFile)) {
		const missing =
			options.command === "diff" ? "diff needs two files, the old one and the new one" : "no input file";
		process.stderr.write(`error: ${missing}\n\n${USAGE}\n`);
		return 2;
	}
	if (options.command === "headers" && !options.out) {
		process.stderr.write(`error: headers needs --out, the folder to write to\n\n${USAGE}\n`);
		return 2;
	}
	for (const input of newFile ? [file, newFile] : [file]) {
		if (fs.existsSync(input)) continue;
		process.stderr.write(`error: file not found: ${input}\n`);
		return 2;
	}

	if (options.out && options.noClobber && fs.existsSync(options.out)) {
		process.stderr.write(`error: refusing to overwrite: ${options.out}\n`);
		return 1;
	}

	if (options.command === "images") {
		try {
			const paths = listCacheImages(file).map((installPath) => `${printable(installPath)}\n`);
			return await writeOutput(paths, options);
		} catch (err) {
			return reportError(err, file);
		}
	}

	const progress = options.quiet
		? () => {}
		: (phase: string, percent: number) => process.stderr.write(`${printable(phase)} (${percent}%)\n`);

	if (newFile) return runDiff(file, newFile, options, progress);
	if (options.command === "headers") return runHeaders(file, options.out!, options, progress);

	const session = new AnalysisSession();
	session.setImages(options.images);
	// With --binary, only that binary has to contain the --arch slice, not the main one.
	if (options.arch && options.binary === undefined) session.setPreferredArch(options.arch);
	// JSON section filtering is applied after analysis, so only run the parsers
	// those sections need.
	if (options.sections) {
		// The export wrapper takes the app version from Info.plist, and --fail-on
		// judges the full security scan, whatever is being printed.
		const needed: SectionName[] = options.failOn === "none" ? ["infoPlist"] : ["infoPlist", "security"];
		session.setRequestedSections([...options.sections, ...needed]);
	}
	let result: AnalysisResult;
	try {
		result = await session.analyseFile(file, progress);
		if (options.binary !== undefined) {
			result = await session.analyseBinary(
				options.binary,
				progress,
				options.arch?.cpuType,
				options.arch?.cpuSubtype
			);
		}
	} catch (err) {
		return reportError(err, file);
	}

	// Also with --quiet: without this, a report that is missing something looks like a clean one
	for (const { message, detail } of result.errors) {
		process.stderr.write(`${printable(`warning: ${message}: ${detail}`)}\n`);
	}

	const output = function* (): Generator<string> {
		if (options.format === "sarif") {
			const sarif = exportSarif(result, session.getActiveBinaryPath() ?? undefined);
			yield options.pretty ? sarif : JSON.stringify(JSON.parse(sarif));
		} else {
			yield* exportAnalysisChunks(result, options.sections, options.pretty);
		}
		yield "\n";
	};
	const exitCode = await writeOutput(output(), options);
	if (exitCode !== 0) return exitCode;

	if (options.failOn !== "none" && findingsAtOrAbove(result.security.findings, options.failOn) > 0) {
		return 3;
	}
	return 0;
}

if (import.meta.main) {
	process.exit(await main(process.argv.slice(2)));
}
