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
import { AnalysisSession, diffSessions, sectionsForDiff } from "../main/analysis/orchestrator";
import { formatDiffLines } from "../main/export/diff-text";
import { exportAnalysisChunks } from "../main/export/json";
import { exportSarif, findingsAtOrAbove } from "../main/export/sarif";
import { gatherChunks, writeFileChunks } from "../main/util/write-chunks";
import type { ArchPreference } from "../shared/arch";
import { ARCH_NAMES, parseArch } from "../shared/arch";
import { printable } from "../shared/diff-format";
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
	command: "analyse" | "diff";
	format: OutputFormat;
	sections?: SectionName[];
	binary?: number;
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

Analyse an iOS/macOS binary (IPA, DEB, .app bundle, .xcframework, Mach-O, dylib, or
static library), or scan a folder for binaries, static libraries and .deb packages.
With diff, compare two versions of one and print a summary. Accepts --json, --section,
--arch, --out, --no-clobber, --no-pretty and --quiet. To analyse a file that is itself
called diff, write ./diff.

Options:
  --json                Emit the full analysis (default), or the full diff, as JSON
  --sarif               Emit a SARIF 2.1.0 report of the security findings
  --section <name>      Analyse and emit only a section (repeatable), running
                        just the parsers it needs. JSON and diff output only:
                        overview|strings|headers|libraries|symbols|objc|swift|
                        entitlements|infoPlist|electron|hooks|security|files|size
  --binary <index>      Analyse a specific binary index instead of the main one
  --arch <name>         Analyse a specific architecture slice of fat binaries:
                        ${ARCH_NAMES.join("|")}
  --out <path>          Write output to a file (overwrites if it exists; default: stdout)
  --no-clobber          Refuse to overwrite an existing --out file
  --pretty              Pretty-print JSON (default)
  --no-pretty           Minify JSON
  --fail-on <level>     Exit 3 when a finding at/above this severity exists:
                        critical|warning|info|none (default: none)
  --quiet               Suppress progress output on stderr
  --version             Print version
  --help, -h            Print this help`;

/** Options that only make sense for the analysis of a single file. */
const ANALYSE_ONLY_OPTIONS = ["--sarif", "--binary", "--fail-on"];

/** Parse CLI arguments. Pure — throws UsageError on invalid input. */
export function parseArgs(argv: string[]): CliOptions {
	const isDiff = argv[0] === "diff";
	const options: CliOptions = {
		command: isDiff ? "diff" : "analyse",
		format: isDiff ? "text" : "json",
		noClobber: false,
		pretty: true,
		failOn: "none",
		quiet: false,
		version: false,
		help: false
	};
	const sections: SectionName[] = [];

	for (let i = isDiff ? 1 : 0; i < argv.length; i++) {
		const arg = argv[i]!;
		if (isDiff && ANALYSE_ONLY_OPTIONS.includes(arg)) throw new UsageError(`${arg} does not apply to diff`);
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

/** Write the output where `options` say. Returns the exit code. */
async function writeOutput(output: Iterable<string>, options: CliOptions): Promise<number> {
	if (options.out) {
		try {
			writeFileChunks(options.out, output, options.noClobber ? "wx" : "w");
		} catch (err) {
			process.stderr.write(`error: ${err instanceof Error ? err.message : String(err)}\n`);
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
		process.stderr.write(`error: ${err instanceof Error ? err.message : String(err)}\n`);
		return 1;
	}
	return writeOutput(output, options);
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
	for (const input of newFile ? [file, newFile] : [file]) {
		if (fs.existsSync(input)) continue;
		process.stderr.write(`error: file not found: ${input}\n`);
		return 2;
	}

	if (options.out && options.noClobber && fs.existsSync(options.out)) {
		process.stderr.write(`error: refusing to overwrite existing file: ${options.out}\n`);
		return 1;
	}

	const progress = options.quiet
		? () => {}
		: (phase: string, percent: number) => process.stderr.write(`${printable(phase)} (${percent}%)\n`);

	if (newFile) return runDiff(file, newFile, options, progress);

	const session = new AnalysisSession();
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
		process.stderr.write(`error: ${err instanceof Error ? err.message : String(err)}\n`);
		return 1;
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
