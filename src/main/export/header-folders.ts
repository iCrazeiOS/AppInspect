/** Writes the headers of the binaries in a file, with a folder for each. */

import * as fs from "node:fs";
import * as path from "node:path";
import { errorMessage } from "../../shared/error";
import type { AnalysisSession } from "../analysis/session";
import { buildHeaders, type HeaderExportInput } from "./headers";

export interface HeaderFolder {
	/** Name of the binary, or of the static library its objects are from */
	name: string;
	/** Name of the folder; not set when there was nothing to write */
	folder?: string;
	headers: number;
	/** Why there may be more than was written, e.g. "encrypted" */
	skipped?: string;
}

/** Write headers into a folder. Returns how many. */
export function writeHeaders(folder: string, input: HeaderExportInput): number {
	const files = buildHeaders(input);
	if (files.length > 0) fs.mkdirSync(folder, { recursive: true });
	for (const { name, content } of files) fs.writeFileSync(path.join(folder, name), content, "utf-8");
	return files.length;
}

/** `App (ios-arm64)` becomes `App-ios-arm64`. */
function folderName(name: string, used: Set<string>): string {
	const safe =
		name
			.replace(/ \(([^()]+)\)$/, "-$1")
			.replace(/[^\p{L}\p{N} _.+-]/gu, "_")
			// Names of folders above, and endings that Windows drops
			.replace(/^\.+|[. ]+$/g, "") || "Unnamed";
	let candidate = safe;
	for (let i = 2; used.has(candidate.toLowerCase()); i++) candidate = `${safe}-${i}`;
	used.add(candidate.toLowerCase());
	return candidate;
}

/** Export the headers of every binary, or of one. Goes on past a binary that cannot be read. */
export async function exportHeaderFolders(
	session: AnalysisSession,
	outputDir: string,
	onProgress: (phase: string, percent: number) => void,
	binaryIndex?: number
): Promise<HeaderFolder[]> {
	const groups = session.listHeaderGroups(binaryIndex);
	const used = new Set<string>();
	const folders: HeaderFolder[] = [];
	for (const [i, { name, binaryIndexes }] of groups.entries()) {
		onProgress(`Exporting headers of ${name}...`, Math.round((i / groups.length) * 100));
		const input: HeaderExportInput = {
			classes: [],
			categories: [],
			protocols: [],
			protocolDetails: [],
			binaryName: name
		};
		let skipped: string | undefined;
		for (const index of binaryIndexes) {
			try {
				const { classes, categories, protocols, protocolDetails, encryptionInfo, errors } =
					await session.readObjCMetadata(index);
				if (encryptionInfo?.cryptid) skipped = "encrypted";
				const failure = errors.find(({ sections }) => sections.includes("objc"));
				if (failure) skipped = failure.message;
				// Not spread into push(): there can be more than fit in a call
				input.classes = input.classes.concat(classes);
				input.categories = input.categories!.concat(categories);
				input.protocols = input.protocols.concat(protocols);
				input.protocolDetails = input.protocolDetails.concat(protocolDetails);
			} catch (err) {
				skipped = errorMessage(err);
			}
		}
		const hasHeaders = input.classes.length + input.categories!.length + input.protocols.length > 0;
		const folder = hasHeaders ? folderName(name, used) : undefined;
		folders.push({
			name,
			...(folder ? { folder } : {}),
			headers: folder ? writeHeaders(path.join(outputDir, folder), input) : 0,
			...(skipped ? { skipped } : {})
		});
	}
	return folders;
}
