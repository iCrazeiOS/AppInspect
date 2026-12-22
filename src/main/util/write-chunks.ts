import * as fs from "node:fs";

/** Characters gathered before each write. */
const WRITE_SIZE = 1024 * 1024;

/** Join small pieces of text into ones worth a write each. */
export function* gatherChunks(chunks: Iterable<string>): Generator<string> {
	let pending: string[] = [];
	let length = 0;
	for (const chunk of chunks) {
		pending.push(chunk);
		length += chunk.length;
		if (length < WRITE_SIZE) continue;
		yield pending.join("");
		pending = [];
		length = 0;
	}
	if (length > 0) yield pending.join("");
}

/** Like `fs.writeFileSync`, for text that arrives in pieces. */
export function writeFileChunks(filePath: string, chunks: Iterable<string>, flag = "w"): void {
	const fd = fs.openSync(filePath, flag);
	try {
		for (const text of gatherChunks(chunks)) fs.writeFileSync(fd, text);
	} finally {
		fs.closeSync(fd);
	}
}
