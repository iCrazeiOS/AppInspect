import * as fs from "node:fs";

/** Read up to `size` bytes of a file from `offset`, clamped to its end. Throws when it cannot be read. */
export function readFileRange(filePath: string, offset = 0, size = Number.POSITIVE_INFINITY): ArrayBuffer {
	const fd = fs.openSync(filePath, "r");
	try {
		const length = Math.max(0, Math.min(size, fs.fstatSync(fd).size - offset));
		const bytes = new Uint8Array(length);
		let read = 0;
		while (read < length) {
			const count = fs.readSync(fd, bytes, read, length - read, offset + read);
			if (count === 0) break;
			read += count;
		}
		return read === length ? bytes.buffer : bytes.buffer.slice(0, read);
	} finally {
		fs.closeSync(fd);
	}
}
