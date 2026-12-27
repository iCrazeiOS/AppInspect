/**
 * Reader for binary plists (`bplist00`). After the header come the objects, then a table with the
 * offset of each, then a trailer that says how to read the table. Containers refer to objects by index.
 */

/** Seconds between the Unix epoch and 2001-01-01, where the dates in a plist start */
const EPOCH_SECONDS = 978_307_200;

const TRAILER_SIZE = 32;

/** Nesting allowed before the input is rejected, so hostile files can't overflow the stack */
const MAX_DEPTH = 500;

/**
 * Objects read per byte of the file. Reading each reference once takes less than one, but a small file
 * whose arrays all refer to the same arrays can describe billions of values.
 */
const MAX_READS_PER_BYTE = 8;

/** Parse a binary plist. Throws when it is malformed. Integers that a number can't hold are BigInts. */
export function parseBinaryPlist(buf: Buffer): unknown {
	return new BinaryPlistReader(buf).readRoot();
}

class BinaryPlistReader {
	private readonly refSize: number;
	private readonly offsets: number[] = [];
	private readonly root: number;
	private readsLeft: number;

	constructor(private readonly buf: Buffer) {
		const trailer = buf.length - TRAILER_SIZE;
		if (trailer < 0) throw new Error("Binary plist is too short");
		const offsetSize = buf.readUInt8(trailer + 6);
		this.refSize = buf.readUInt8(trailer + 7);
		const count = this.readUnsigned(trailer + 8, 8);
		this.root = this.readUnsigned(trailer + 16, 8);
		const table = this.readUnsigned(trailer + 24, 8);
		if (offsetSize === 0 || this.refSize === 0 || table + count * offsetSize > trailer) {
			throw new Error("Binary plist has an invalid trailer");
		}
		for (let i = 0; i < count; i++) this.offsets.push(this.readUnsigned(table + i * offsetSize, offsetSize));
		this.readsLeft = buf.length * MAX_READS_PER_BYTE;
	}

	readRoot(): unknown {
		return this.readObject(this.root, 0);
	}

	private readObject(index: number, depth: number): unknown {
		if (depth > MAX_DEPTH) throw new Error("Binary plist is nested too deeply");
		if (this.readsLeft-- === 0) throw new Error("Binary plist repeats too many objects");
		const offset = this.offsets[index];
		if (offset === undefined) throw new Error(`Binary plist has no object ${index}`);

		const { buf } = this;
		const marker = buf.readUInt8(offset);
		const info = marker & 0x0f;
		switch (marker >> 4) {
			case 0x0:
				if (info === 0x8 || info === 0x9) return info === 0x9;
				if (info === 0x0 || info === 0xf) return null;
				break;
			case 0x1:
				return this.readInteger(offset + 1, 1 << info);
			case 0x2:
				if (info === 2) return buf.readFloatBE(offset + 1);
				if (info === 3) return buf.readDoubleBE(offset + 1);
				break;
			case 0x3:
				return new Date((EPOCH_SECONDS + buf.readDoubleBE(offset + 1)) * 1000);
			case 0x4:
				return this.readBytes(offset, info, 1);
			case 0x5:
				return this.readBytes(offset, info, 1).toString("utf8");
			case 0x6:
				return Buffer.from(this.readBytes(offset, info, 2))
					.swap16()
					.toString("utf16le");
			case 0x8:
				return { UID: this.readUnsigned(offset + 1, info + 1) };
			case 0xa:
				return this.readReferences(offset, info, 1).map((item) => this.readObject(item, depth + 1));
			case 0xd: {
				const references = this.readReferences(offset, info, 2);
				const count = references.length / 2;
				// Unlike an assignment, this keeps `__proto__` as an ordinary key
				return Object.fromEntries(
					references
						.slice(0, count)
						.map((key, i) => [
							String(this.readObject(key, depth + 1)),
							this.readObject(references[count + i]!, depth + 1)
						])
				);
			}
		}
		throw new Error(`Binary plist has an unknown object type 0x${marker.toString(16)}`);
	}

	/** Integers of up to 4 bytes are unsigned, longer ones are signed. */
	private readInteger(at: number, size: number): number | bigint {
		if (size < 8) return this.readUnsigned(at, size);
		if (size > 16) throw new Error(`Binary plist has an integer of ${size} bytes`);
		let value = this.buf.readBigInt64BE(at);
		if (size === 16) value = (value << 64n) | this.buf.readBigUInt64BE(at + 8);
		const number = Number(value);
		return Number.isSafeInteger(number) ? number : value;
	}

	private readUnsigned(at: number, size: number): number {
		let value = 0;
		for (let i = 0; i < size; i++) value = value * 256 + this.buf.readUInt8(at + i);
		return value;
	}

	/** The bytes of an object whose length counts units of `unitSize` bytes. */
	private readBytes(offset: number, info: number, unitSize: number): Buffer {
		let start = offset + 1;
		let length = info;
		if (info === 0xf) {
			// Longer lengths follow as an integer object
			const size = 1 << (this.buf.readUInt8(start) & 0x0f);
			length = this.readUnsigned(start + 1, size);
			start += 1 + size;
		}
		const end = start + length * unitSize;
		if (end > this.buf.length) throw new Error("Binary plist has an object that goes past its end");
		return this.buf.subarray(start, end);
	}

	private readReferences(offset: number, info: number, perItem: number): number[] {
		const bytes = this.readBytes(offset, info, perItem * this.refSize);
		return Array.from({ length: bytes.length / this.refSize }, (_, i) =>
			this.readUnsigned(bytes.byteOffset - this.buf.byteOffset + i * this.refSize, this.refSize)
		);
	}
}
