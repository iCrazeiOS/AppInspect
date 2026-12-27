/**
 * Slide info of a dyld_shared_cache: where the pointers in its writable memory are, and how
 * they are packed.
 *
 * Versions 2 to 5 chain the pointers of each page together, keeping the distance to the next
 * one in bits the address does not need. Version 1, and caches without slide info, hold plain
 * addresses. See `dyld_cache_format.h` in Apple's dyld.
 *
 * Addresses are plain numbers: a cache never reaches 2^53.
 */

/** `page_starts` values of pages without pointers. */
const NO_POINTERS_V2 = 0x4000;
const NO_POINTERS = 0xffff;
/** In versions 2 and 4: the page has several chains, listed in the extras; and the last of them. */
const HAS_EXTRAS = 0x8000;
const LAST_EXTRA = 0x8000;

const MASK_32 = 0xffffffffn;
/** Leaves out the top byte, which programs may use for themselves. */
const WITHOUT_TAG = 0xffffffffffffffn;
const NEXT_MASK = 0x7ffn;

export interface SlideInfo {
	pageSize: number;
	pageCount: number;
	/** The address a stored value stands for. */
	decode(raw: bigint): number;
	/** Offsets in a page where a chain of pointers starts. */
	chainStarts(page: number): number[];
	/** Distance from a pointer to the next one of its chain, 0 for the last. */
	next(raw: bigint): number;
}

function trailingZeros(value: bigint): bigint {
	let count = 0n;
	while (value !== 0n && ((value >> count) & 1n) === 0n) count++;
	return count;
}

/** Null when the pointers are stored as plain addresses. Throws for a version it does not know. */
export function parseSlideInfo(info: Buffer): SlideInfo | null {
	const version = info.length >= 4 ? info.readUInt32LE(0) : 1;
	switch (version) {
		case 1:
			return null;
		case 2:
		case 4:
			return parseMaskedInfo(info, version);
		case 3:
		case 5:
			return parseSignedInfo(info, version);
		default:
			throw new Error(`Unknown slide info version ${version}`);
	}
}

/** Versions 2 (arm64, x86_64, armv7) and 4 (arm64_32): a mask says which bits hold the distance. */
function parseMaskedInfo(info: Buffer, version: 2 | 4): SlideInfo {
	const startsOffset = info.readUInt32LE(8);
	const extrasOffset = info.readUInt32LE(16);
	const extrasCount = info.readUInt32LE(20);
	const deltaMask = info.readBigUInt64LE(24);
	const base = Number(info.readBigUInt64LE(32));
	// The distance counts 4-byte steps
	const deltaShift = trailingZeros(deltaMask) - 2n;
	const [noPointers, indexMask] = version === 2 ? [NO_POINTERS_V2, 0x3fff] : [NO_POINTERS, 0x7fff];

	return {
		pageSize: info.readUInt32LE(4),
		pageCount: info.readUInt32LE(12),
		decode(raw) {
			const value = Number(raw & ~deltaMask & WITHOUT_TAG);
			if (version === 2) return value === 0 ? 0 : value + base;
			// Small numbers take part in the chains of version 4 as they are
			if (value < 0x8000) return value;
			if (value >= 0x3fff8000) return value + 0xc0000000;
			return value + base;
		},
		chainStarts(page) {
			const start = info.readUInt16LE(startsOffset + page * 2);
			if (start === noPointers) return [];
			if ((start & HAS_EXTRAS) === 0) return [(start & indexMask) * 4];
			const starts: number[] = [];
			for (let i = start & indexMask; i < extrasCount; i++) {
				const extra = info.readUInt16LE(extrasOffset + i * 2);
				starts.push((extra & indexMask) * 4);
				if ((extra & LAST_EXTRA) !== 0) break;
			}
			return starts;
		},
		next: (raw) => Number((raw & deltaMask) >> deltaShift)
	};
}

/** Versions 3 and 5 (arm64e): signed and plain pointers have layouts of their own. */
function parseSignedInfo(info: Buffer, version: 3 | 5): SlideInfo {
	const base = Number(info.readBigUInt64LE(16));
	return {
		pageSize: info.readUInt32LE(4),
		pageCount: info.readUInt32LE(8),
		decode(raw) {
			if (raw === 0n) return 0;
			if (version === 5) return Number(raw & 0x3ffffffffn) + base;
			const isSigned = raw >> 63n === 1n;
			return isSigned ? Number(raw & MASK_32) + base : Number(raw & 0x7ffffffffffn);
		},
		chainStarts(page) {
			const start = info.readUInt16LE(24 + page * 2);
			return start === NO_POINTERS ? [] : [start];
		},
		next: (raw) => Number((raw >> (version === 3 ? 51n : 52n)) & NEXT_MASK) * 8
	};
}
