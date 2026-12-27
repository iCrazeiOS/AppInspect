/** Finds which library of a dyld_shared_cache an address belongs to, and what that library calls it. */

import { type LoadCommandsResult, parseLoadCommands } from "../parser/load-commands";
import { parseExportTrie } from "../parser/symbols";
import type { CacheImage, DyldCache } from "./cache-file";

export interface ImageSection {
	name: string;
	address: number;
	size: number;
	flags: number;
}

export interface ImageSegment {
	name: string;
	address: number;
	size: number;
	/** Bytes that are in the cache; the rest of `size` is zero. */
	fileSize: number;
	fileOffset: number;
	sections: ImageSection[];
}

export interface ImageLayout {
	/** Mach-O header and load commands. */
	header: Buffer;
	commands: LoadCommandsResult;
	/** In the order of the load commands, like `commands.segments`. */
	segments: ImageSegment[];
}

interface OwnedRange {
	start: number;
	end: number;
	image: CacheImage;
}

export class ImageIndex {
	private readonly layouts = new Map<CacheImage, ImageLayout>();
	private readonly exports = new Map<CacheImage, Map<number, string>>();
	/** Memory of the images looked at so far, by address. */
	private ranges: OwnedRange[] = [];
	private readonly ranged = new Set<CacheImage>();
	/** Images whose libraries are all in `ranges`, down to the last. */
	private readonly searched = new Set<CacheImage>();
	private readonly byAddress: CacheImage[];

	constructor(private readonly cache: DyldCache) {
		this.byAddress = [...cache.images].sort((a, b) => a.address - b.address);
	}

	getLayout(image: CacheImage): ImageLayout {
		let layout = this.layouts.get(image);
		if (!layout) {
			const header = this.cache.readImageHeader(image);
			const headerSize = this.cache.is64Bit ? 32 : 28;
			const commands = parseLoadCommands(
				new Uint8Array(header).buffer,
				headerSize,
				header.readUInt32LE(16),
				header.readUInt32LE(20),
				true
			);
			const segments = commands.segments.map((segment) => ({
				name: segment.segname,
				address: Number(segment.vmaddr),
				size: Number(segment.vmsize),
				fileSize: Number(segment.filesize),
				fileOffset: Number(segment.fileoff),
				sections: segment.sections.map((section) => ({
					name: section.sectname,
					address: Number(section.addr),
					size: Number(section.size),
					flags: section.flags
				}))
			}));
			layout = { header, commands, segments };
			this.layouts.set(image, layout);
		}
		return layout;
	}

	/** Bytes that a load command of an image gives by their place in the file, which is one in the cache now. */
	readLinkEdit({ segments }: ImageLayout, range: { offset: number; size: number } | null): Buffer | null {
		const linkEdit = segments.find((segment) => segment.name === "__LINKEDIT");
		if (!linkEdit || !range || range.size === 0) return null;
		return this.cache.read(linkEdit.address + range.offset - linkEdit.fileOffset, range.size);
	}

	/** The library that has an address, and its exported symbol there. `from` is where the address was found. */
	findExport(address: number, from: CacheImage): { image: CacheImage; name: string } | null {
		const image = this.findOwner(address, from);
		const name = image && this.getExports(image).get(address);
		return name === undefined || name === null || !image ? null : { image, name };
	}

	private getExports(image: CacheImage): Map<number, string> {
		let names = this.exports.get(image);
		if (!names) {
			names = new Map();
			const layout = this.getLayout(image);
			const trie = this.readLinkEdit(layout, layout.commands.exportTrieInfo);
			if (trie) {
				for (const { name, address } of parseExportTrie(new Uint8Array(trie).buffer, 0, trie.length)) {
					const location = image.address + Number(address);
					if (!names.has(location)) names.set(location, name);
				}
			}
			this.exports.set(image, names);
		}
		return names;
	}

	private findRange(address: number): OwnedRange | null {
		let low = 0;
		let high = this.ranges.length - 1;
		while (low <= high) {
			const middle = (low + high) >> 1;
			const range = this.ranges[middle]!;
			if (address < range.start) high = middle - 1;
			else if (address >= range.end) low = middle + 1;
			else return range;
		}
		return null;
	}

	/** The library whose code, constants and strings an address is among. */
	private findTextOwner(address: number): CacheImage | null {
		let low = 0;
		let high = this.byAddress.length - 1;
		while (low < high) {
			const middle = (low + high + 1) >> 1;
			if (this.byAddress[middle]!.address <= address) low = middle;
			else high = middle - 1;
		}
		const image = this.byAddress[low];
		// An image starts with its text
		const text = image && this.getLayout(image).segments.find((segment) => segment.address === image.address);
		return text && address >= text.address && address < text.address + text.size ? image : null;
	}

	/**
	 * Looks at the libraries an image links before those that they link and so on, as a cache has
	 * thousands and what is looked for is nearly always close by.
	 */
	private findOwner(address: number, from: CacheImage): CacheImage | null {
		if (!this.cache.isWritable(address)) return this.findTextOwner(address);
		const known = this.findRange(address);
		if (known) return known.image;
		if (this.searched.has(from)) return null;
		const visited = new Set([from]);
		for (let level = [from]; level.length > 0; ) {
			const isNew = level.some((image) => !this.ranged.has(image));
			if (isNew) {
				this.addRanges(level);
				const found = this.findRange(address);
				if (found) return found.image;
			}
			const next: CacheImage[] = [];
			for (const image of level) {
				for (const { name } of this.getLayout(image).commands.libraries) {
					const library = this.cache.findImage(name);
					if (!library || visited.has(library)) continue;
					visited.add(library);
					next.push(library);
				}
			}
			level = next;
		}
		this.searched.add(from);
		return null;
	}

	private addRanges(images: CacheImage[]): void {
		for (const image of images) {
			if (this.ranged.has(image)) continue;
			this.ranged.add(image);
			for (const { name, address, size } of this.getLayout(image).segments) {
				// Shared by all images
				if (name !== "__LINKEDIT" && size > 0) this.ranges.push({ start: address, end: address + size, image });
			}
		}
		this.ranges.sort((a, b) => a.start - b.start);
	}
}
