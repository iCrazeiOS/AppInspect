/** Finds calls to imported functions in arm64 code, and what a constant argument of them is. */

import type { Steps } from "../util/steps";
import { vmaddrToFileOffset } from "./address";
import { mapStubs, signExtend } from "./arm64-stubs";
import type { BindEntry } from "./classic-fixups";
import type { Segment64 } from "./load-commands";
import { CPU_TYPE_ARM64 } from "./macho";

const PT_DENY_ATTACH = 31;
const SYS_PTRACE = 26;
const SYSCALL_REGISTER = 16;
/** `svc #0x80`, as it is in the file */
const SVC = Buffer.from([0x01, 0x10, 0x00, 0xd4]);

/** Bytes of code to search at a time. */
const SEARCH_SIZE = 0x400000;

/** Instructions before a call that may set its arguments. */
const ARGUMENT_WINDOW = 12;

export interface ImportedCall {
	symbol: string;
	/** Address and file offset of the call */
	address: bigint;
	offset: number;
}

export interface Arm64Image {
	buffer: ArrayBuffer;
	segments: Segment64[];
	bindMap: Map<number, BindEntry>;
	cputype: number;
}

function findText(segments: Segment64[]): { address: bigint; offset: number; size: number } | null {
	const text = segments
		.find(({ segname }) => segname.trim() === "__TEXT")
		?.sections.find(({ sectname }) => sectname.trim() === "__text");
	if (!text) return null;
	return {
		address: text.addr,
		offset: vmaddrToFileOffset(text.addr, segments) ?? text.offset,
		size: Number(text.size)
	};
}

/** Every call to one of `symbols`. Empty for other architectures. */
export function findImportedCalls(
	{ buffer, segments, bindMap, cputype }: Arm64Image,
	symbols: ReadonlySet<string>
): ImportedCall[] {
	const text = cputype === CPU_TYPE_ARM64 ? findText(segments) : null;
	if (!text) return [];
	const view = new DataView(buffer);
	const targets = new Map<number, string>();
	for (const [address, name] of mapStubs(view, segments, bindMap, true)) {
		if (symbols.has(name)) targets.set(Number(address), name);
	}
	if (targets.size === 0) return [];

	const calls: ImportedCall[] = [];
	const start = Number(text.address);
	// Much faster than a DataView. Instructions are always aligned, and every platform the app runs on is little-endian
	const count = Math.max(0, Math.floor(Math.min(text.size, view.byteLength - text.offset) / 4));
	const code = text.offset % 4 === 0 ? new Uint32Array(buffer, text.offset, count) : [];
	for (let i = 0; i < code.length; i++) {
		const insn = code[i]!;
		const at = i * 4;
		// BL, or B for a call that a function ends with
		if ((insn & 0x7c000000) !== 0x14000000) continue;
		const symbol = targets.get(start + at + signExtend(insn & 0x03ffffff, 26) * 4);
		if (symbol) calls.push({ symbol, address: text.address + BigInt(at), offset: text.offset + at });
	}
	return calls;
}

/** The number a register is set to right before the instruction at `offset`, or null when that is not certain. */
function constantBefore(view: DataView, offset: number, register: number): number | null {
	for (let i = 1; i <= ARGUMENT_WINDOW && offset - i * 4 >= 0; i++) {
		const insn = view.getUint32(offset - i * 4, true);
		// A branch: what comes before it may not be what ran
		if ((insn & 0x1c000000) === 0x14000000) return null;
		if ((insn & 31) !== register) continue;
		// MOVZ without a shift
		return (insn & 0x7fe00000) === 0x52800000 ? (insn >>> 5) & 0xffff : null;
	}
	return null;
}

/** Where the code tells the system to stop debuggers from attaching, with `ptrace` or its system call. */
export function* findDenyAttach(image: Arm64Image): Steps<Omit<ImportedCall, "symbol"> | null> {
	const text = image.cputype === CPU_TYPE_ARM64 ? findText(image.segments) : null;
	if (!text) return null;
	const view = new DataView(image.buffer);
	for (const { address, offset } of findImportedCalls(image, new Set(["_ptrace"]))) {
		if (constantBefore(view, offset, 0) === PT_DENY_ATTACH) return { address, offset };
	}
	const length = Math.max(0, Math.min(text.size, view.byteLength - text.offset));
	for (let start = 0; start < length; start += SEARCH_SIZE) {
		yield;
		// Instructions are aligned, so none crosses from one part to the next
		const code = Buffer.from(image.buffer, text.offset + start, Math.min(SEARCH_SIZE, length - start));
		for (let at = code.indexOf(SVC); at !== -1; at = code.indexOf(SVC, at + 1)) {
			const offset = text.offset + start + at;
			if (
				at % 4 === 0 &&
				constantBefore(view, offset, SYSCALL_REGISTER) === SYS_PTRACE &&
				constantBefore(view, offset, 0) === PT_DENY_ATTACH
			) {
				return { address: text.address + BigInt(start + at), offset };
			}
		}
	}
	return null;
}
