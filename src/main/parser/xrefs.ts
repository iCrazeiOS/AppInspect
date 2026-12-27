/**
 * Cross-reference analysis for Mach-O binaries
 *
 * Parses LC_FUNCTION_STARTS to build function address ranges, then scans
 * arm64 code (__TEXT.__text) for ADRP+ADD instruction pairs that reference
 * addresses in string sections. This maps string file offsets to the
 * function(s) that reference them.
 */

import type { Steps } from "../util/steps";
import { fileOffsetToVmaddr, vmaddrToFileOffset } from "./address";
import type { Section64, Segment64 } from "./load-commands";
import { CPU_TYPE_ARM, CPU_TYPE_ARM64, CPU_TYPE_ARM64_32, CPU_TYPE_X86, CPU_TYPE_X86_64 } from "./macho";
import type { SymbolEntry } from "./symbols";
import { readULEB128 } from "./symbols";

// ── Function starts parsing ──────────────────────────────────────────

/**
 * Decode the ULEB128-encoded function start deltas from LC_FUNCTION_STARTS.
 * Returns an array of virtual memory addresses for each function entry point.
 */
export function parseFunctionStarts(
	buffer: ArrayBuffer,
	dataoff: number,
	datasize: number,
	textSegmentVmaddr: bigint
): bigint[] {
	const view = new DataView(buffer);
	const end = dataoff + datasize;
	const addrs: bigint[] = [];
	let addr = textSegmentVmaddr;

	let pos = dataoff;
	while (pos < end) {
		const delta = readULEB128(view, pos);
		pos += delta.bytesRead;
		if (delta.value === 0) break; // terminator (also past the end of the buffer)
		addr += BigInt(delta.value);
		addrs.push(addr);
	}

	return addrs;
}

// ── Function range building ──────────────────────────────────────────

interface FunctionRange {
	start: bigint; // vmaddr
	end: bigint; // vmaddr of next function (exclusive)
	name: string;
}

/**
 * Names that only mark a location: synthesised `sub_` names and the assembler's
 * section-start (`ltmp0`) and linker-private (`l_…`) labels an object file keeps,
 * which share an address with the real function symbol.
 */
function isPlaceholderName(name: string): boolean {
	return name.startsWith("sub_") || name.startsWith("l_") || /^ltmp\d+$/.test(name);
}

/**
 * Build named function ranges from function starts and symbol table.
 * If functionStarts is empty, falls back to deriving ranges from symbol
 * addresses in the __text section (common for stripped frameworks that
 * lack LC_FUNCTION_STARTS).
 */
function buildFunctionRanges(
	functionStarts: bigint[],
	symbols: SymbolEntry[],
	textSectionStart: bigint,
	textSectionEnd: bigint
): FunctionRange[] {
	// Build address → name map from non-imported symbols
	const addrToName = new Map<bigint, string>();
	for (const sym of symbols) {
		if (sym.type === "imported") continue;
		const existing = addrToName.get(sym.address);
		if (!existing || (isPlaceholderName(existing) && !isPlaceholderName(sym.name))) {
			addrToName.set(sym.address, sym.name);
		}
	}

	// Use function starts if available; otherwise derive from symbol addresses
	let sortedAddrs: bigint[];
	if (functionStarts.length > 0) {
		sortedAddrs = functionStarts;
	} else {
		// Collect symbol addresses that fall within the __text section
		const textSymAddrs = new Set<bigint>();
		for (const sym of symbols) {
			if (sym.type === "imported") continue;
			if (sym.address >= textSectionStart && sym.address < textSectionEnd) {
				textSymAddrs.add(sym.address);
			}
		}
		if (textSymAddrs.size === 0) return [];
		sortedAddrs = [...textSymAddrs].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
	}

	const ranges: FunctionRange[] = [];
	for (let i = 0; i < sortedAddrs.length; i++) {
		const start = sortedAddrs[i]!;
		const end = i + 1 < sortedAddrs.length ? sortedAddrs[i + 1]! : textSectionEnd;
		const name = addrToName.get(start) ?? `sub_${start.toString(16)}`;
		ranges.push({ start, end, name });
	}

	return ranges;
}

/**
 * Find the function containing a given vmaddr using binary search.
 */
function findContainingFunction(vmaddr: bigint, ranges: FunctionRange[]): string | null {
	let lo = 0;
	let hi = ranges.length - 1;
	while (lo <= hi) {
		const mid = (lo + hi) >>> 1;
		const r = ranges[mid]!;
		if (vmaddr < r.start) {
			hi = mid - 1;
		} else if (vmaddr >= r.end) {
			lo = mid + 1;
		} else {
			return r.name;
		}
	}
	return null;
}

/** Names the function at an address of `__text`, the way `buildStringXrefMap` does. */
export function createFunctionLookup(
	functionStarts: bigint[],
	symbols: SymbolEntry[],
	segments: Segment64[]
): (vmaddr: bigint) => string | null {
	const text = segments
		.find((segment) => segment.segname.trim() === "__TEXT")
		?.sections.find((section) => section.sectname.trim() === "__text");
	if (!text) return () => null;
	const ranges = buildFunctionRanges(functionStarts, symbols, text.addr, text.addr + text.size);
	return (vmaddr) => findContainingFunction(vmaddr, ranges);
}

// ── ARM64 instruction decoding ───────────────────────────────────────

/**
 * Decode an ADRP instruction.
 * Returns { rd, targetPage } or null if not ADRP.
 *
 * ADRP: bit[31]=1, bits[28:24]=10000
 *   immlo = bits[30:29], immhi = bits[23:5]
 *   immediate = SignExtend(immhi:immlo, 21) << 12
 *   result = (PC & ~0xFFF) + immediate
 */
function decodeADRP(insn: number, pc: bigint): { rd: number; target: bigint } | null {
	// Check opcode: bit31=1, bits[28:24]=10000
	// Use >>> 0 to force unsigned comparison (JS bitwise ops return signed Int32)
	if ((insn & 0x9f000000) >>> 0 !== 0x90000000) return null;

	const rd = insn & 0x1f;
	const immlo = (insn >>> 29) & 0x3;
	const immhi = (insn >>> 5) & 0x7ffff;
	// Combine: 21-bit value = immhi:immlo
	let imm21 = (immhi << 2) | immlo;
	// Sign-extend from 21 bits
	if (imm21 & (1 << 20)) {
		imm21 |= ~((1 << 21) - 1); // sign extend to 32 bits
	}
	const immediate = BigInt(imm21) << 12n;
	const pageBase = pc & ~0xfffn;
	return { rd, target: pageBase + immediate };
}

/**
 * Decode an ADD immediate instruction.
 * Returns { rd, rn, imm } or null if not ADD imm.
 *
 * ADD (imm): sf=1, bits[30:24]=0010001, sh, imm12, Rn, Rd
 */
function decodeADDImm(insn: number): { rd: number; rn: number; imm: number } | null {
	// Check: bit31=1 (64-bit), bits[30:24]=0010001
	if ((insn & 0xff000000) >>> 0 !== 0x91000000) return null;

	const rd = insn & 0x1f;
	const rn = (insn >>> 5) & 0x1f;
	const imm12 = (insn >>> 10) & 0xfff;
	const sh = (insn >>> 22) & 0x1;
	const imm = sh ? imm12 << 12 : imm12;

	return { rd, rn, imm };
}

/**
 * Decode an ADR instruction (PC-relative address within +/-1MB).
 * Returns { rd, target } or null if not ADR.
 *
 * ADR: bit[31]=0, bits[28:24]=10000
 *   immlo = bits[30:29], immhi = bits[23:5]
 *   immediate = SignExtend(immhi:immlo, 21)
 *   result = PC + immediate
 */
function decodeADR(insn: number, pc: bigint): { rd: number; target: bigint } | null {
	// Check opcode: bit31=0, bits[28:24]=10000
	if ((insn & 0x9f000000) >>> 0 !== 0x10000000) return null;

	const rd = insn & 0x1f;
	const immlo = (insn >>> 29) & 0x3;
	const immhi = (insn >>> 5) & 0x7ffff;
	let imm21 = (immhi << 2) | immlo;
	// Sign-extend from 21 bits
	if (imm21 & (1 << 20)) {
		imm21 |= ~((1 << 21) - 1);
	}
	return { rd, target: pc + BigInt(imm21) };
}

/**
 * Decode an LDR (unsigned offset, 64-bit) instruction.
 * Returns { rt, rn, offset } or null.
 *
 * LDR Xt, [Xn, #imm]: size=11, V=0, opc=01
 * Encoding: 1111 1001 01 [imm12] [Rn] [Rt]
 * offset = imm12 << 3
 */
function decodeLDR64(insn: number): { rt: number; rn: number; offset: number } | null {
	if ((insn & 0xffc00000) >>> 0 !== 0xf9400000) return null;
	const rt = insn & 0x1f;
	const rn = (insn >>> 5) & 0x1f;
	const imm12 = (insn >>> 10) & 0xfff;
	return { rt, rn, offset: imm12 << 3 };
}

/** Decode an LDR (unsigned offset, 32-bit), which loads a pointer on arm64_32: LDR Wt, [Xn, #imm]. */
function decodeLDR32(insn: number): { rt: number; rn: number; offset: number } | null {
	if ((insn & 0xffc00000) >>> 0 !== 0xb9400000) return null;
	const rt = insn & 0x1f;
	const rn = (insn >>> 5) & 0x1f;
	const imm12 = (insn >>> 10) & 0xfff;
	return { rt, rn, offset: imm12 << 2 };
}

// ── THUMB / THUMB-2 instruction decoding ─────────────────────────────
//
// Only THUMB encodings are decoded. Real armv7 iOS binaries run almost entirely
// in Thumb state (function-start addresses carry the interworking bit 0), so
// ARM32 A32-only forms such as LDR Rd,[PC,#imm] and MOVW/MOVT pairs are not
// handled. Adding them means decoding A32 4-byte-wide instructions here.

/**
 * Decode THUMB-2 LDR.W Rt, [PC, #imm] - 32-bit PC-relative load.
 * This is the common pattern in THUMB-2 code.
 * Note: THUMB PC is instruction address + 4, aligned to 4.
 */
function decodeThumb2_LDR_PC(hw1: number, hw2: number, pc: bigint): { rd: number; target: bigint } | null {
	// LDR.W Rt, [PC, #imm12] or LDR.W Rt, [PC, #-imm12]
	// Encoding: 1111 1000 U 101 1111 | Rt [imm12]
	// hw1: F8DF (add) or F85F (subtract)
	if ((hw1 & 0xff7f) !== 0xf85f && (hw1 & 0xff7f) !== 0xf8df) return null;

	const isAdd = (hw1 & 0x0080) !== 0;
	const rt = (hw2 >>> 12) & 0xf;
	const imm12 = hw2 & 0xfff;

	// THUMB PC is (instruction address + 4) aligned down to 4
	const effectivePC = (pc + 4n) & ~3n;
	const offset = isAdd ? BigInt(imm12) : -BigInt(imm12);

	return { rd: rt, target: effectivePC + offset };
}

/**
 * Decode THUMB-2 MOVW Rd, #imm16 (load low 16 bits).
 */
function decodeThumb2_MOVW(hw1: number, hw2: number): { rd: number; imm16: number } | null {
	// Encoding: 1111 0 i 10 0 1 0 0 [imm4] | 0 [imm3] [Rd] [imm8]
	// hw1: F240-F24F or F2C0-F2CF (with i bit)
	if ((hw1 & 0xfbf0) !== 0xf240) return null;

	const imm4 = hw1 & 0xf;
	const i = (hw1 >>> 10) & 1;
	const imm3 = (hw2 >>> 12) & 0x7;
	const rd = (hw2 >>> 8) & 0xf;
	const imm8 = hw2 & 0xff;

	const imm16 = (imm4 << 12) | (i << 11) | (imm3 << 8) | imm8;

	return { rd, imm16 };
}

/**
 * Decode THUMB-2 MOVT Rd, #imm16 (load high 16 bits).
 */
function decodeThumb2_MOVT(hw1: number, hw2: number): { rd: number; imm16: number } | null {
	// Encoding: 1111 0 i 10 1 1 0 0 [imm4] | 0 [imm3] [Rd] [imm8]
	if ((hw1 & 0xfbf0) !== 0xf2c0) return null;

	const imm4 = hw1 & 0xf;
	const i = (hw1 >>> 10) & 1;
	const imm3 = (hw2 >>> 12) & 0x7;
	const rd = (hw2 >>> 8) & 0xf;
	const imm8 = hw2 & 0xff;

	const imm16 = (imm4 << 12) | (i << 11) | (imm3 << 8) | imm8;

	return { rd, imm16 };
}

/**
 * Decode 16-bit THUMB LDR Rt, [PC, #imm8] - short PC-relative load.
 */
function decodeThumb16_LDR_PC(hw: number, pc: bigint): { rd: number; target: bigint } | null {
	// Encoding: 0100 1 [Rt:3] [imm8]
	if ((hw & 0xf800) !== 0x4800) return null;

	const rt = (hw >>> 8) & 0x7;
	const imm8 = hw & 0xff;

	// PC is (instruction address + 4) aligned to 4, offset is imm8 << 2
	const effectivePC = (pc + 4n) & ~3n;
	const offset = BigInt(imm8 << 2);

	return { rd: rt, target: effectivePC + offset };
}

// ── x86 32-bit instruction decoding ──────────────────────────────────

/**
 * Decode x86 MOV EAX, [addr] - direct load to EAX.
 * Opcode: A1 [addr32]
 */
function decodeX86_MOV_EAX_mem(bytes: Uint8Array, offset: number): { address: number; length: number } | null {
	if (offset >= bytes.length) return null;
	if (bytes[offset] !== 0xa1) return null;
	if (offset + 5 > bytes.length) return null;

	const view = new DataView(bytes.buffer, bytes.byteOffset + offset);
	const address = view.getUint32(1, true); // little-endian

	return { address, length: 5 };
}

/**
 * Decode x86 MOV reg, [addr] or LEA reg, [addr] with ModR/M absolute addressing.
 * Opcode: 8B /r (MOV) or 8D /r (LEA)
 * ModR/M with mod=00, r/m=101 means disp32 (no base register).
 */
function decodeX86_MOV_LEA_mem(
	bytes: Uint8Array,
	offset: number
): { reg: number; address: number; length: number } | null {
	if (offset + 1 >= bytes.length) return null;

	const opcode = bytes[offset]!;
	if (opcode !== 0x8b && opcode !== 0x8d) return null;

	const modrm = bytes[offset + 1]!;
	const mod = (modrm >>> 6) & 0x3;
	const reg = (modrm >>> 3) & 0x7;
	const rm = modrm & 0x7;

	// mod=00, rm=101 means 32-bit displacement only (no SIB, no base)
	if (mod !== 0 || rm !== 5) return null;
	if (offset + 6 > bytes.length) return null;

	const view = new DataView(bytes.buffer, bytes.byteOffset + offset);
	const address = view.getUint32(2, true);

	return { reg, address, length: 6 };
}

// ── String section range helpers ─────────────────────────────────────

interface VmRange {
	vmStart: bigint;
	vmEnd: bigint;
	fileStart: number;
	isCFString: boolean;
}

function buildStringSectionRanges(segments: Segment64[]): VmRange[] {
	const STRING_SECTIONS = [
		"__cstring",
		"__objc_methname",
		"__objc_classname",
		"__objc_methtype",
		"__swift5_reflstr",
		"__oslogstring",
		"__ustring"
	];

	const ranges: VmRange[] = [];
	for (const seg of segments) {
		for (const sect of seg.sections) {
			const name = sect.sectname.trim();
			const isString = STRING_SECTIONS.includes(name);
			if (!isString && name !== "__cfstring") continue;
			// dyld_shared_cache sections keep their stale cache `offset`; map the vmaddr instead.
			const fileStart = vmaddrToFileOffset(sect.addr, segments) ?? sect.offset;
			ranges.push({
				vmStart: sect.addr,
				vmEnd: sect.addr + sect.size,
				fileStart,
				isCFString: name === "__cfstring"
			});
		}
	}
	return ranges;
}

/**
 * Check if a vmaddr falls in a string section and return the file offset.
 * Also indicates whether the hit is in a CFString section.
 */
function vmaddrToStringFileOffset(
	vmaddr: bigint,
	strRanges: VmRange[]
): { fileOffset: number; isCFString: boolean } | null {
	for (const r of strRanges) {
		if (vmaddr >= r.vmStart && vmaddr < r.vmEnd) {
			return {
				fileOffset: r.fileStart + Number(vmaddr - r.vmStart),
				isCFString: r.isCFString
			};
		}
	}
	return null;
}

// CFString struct layout. data_ptr sits after isa and flags:
// 64-bit: isa(8) + flags(8) -> data_ptr at 16 (struct is 32 bytes)
// 32-bit: isa(4) + flags(4) -> data_ptr at 8  (struct is 16 bytes)
const CFSTRING_DATA_OFFSET_64 = 16;
const CFSTRING_DATA_OFFSET_32 = 8;

/**
 * For a CFString struct at a given file offset, resolve the data_ptr field
 * to get the file offset of the actual string character data.
 * This handles the deduplication mismatch: code references the CFString struct,
 * but the StringEntry may use the __cstring data offset.
 */
function resolveCFStringDataOffset(
	structFileOffset: number,
	buffer: ArrayBuffer,
	segments: Segment64[],
	rebaseMap: Map<number, bigint>,
	littleEndian: boolean,
	is64Bit: boolean
): number | null {
	const view = new DataView(buffer);
	const dataPtrOffset = is64Bit ? CFSTRING_DATA_OFFSET_64 : CFSTRING_DATA_OFFSET_32;
	const ptrSize = is64Bit ? 8 : 4;
	const dataPtrFieldOffset = structFileOffset + dataPtrOffset;

	if (dataPtrFieldOffset + ptrSize > buffer.byteLength) return null;

	// Try rebaseMap first (chained fixups)
	const rebasedVmaddr = rebaseMap.get(dataPtrFieldOffset);
	if (rebasedVmaddr !== undefined) {
		return vmaddrToFileOffset(rebasedVmaddr, segments);
	}

	// Fallback: raw pointer value
	const rawPtr = is64Bit
		? view.getBigUint64(dataPtrFieldOffset, littleEndian)
		: BigInt(view.getUint32(dataPtrFieldOffset, littleEndian));
	if (rawPtr > 0n) {
		return vmaddrToFileOffset(rawPtr, segments);
	}

	return null;
}

// ── Xref context (shared state for all scanners) ─────────────────────

interface XrefContext {
	buffer: ArrayBuffer;
	view: DataView;
	segments: Segment64[];
	funcRanges: FunctionRange[];
	strRanges: VmRange[];
	indirectVmaddrMap: Map<bigint, number>;
	/** Keys of `indirectVmaddrMap` in ascending order. */
	indirectVmaddrs: bigint[];
	xrefMap: Map<number, string[]>;
	rebaseMap: Map<number, bigint>;
	littleEndian: boolean;
	is64Bit: boolean;
	textSection: Section64;
	/** File offset of __text, resolved via vmaddr so dyld_shared_cache images scan correctly. */
	textFileOffset: number;
	onProgress?: (percent: number) => void;
	lastReportedProgress: number;
}

function* createXrefContext(
	buffer: ArrayBuffer,
	segments: Segment64[],
	functionStarts: bigint[],
	symbols: SymbolEntry[],
	littleEndian: boolean,
	rebaseMap: Map<number, bigint>,
	is64Bit: boolean,
	onProgress?: (percent: number) => void
): Steps<XrefContext | null> {
	// Find __TEXT.__text section
	let textSection: Section64 | null = null;
	for (const seg of segments) {
		if (seg.segname.trim() === "__TEXT") {
			for (const sect of seg.sections) {
				if (sect.sectname.trim() === "__text") {
					textSection = sect;
					break;
				}
			}
			break;
		}
	}

	if (!textSection) return null;

	// Build function ranges (uses function starts if available, else symbol addresses)
	const textStart = textSection.addr;
	const textEnd = textSection.addr + textSection.size;
	const funcRanges = buildFunctionRanges(functionStarts, symbols, textStart, textEnd);
	if (funcRanges.length === 0) return null;

	// Build string section vmaddr ranges (includes __cstring, __cfstring, etc.)
	const strRanges = buildStringSectionRanges(segments);
	if (strRanges.length === 0) return null;

	// Build indirect pointer map: for strings referenced through data tables
	const indirectPtrMap = new Map<number, number>();
	let count = 0;
	for (const [ptrFileOff, targetVmaddr] of rebaseMap) {
		if ((++count & 0xfff) === 0) yield;
		for (const r of strRanges) {
			if (targetVmaddr >= r.vmStart && targetVmaddr < r.vmEnd) {
				const strFileOff = r.fileStart + Number(targetVmaddr - r.vmStart);
				indirectPtrMap.set(ptrFileOff, strFileOff);
				break;
			}
		}
	}

	// Convert indirect pointer file offsets → vmaddrs for matching against code targets
	const indirectVmaddrMap = new Map<bigint, number>();
	for (const [ptrFileOff, strFileOff] of indirectPtrMap) {
		if ((++count & 0xfff) === 0) yield;
		const vmaddr = fileOffsetToVmaddr(ptrFileOff, segments);
		if (vmaddr !== null) indirectVmaddrMap.set(vmaddr, strFileOff);
	}

	return {
		buffer,
		view: new DataView(buffer),
		segments,
		funcRanges,
		strRanges,
		indirectVmaddrMap,
		indirectVmaddrs: [...indirectVmaddrMap.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)),
		xrefMap: new Map(),
		rebaseMap,
		littleEndian,
		is64Bit,
		textSection,
		textFileOffset: vmaddrToFileOffset(textSection.addr, segments) ?? textSection.offset,
		onProgress,
		lastReportedProgress: -1
	};
}

function reportXrefProgress(ctx: XrefContext, fraction: number): void {
	const percent = Math.max(0, Math.min(100, fraction * 100));
	const rounded = Math.floor(percent);
	if (rounded === ctx.lastReportedProgress) return;
	ctx.lastReportedProgress = rounded;
	ctx.onProgress?.(percent);
}

function addXref(ctx: XrefContext, fileOffset: number, funcName: string): void {
	const existing = ctx.xrefMap.get(fileOffset);
	if (existing) {
		if (!existing.includes(funcName)) existing.push(funcName);
	} else {
		ctx.xrefMap.set(fileOffset, [funcName]);
	}
}

/**
 * Record a xref for a resolved target vmaddr.
 * Checks: direct string section hit, CFString data_ptr resolution,
 * and indirect pointers through data tables.
 */
function recordXrefForTarget(ctx: XrefContext, targetVmaddr: bigint, pc: bigint): void {
	const ptrSize = ctx.is64Bit ? 8n : 4n;

	// 1. Direct hit in a string/CFString section
	const directHit = vmaddrToStringFileOffset(targetVmaddr, ctx.strRanges);
	if (directHit) {
		const funcName = findContainingFunction(pc, ctx.funcRanges);
		if (!funcName) return;

		addXref(ctx, directHit.fileOffset, funcName);

		// For CFString, also resolve data_ptr to the actual __cstring offset
		if (directHit.isCFString) {
			const dataOffset = resolveCFStringDataOffset(
				directHit.fileOffset,
				ctx.buffer,
				ctx.segments,
				ctx.rebaseMap,
				ctx.littleEndian,
				ctx.is64Bit
			);
			if (dataOffset !== null && dataOffset !== directHit.fileOffset) {
				addXref(ctx, dataOffset, funcName);
			}
		}
		return;
	}

	// 2. Indirect: target is a data location that holds a pointer to a string
	const indirectStrOff = ctx.indirectVmaddrMap.get(targetVmaddr);
	if (indirectStrOff !== undefined) {
		const funcName = findContainingFunction(pc, ctx.funcRanges);
		if (funcName) addXref(ctx, indirectStrOff, funcName);
		return;
	}

	// 3. Check nearby aligned addresses for indirect pointers (array access patterns)
	const nearby = nearbyIndirectVmaddr(ctx.indirectVmaddrs, targetVmaddr, ptrSize);
	if (nearby !== null) {
		const funcName = findContainingFunction(pc, ctx.funcRanges);
		if (funcName) addXref(ctx, ctx.indirectVmaddrMap.get(nearby)!, funcName);
	}
}

/** The first of the sorted `vmaddrs` within 256 bytes after `target` and a whole number of pointers from it. */
function nearbyIndirectVmaddr(vmaddrs: bigint[], target: bigint, ptrSize: bigint): bigint | null {
	let lo = 0;
	let hi = vmaddrs.length;
	while (lo < hi) {
		const mid = (lo + hi) >>> 1;
		if (vmaddrs[mid]! < target) lo = mid + 1;
		else hi = mid;
	}
	const end = target + 256n;
	for (let i = lo; i < vmaddrs.length && vmaddrs[i]! < end; i++) {
		if ((vmaddrs[i]! - target) % ptrSize === 0n) return vmaddrs[i]!;
	}
	return null;
}

// ── ARM64 scanner ────────────────────────────────────────────────────

function* scanARM64(ctx: XrefContext): Steps<void> {
	const { view, littleEndian, textSection, buffer, textFileOffset } = ctx;
	const sectionOffset = textFileOffset;
	const sectionSize = Number(textSection.size);
	const sectionVmaddr = textSection.addr;

	// Limit scan to avoid excessive time on very large binaries
	const MAX_INSTRUCTIONS = 20_000_000; // ~80MB of arm64 code
	const instrCount = Math.min(sectionSize >>> 2, MAX_INSTRUCTIONS);

	// Track register values: register → { computed address, instruction index }
	const regCache = new Map<number, { addr: bigint; instrIdx: number }>();
	const MAX_GAP = 8;
	const ldrOpcode = ctx.is64Bit ? 0xf9400000 : 0xb9400000;

	for (let i = 0; i < instrCount; i++) {
		if ((i & 0xfff) === 0) {
			reportXrefProgress(ctx, i / instrCount);
			yield;
		}
		const off = sectionOffset + (i << 2);
		if (off + 4 > buffer.byteLength) break;

		const insn = view.getUint32(off, littleEndian);
		// Few instructions form an address, and BigInt work on the rest would dominate the scan
		const isAdr = (insn & 0x1f000000) === 0x10000000;
		if (!isAdr && (insn & 0xff000000) >>> 0 !== 0x91000000 && (insn & 0xffc00000) >>> 0 !== ldrOpcode) continue;
		const pc = sectionVmaddr + BigInt(i << 2);

		// ── Try ADRP ──
		const adrp = decodeADRP(insn, pc);
		if (adrp) {
			regCache.set(adrp.rd, { addr: adrp.target, instrIdx: i });
			continue;
		}

		// ── Try ADR (single-instruction PC-relative) ──
		const adr = decodeADR(insn, pc);
		if (adr) {
			regCache.set(adr.rd, { addr: adr.target, instrIdx: i });
			recordXrefForTarget(ctx, adr.target, pc);
			continue;
		}

		// ── Try ADD immediate (ADRP + ADD pattern) ──
		const add = decodeADDImm(insn);
		if (add) {
			const cached = regCache.get(add.rn);
			if (cached && i - cached.instrIdx <= MAX_GAP) {
				const target = cached.addr + BigInt(add.imm);
				recordXrefForTarget(ctx, target, pc);
				regCache.set(add.rd, { addr: target, instrIdx: i });
			} else if (add.rd !== add.rn) {
				regCache.delete(add.rd);
			}
			continue;
		}

		// ── Try LDR of a pointer, unsigned offset (ADRP+LDR or ADRP+ADD+LDR) ──
		const ldr = ctx.is64Bit ? decodeLDR64(insn) : decodeLDR32(insn);
		if (ldr) {
			const cached = regCache.get(ldr.rn);
			if (cached && i - cached.instrIdx <= MAX_GAP) {
				const target = cached.addr + BigInt(ldr.offset);
				recordXrefForTarget(ctx, target, pc);
			}
		}
	}
}

// ── ARM32 (Thumb state) scanner ───────────────────────────────────────

/**
 * Scan ARM32 code for string references, decoding only the THUMB / THUMB-2
 * instruction forms listed above. A32-only encodings are not handled.
 * Most iOS 32-bit binaries run in Thumb state, and function start addresses
 * carry the interworking bit 0, which is what this scanner assumes.
 */
function* scanARM32(ctx: XrefContext): Steps<void> {
	const { view, littleEndian, textSection, buffer, textFileOffset } = ctx;
	const sectionOffset = textFileOffset;
	const sectionSize = Number(textSection.size);
	const sectionVmaddr = textSection.addr;

	// Limit scan to avoid excessive time on very large binaries
	const MAX_BYTES = 80_000_000; // ~80MB
	const scanSize = Math.min(sectionSize, MAX_BYTES);

	// Track register values for MOVW+MOVT pairs
	const movwCache = new Map<number, { lo16: number; byteIdx: number }>();
	const pairCache = new Map<number, { value: number; byteIdx: number; pc: bigint }>();
	const absolutePairs = new Set<{ value: number; pc: bigint }>();
	const MAX_GAP_BYTES = 32; // Allow up to 32 bytes between related instructions

	// THUMB-2 uses 16-bit and 32-bit instructions mixed
	// We scan 2 bytes at a time, checking for 32-bit instruction prefixes
	let pos = 0;
	while (pos < scanSize) {
		if ((pos & 0xfff) === 0) {
			reportXrefProgress(ctx, pos / scanSize);
			yield;
		}
		const off = sectionOffset + pos;
		if (off + 2 > buffer.byteLength) break;

		const pc = sectionVmaddr + BigInt(pos);
		const hw1 = view.getUint16(off, littleEndian);

		// Check if this is a 32-bit THUMB-2 instruction
		// 32-bit instructions have first halfword in range 0xE800-0xFFFF
		// or 0xE000-0xE7FF for BL/BLX
		const is32Bit = (hw1 & 0xe000) === 0xe000 && (hw1 & 0x1800) !== 0x0000;

		if (is32Bit && pos + 4 <= scanSize) {
			if (off + 4 > buffer.byteLength) break;
			const hw2 = view.getUint16(off + 2, littleEndian);

			// Try THUMB-2 LDR.W [PC, #imm]
			const ldrPC = decodeThumb2_LDR_PC(hw1, hw2, pc);
			if (ldrPC) {
				recordXrefForTarget(ctx, ldrPC.target, pc);
				pos += 4;
				continue;
			}

			// Try THUMB-2 MOVW (low 16 bits)
			const movw = decodeThumb2_MOVW(hw1, hw2);
			if (movw) {
				movwCache.set(movw.rd, { lo16: movw.imm16, byteIdx: pos });
				pos += 4;
				continue;
			}

			// Try THUMB-2 MOVT (high 16 bits) - combine with MOVW
			const movt = decodeThumb2_MOVT(hw1, hw2);
			if (movt) {
				const cached = movwCache.get(movt.rd);
				if (cached && pos - cached.byteIdx <= MAX_GAP_BYTES) {
					const pair = { value: ((movt.imm16 << 16) | cached.lo16) >>> 0, byteIdx: pos, pc };
					pairCache.set(movt.rd, pair);
					absolutePairs.add(pair);
				}
				pos += 4;
				continue;
			}

			// Unknown 32-bit instruction, skip it
			pos += 4;
			continue;
		}

		// 16-bit THUMB instruction
		// Try THUMB-16 LDR Rt, [PC, #imm8]
		const ldr16 = decodeThumb16_LDR_PC(hw1, pc);
		if (ldr16) {
			recordXrefForTarget(ctx, ldr16.target, pc);
			pos += 2;
			continue;
		}

		// ADD Rd, PC turns a MOVW+MOVT offset into an address (position-independent code)
		if ((hw1 & 0xff78) === 0x4478) {
			const rd = (hw1 & 0x7) | ((hw1 >>> 4) & 0x8);
			const pair = pairCache.get(rd);
			if (pair && pos - pair.byteIdx <= MAX_GAP_BYTES) {
				absolutePairs.delete(pair);
				recordXrefForTarget(ctx, BigInt((pair.value + Number(pc) + 4) >>> 0), pc);
			}
		}

		// Unknown 16-bit instruction, skip it
		pos += 2;
	}

	for (const { value, pc } of absolutePairs) recordXrefForTarget(ctx, BigInt(value), pc);
}

// ── x86 32-bit scanner ───────────────────────────────────────────────

/**
 * Scan x86 32-bit code for string references.
 * x86 uses variable-length instructions, so we scan byte-by-byte looking for
 * known patterns that load absolute addresses.
 */
function* scanX86(ctx: XrefContext): Steps<void> {
	const { textSection, buffer, textFileOffset } = ctx;
	const sectionOffset = textFileOffset;
	const sectionSize = Number(textSection.size);
	const sectionVmaddr = textSection.addr;
	const bytes = new Uint8Array(buffer);

	// Limit scan to avoid excessive time on very large binaries
	const MAX_BYTES = 80_000_000; // ~80MB
	const scanSize = Math.min(sectionSize, MAX_BYTES);

	let pos = 0;
	while (pos < scanSize) {
		if ((pos & 0xfff) === 0) {
			reportXrefProgress(ctx, pos / scanSize);
			yield;
		}
		const off = sectionOffset + pos;
		if (off >= buffer.byteLength) break;

		const pc = sectionVmaddr + BigInt(pos);

		// Try MOV EAX, [addr] (opcode A1)
		const movEax = decodeX86_MOV_EAX_mem(bytes, off);
		if (movEax) {
			const vmaddr = BigInt(movEax.address);
			recordXrefForTarget(ctx, vmaddr, pc);
			pos += movEax.length;
			continue;
		}

		// Try MOV/LEA reg, [addr] with ModR/M absolute addressing
		const movLea = decodeX86_MOV_LEA_mem(bytes, off);
		if (movLea) {
			const vmaddr = BigInt(movLea.address);
			recordXrefForTarget(ctx, vmaddr, pc);
			pos += movLea.length;
			continue;
		}

		// Unknown byte, skip it
		pos++;
	}
}

// ── x86_64 scanner ───────────────────────────────────────────────────

/**
 * Scan x86_64 code for RIP-relative memory operands, which is how compilers load
 * string and data addresses: `lea`/`mov reg, [rip + disp32]` (opcodes 8D/8B with an
 * optional REX prefix) and `cmp`/`push`-style forms are covered by the same ModR/M
 * pattern. Instructions are not fully decoded; a candidate only counts when its
 * target lands in a string section or a pointer to one, which filters stray matches.
 */
function* scanX86_64(ctx: XrefContext): Steps<void> {
	const { textSection, buffer, textFileOffset } = ctx;
	const bytes = new Uint8Array(buffer);
	const scanSize = Math.min(Number(textSection.size), 80_000_000);
	const end = Math.min(textFileOffset + scanSize, bytes.length);
	const view = new DataView(buffer);

	for (let off = textFileOffset; off + 6 <= end; off++) {
		if (((off - textFileOffset) & 0x3fff) === 0)
			reportXrefProgress(ctx, (off - textFileOffset) / (end - textFileOffset));
		yield;
		const opcode = bytes[off]!;
		if (opcode !== 0x8d && opcode !== 0x8b) continue;
		// ModR/M with mod=00, rm=101: [rip + disp32]
		if ((bytes[off + 1]! & 0xc7) !== 0x05) continue;
		const disp = view.getInt32(off + 2, true);
		const next = off + 6; // no immediate follows these forms
		const pos = off - textFileOffset;
		const hasRex = pos > 0 && (bytes[off - 1]! & 0xf0) === 0x40;
		const pc = textSection.addr + BigInt(hasRex ? pos - 1 : pos);
		const target = textSection.addr + BigInt(next - textFileOffset) + BigInt(disp);
		recordXrefForTarget(ctx, swiftLiteralTarget(ctx, bytes, target, pc), pc);
	}
}

/** Offset Swift subtracts from a string literal's address to form its object pointer. */
const SWIFT_LITERAL_BIAS = 32n;

/** True when `vmaddr` is the first byte of a C string in a string section. */
function isStringStart(ctx: XrefContext, bytes: Uint8Array, vmaddr: bigint): boolean {
	for (const r of ctx.strRanges) {
		if (r.isCFString || vmaddr < r.vmStart || vmaddr >= r.vmEnd) continue;
		return vmaddr === r.vmStart || bytes[r.fileStart + Number(vmaddr - r.vmStart) - 1] === 0;
	}
	return false;
}

/**
 * Swift loads a literal as `lea reg, [rip + str - 32]` on x86_64 (arm64 subtracts
 * in a separate instruction), so the raw target sits 32 bytes before the string.
 * Shift such targets onto the string they name: when the target is not itself a
 * string start, or when the referencing function is Swift code.
 */
function swiftLiteralTarget(ctx: XrefContext, bytes: Uint8Array, target: bigint, pc: bigint): bigint {
	const shifted = target + SWIFT_LITERAL_BIAS;
	if (!isStringStart(ctx, bytes, shifted)) return target;
	if (!isStringStart(ctx, bytes, target)) return shifted;
	const fn = findContainingFunction(pc, ctx.funcRanges) ?? "";
	return /^_?\$s/.test(fn) ? shifted : target;
}

// ── Main xref builder ────────────────────────────────────────────────

/**
 * Build a map from string file offset to the function name(s) that reference it.
 *
 * Dispatches to architecture-specific scanners based on CPU type:
 *   - ARM64: ADRP+ADD, ADRP+LDR, ADR patterns
 *   - ARM32 (Thumb): LDR [PC], MOVW+MOVT patterns
 *   - x86_64: RIP-relative LEA/MOV operands
 *   - x86: Absolute addressing patterns
 */
export function* buildStringXrefMap(
	buffer: ArrayBuffer,
	segments: Segment64[],
	functionStarts: bigint[],
	symbols: SymbolEntry[],
	littleEndian: boolean,
	rebaseMap: Map<number, bigint>,
	cputype: number = CPU_TYPE_ARM64,
	is64Bit: boolean = true,
	onProgress?: (percent: number) => void
): Steps<Map<number, string[]>> {
	// The low bit of a 32-bit ARM function start marks Thumb code
	const starts = cputype === CPU_TYPE_ARM ? functionStarts.map((start) => start & ~1n) : functionStarts;
	const ctx = yield* createXrefContext(
		buffer,
		segments,
		starts,
		symbols,
		littleEndian,
		rebaseMap,
		is64Bit,
		onProgress
	);
	if (!ctx) return new Map();

	// Dispatch to architecture-specific scanner
	switch (cputype) {
		case CPU_TYPE_ARM64:
		case CPU_TYPE_ARM64_32:
			yield* scanARM64(ctx);
			break;
		case CPU_TYPE_X86_64:
			yield* scanX86_64(ctx);
			break;
		case CPU_TYPE_ARM:
			yield* scanARM32(ctx);
			break;
		case CPU_TYPE_X86:
			yield* scanX86(ctx);
			break;
		default:
			// Unknown architecture, return empty map
			break;
	}

	reportXrefProgress(ctx, 1);
	return ctx.xrefMap;
}

// ── Convenience: format function name for display ────────────────────

/**
 * Clean up a raw symbol name for display.
 * ObjC methods like "-[ClassName method:]" are already readable.
 * C functions start with "_" which we strip.
 */
export function formatFunctionName(raw: string): string {
	// ObjC method: already in nice form
	if (raw.startsWith("-[") || raw.startsWith("+[")) {
		return raw;
	}
	// Strip leading underscore from C symbols
	if (raw.startsWith("_")) {
		return raw.slice(1);
	}
	return raw;
}
