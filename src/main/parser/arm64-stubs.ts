/** Tells which imported function each stub of an arm64 binary calls. */

import { vmaddrToFileOffset } from "./address";
import type { BindEntry } from "./classic-fixups";
import type { Segment64 } from "./load-commands";

const STUB_NOPS = 0xd503201f;

export function signExtend(value: number, bits: number): number {
	const sign = 1 << (bits - 1);
	return value & sign ? value - (1 << bits) : value;
}

export function decodeAdrp(insn: number, pc: bigint): { rd: number; target: bigint } | null {
	if ((insn & 0x9f000000) >>> 0 !== 0x90000000) return null;
	const imm = signExtend((((insn >>> 5) & 0x7ffff) << 2) | ((insn >>> 29) & 3), 21);
	return { rd: insn & 31, target: (pc & ~0xfffn) + BigInt(imm) * 4096n };
}

function decodeStubSlot(
	view: DataView,
	fileOffset: number,
	stubVmaddr: bigint,
	stubSize: number,
	littleEndian: boolean
): bigint | null {
	const pages = new Map<number, bigint>();
	const count = Math.min(Math.floor(stubSize / 4), 4);
	for (let i = 0; i < count; i++) {
		const insn = view.getUint32(fileOffset + i * 4, littleEndian);
		if (insn === STUB_NOPS) continue;
		const pc = stubVmaddr + BigInt(i * 4);

		const adrp = decodeAdrp(insn, pc);
		if (adrp) {
			pages.set(adrp.rd, adrp.target);
			continue;
		}
		// LDR Xt, label (literal)
		if ((insn & 0xff000000) >>> 0 === 0x58000000) {
			const imm = signExtend((insn >>> 5) & 0x7ffff, 19);
			return pc + BigInt(imm) * 4n;
		}
		// LDR Xt, [Xn, #imm] following ADRP
		if ((insn & 0xffc00000) >>> 0 === 0xf9400000) {
			const page = pages.get((insn >>> 5) & 31);
			if (page !== undefined) return page + BigInt((insn >>> 10) & 0xfff) * 8n;
		}
		// BR ends the stub
		if ((insn & 0xfffffc1f) >>> 0 === 0xd61f0000) break;
	}
	return null;
}

/** Names of the imported functions by the address of their stub, which is what code calls. */
export function mapStubs(
	view: DataView,
	segments: Segment64[],
	bindMap: Map<number, BindEntry>,
	littleEndian: boolean
): Map<bigint, string> {
	const stubSymbols = new Map<bigint, string>();
	for (const segment of segments) {
		for (const section of segment.sections) {
			if (section.sectname.trim() !== "__stubs") continue;
			const sectionFileOffset = vmaddrToFileOffset(section.addr, segments) ?? section.offset;
			const stubSize = section.reserved2 > 0 ? section.reserved2 : 12;
			const stubCount = Math.floor(Number(section.size) / stubSize);
			for (let i = 0; i < stubCount; i++) {
				const stubFileOffset = sectionFileOffset + i * stubSize;
				if (stubFileOffset + 4 > view.byteLength) break;
				const stubVmaddr = section.addr + BigInt(i * stubSize);
				const slot = decodeStubSlot(view, stubFileOffset, stubVmaddr, stubSize, littleEndian);
				if (slot === null) continue;
				const slotFileOffset = vmaddrToFileOffset(slot, segments);
				if (slotFileOffset === null) continue;
				const bind = bindMap.get(slotFileOffset);
				if (bind) stubSymbols.set(stubVmaddr, bind.symbolName);
			}
		}
	}
	return stubSymbols;
}
