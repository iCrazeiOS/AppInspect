/**
 * Finds the ObjC classes passed to message-hooking functions.
 *
 * Compiled tweaks without Logos symbols call message hooks directly, usually
 * with `objc_getClass("ClassName")` as the first argument. This scans arm64
 * code and follows string pointers and class tokens through registers, so the
 * hooked classes can be named instead of guessed from strings.
 */

import { vmaddrToFileOffset } from "./address";
import type { BindEntry } from "./classic-fixups";
import type { Section64, Segment64 } from "./load-commands";
import { CPU_TYPE_ARM64 } from "./macho";

const STUB_NOPS = 0xd503201f;
const STRING_SECTIONS = new Set(["__cstring", "__objc_classname"]);
const CLASS_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

type RegisterValue = { kind: "address"; address: bigint } | { kind: "class"; name: string };

function signExtend(value: number, bits: number): number {
	const sign = 1 << (bits - 1);
	return value & sign ? value - (1 << bits) : value;
}

function decodeAdrp(insn: number, pc: bigint): { rd: number; target: bigint } | null {
	if ((insn & 0x9f000000) >>> 0 !== 0x90000000) return null;
	const imm = signExtend((((insn >>> 5) & 0x7ffff) << 2) | ((insn >>> 29) & 3), 21);
	return { rd: insn & 31, target: (pc & ~0xfffn) + BigInt(imm) * 4096n };
}

function decodeAdr(insn: number, pc: bigint): { rd: number; target: bigint } | null {
	if ((insn & 0x9f000000) >>> 0 !== 0x10000000) return null;
	const imm = signExtend((((insn >>> 5) & 0x7ffff) << 2) | ((insn >>> 29) & 3), 21);
	return { rd: insn & 31, target: pc + BigInt(imm) };
}

function decodeAddImm(insn: number): { rd: number; rn: number; imm: number } | null {
	if ((insn & 0xff000000) >>> 0 !== 0x91000000) return null;
	const imm = (insn >>> 10) & 0xfff;
	return { rd: insn & 31, rn: (insn >>> 5) & 31, imm: (insn >>> 22) & 1 ? imm << 12 : imm };
}

function decodeMovRegister(insn: number): { rd: number; rm: number } | null {
	// 64-bit MOV (ORR Xd, XZR, Xm); Wd forms do not carry a pointer
	if ((insn & 0x7fe0ffe0) >>> 0 !== 0x2a0003e0 || insn >>> 31 === 0) return null;
	return { rd: insn & 31, rm: (insn >>> 16) & 31 };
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

function findStringSections(segments: Segment64[]): { section: Section64; fileOffset: number }[] {
	const out: { section: Section64; fileOffset: number }[] = [];
	for (const segment of segments) {
		for (const section of segment.sections) {
			if (!STRING_SECTIONS.has(section.sectname.trim())) continue;
			out.push({ section, fileOffset: vmaddrToFileOffset(section.addr, segments) ?? section.offset });
		}
	}
	return out;
}

function classNameAtAddress(
	view: DataView,
	address: bigint,
	stringSections: { section: Section64; fileOffset: number }[]
): string | null {
	for (const { section, fileOffset } of stringSections) {
		if (address < section.addr || address >= section.addr + section.size) continue;
		const offset = fileOffset + Number(address - section.addr);
		if (offset < 0 || offset >= view.byteLength) return null;
		if (offset > fileOffset && view.getUint8(offset - 1) !== 0) return null;
		let name = "";
		for (let at = offset; at < view.byteLength && name.length <= 128; at++) {
			const byte = view.getUint8(at);
			if (byte === 0) return name.length >= 2 && CLASS_NAME.test(name) ? name : null;
			if (byte < 0x20 || byte > 0x7e) return null;
			name += String.fromCharCode(byte);
		}
		return null;
	}
	return null;
}

/**
 * Return class names passed as the first argument of the given message-hook
 * symbols. Only arm64 binaries are scanned; other architectures return [].
 */
export function findHookedObjCClasses(
	buffer: ArrayBuffer,
	segments: Segment64[],
	bindMap: Map<number, BindEntry>,
	littleEndian: boolean,
	cputype: number,
	messageHookSymbols: ReadonlySet<string>,
	functionStarts: bigint[] = []
): string[] {
	if (cputype !== CPU_TYPE_ARM64) return [];

	const view = new DataView(buffer);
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

	const getClassStubs = new Set<bigint>();
	const objectGetClassStubs = new Set<bigint>();
	const hookStubs = new Set<bigint>();
	for (const [address, name] of stubSymbols) {
		if (name === "_objc_getClass") getClassStubs.add(address);
		else if (name === "_object_getClass") objectGetClassStubs.add(address);
		else if (messageHookSymbols.has(name)) hookStubs.add(address);
	}
	if (getClassStubs.size === 0 || hookStubs.size === 0) return [];

	let text: Section64 | null = null;
	for (const segment of segments) {
		if (segment.segname.trim() !== "__TEXT") continue;
		text = segment.sections.find((section) => section.sectname.trim() === "__text") ?? null;
		break;
	}
	if (!text) return [];
	const textFileOffset = vmaddrToFileOffset(text.addr, segments) ?? text.offset;
	const scanSize = Math.min(Number(text.size), 80_000_000);
	const starts = new Set(functionStarts);
	const stringSections = findStringSections(segments);

	const registers: (RegisterValue | undefined)[] = new Array(31).fill(undefined);
	const clearCallerSaved = (): void => {
		for (let register = 0; register <= 18; register++) registers[register] = undefined;
	};
	const clearRegister = (register: number): void => {
		if (register < 31) registers[register] = undefined;
	};

	const hooked = new Set<string>();
	for (let offset = 0; offset + 4 <= scanSize; offset += 4) {
		const fileOffset = textFileOffset + offset;
		if (fileOffset + 4 > view.byteLength) break;
		const pc = text.addr + BigInt(offset);
		if (starts.has(pc)) registers.fill(undefined);
		const insn = view.getUint32(fileOffset, littleEndian);

		// Branches
		if ((insn & 0x1c000000) === 0x14000000) {
			if ((insn & 0xfc000000) >>> 0 === 0x94000000) {
				// BL
				const target = pc + BigInt(signExtend(insn & 0x03ffffff, 26)) * 4n;
				const arg = registers[0];
				clearCallerSaved();
				if (getClassStubs.has(target)) {
					if (arg?.kind === "address") {
						const name = classNameAtAddress(view, arg.address, stringSections);
						if (name) registers[0] = { kind: "class", name };
					}
				} else if (objectGetClassStubs.has(target)) {
					if (arg?.kind === "class") registers[0] = arg;
				} else if (hookStubs.has(target)) {
					if (arg?.kind === "class") hooked.add(arg.name);
				}
			} else if ((insn & 0xfffffc1f) >>> 0 === 0xd65f0000) {
				// RET
				registers.fill(undefined);
			} else if ((insn & 0xfffffc1f) >>> 0 === 0xd63f0000) {
				// BLR: call to an unknown register target
				clearCallerSaved();
			}
			continue;
		}

		// Loads and stores; only loads overwrite general registers
		if ((insn & 0x0a000000) === 0x08000000) {
			if ((insn & 0x04000000) !== 0) continue;
			const rt = insn & 31;
			if ((insn & 0x3a000000) === 0x28000000) {
				// LDP / STP
				const rt2 = (insn >>> 10) & 31;
				const mode = (insn >>> 23) & 3;
				if (((insn >>> 22) & 1) === 1) {
					clearRegister(rt);
					clearRegister(rt2);
				}
				if (mode === 1 || mode === 3) clearRegister((insn >>> 5) & 31);
			} else if ((insn & 0x3a000000) === 0x38000000) {
				// LDR / STR with immediate or register offset
				const opc = (insn >>> 22) & 3;
				const isScaled = (insn & 0x01000000) !== 0;
				if (opc !== 0) clearRegister(rt);
				if (!isScaled) {
					const mode = (insn >>> 10) & 3;
					if ((mode & 1) === 1) clearRegister((insn >>> 5) & 31);
				}
			} else {
				clearRegister(rt);
			}
			continue;
		}

		// SIMD / floating point does not write general registers in the common forms here
		if ((insn & 0x0e000000) === 0x0e000000) continue;

		const rd = insn & 31;
		const adrp = decodeAdrp(insn, pc);
		if (adrp) {
			if (adrp.rd < 31) registers[adrp.rd] = { kind: "address", address: adrp.target };
			continue;
		}
		const adr = decodeAdr(insn, pc);
		if (adr) {
			if (adr.rd < 31) registers[adr.rd] = { kind: "address", address: adr.target };
			continue;
		}
		const add = decodeAddImm(insn);
		if (add) {
			if (add.rd >= 31) continue;
			const source = registers[add.rn];
			registers[add.rd] =
				source?.kind === "address" ? { kind: "address", address: source.address + BigInt(add.imm) } : undefined;
			continue;
		}
		const mov = decodeMovRegister(insn);
		if (mov) {
			if (mov.rd < 31) registers[mov.rd] = mov.rm < 31 ? registers[mov.rm] : undefined;
			continue;
		}
		clearRegister(rd);
	}

	return [...hooked].sort();
}
