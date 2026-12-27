import { describe, expect, it } from "bun:test";
import type { BindEntry } from "../classic-fixups";
import { findHookedObjCClasses } from "../hook-targets";
import type { Section64, Segment64 } from "../load-commands";
import { CPU_TYPE_ARM64, CPU_TYPE_X86_64 } from "../macho";

const TEXT_VMADDR = 0x10000n;
const TEXT_FILEOFF = 0;
const TEXT_SIZE = 0x2000;
const TEXT_ADDR = 0x10100n;
const TEXT_OFFSET = 0x100;
const STUBS_ADDR = 0x10200n;
const STUBS_OFFSET = 0x200;
const STRINGS_ADDR = 0x10240n;
const STRINGS_OFFSET = 0x240;
const DATA_VMADDR = 0x20000n;
const DATA_FILEOFF = 0x2000;

const NOP = 0xd503201f;
const BR_X16 = 0xd61f0200;
const RET = 0xd65f03c0;

function section(sectname: string, addr: bigint, size: number, offset: number, reserved2 = 0): Section64 {
	return {
		sectname,
		segname: "__TEXT",
		addr,
		size: BigInt(size),
		offset,
		align: 0,
		reloff: 0,
		nreloc: 0,
		flags: 0,
		reserved1: 0,
		reserved2,
		reserved3: 0
	};
}

function segment(
	segname: string,
	vmaddr: bigint,
	vmsize: number,
	fileoff: number,
	filesize: number,
	sections: Section64[]
): Segment64 {
	return {
		cmd: 0,
		cmdsize: 0,
		segname,
		vmaddr,
		vmsize: BigInt(vmsize),
		fileoff: BigInt(fileoff),
		filesize: BigInt(filesize),
		maxprot: 0,
		initprot: 0,
		nsects: sections.length,
		flags: 0,
		sections
	};
}

function adr(rd: number, pc: bigint, target: bigint): number {
	const imm = Number(target - pc);
	const immlo = imm & 3;
	const immhi = (imm >> 2) & 0x7ffff;
	return (0x10000000 | (immlo << 29) | (immhi << 5) | rd) >>> 0;
}

function adrp(rd: number, pc: bigint, target: bigint): number {
	const pageDelta = Number((target & ~0xfffn) - (pc & ~0xfffn)) >> 12;
	const immlo = pageDelta & 3;
	const immhi = (pageDelta >> 2) & 0x7ffff;
	return (0x90000000 | (immlo << 29) | (immhi << 5) | rd) >>> 0;
}

function mov(rd: number, rm: number): number {
	return (0xaa0003e0 | (rm << 16) | rd) >>> 0;
}

function bl(pc: bigint, target: bigint): number {
	const offset = Number((target - pc) / 4n);
	return (0x94000000 | (offset & 0x03ffffff)) >>> 0;
}

function ldrLiteral(rt: number, pc: bigint, target: bigint): number {
	const imm19 = Number((target - pc) / 4n) & 0x7ffff;
	return (0x58000000 | (imm19 << 5) | rt) >>> 0;
}

function ldrOffset(rt: number, rn: number, address: bigint): number {
	const offset = Number(address);
	return (0xf9400000 | ((offset / 8) << 10) | (rn << 5) | rt) >>> 0;
}

interface Fixture {
	buffer: ArrayBuffer;
	segments: Segment64[];
	bindMap: Map<number, BindEntry>;
}

function buildFixture(): Fixture & { player: bigint; springBoard: bigint; notHooked: bigint } {
	const buffer = new ArrayBuffer(TEXT_SIZE + 0x1000);
	const view = new DataView(buffer);

	const slots = new Map<string, bigint>();
	const bindMap = new Map<number, BindEntry>();
	for (const [index, name] of ["_objc_getClass", "_object_getClass", "_MSHookMessageEx"].entries()) {
		const slot = DATA_VMADDR + BigInt(index * 8);
		slots.set(name, slot);
		bindMap.set(DATA_FILEOFF + index * 8, { ordinal: 1, symbolName: name, addend: 0n });
	}

	const stubSize = 12;
	const stubFor = (index: number) => STUBS_ADDR + BigInt(index * stubSize);
	const writeStubLiteral = (index: number, symbol: string) => {
		const stub = stubFor(index);
		const fileOffset = STUBS_OFFSET + index * stubSize;
		view.setUint32(fileOffset, NOP, true);
		view.setUint32(fileOffset + 4, ldrLiteral(16, stub + 4n, slots.get(symbol)!), true);
		view.setUint32(fileOffset + 8, BR_X16, true);
	};
	const writeStubAdrp = (index: number, symbol: string) => {
		const stub = stubFor(index);
		const fileOffset = STUBS_OFFSET + index * stubSize;
		const slot = slots.get(symbol)!;
		view.setUint32(fileOffset, adrp(16, stub, slot), true);
		view.setUint32(fileOffset + 4, ldrOffset(16, 16, slot & 0xfffn), true);
		view.setUint32(fileOffset + 8, BR_X16, true);
	};
	writeStubLiteral(0, "_objc_getClass");
	writeStubAdrp(1, "_object_getClass");
	writeStubLiteral(2, "_MSHookMessageEx");

	const getClass = stubFor(0);
	const objectGetClass = stubFor(1);
	const messageHook = stubFor(2);

	const stringBytes = new TextEncoder().encode("Player\0SpringBoard\0NotHooked\0");
	new Uint8Array(buffer, STRINGS_OFFSET, stringBytes.length).set(stringBytes);
	const player = STRINGS_ADDR;
	const springBoard = player + 7n;
	const notHooked = springBoard + 12n;

	const code = [
		// Hook Player as a metaclass
		adr(0, TEXT_ADDR, player),
		bl(TEXT_ADDR + 4n, getClass),
		mov(19, 0),
		bl(TEXT_ADDR + 12n, objectGetClass),
		mov(0, 19),
		bl(TEXT_ADDR + 20n, messageHook),
		// Hook SpringBoard directly
		adr(0, TEXT_ADDR + 24n, springBoard),
		bl(TEXT_ADDR + 28n, getClass),
		bl(TEXT_ADDR + 32n, messageHook),
		// Lookup a class without passing it to a hook
		adr(0, TEXT_ADDR + 36n, notHooked),
		bl(TEXT_ADDR + 40n, getClass),
		RET,
		// After RET the saved register is gone
		mov(0, 19),
		bl(TEXT_ADDR + 52n, messageHook),
		RET,
		// A generic call clobbers x0 before the hook
		adr(0, TEXT_ADDR + 60n, notHooked),
		bl(TEXT_ADDR + 64n, getClass),
		bl(TEXT_ADDR + 68n, TEXT_ADDR),
		bl(TEXT_ADDR + 72n, messageHook),
		RET
	];
	for (const [index, insn] of code.entries()) view.setUint32(TEXT_OFFSET + index * 4, insn, true);

	const segments = [
		segment("__TEXT", TEXT_VMADDR, TEXT_SIZE, TEXT_FILEOFF, TEXT_SIZE, [
			section("__text", TEXT_ADDR, 0x100, TEXT_OFFSET),
			section("__stubs", STUBS_ADDR, 3 * stubSize, STUBS_OFFSET, stubSize),
			section("__cstring", STRINGS_ADDR, stringBytes.length, STRINGS_OFFSET)
		]),
		segment("__DATA", DATA_VMADDR, 0x1000, DATA_FILEOFF, 0x1000, [])
	];
	return { buffer, segments, bindMap, player, springBoard, notHooked };
}

describe("findHookedObjCClasses", () => {
	const hooks = new Set(["_MSHookMessageEx"]);

	it("names classes passed to MSHookMessageEx, including metaclass hooks", () => {
		const { buffer, segments, bindMap } = buildFixture();
		expect(findHookedObjCClasses(buffer, segments, bindMap, true, CPU_TYPE_ARM64, hooks)).toEqual([
			"Player",
			"SpringBoard"
		]);
	});

	it("does not scan other architectures", () => {
		const { buffer, segments, bindMap } = buildFixture();
		expect(findHookedObjCClasses(buffer, segments, bindMap, true, CPU_TYPE_X86_64, hooks)).toEqual([]);
	});
});
