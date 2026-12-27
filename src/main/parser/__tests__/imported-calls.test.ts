import { describe, expect, it } from "bun:test";
import { runSteps } from "../../util/steps";
import { findDenyAttach, findImportedCalls } from "../imported-calls";
import type { Section64, Segment64 } from "../load-commands";
import { CPU_TYPE_ARM64, CPU_TYPE_X86_64 } from "../macho";

const BASE = 0x100000000n;
const TEXT = 0x100;
const STUBS = 0x400;
const GOT = 0x800;

const NOP = 0xd503201f;
const SVC = 0xd4001001;
const movz = (register: number, value: number): number => (0x52800000 | (value << 5) | register) >>> 0;
/** Branch from the instruction at `index` to a stub. */
const branch = (opcode: number, index: number, stub: number): number =>
	(opcode | (((STUBS + stub * 12 - (TEXT + index * 4)) / 4) & 0x03ffffff)) >>> 0;
const bl = (index: number, stub: number): number => branch(0x94000000, index, stub);

/** An image with this code and stubs for `_ptrace` and `_sysctl`. */
function image(code: number[], cputype = CPU_TYPE_ARM64) {
	const buffer = new ArrayBuffer(0x1000);
	const view = new DataView(buffer);
	code.forEach((insn, i) => {
		view.setUint32(TEXT + i * 4, insn, true);
	});
	const symbols = ["_ptrace", "_sysctl"];
	symbols.forEach((_, i) => {
		view.setUint32(STUBS + i * 12, 0x90000010, true); // adrp x16, .
		view.setUint32(STUBS + i * 12 + 4, 0xf9400210 | (((GOT + i * 8) / 8) << 10), true); // ldr x16, [x16, #slot]
		view.setUint32(STUBS + i * 12 + 8, 0xd61f0200, true); // br x16
	});
	const section = (sectname: string, offset: number, size: number): Section64 =>
		({ sectname, addr: BASE + BigInt(offset), offset, size: BigInt(size), reserved2: 12 }) as Section64;
	const segments = [
		{
			segname: "__TEXT",
			vmaddr: BASE,
			vmsize: 0x1000n,
			fileoff: 0n,
			filesize: 0x1000n,
			sections: [section("__text", TEXT, code.length * 4), section("__stubs", STUBS, 24)]
		} as unknown as Segment64
	];
	const bindMap = new Map(
		symbols.map((symbolName, i) => [GOT + i * 8, { symbolName, libOrdinal: 1, addend: 0n, weak: false }])
	);
	return { buffer, segments, bindMap, cputype } as unknown as Parameters<typeof findImportedCalls>[0];
}

describe("findImportedCalls", () => {
	it("finds calls and tail calls to the functions asked for", () => {
		const code = [NOP, bl(1, 1), bl(2, 0), branch(0x14000000, 3, 1)];
		expect(findImportedCalls(image(code), new Set(["_sysctl"]))).toEqual([
			{ symbol: "_sysctl", address: BASE + BigInt(TEXT + 4), offset: TEXT + 4 },
			{ symbol: "_sysctl", address: BASE + BigInt(TEXT + 12), offset: TEXT + 12 }
		]);
		expect(findImportedCalls(image(code, CPU_TYPE_X86_64), new Set(["_sysctl"]))).toEqual([]);
	});
});

describe("findDenyAttach", () => {
	it("recognises the request that keeps debuggers away, not other uses of ptrace", () => {
		expect(runSteps(findDenyAttach(image([movz(0, 31), movz(1, 0), bl(2, 0)])))?.offset).toBe(TEXT + 8);
		expect(runSteps(findDenyAttach(image([movz(0, 10), movz(1, 0), bl(2, 0)])))).toBeNull();
		expect(runSteps(findDenyAttach(image([movz(0, 31), bl(1, 1)])))).toBeNull();
	});

	it("recognises the system call made without ptrace", () => {
		expect(runSteps(findDenyAttach(image([movz(0, 31), movz(16, 26), SVC])))?.offset).toBe(TEXT + 8);
		expect(runSteps(findDenyAttach(image([movz(0, 31), movz(16, 4), SVC])))).toBeNull();
	});

	it("does not guess past a branch or when the register is set to something else", () => {
		expect(runSteps(findDenyAttach(image([movz(0, 31), bl(1, 1), bl(2, 0)])))).toBeNull();
		expect(runSteps(findDenyAttach(image([movz(0, 31), 0xaa0103e0, bl(2, 0)])))).toBeNull();
	});
});
