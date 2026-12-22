import { describe, expect, it } from "bun:test";
import { ConstantTracker, type Flow } from "../constant-tracker";
import { x86_64Step } from "../x86-64-constants";

/** Decode one instruction, returning its length and how it leaves the straight line. */
function decode(...instruction: number[]): [length: number, flow: Flow] {
	const bytes = new Uint8Array(64);
	bytes.set(instruction);
	const step = x86_64Step(new DataView(bytes.buffer), bytes, () => null);
	const tracker = new ConstantTracker(
		{
			argumentRegisters: [],
			resultRegisters: [],
			isCalleeSaved: () => false,
			frameRegisters: [],
			minimumConstant: 0n,
			isAligned: false,
			tagBits: 0n,
			wordSize: 8,
			wordCount: 2,
			isTag: () => false,
			mayBuildTag: () => false,
			onWords: () => {}
		},
		step,
		0,
		64
	);
	return [step(tracker, 0), tracker.flow];
}

describe("x86_64Step", () => {
	it("measures every addressing form", () => {
		expect(decode(0x48, 0x89, 0xc8)).toEqual([3, "next"]); // mov rax, rcx
		expect(decode(0x48, 0x89, 0x08)).toEqual([3, "next"]); // mov [rax], rcx
		expect(decode(0x48, 0x89, 0x48, 0x10)).toEqual([4, "next"]); // mov [rax+0x10], rcx
		expect(decode(0x48, 0x89, 0x88, 0, 1, 0, 0)).toEqual([7, "next"]); // mov [rax+0x100], rcx
		expect(decode(0x48, 0x89, 0x4c, 0x24, 0x08)).toEqual([5, "next"]); // mov [rsp+8], rcx
		expect(decode(0x48, 0x89, 0x0c, 0x25, 0, 0, 0, 0)).toEqual([8, "next"]); // mov [disp32], rcx
		expect(decode(0x48, 0x8d, 0x05, 0, 0, 0, 0)).toEqual([7, "next"]); // lea rax, [rip+disp32]
	});

	it("measures immediates and prefixes", () => {
		expect(decode(0x48, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0)).toEqual([10, "next"]); // movabs
		expect(decode(0x66, 0xc7, 0x00, 1, 0)).toEqual([5, "next"]); // mov word [rax], imm16
		expect(decode(0xf6, 0xc1, 1)).toEqual([3, "next"]); // test cl, imm8
		expect(decode(0xf6, 0xd1)).toEqual([2, "next"]); // not cl
		expect(decode(0x66, 0x0f, 0x3a, 0x0f, 0xc1, 8)).toEqual([6, "next"]); // palignr
		expect(decode(0xc5, 0xf8, 0x28, 0xc1)).toEqual([4, "next"]); // vmovaps
		expect(decode(0x66, 0x2e, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0)).toEqual([10, "next"]); // nopw
	});

	it("recognises control flow", () => {
		expect(decode(0xe8, 0, 0, 0, 0)).toEqual([5, "call"]);
		expect(decode(0xff, 0xd0)).toEqual([2, "call"]); // call rax
		expect(decode(0xeb, 0)).toEqual([2, "jump"]);
		expect(decode(0x0f, 0x84, 0, 0, 0, 0)).toEqual([6, "branch"]);
		expect(decode(0xc3)).toEqual([1, "return"]);
		expect(decode(0x0f, 0x0b)).toEqual([2, "stop"]); // ud2
	});
});
