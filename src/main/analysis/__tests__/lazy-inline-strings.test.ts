/**
 * Tests for deferred inline Swift small-string scanning (GUI lazy mode).
 */

import { afterAll, beforeAll, describe, expect, it, spyOn } from "bun:test";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { CPU_TYPE_ARM64, CPU_TYPE_X86_64 } from "../../../shared/arch";
import * as smallStrings from "../../parser/swift-small-strings";
import { AnalysisSession, type DeferredSectionProgress } from "../session";

const TMP_DIR = path.join(import.meta.dir, ".tmp-lazy-inline-strings-test");
const TEST_FILE = path.join(TMP_DIR, "lazy.bin");
const BASE_STRINGS = "baseMarker\0sharedInline\0";
const CONST_OFFSET = 320;
const CONST_SIZE = 32;
const TEXT_VMADDR = 0x100000000n;

function name16(value: string): Uint8Array {
	const out = new Uint8Array(16);
	for (let i = 0; i < value.length && i < 16; i++) out[i] = value.charCodeAt(i);
	return out;
}

function encodeSmallString(value: string): Uint8Array {
	const encoded = new TextEncoder().encode(value);
	const bytes = new Uint8Array(16);
	bytes.set(encoded);
	bytes[15] = 0xe0 | encoded.length;
	return bytes;
}

function buildBinary(): Uint8Array {
	const headerSize = 32;
	const segSize = 72;
	const sectSize = 80;
	const cmdSize = segSize + sectSize * 2;
	const cstringOffset = headerSize + cmdSize;
	const fileSize = CONST_OFFSET + CONST_SIZE;
	const bytes = new Uint8Array(fileSize);
	const view = new DataView(bytes.buffer);

	// mach_header_64
	view.setUint32(0, 0xfeedfacf, true);
	view.setUint32(4, 0x0100000c, true);
	view.setUint32(8, 0, true);
	view.setUint32(12, 0x2, true);
	view.setUint32(16, 1, true);
	view.setUint32(20, cmdSize, true);
	view.setUint32(24, 0x00200000, true);
	view.setUint32(28, 0, true);

	// LC_SEGMENT_64 __TEXT with two sections
	view.setUint32(32, 0x19, true);
	view.setUint32(36, cmdSize, true);
	bytes.set(name16("__TEXT"), 40);
	view.setBigUint64(56, TEXT_VMADDR, true);
	view.setBigUint64(64, BigInt(fileSize), true);
	view.setBigUint64(72, 0n, true);
	view.setBigUint64(80, BigInt(fileSize), true);
	view.setUint32(88, 7, true);
	view.setUint32(92, 5, true);
	view.setUint32(96, 2, true);
	view.setUint32(100, 0, true);

	// __TEXT.__cstring
	const cstring = 104;
	bytes.set(name16("__cstring"), cstring);
	bytes.set(name16("__TEXT"), cstring + 16);
	view.setBigUint64(cstring + 32, TEXT_VMADDR + BigInt(cstringOffset), true);
	view.setBigUint64(cstring + 40, BigInt(BASE_STRINGS.length), true);
	view.setUint32(cstring + 48, cstringOffset, true);

	// __TEXT.__const (inline Swift small strings)
	const constSect = cstring + sectSize;
	bytes.set(name16("__const"), constSect);
	bytes.set(name16("__TEXT"), constSect + 16);
	view.setBigUint64(constSect + 32, TEXT_VMADDR + BigInt(CONST_OFFSET), true);
	view.setBigUint64(constSect + 40, BigInt(CONST_SIZE), true);
	view.setUint32(constSect + 48, CONST_OFFSET, true);

	bytes.set(new TextEncoder().encode(BASE_STRINGS), cstringOffset);
	bytes.set(encodeSmallString("mongodb://abc"), CONST_OFFSET);
	bytes.set(encodeSmallString("sharedInline"), CONST_OFFSET + 16);
	return bytes;
}

beforeAll(() => {
	mkdirSync(TMP_DIR, { recursive: true });
	writeFileSync(TEST_FILE, buildBinary());
});

/** Arm64 + x86_64 fat binary, both slices carrying the same inline small strings. */
function buildFatBinary(): Uint8Array {
	const armSlice = buildBinary();
	const x86Slice = buildBinary();
	const x86View = new DataView(x86Slice.buffer);
	x86View.setUint32(4, CPU_TYPE_X86_64, true);
	x86View.setUint32(8, 3, true);
	const armOffset = 4096;
	const x86Offset = 8192;
	const bytes = new Uint8Array(x86Offset + x86Slice.length);
	const view = new DataView(bytes.buffer);
	view.setUint32(0, 0xcafebabe, false);
	view.setUint32(4, 2, false);
	view.setUint32(8, CPU_TYPE_ARM64, false);
	view.setUint32(12, 0, false);
	view.setUint32(16, armOffset, false);
	view.setUint32(20, armSlice.length, false);
	view.setUint32(24, 12, false);
	view.setUint32(28, CPU_TYPE_X86_64, false);
	view.setUint32(32, 3, false);
	view.setUint32(36, x86Offset, false);
	view.setUint32(40, x86Slice.length, false);
	view.setUint32(44, 12, false);
	bytes.set(armSlice, armOffset);
	bytes.set(x86Slice, x86Offset);
	return bytes;
}

afterAll(() => {
	rmSync(TMP_DIR, { recursive: true, force: true });
});

function payload(result: { strings: unknown; security: unknown; hooks: unknown }) {
	return JSON.stringify({ strings: result.strings, security: result.security, hooks: result.hooks });
}

describe("deferred inline Swift string scanning", () => {
	it("returns the base summary first, then completes strings, security and hooks on demand", async () => {
		const full = await new AnalysisSession().analyseMachO(TEST_FILE, () => {});
		const session = new AnalysisSession();
		session.setDeferredInlineStrings(true);

		const initial = await session.analyseMachO(TEST_FILE, () => {});
		expect(initial.strings.map((s) => s.value)).toEqual(["baseMarker", "sharedInline"]);
		expect(initial.strings.find((s) => s.value === "sharedInline")?.sectionSource).toBe("__cstring");
		expect(initial.security.findings.some((f) => f.evidence.includes("mongodb://abc"))).toBe(false);

		await session.ensureComplete();
		const completed = session.getResult()!;
		expect(completed.strings.map((s) => s.value)).toEqual(["baseMarker", "sharedInline", "mongodb://abc"]);
		expect(completed.strings.find((s) => s.value === "sharedInline")?.sectionSource).toBe(
			"__cstring, __swift_small"
		);
		expect(completed.strings).toEqual(full.strings);
		expect(completed.security).toEqual(full.security);
		expect(completed.hooks).toEqual(full.hooks);
		expect(payload(completed)).toBe(payload(full));
	});

	it("keeps the target bundles of a tweak in a folder once the scan completes", async () => {
		const folder = path.join(TMP_DIR, "folder");
		mkdirSync(folder);
		writeFileSync(path.join(folder, "Tweak.dylib"), buildBinary());
		writeFileSync(path.join(folder, "Tweak.plist"), "{ Filter = { Bundles = ( com.example.target ); }; }");
		const session = new AnalysisSession();
		session.setDeferredInlineStrings(true);

		const initial = await session.analyseFile(folder, () => {});
		expect(initial.hooks.targetBundles).toEqual(["com.example.target"]);
		expect(initial.strings.map((s) => s.value)).not.toContain("mongodb://abc");

		await session.ensureComplete();
		expect(session.getResult()!.strings.map((s) => s.value)).toContain("mongodb://abc");
		expect(session.getResult()!.hooks.targetBundles).toEqual(["com.example.target"]);
	});

	it("runs the scan in the background after startDeferredWork", async () => {
		const session = new AnalysisSession();
		session.setDeferredInlineStrings(true);
		await session.analyseMachO(TEST_FILE, () => {});
		expect(session.getResult()!.strings.map((s) => s.value)).not.toContain("mongodb://abc");

		session.startDeferredWork();
		for (
			let i = 0;
			i < 100 && !session.getResult()!.security.findings.some((f) => f.evidence.includes("mongodb://abc"));
			i++
		) {
			await Bun.sleep(5);
		}
		expect(session.getResult()!.strings.map((s) => s.value)).toContain("mongodb://abc");
		expect(session.getResult()!.security.findings.some((f) => f.evidence.includes("mongodb://abc"))).toBe(true);
	});

	it("reports steady progress from 0 to 100", async () => {
		const updates: Array<{ phase: string; percent: number }> = [];
		await new AnalysisSession().analyseMachO(TEST_FILE, (phase, percent) => updates.push({ phase, percent }));

		const percents = updates.map((update) => update.percent);
		expect(percents[0]).toBe(0);
		expect(percents.at(-1)).toBe(100);
		expect(percents.every((percent) => percent >= 0 && percent <= 100)).toBe(true);
		expect(percents.every((percent, index) => index === 0 || percent >= percents[index - 1]!)).toBe(true);
		expect(new Set(updates.map((update) => update.phase)).size).toBeGreaterThan(3);
	});

	it("streams progress and keeps the result usable before the scan finishes", async () => {
		const session = new AnalysisSession();
		session.setDeferredInlineStrings(true);
		const progress: DeferredSectionProgress[] = [];
		session.setDeferredProgressListener((update) => progress.push(update));

		const initial = await session.analyseMachO(TEST_FILE, () => {});
		expect(initial.strings.map((s) => s.value)).toEqual(["baseMarker", "sharedInline"]);
		session.startDeferredWork();
		await session.ensureComplete();

		expect(progress.length).toBeGreaterThan(0);
		expect(progress.every((update) => update.percent >= 0 && update.percent <= 100)).toBe(true);
		expect(progress.at(-1)!.done).toBe(true);
		expect(progress.at(-1)!.percent).toBe(100);
		expect(progress.at(-1)!.sections).toEqual(["security", "hooks", "overview"]);
		const streamed = progress.flatMap((update) => update.strings).map((entry) => entry.value);
		expect(streamed).toContain("mongodb://abc");
		expect(streamed).toContain("sharedInline");
	});

	it("awaits deferred work when a consumer resolves binary data", async () => {
		const session = new AnalysisSession();
		session.setDeferredInlineStrings(true);
		await session.analyseMachO(TEST_FILE, () => {});

		const resolved = await session.resolveBinary(0);
		expect(resolved.strings.map((s) => s.value)).toContain("mongodb://abc");
		expect(resolved.security.findings.some((f) => f.evidence.includes("mongodb://abc"))).toBe(true);
	});

	it("keeps the rest of the analysis when the deferred scan fails", async () => {
		const session = new AnalysisSession();
		session.setDeferredInlineStrings(true);
		await session.analyseMachO(TEST_FILE, () => {});
		const log = spyOn(console, "error").mockImplementation(() => {});
		const scan = spyOn(smallStrings, "scanSwiftSmallStringsAsync").mockImplementation(async () => {
			throw new Error("scan failed");
		});
		try {
			await session.ensureComplete();
			expect(scan).toHaveBeenCalled();
		} finally {
			scan.mockRestore();
			log.mockRestore();
		}
		await session.ensureComplete();
		expect(session.getResult()!.strings.map((s) => s.value)).toEqual(["baseMarker", "sharedInline"]);
	});

	it("does not start deferred work after dispose", async () => {
		const session = new AnalysisSession();
		session.setDeferredInlineStrings(true);
		await session.analyseMachO(TEST_FILE, () => {});
		session.startDeferredWork();
		session.dispose();
		await Bun.sleep(20);
		expect(session.getResult()!.strings.map((s) => s.value)).not.toContain("mongodb://abc");
	});

	it("stops a running deferred scan on dispose", async () => {
		const session = new AnalysisSession();
		session.setDeferredInlineStrings(true);
		await session.analyseMachO(TEST_FILE, () => {});
		const originalScan = smallStrings.scanSwiftSmallStringsAsync;
		let observedStop: (() => boolean) | undefined;
		const scan = spyOn(smallStrings, "scanSwiftSmallStringsAsync").mockImplementation(
			async (buffer, segments, cputype, is64Bit, functionStarts, options) => {
				observedStop = options?.shouldStop;
				await Bun.sleep(5);
				return originalScan(buffer, segments, cputype, is64Bit, functionStarts, options);
			}
		);
		try {
			const pending = session.ensureComplete();
			session.dispose();
			await pending;
			expect(observedStop).toBeDefined();
			expect(observedStop!()).toBe(true);
			expect(session.getResult()!.strings.map((s) => s.value)).not.toContain("mongodb://abc");
		} finally {
			scan.mockRestore();
		}
	});

	it("defers inline scanning when switching to another binary in a folder", async () => {
		const folder = path.join(TMP_DIR, "switch-folder");
		mkdirSync(folder, { recursive: true });
		writeFileSync(path.join(folder, "A.dylib"), buildBinary());
		writeFileSync(path.join(folder, "B.dylib"), buildBinary());
		const session = new AnalysisSession();
		session.setDeferredInlineStrings(true);
		const progress: DeferredSectionProgress[] = [];
		session.setDeferredProgressListener((update) => progress.push(update));

		await session.analyseFile(folder, () => {});
		await session.ensureComplete();
		progress.length = 0;

		const switched = await session.analyseBinary(1, () => {});
		expect(session.getActiveBinaryIndex()).toBe(1);
		expect(switched.strings.map((s) => s.value)).toEqual(["baseMarker", "sharedInline"]);
		expect(progress).toEqual([]);

		session.startDeferredWork();
		await session.ensureComplete();

		expect(progress.at(-1)!.done).toBe(true);
		expect(progress.at(-1)!.sections).toEqual(["security", "hooks", "overview"]);
		expect(session.getResult()!.strings.map((s) => s.value)).toContain("mongodb://abc");
		expect(session.getResult()!.security.findings.some((f) => f.evidence.includes("mongodb://abc"))).toBe(true);
	});

	it("defers inline scanning when switching architecture slices", async () => {
		const fatFile = path.join(TMP_DIR, "fat-switch.bin");
		writeFileSync(fatFile, buildFatBinary());
		const session = new AnalysisSession();
		session.setDeferredInlineStrings(true);
		const progress: DeferredSectionProgress[] = [];
		session.setDeferredProgressListener((update) => progress.push(update));

		const initial = await session.analyseFile(fatFile, () => {});
		expect(initial.overview.header?.cputype).toBe(CPU_TYPE_ARM64);
		await session.ensureComplete();
		progress.length = 0;

		const switched = await session.analyseBinary(0, () => {}, CPU_TYPE_X86_64, 3);
		expect(switched.overview.header?.cputype).toBe(CPU_TYPE_X86_64);
		expect(switched.strings.map((s) => s.value)).toEqual(["baseMarker", "sharedInline"]);
		expect(progress).toEqual([]);

		session.startDeferredWork();
		await session.ensureComplete();

		expect(progress.at(-1)!.done).toBe(true);
		expect(session.getResult()!.overview.header?.cputype).toBe(CPU_TYPE_X86_64);
		expect(session.getResult()!.strings.map((s) => s.value)).toContain("mongodb://abc");
	});

	it("switches back to a finished slice without reading it again", async () => {
		const fatFile = path.join(TMP_DIR, "fat-return.bin");
		writeFileSync(fatFile, buildFatBinary());
		const session = new AnalysisSession();
		session.setDeferredInlineStrings(true);
		await session.analyseFile(fatFile, () => {});
		await session.analyseBinary(0, () => {}, CPU_TYPE_X86_64, 3);
		await session.ensureComplete();
		rmSync(fatFile);

		const arm = await session.analyseBinary(0, () => {}, CPU_TYPE_ARM64, 0);
		expect(arm.overview.header.cputype).toBe(CPU_TYPE_ARM64);
		expect(arm.strings.map((s) => s.value)).toEqual(["baseMarker", "sharedInline", "mongodb://abc"]);
		expect(arm.security.findings.some((f) => f.evidence.includes("mongodb://abc"))).toBe(true);
	});

	it("reads a slice again when its scan was cut short", async () => {
		const fatFile = path.join(TMP_DIR, "fat-overtaken.bin");
		writeFileSync(fatFile, buildFatBinary());
		const session = new AnalysisSession();
		session.setDeferredInlineStrings(true);
		await session.analyseFile(fatFile, () => {});
		await session.ensureComplete();
		// Overtaken by the switch back, so its inline strings are never scanned
		await Promise.all([
			session.analyseBinary(0, () => {}, CPU_TYPE_X86_64, 3),
			session.analyseBinary(0, () => {}, CPU_TYPE_ARM64, 0)
		]);
		expect(session.getResult()!.overview.header.cputype).toBe(CPU_TYPE_ARM64);

		await session.analyseBinary(0, () => {}, CPU_TYPE_X86_64, 3);
		await session.ensureComplete();
		expect(session.getResult()!.overview.header.cputype).toBe(CPU_TYPE_X86_64);
		expect(session.getResult()!.strings.map((s) => s.value)).toContain("mongodb://abc");
	});
});
