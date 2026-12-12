/**
 * Tests for FairPlay-encrypted binaries: names and strings live in the encrypted
 * __TEXT payload, so those sections must stay empty instead of showing ciphertext.
 */

import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { AnalysisSession } from "../orchestrator";

const TMP_DIR = path.join(import.meta.dir, ".tmp-encryption-test");
const TEXT_VMADDR = 0x100000000n;
const HEADER_SIZE = 32;
const SEG_SIZE = 72;
const SECT_SIZE = 80;
const SEG_CMD_SIZE = SEG_SIZE + SECT_SIZE;
const ENC_CMD_SIZE = 24;
const STRING_OFFSET = HEADER_SIZE + SEG_CMD_SIZE + ENC_CMD_SIZE;
const STRING = "encryptedString\0";

function name16(value: string): Uint8Array {
	const out = new Uint8Array(16);
	for (let i = 0; i < value.length && i < 16; i++) out[i] = value.charCodeAt(i);
	return out;
}

function buildBinary(cryptid: number): Uint8Array {
	const fileSize = STRING_OFFSET + STRING.length;
	const bytes = new Uint8Array(fileSize);
	const view = new DataView(bytes.buffer);

	// mach_header_64
	view.setUint32(0, 0xfeedfacf, true);
	view.setUint32(4, 0x0100000c, true);
	view.setUint32(8, 0, true);
	view.setUint32(12, 0x2, true);
	view.setUint32(16, 2, true);
	view.setUint32(20, SEG_CMD_SIZE + ENC_CMD_SIZE, true);
	view.setUint32(24, 0x00200000, true);
	view.setUint32(28, 0, true);

	// LC_SEGMENT_64 __TEXT
	view.setUint32(32, 0x19, true);
	view.setUint32(36, SEG_CMD_SIZE, true);
	bytes.set(name16("__TEXT"), 40);
	view.setBigUint64(56, TEXT_VMADDR, true);
	view.setBigUint64(64, BigInt(fileSize), true);
	view.setBigUint64(72, 0n, true);
	view.setBigUint64(80, BigInt(fileSize), true);
	view.setUint32(88, 7, true);
	view.setUint32(92, 5, true);
	view.setUint32(96, 1, true);
	view.setUint32(100, 0, true);

	// section_64 __TEXT.__cstring
	bytes.set(name16("__cstring"), 104);
	bytes.set(name16("__TEXT"), 120);
	view.setBigUint64(136, TEXT_VMADDR + BigInt(STRING_OFFSET), true);
	view.setBigUint64(144, BigInt(STRING.length), true);
	view.setUint32(152, STRING_OFFSET, true);

	// LC_ENCRYPTION_INFO_64
	const encOffset = HEADER_SIZE + SEG_CMD_SIZE;
	view.setUint32(encOffset, 0x2c, true);
	view.setUint32(encOffset + 4, ENC_CMD_SIZE, true);
	view.setUint32(encOffset + 8, STRING_OFFSET, true);
	view.setUint32(encOffset + 12, STRING.length, true);
	view.setUint32(encOffset + 16, cryptid, true);

	for (let i = 0; i < STRING.length; i++) {
		bytes[STRING_OFFSET + i] = STRING.charCodeAt(i);
	}
	return bytes;
}

const ENCRYPTED_FILE = path.join(TMP_DIR, "encrypted.bin");
const DECRYPTED_FILE = path.join(TMP_DIR, "decrypted.bin");

beforeAll(() => {
	mkdirSync(TMP_DIR, { recursive: true });
	writeFileSync(ENCRYPTED_FILE, buildBinary(1));
	writeFileSync(DECRYPTED_FILE, buildBinary(0));
});

afterAll(() => {
	rmSync(TMP_DIR, { recursive: true, force: true });
});

describe("FairPlay-encrypted binaries", () => {
	it("leaves string, ObjC and Swift data empty and skips their parsers", async () => {
		const session = new AnalysisSession();
		const phases: string[] = [];

		const result = await session.analyseMachO(ENCRYPTED_FILE, (phase) => phases.push(phase));

		expect(result.overview.encryptionInfo?.cryptid).toBe(1);
		expect(result.overview.hardening.encrypted).toBe(true);
		expect(result.strings).toEqual([]);
		expect(result.objc.classes).toEqual([]);
		expect(result.swift.types).toEqual([]);
		expect(phases).not.toContain("Extracting strings...");
		expect(phases).not.toContain("Extracting ObjC metadata...");
		expect(phases).not.toContain("Extracting Swift metadata...");
	});

	it("still extracts strings when the encryption flag is cleared", async () => {
		const session = new AnalysisSession();
		const phases: string[] = [];

		const result = await session.analyseMachO(DECRYPTED_FILE, (phase) => phases.push(phase));

		expect(result.overview.hardening.encrypted).toBe(false);
		expect(result.strings.map((s) => s.value)).toContain("encryptedString");
		expect(phases).toContain("Extracting strings...");
	});
});
