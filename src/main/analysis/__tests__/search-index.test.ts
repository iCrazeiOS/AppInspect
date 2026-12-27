import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import type { ObjCMethod } from "../../../shared/types";
import { AnalysisSession, analyseBinaryFile } from "../orchestrator";
import { type BinarySearchIndex, listMethods } from "../search-index";

const TMP_DIR = path.join(import.meta.dir, ".tmp-search-index-test");
const TEST_FILE = path.join(TMP_DIR, "dylib-test.bin");

// Build a minimal 64-bit ARM64 Mach-O with a single LC_LOAD_DYLIB command so
// that `libraries` (one of the four name sources the search index consumes) is
// genuinely populated. No segments/symtab means strings/symbols/classes stay
// empty — enough to prove the light path leaves every name source untouched.
const DYLIB_NAME = "/usr/lib/libTest.dylib";

function buildBinary(): Uint8Array {
	const nameOffset = 24;
	const namePadded = Math.ceil((DYLIB_NAME.length + 1) / 8) * 8;
	const cmdSize = nameOffset + namePadded;
	const bytes = new Uint8Array(32 + cmdSize);
	const view = new DataView(bytes.buffer);

	// mach_header_64
	view.setUint32(0, 0xfeedfacf, true); // MH_MAGIC_64
	view.setUint32(4, 0x0100000c, true); // CPU_TYPE_ARM64
	view.setUint32(8, 0, true); // cpusubtype
	view.setUint32(12, 0x2, true); // MH_EXECUTE
	view.setUint32(16, 1, true); // ncmds
	view.setUint32(20, cmdSize, true); // sizeofcmds
	view.setUint32(24, 0x00200000, true); // MH_PIE
	view.setUint32(28, 0, true); // reserved

	// LC_LOAD_DYLIB
	view.setUint32(32, 0xc, true); // cmd
	view.setUint32(36, cmdSize, true); // cmdsize
	view.setUint32(40, nameOffset, true); // name offset
	view.setUint32(44, 0, true); // timestamp
	view.setUint32(48, 0x00010000, true); // current version 1.0.0
	view.setUint32(52, 0x00010000, true); // compat version 1.0.0
	for (let i = 0; i < DYLIB_NAME.length; i++) {
		bytes[32 + nameOffset + i] = DYLIB_NAME.charCodeAt(i);
	}

	return bytes;
}

beforeAll(() => {
	mkdirSync(TMP_DIR, { recursive: true });
	writeFileSync(TEST_FILE, buildBinary());
});

afterAll(() => {
	rmSync(TMP_DIR, { recursive: true, force: true });
});

describe("analyseBinaryFile light path (search index)", () => {
	it("produces name sources byte-identical to a full analysis", async () => {
		const full = await analyseBinaryFile(TEST_FILE, () => {});
		const light = await analyseBinaryFile(TEST_FILE, () => {}, undefined, undefined, {
			skipCodesign: true,
			skipSecurity: true,
			skipHooks: true
		});

		// The dylib command must be picked up, or the test would be vacuous.
		expect(full.libraries.map((l) => l.name)).toContain(DYLIB_NAME);

		// The four sources the search index keeps must not change.
		expect(light.libraries.map((l) => l.name)).toEqual(full.libraries.map((l) => l.name));
		expect(light.strings.map((s) => s.value)).toEqual(full.strings.map((s) => s.value));
		expect(light.symbols.map((s) => s.name)).toEqual(full.symbols.map((s) => s.name));
		expect(light.classes.map((c) => c.name)).toEqual(full.classes.map((c) => c.name));
	});

	it("skips the terminal steps it is told to skip", async () => {
		const light = await analyseBinaryFile(TEST_FILE, () => {}, undefined, undefined, {
			skipCodesign: true,
			skipSecurity: true,
			skipHooks: true
		});

		expect(light.entitlements).toEqual([]);
		expect(light.teamId).toBeNull();
		expect(light.security.findings).toEqual([]);
		expect(light.hooks.frameworks).toEqual([]);
	});
});

describe("AnalysisSession.searchAllBinaries swift section", () => {
	async function sessionWithSwift(swift: string[]): Promise<AnalysisSession> {
		const session = new AnalysisSession();
		await session.analyseMachO(TEST_FILE, () => {});
		const entry: BinarySearchIndex = {
			objc: [],
			objcMethods: [],
			strings: [],
			symbols: [],
			symbolTypes: [],
			libraries: [],
			swift,
			swiftAddresses: swift.map((_, i) => `0x${i}`)
		};
		(session as unknown as { searchIndex: Promise<Map<number, BinarySearchIndex>> }).searchIndex = Promise.resolve(
			new Map([[0, entry]])
		);
		return session;
	}

	it("matches Swift type full names case-insensitively by default", async () => {
		const session = await sessionWithSwift(["Sample.Foo.Bar", "Other.Baz"]);
		const results = await session.searchAllBinaries("foo", "swift", () => {});
		expect(results).toHaveLength(1);
		expect(results[0]).toMatchObject({ binaryIndex: 0, match: "Sample.Foo.Bar" });
	});

	it("tells types with the same name apart by address", async () => {
		const session = await sessionWithSwift(["App.Other", "App.State", "App.State"]);
		const results = await session.searchAllBinaries("state", "swift", () => {});
		expect(results.map((r) => r.descriptorAddress)).toEqual(["0x1", "0x2"]);
	});

	it("honours case sensitivity and regex", async () => {
		const session = await sessionWithSwift(["Sample.Foo.Bar", "Other.Baz"]);
		expect(await session.searchAllBinaries("foo", "swift", () => {}, false, true)).toHaveLength(0);
		const re = await session.searchAllBinaries("^Other\\.", "swift", () => {}, true, true);
		expect(re.map((r) => r.match)).toEqual(["Other.Baz"]);
	});

	it("indexes a real analysis with no Swift types as empty", async () => {
		const session = new AnalysisSession();
		await session.analyseMachO(TEST_FILE, () => {});
		expect(await session.searchAllBinaries("x", "swift", () => {})).toEqual([]);
	});
});

describe("AnalysisSession.searchAllBinaries objc section", () => {
	const method = (selector: string, _isClassMethod?: boolean) =>
		({ selector, signature: "", _isClassMethod }) as unknown as ObjCMethod;

	async function search(query: string): Promise<string[]> {
		const session = new AnalysisSession();
		await session.analyseMachO(TEST_FILE, () => {});
		const objcMethods = listMethods({
			classes: [{ name: "Login", methods: [method("loginWithToken:"), method("shared", true), method("")] }],
			categories: [{ name: "Extras", className: "NSString", methods: [method("loginHash")] }]
		} as unknown as Parameters<typeof listMethods>[0]);
		const entry = { objc: ["Login"], objcMethods } as unknown as BinarySearchIndex;
		(session as unknown as { searchIndex: Promise<Map<number, BinarySearchIndex>> }).searchIndex = Promise.resolve(
			new Map([[0, entry]])
		);
		return (await session.searchAllBinaries(query, "objc", () => {})).map(({ match }) => match);
	}

	it("matches classes by name and methods by selector, those of categories too", async () => {
		expect(await search("login")).toEqual(["Login", "-[Login loginWithToken:]", "-[NSString(Extras) loginHash]"]);
		expect(await search("shared")).toEqual(["+[Login shared]"]);
	});

	it("matches the whole method name when the query is written like one", async () => {
		expect(await search("[Login s")).toEqual(["+[Login shared]"]);
	});

	it("leaves methods out for a single character, as when every class is listed", async () => {
		expect(await search("l")).toEqual(["Login"]);
	});
});

describe("AnalysisSession search index build", () => {
	it("gives concurrent searches the complete index", async () => {
		const session = new AnalysisSession();
		await session.analyseMachO(TEST_FILE, () => {});
		const [first, second] = await Promise.all([
			session.searchAllBinaries("libTest", "libraries", () => {}),
			session.searchAllBinaries("libTest", "libraries", () => {})
		]);
		expect(first.map((r) => r.match)).toEqual([DYLIB_NAME]);
		expect(second).toEqual(first);
	});

	it("survives invalidation while the index is being built", async () => {
		const session = new AnalysisSession();
		await session.analyseMachO(TEST_FILE, () => {});
		const pending = session.searchAllBinaries("libTest", "libraries", () => {});
		session.setPreferredArch(null);
		expect((await pending).map((r) => r.match)).toEqual([DYLIB_NAME]);
		// The invalidated build is not cached; the next search rebuilds and still matches
		expect((await session.searchAllBinaries("libTest", "libraries", () => {})).map((r) => r.match)).toEqual([
			DYLIB_NAME
		]);
	});
});
