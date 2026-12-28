import { afterAll, describe, expect, it, spyOn } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { CPU_SUBTYPE_ARM64E, CPU_TYPE_ARM64, CPU_TYPE_X86_64, parseArch } from "../../../shared/arch";
import { emptyCounts, type VersionDiff } from "../../../shared/diff";
import type { BinaryInfo, SourceType } from "../../../shared/types";
import { buildObjectFile } from "../../parser/__tests__/fixtures";
import * as smallStrings from "../../parser/swift-small-strings";
import * as diffFiles from "../diff-files";
import { chooseSlices, type DiffOptions, diffSessions, pairBinaries } from "../diff-session";
import { AnalysisSession } from "../session";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appinspect-diff-"));
afterAll(() => fs.rmSync(root, { recursive: true, force: true }));

function write(relPath: string, data: string | Uint8Array): string {
	const full = path.join(root, relPath);
	fs.mkdirSync(path.dirname(full), { recursive: true });
	fs.writeFileSync(full, data);
	return full;
}

/** A Mach-O holding the given strings. */
function machO(strings: string[], cputype = CPU_TYPE_ARM64, cpusubtype = 0): Uint8Array {
	const data = new TextEncoder().encode(strings.map((text) => `${text}\0`).join(""));
	const sections = [{ sectname: "__cstring", segname: "__TEXT", data, flags: 2 }];
	return new Uint8Array(buildObjectFile({ cputype, cpusubtype, sections }).buffer);
}

function fat(...slices: { cputype: number; data: Uint8Array }[]): Uint8Array {
	const out = Buffer.alloc(0x1000 * (slices.length + 1));
	out.writeUInt32BE(0xcafebabe, 0);
	out.writeUInt32BE(slices.length, 4);
	slices.forEach(({ cputype, data }, i) => {
		const offset = 0x1000 * (i + 1);
		const subtype = cputype === CPU_TYPE_X86_64 ? 3 : 0;
		[cputype, subtype, offset, data.length, 12].forEach((value, field) => {
			out.writeUInt32BE(value, 8 + i * 20 + field * 4);
		});
		out.set(data, offset);
	});
	return out;
}

async function open(file: string): Promise<AnalysisSession> {
	const session = new AnalysisSession();
	await session.analyseFile(file, () => {});
	return session;
}

async function diff(old: string, next: string, options?: DiffOptions): Promise<VersionDiff> {
	return diffSessions(await open(old), await open(next), options);
}

const stringsOf = (result: VersionDiff, index = 0) =>
	(result.binaries[index]!.sections.find((s) => s.section === "strings")?.items ?? []).map(
		(i) => `${i.change} ${i.name}`
	);

describe("pairBinaries", () => {
	const side = (sourceType: SourceType, ...binaries: [BinaryInfo["type"], string][]) => ({
		sourceType,
		binaries: binaries.map(([type, file]) => ({ type, path: file }))
	});

	it("pairs renamed main executables, and frameworks wherever they are listed", () => {
		const pairs = pairBinaries(
			side("ipa", ["main", "OldApp"], ["framework", "Frameworks/A"], ["framework", "Frameworks/B"]),
			side("ipa", ["main", "NewApp"], ["framework", "Frameworks/B"], ["framework", "Frameworks/C"])
		);
		expect(pairs).toEqual([
			[0, 0],
			[1, null],
			[2, 1],
			[null, 2]
		]);
	});

	it("follows a binary through a version folder, a rootless prefix and a move, but not to a namesake", () => {
		const pairs = pairBinaries(
			side(
				"deb",
				["framework", "V/1.2/Helper"],
				["main", "Library/T.dylib"],
				["main", "a/Moved"],
				["main", "a/Twin"]
			),
			side(
				"deb",
				...([
					["main", "b/Twin"],
					["main", "c/Twin"],
					["main", "b/Moved"],
					["main", "var/jb/Library/T.dylib"],
					["framework", "V/1.10/Helper"]
				] as [BinaryInfo["type"], string][])
			)
		);
		expect(pairs.filter(([a, b]) => a !== null && b !== null).sort()).toEqual([
			[0, 4],
			[1, 3],
			[2, 2]
		]);
	});
});

describe("pairBinaries for XCFrameworks", () => {
	const side = (...places: string[]) => ({
		sourceType: "xcframework" as const,
		binaries: places.map((place, i) => ({ type: "framework" as const, path: `slice-${i}/L.framework/L`, place }))
	});

	it("pairs slices for the same platform and never across platforms", () => {
		expect(pairBinaries(side("ios/L", "ios-simulator/L"), side("ios-simulator/L", "tvos/L"))).toEqual([
			[0, null],
			[1, 0],
			[null, 1]
		]);
		expect(pairBinaries(side("ios/L"), side("tvos/L"))).toHaveLength(2);
	});

	it("follows a renamed library where its platform leaves no choice", () => {
		expect(pairBinaries(side("ios/L", "tvos/L"), side("ios/LCore", "tvos/LCore"))).toEqual([
			[0, 0],
			[1, 1]
		]);
		expect(pairBinaries(side("ios/A", "ios/B"), side("ios/C"))).toHaveLength(3);
		expect(pairBinaries(side("ios/Kept", "ios/L"), side("ios/LCore", "ios/Kept"))).toContainEqual([1, 0]);
		const objects = ({ sourceType, binaries }: ReturnType<typeof side>) => ({
			sourceType,
			binaries: binaries.map((binary) => ({ ...binary, type: "object" as const }))
		});
		expect(pairBinaries(objects(side("ios/a.o", "ios/b.o")), objects(side("ios/a.o", "ios/c.o")))).toHaveLength(3);
	});

	it("goes by names alone against a version that is no XCFramework", () => {
		const plain = (...names: string[]) => ({
			sourceType: "folder" as const,
			binaries: names.map((name) => ({ type: "framework" as const, path: name }))
		});
		expect(pairBinaries(side("ios/L"), plain("LCore"))).toEqual([[0, 0]]);
		expect(pairBinaries(plain("M", "bin/L"), side("ios/L"))).toContainEqual([1, 0]);
		expect(pairBinaries(side("ios/L", "tvos/L"), plain("L"))).toHaveLength(3);
	});
});

describe("chooseSlices", () => {
	const arm64 = { cputype: CPU_TYPE_ARM64, cpusubtype: 0 };
	const arm64v8 = { cputype: CPU_TYPE_ARM64, cpusubtype: 1 };
	const arm64e = { cputype: CPU_TYPE_ARM64, cpusubtype: 0x80000000 | CPU_SUBTYPE_ARM64E };
	const x86 = { cputype: CPU_TYPE_X86_64, cpusubtype: 3 };

	it("prefers a slice both have over the default one that only one has", () => {
		expect(chooseSlices([x86, arm64e, arm64], [arm64v8, x86])).toEqual({ old: arm64, new: arm64v8 });
		expect(chooseSlices([x86, arm64], [x86])).toEqual({ old: x86, new: x86 });
		expect(chooseSlices([arm64, x86], [arm64e, x86])).toEqual({ old: x86, new: x86 });
	});

	it("falls back to arm64 against arm64e, but not when one was asked for", () => {
		expect(chooseSlices([arm64], [arm64e])).toEqual({ old: arm64, new: arm64e });
		expect(chooseSlices([arm64], [arm64e], parseArch("arm64e")!)).toBeNull();
		expect(chooseSlices([arm64], [x86])).toBeNull();
	});
});

describe("diffSessions", () => {
	it("compares each binary with its counterpart and mirrors when swapped", async () => {
		const app = (version: string, main: string[], kit: string[]) => {
			write(`${version}/My.app/My`, machO(main));
			write(`${version}/My.app/Frameworks/Kit.framework/Kit`, machO(kit));
			write(`${version}/My.app/data.bin`, version);
			return path.join(root, version, "My.app");
		};
		const old = app("one", ["same", "only in old"], ["kit"]);
		const next = app("two", ["same"], ["kit", "only in new"]);
		write("two/My.app/Frameworks/Extra.framework/Extra", machO(["extra"]));

		const result = await diff(old, next);
		expect(result.binaries.map((b) => [b.name, b.status])).toEqual([
			["My", "compared"],
			["Extra", "added"],
			["Kit", "compared"]
		]);
		expect(stringsOf(result)).toEqual(["removed only in old"]);
		expect(stringsOf(result, 2)).toEqual(["added only in new"]);
		// Binaries are not listed as files as well
		const files = result.container.find((s) => s.section === "files")!;
		expect(files.items).toEqual([{ change: "changed", kind: "file", name: "data.bin", before: 3, after: 3 }]);
		expect(JSON.parse(JSON.stringify(result))).toEqual(result);

		const swapped = await diff(next, old);
		expect(swapped.counts).toEqual({
			...result.counts,
			added: result.counts.removed,
			removed: result.counts.added
		});
		expect(stringsOf(swapped)).toEqual(["added only in old"]);
	});

	it("finds nothing between a file and itself, or a copy elsewhere", async () => {
		write("same/a/App.app/App", machO(["text", "more"]));
		write("same/a/App.app/Frameworks/Kit.framework/Kit", machO(["kit"]));
		write("same/a/App.app/en.lproj/Localizable.strings", '"key" = "value";');
		const app = path.join(root, "same/a/App.app");
		const copy = path.join(root, "same/b/App.app");
		fs.cpSync(app, copy, { recursive: true });
		for (const other of [app, copy]) {
			const result = await diff(app, other);
			expect(result.hasDifferences).toBe(false);
			expect(result.binaries.every((binary) => binary.isIdentical)).toBe(true);
		}
	});

	it("compares the slice a thin binary shares with a fat one, whatever the default", async () => {
		const fatFile = write(
			"arch/fat",
			fat(
				{ cputype: CPU_TYPE_ARM64, data: machO(["arm text"]) },
				{ cputype: CPU_TYPE_X86_64, data: machO(["intel text"], CPU_TYPE_X86_64, 3) }
			)
		);
		const thin = write("arch/thin", machO(["intel text", "more"], CPU_TYPE_X86_64, 3));
		const result = await diff(fatFile, thin);
		expect(result.binaries[0]!.arch).toEqual({ old: "x86_64", new: "x86_64" });
		expect(stringsOf(result)).toEqual(["added more"]);

		await expect(diff(fatFile, thin, { arch: parseArch("arm64")! })).rejects.toThrow(
			"arm64 is not in both versions"
		);
	});

	it("says so when only the pointer authentication variant matches", async () => {
		const result = await diff(
			write("pac/old", machO(["text"])),
			write("pac/new", machO(["text"], CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E))
		);
		expect(result.binaries[0]!.arch).toEqual({ old: "arm64", new: "arm64e" });
		expect(result.binaries[0]!.notes).toHaveLength(1);
	});

	it("gives the same answer from sessions with another binary or slice active", async () => {
		const paths = ["old", "new"].map((version) => {
			write(`active/${version}/App.app/App`, machO(["main", version]));
			write(`active/${version}/App.app/Frameworks/Kit.framework/Kit`, machO(["kit", version]));
			return path.join(root, "active", version, "App.app");
		});
		const sessions = [await open(paths[0]!), await open(paths[1]!)] as const;
		const expected = await diffSessions(...sessions);
		await sessions[0].analyseBinary(1, () => {});
		expect(await diffSessions(...sessions)).toEqual(expected);
		expect(sessions[0].getActiveBinaryIndex()).toBe(1);
	});

	it("stops in the middle of a binary when aborted, and leaves the sessions usable", async () => {
		const paths = ["old", "new"].map((version) => {
			write(`stop/${version}/App.app/App`, machO(["main"]));
			write(`stop/${version}/App.app/Frameworks/Kit.framework/Kit`, machO(["kit", version]));
			return path.join(root, "stop", version, "App.app");
		});
		const sessions = [await open(paths[0]!), await open(paths[1]!)] as const;
		const controller = new AbortController();
		let isOver = false;
		const scan = spyOn(smallStrings, "scanSwiftSmallStrings").mockImplementation(function* () {
			const end = performance.now() + 5000;
			while (performance.now() < end) yield;
			isOver = true;
			return [];
		});
		try {
			const pending = diffSessions(...sessions, { signal: controller.signal });
			while (scan.mock.calls.length === 0) await Bun.sleep(1);
			controller.abort(new Error("stopped"));
			await expect(pending).rejects.toThrow("stopped");
			expect(isOver).toBe(false);
		} finally {
			scan.mockRestore();
		}
		expect((await diffSessions(...sessions)).binaries).toHaveLength(2);
	});

	it("stops in the middle of a bundle's files when aborted", async () => {
		const paths = ["old", "new"].map((version) => {
			write(`many/${version}/App.app/App`, machO(["main"]));
			for (let i = 0; i < 250; i++) write(`many/${version}/App.app/files/${i}.txt`, version);
			return path.join(root, "many", version, "App.app");
		});
		const controller = new AbortController();
		const { signal } = controller;
		const phases: string[] = [];
		const compared = spyOn(diffFiles, "diffFiles");
		try {
			const pending = diffSessions(await open(paths[0]!), await open(paths[1]!), { signal }, (phase) => {
				phases.push(phase);
			});
			while (compared.mock.calls.length === 0) await new Promise((resolve) => setImmediate(resolve));
			controller.abort("stopped");
			// `expect().rejects` would keep Bun from running the immediates this waits for
			expect(await pending.catch((reason) => reason)).toBe("stopped");
			expect(phases.at(-1)).toBe("Comparing files...");
		} finally {
			compared.mockRestore();
		}
	});

	it("notices a change in a slice it does not compare", async () => {
		const build = (name: string, intel: string) =>
			write(
				`slices/${name}`,
				fat(
					{ cputype: CPU_TYPE_ARM64, data: machO(["same"]) },
					{ cputype: CPU_TYPE_X86_64, data: machO([intel], CPU_TYPE_X86_64, 3) }
				)
			);
		const result = await diff(build("old", "one"), build("new", "two"));
		expect(result.counts).toEqual(emptyCounts());
		expect(result.hasDifferences).toBe(true);
		expect(result.binaries[0]!.notes[0]).toContain("x86_64");
	});

	it("lists binaries that differ among the files when it says nothing else of them", async () => {
		const build = (version: string, b: Uint8Array) => {
			write(`plain/${version}/a.dylib`, machO(["same"]));
			write(`plain/${version}/b.dylib`, b);
			return path.join(root, "plain", version);
		};
		const old = build("old", machO(["one"]));
		const next = build("new", machO(["one"], CPU_TYPE_X86_64, 3));
		const files = (result: VersionDiff) =>
			result.container.find((s) => s.section === "files")!.items.map((item) => item.name);

		const incomparable = await diff(old, next);
		expect(files(incomparable)).toEqual(["b.dylib"]);
		expect(incomparable.hasDifferences).toBe(true);

		const changed = build("changed", machO(["two"]));
		expect(files(await diff(old, changed))).toEqual([]);
		expect(files(await diff(old, changed, { sections: ["files"] }))).toEqual(["b.dylib"]);
	});

	it("gives the same result for relative paths and ones with a trailing slash", async () => {
		for (const version of ["old", "new"]) write(`relative/${version}/App.app/App`, machO([version]));
		const paths = ["old", "new"].map((version) => path.join(root, "relative", version, "App.app"));
		const expected = await diff(paths[0]!, paths[1]!);
		const relative = paths.map((file) => `${path.relative(process.cwd(), file)}/`);
		expect(await diff(relative[0]!, relative[1]!)).toEqual(expected);
		expect(expected.old.sourceType).toBe("app");
	});

	it("compares links that lead nowhere, and says which files it could not read", async () => {
		// Windows resolves the target through symlink creation, and reports it with a drive letter
		const target = (version: string) => path.resolve(`/nowhere/${version}`).split(path.sep).join("/");
		const build = (version: string) => {
			write(`odd/${version}/a.dylib`, machO(["same"]));
			fs.symlinkSync(`/nowhere/${version}`, path.join(root, "odd", version, "link"));
			fs.chmodSync(write(`odd/${version}/secret`, "1234"), 0o000);
			return path.join(root, "odd", version);
		};
		const old = build("old");
		const result = await diff(old, build("new"));
		const files = result.container.find((s) => s.section === "files")!;
		expect(files.items).toEqual([
			{ change: "changed", kind: "link", name: "link", before: target("old"), after: target("new") }
		]);
		// Permissions do not stop root or Windows
		const canRead = process.platform === "win32" || process.getuid?.() === 0;
		if (!canRead) expect(files.notes![0]).toContain("secret");
		expect((await diff(old, old)).hasDifferences).toBe(false);
	});

	it("lists folders with nothing in them, and says which it could not read", async () => {
		const build = (version: string, folders: string[]) => {
			write(`folders/${version}/a.dylib`, machO(["same"]));
			for (const folder of folders)
				fs.mkdirSync(path.join(root, "folders", version, folder), { recursive: true });
			return path.join(root, "folders", version);
		};
		const old = build("old", ["both", "filled", "gone", "tool-1.0/cache", "locked"]);
		const next = build("new", ["both", "filled", "in/here", "tool-1.1/cache", "locked"]);
		write("folders/new/filled/file", "1");
		write("folders/old/locked/a", "1");
		write("folders/new/locked/b", "2");
		const compare = async () => (await diff(old, next)).container.find((s) => s.section === "files")!;
		const changed = [
			{ change: "added", kind: "file", name: "filled/file", after: 1 },
			{ change: "added", kind: "folder", name: "in/here" },
			{ change: "removed", kind: "folder", name: "gone" },
			{ change: "renamed", kind: "folder", name: "tool-1.1", oldName: "tool-1.0" }
		];
		const listed = [
			{ change: "added", kind: "file", name: "locked/b", after: 1 },
			{ change: "removed", kind: "file", name: "locked/a", before: 1 }
		];
		const files = await compare();
		expect(files.items).toHaveLength(6);
		expect(files.items).toEqual(expect.arrayContaining([...changed, ...listed]));
		expect(files.notes).toBeUndefined();

		// Permissions do not stop root or Windows
		if (process.platform === "win32" || process.getuid?.() === 0) return;
		const locked = path.join(next, "locked");
		fs.chmodSync(locked, 0o000);
		try {
			const { items, notes } = await compare();
			expect(items).toHaveLength(4);
			expect(items).toEqual(expect.arrayContaining(changed));
			expect(notes).toEqual(["1 folder could not be read, so may or may not differ: locked/."]);
			expect((await diff(next, next)).hasDifferences).toBe(false);
		} finally {
			fs.chmodSync(locked, 0o755);
		}
	});

	it("limits the result to the sections asked for", async () => {
		const [old, next] = [write("limit/old", machO(["a"])), write("limit/new", machO(["b"]))];
		const result = await diff(old, next, { sections: ["strings"] });
		expect(result.binaries[0]!.sections.map((s) => s.section)).toEqual(["strings"]);
		expect(result.container.map((s) => s.section)).toEqual(["strings"]);
	});

	it("compares files by content and links by target, and marks what signing rewrites", async () => {
		const outside = write("outside.txt", "secret one");
		const app = (version: string, target: string) => {
			const base = `files/${version}/App.app`;
			write(`${base}/App`, machO(["x"]));
			write(`${base}/same.txt`, "same");
			write(`${base}/edited.txt`, version);
			write(`${base}/_CodeSignature/CodeResources`, version);
			write(`${base}/Versions/${version === "old" ? "1.0" : "1.1"}/page.html`, "page");
			fs.symlinkSync(target, path.join(root, base, "link"));
			fs.symlinkSync("missing", path.join(root, base, "dangling"));
			return path.join(root, base);
		};
		const result = await diff(app("old", outside), app("new", write("other.txt", "secret two")), {
			sections: ["files"]
		});
		const { items } = result.container[0]!;
		expect(items.map((item) => [item.change, item.kind, item.name, item.isExpected])).toEqual([
			["changed", "file", "_CodeSignature/CodeResources", true],
			["changed", "file", "edited.txt", undefined],
			["changed", "link", "link", undefined],
			["renamed", "folder", "Versions/1.1", undefined]
		]);
	});
});
