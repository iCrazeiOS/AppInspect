import { afterAll, describe, expect, it, spyOn } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { CPU_TYPE_ARM64 } from "../../../shared/arch";
import { BASE, DEMO, writeCache } from "../../dyld-cache/__tests__/cache-fixture";
import { buildObjectFile } from "../../parser/__tests__/fixtures";
import { getCacheDir } from "../cache";
import { Comparisons } from "../comparisons";
import { AnalysisSession } from "../session";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appinspect-comparisons-"));
afterAll(() => fs.rmSync(root, { recursive: true, force: true }));

function machO(name: string, text: string): string {
	const data = new TextEncoder().encode(`${text}\0`);
	const sections = [{ sectname: "__cstring", segname: "__TEXT", data, flags: 2 }];
	const file = path.join(root, name);
	fs.writeFileSync(
		file,
		new Uint8Array(buildObjectFile({ cputype: CPU_TYPE_ARM64, cpusubtype: 0, sections }).buffer)
	);
	return file;
}

const a = machO("a", "text of a");
const b = machO("b", "text of b");
const c = machO("c", "text of c");

async function setUp(...paths: string[]) {
	const open = new Map<string, AnalysisSession>();
	const disposed: string[] = [];
	const comparisons = new Comparisons((file) => open.get(file));
	for (const file of paths) {
		const session = new AnalysisSession();
		comparisons.noteOpening(session, file);
		await session.analyseFile(file, () => {});
		session.dispose = () => disposed.push(file);
		open.set(file, session);
	}
	const compare = async (otherPath: string, isOtherNewer = false, onProgress = () => {}) => {
		const [oldPath, newPath] = isOtherNewer ? [a, otherPath] : [otherPath, a];
		const diff = await comparisons.compare({ sessionId: a, oldPath, newPath }, onProgress);
		return diff && [diff.old.filePath, diff.new.filePath];
	};
	return { open, disposed, comparisons, compare };
}

describe("Comparisons", () => {
	it("keeps a file that is not open for the next comparison, until another is chosen or it is closed", async () => {
		const { comparisons, compare } = await setUp(a, b);
		expect(await compare(c)).toEqual([c, a]);
		const kept = comparisons.getSessions();
		expect(kept).toHaveLength(1);
		expect(await compare(c, true)).toEqual([a, c]);
		expect(comparisons.getSessions()).toEqual(kept);

		expect(await compare(b)).toEqual([b, a]);
		expect(comparisons.getSessions()).toEqual([]);

		await compare(c);
		comparisons.close(a);
		expect(comparisons.getSessions()).toEqual([]);
	});

	it("gives a result only for the latest request, whichever file it is waiting for", async () => {
		const { comparisons, compare } = await setUp(a, b);
		const late: string[] = [];
		const results = await Promise.all([
			compare(c, false, () => late.push("first")),
			compare(c, true),
			compare(b, false),
			compare(c, true)
		]);
		expect(results).toEqual([null, null, null, [a, c]]);

		const stopped = compare(c);
		late.length = 0;
		comparisons.close(a);
		expect(await stopped).toBeNull();
		expect(late).toEqual([]);
		expect(comparisons.getSessions()).toEqual([]);
	});

	it("stops analysing the other file when the comparison is closed", async () => {
		const { comparisons, compare } = await setUp(a);
		const reports: string[] = [];
		const { analyseFile } = AnalysisSession.prototype;
		const analyse = spyOn(AnalysisSession.prototype, "analyseFile").mockImplementation(function (
			this: AnalysisSession,
			file
		) {
			return analyseFile.call(this, file, (phase) => {
				reports.push(phase);
				if (reports.length === 3) comparisons.close(a);
			});
		});
		try {
			expect(await compare(c)).toBeNull();
			await expect(analyse.mock.results[0]!.value).rejects.toThrow();
			expect(reports).toHaveLength(3);
		} finally {
			analyse.mockRestore();
		}
	});

	it("stops reading open files for a comparison that was closed or replaced, but not their tabs", async () => {
		const { open, comparisons, compare } = await setUp(a, b);
		const read = spyOn(open.get(b)!, "analyseForDiff");
		const untilRead = async () => {
			while (read.mock.calls.length === 0) await Bun.sleep(0);
			return read.mock.calls[0]![3]!;
		};
		const closed = compare(b);
		const closedSignal = await untilRead();
		comparisons.close(a);
		expect(closedSignal.aborted).toBe(true);
		expect(await closed).toBeNull();

		read.mockClear();
		const replaced = compare(b);
		const replacedSignal = await untilRead();
		const latest = compare(b, true);
		expect(replacedSignal.aborted).toBe(true);
		expect(await replaced).toBeNull();
		expect(await latest).toEqual([a, b]);
	});

	it("disposes of a file at once when only a comparison that was closed still reads it", async () => {
		const { open, disposed, comparisons, compare } = await setUp(a, b);
		const result = compare(b);
		const session = open.get(b)!;
		open.delete(b);
		comparisons.disposeWhenIdle(session);
		expect(disposed).toEqual([]);
		comparisons.close(a);
		expect(disposed).toEqual([b]);
		expect(await result).toBeNull();
		expect(disposed).toEqual([b]);
	});

	it("disposes of a file closed during a comparison only once that is done", async () => {
		const { open, disposed, comparisons, compare } = await setUp(a, b);
		const result = compare(b);
		const session = open.get(b)!;
		open.delete(b);
		comparisons.disposeWhenIdle(session);
		expect(disposed).toEqual([]);
		expect(comparisons.getSessions()).toContain(session);
		expect(await result).toEqual([b, a]);
		expect(disposed).toEqual([b]);
		// It is then read again like any file that is not open
		expect(await compare(b, true)).toEqual([a, b]);
	});

	it("compares two files for an open one that is neither, as for binaries of a folder", async () => {
		const { comparisons } = await setUp(a);
		const diff = await comparisons.compare({ sessionId: a, oldPath: b, newPath: c }, () => {});
		expect([diff!.old.filePath, diff!.new.filePath]).toEqual([b, c]);
		expect(comparisons.getSessions()).toHaveLength(2);
		comparisons.close(a);
		expect(comparisons.getSessions()).toEqual([]);
	});

	it("disposes of every file and stops pending comparisons on disposeAll", async () => {
		const { comparisons, compare } = await setUp(a, b);
		expect(await compare(c)).toEqual([c, a]);
		const stopped = compare(c, true);
		comparisons.disposeAll();
		expect(await stopped).toBeNull();
		expect(comparisons.getSessions()).toEqual([]);
	});

	it("reports a file that cannot be analysed, and tries it again when asked to", async () => {
		const { comparisons, compare } = await setUp(a);
		const late = path.join(root, "late");
		await expect(compare(late)).rejects.toThrow();
		expect(comparisons.getSessions()).toEqual([]);
		fs.copyFileSync(b, late);
		expect(await compare(late)).toEqual([late, a]);
	});

	it("reads a file again once it has changed, open or not", async () => {
		const own = machO("own", "first");
		const other = machO("other", "first");
		const { open, comparisons } = await setUp(own);
		const compare = async (isOtherNewer: boolean) => {
			const [oldPath, newPath] = isOtherNewer ? [own, other] : [other, own];
			const diff = await comparisons.compare({ sessionId: own, oldPath, newPath }, () => {});
			const strings = diff!.binaries[0]!.sections.find((section) => section.section === "strings");
			return {
				items: strings?.items.map((item) => `${item.change} ${item.name}`) ?? [],
				stale: [diff!.old, diff!.new].filter((side) => side.hasChangedSinceOpened).map((side) => side.filePath)
			};
		};
		expect(await compare(true)).toEqual({ items: [], stale: [] });

		machO("other", "second one");
		expect(await compare(true)).toEqual({ items: ["added second one", "removed first"], stale: [] });

		machO("own", "third of them");
		const third = { items: ["added third of them", "removed second one"], stale: [own] };
		expect(await compare(false)).toEqual(third);
		const kept = comparisons.getSessions();
		expect(kept).toHaveLength(2);
		expect(kept).not.toContain(open.get(own)!);
		expect(await compare(false)).toEqual(third);
		expect(comparisons.getSessions()).toEqual(kept);

		comparisons.close(own);
		expect(comparisons.getSessions()).toEqual([]);
	});

	it("reads the images that the tab shows from the other dyld_shared_cache too", async () => {
		const caches = ["1", "2"].map((name) => writeCache(path.join(root, name), "iOS 12, arm64"));
		const open = new Map<string, AnalysisSession>();
		const comparisons = new Comparisons((file) => open.get(file));
		for (const [i, images] of [[DEMO], [BASE]].entries()) {
			const session = new AnalysisSession();
			session.setImages(images);
			comparisons.noteOpening(session, caches[i]!);
			await session.analyseFile(caches[i]!, () => {});
			open.set(caches[i]!, session);
		}
		const [sessionId, oldPath] = caches as [string, string];
		const diff = await comparisons.compare({ sessionId, oldPath, newPath: sessionId }, () => {});
		expect(diff!.binaries.map(({ name, status }) => [name, status])).toEqual([["Demo", "compared"]]);
		expect(diff!.old.hasChangedSinceOpened).toBeUndefined();
		for (const cache of caches) fs.rmSync(getCacheDir(cache), { recursive: true, force: true });
	});
});
