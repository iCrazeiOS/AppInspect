import { afterAll, describe, expect, it } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import type { ObjCClass } from "../../../shared/types";
import type { AnalysisSession } from "../../analysis/session";
import { exportHeaderFolders } from "../header-folders";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appinspect-headers-"));
afterAll(() => fs.rmSync(root, { recursive: true, force: true }));

type Metadata = Awaited<ReturnType<AnalysisSession["readObjCMetadata"]>>;

function metadata(classNames: string[], cryptid = 0): Metadata {
	const classes = classNames.map((name) => ({ name, superclass: "NSObject", methods: [] }) as unknown as ObjCClass);
	const encryptionInfo = { cryptoff: 0, cryptsize: 0, cryptid };
	return { classes, categories: [], protocols: [], protocolDetails: [], encryptionInfo, errors: [] };
}

/** A session whose binaries hold this metadata, by index. */
function sessionWith(
	groups: { name: string; binaryIndexes: number[] }[],
	binaries: (Metadata | Error)[]
): AnalysisSession {
	return {
		listHeaderGroups: () => groups,
		readObjCMetadata: async (index: number) => {
			const binary = binaries[index]!;
			if (binary instanceof Error) throw binary;
			return binary;
		}
	} as unknown as AnalysisSession;
}

describe("exportHeaderFolders", () => {
	it("writes a folder per binary and says which had none, and why", async () => {
		const out = path.join(root, "app");
		const session = sessionWith(
			[
				{ name: "App", binaryIndexes: [0] },
				{ name: "Locked", binaryIndexes: [1] },
				{ name: "Plain", binaryIndexes: [2] },
				{ name: "Broken", binaryIndexes: [3] },
				{ name: "libKit.a (ios-arm64)", binaryIndexes: [4, 5] },
				{ name: "Damaged", binaryIndexes: [6] }
			],
			[
				metadata(["Login"]),
				metadata([], 1),
				metadata([]),
				new Error("Not a Mach-O"),
				metadata(["First"]),
				metadata(["Second"]),
				{ ...metadata([]), errors: [{ message: "Objective-C failed", detail: "", sections: ["objc"] }] }
			]
		);
		expect(await exportHeaderFolders(session, out, () => {})).toEqual([
			{ name: "App", folder: "App", headers: 1 },
			{ name: "Locked", headers: 0, skipped: "encrypted" },
			{ name: "Plain", headers: 0 },
			{ name: "Broken", headers: 0, skipped: "Not a Mach-O" },
			{ name: "libKit.a (ios-arm64)", folder: "libKit.a-ios-arm64", headers: 2 },
			{ name: "Damaged", headers: 0, skipped: "Objective-C failed" }
		]);
		expect(fs.readdirSync(out).sort()).toEqual(["App", "libKit.a-ios-arm64"]);
		expect(fs.readdirSync(path.join(out, "libKit.a-ios-arm64")).sort()).toEqual(["First.h", "Second.h"]);
	});

	it("keeps binaries of the same name apart and every folder inside the chosen one", async () => {
		const out = path.join(root, "names", "out");
		const names = ["App", "app", "../../escape", ".."];
		const session = sessionWith(
			names.map((name, i) => ({ name, binaryIndexes: [i] })),
			names.map(() => metadata(["Login"]))
		);
		const folders = await exportHeaderFolders(session, out, () => {});
		expect(folders.map(({ folder }) => folder)).toEqual(["App", "app-2", "_.._escape", "Unnamed"]);
		expect(fs.readdirSync(path.join(root, "names"))).toEqual(["out"]);
		expect(fs.readdirSync(out)).toHaveLength(4);
	});
});
