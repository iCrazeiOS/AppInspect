import { afterAll, describe, expect, it, spyOn } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { exportAnalysisChunks } from "../../export/json";
import { buildObjectFile } from "../../parser/__tests__/fixtures";
import * as swift from "../../parser/swift";
import { getSectionErrors } from "../section-data";
import { AnalysisSession } from "../session";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appinspect-failures-"));
afterAll(() => fs.rmSync(root, { recursive: true, force: true }));

/** An app with this Info.plist. */
function writeApp(name: string, infoPlist: string): string {
	const app = path.join(root, `${name}.app`);
	fs.mkdirSync(path.join(app, "Contents", "MacOS"), { recursive: true });
	const header = new Uint8Array(new Uint32Array([0xfeedfacf, 0x0100000c, 0, 2, 0, 0, 0, 0]).buffer);
	fs.writeFileSync(path.join(app, "Contents", "MacOS", name), header);
	fs.writeFileSync(path.join(app, "Contents", "Info.plist"), infoPlist);
	return app;
}

describe("what could not be read", () => {
	it("is listed for the section it leaves empty", async () => {
		const session = new AnalysisSession();
		const result = await session.analyseFile(writeApp("Damaged", "not a plist"), () => {});
		expect(getSectionErrors(result, "infoPlist")).toMatchObject([{ message: "Info.plist could not be read" }]);
		expect(getSectionErrors(result, "strings")).toEqual([]);
	});

	it("names a damaged Electron archive", async () => {
		const app = writeApp("Shell", '<plist version="1.0"><dict/></plist>');
		fs.mkdirSync(path.join(app, "Contents", "Resources"));
		fs.writeFileSync(path.join(app, "Contents", "Resources", "app.asar"), "damaged");
		const result = await new AnalysisSession().analyseFile(app, () => {});
		expect(result.errors).toMatchObject([
			{ message: "app.asar could not be read", sections: ["electron", "security"] }
		]);
	});

	it("is empty for a healthy file", async () => {
		const plist = '<plist version="1.0"><dict><key>CFBundleName</key><string>Fine</string></dict></plist>';
		const result = await new AnalysisSession().analyseFile(writeApp("Fine", plist), () => {});
		expect(result.errors).toEqual([]);
	});

	it("covers a parser that fails, without losing the rest", async () => {
		const parse = spyOn(swift, "extractSwiftMetadata").mockImplementation(() => {
			throw new RangeError("Offset is outside the bounds of the DataView");
		});
		try {
			const data = new TextEncoder().encode("still here\0");
			const { buffer } = buildObjectFile({ sections: [{ segname: "__TEXT", sectname: "__cstring", data }] });
			const file = path.join(root, "swift.o");
			fs.writeFileSync(file, new Uint8Array(buffer));
			const result = await new AnalysisSession().analyseFile(file, () => {});
			expect(result.errors).toEqual([
				{
					message: "Swift metadata could not be read",
					detail: "Offset is outside the bounds of the DataView",
					sections: ["swift"]
				}
			]);
			expect(result.strings.map(({ value }) => value)).toContain("still here");
			const exported = (section: "swift" | "strings") =>
				JSON.parse([...exportAnalysisChunks(result, [section])].join("")).data.errors;
			expect(exported("swift")).toHaveLength(1);
			expect(exported("strings")).toBeUndefined();
		} finally {
			parse.mockRestore();
		}
	});
});
