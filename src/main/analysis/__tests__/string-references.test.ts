import { afterAll, describe, expect, it, spyOn } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import type { LoadCommand } from "../../../shared/types";
import { buildObjectFile } from "../../parser/__tests__/fixtures";
import * as xrefs from "../../parser/xrefs";
import { AnalysisSession } from "../session";
import { describeStringReferences } from "../string-references";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appinspect-string-references-"));
afterAll(() => fs.rmSync(root, { recursive: true, force: true }));

describe("describeStringReferences", () => {
	it("tells functions with a symbol from those only known by address", () => {
		const text = { vmaddr: 0x100000000n, vmsize: 0x4000n, fileoff: 0x1000 };
		const { functions, byOffset } = describeStringReferences(
			new Map([
				[8, ["_main", "sub_100000100"]],
				[16, ["sub_100000100"]]
			]),
			[{ type: "segment", segment: text } as LoadCommand]
		);
		expect(functions).toEqual([
			{ name: "main", symbol: "_main" },
			{ name: "sub_100000100", offset: 0x1100 }
		]);
		expect([...byOffset]).toEqual([
			[8, [0, 1]],
			[16, [1]]
		]);
	});
});

describe("AnalysisSession.getStringReferences", () => {
	/** An object whose only string is `text`. */
	function write(name: string, text: string): string {
		const { buffer } = buildObjectFile({
			sections: [
				{ sectname: "__text", segname: "__TEXT", data: new Uint8Array(16) },
				{ sectname: "__cstring", segname: "__TEXT", data: new TextEncoder().encode(`${text}\0`), flags: 2 }
			]
		});
		const file = path.join(root, name);
		fs.writeFileSync(file, new Uint8Array(buffer));
		return file;
	}

	it("looks for them once, and not again after the security scan did", async () => {
		const build = spyOn(xrefs, "buildStringXrefMap");
		try {
			const session = new AnalysisSession();
			await session.analyseFile(write("plain.o", "nothing to report"), () => {});
			expect(build).toHaveBeenCalledTimes(0);
			await Promise.all([session.getStringReferences(), session.getStringReferences()]);
			await session.getStringReferences();
			expect(build).toHaveBeenCalledTimes(1);

			build.mockClear();
			const leaky = new AnalysisSession();
			await leaky.analyseFile(write("leaky.o", "AKIAZ7Q2M4X8P1L5K9R3"), () => {});
			await leaky.getStringReferences();
			expect(build).toHaveBeenCalledTimes(1);
		} finally {
			build.mockRestore();
		}
	});
});
