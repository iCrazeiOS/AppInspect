import { afterAll, describe, expect, it } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { MH_DYLIB, MH_EXECUTE } from "../../../shared/macho";
import { type DylibCommand, LC_LOAD_DYLIB, LC_RPATH } from "../../parser/load-commands";
import { findHijackableLibraries } from "../library-hijack";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appinspect-hijack-"));
const binary = path.join(root, "App.app", "Contents", "MacOS", "App");
fs.mkdirSync(path.join(root, "App.app", "Contents", "Frameworks"), { recursive: true });
fs.writeFileSync(path.join(root, "App.app", "Contents", "Frameworks", "Kit.dylib"), "");
afterAll(() => fs.rmSync(root, { recursive: true, force: true }));

function find(rpaths: string[], libraries: string[], fileType = MH_EXECUTE) {
	return findHijackableLibraries(binary, fileType, {
		loadCommands: rpaths.map((rpath) => ({ cmd: LC_RPATH, cmdsize: 0, path: rpath })),
		libraries: libraries.map((name) => ({ cmd: LC_LOAD_DYLIB, name }) as DylibCommand)
	});
}

describe("findHijackableLibraries", () => {
	it("accepts libraries that the app or the system provides", () => {
		expect(find(["@executable_path/../Frameworks", "/opt/kit"], ["@rpath/Kit.dylib"])).toEqual([]);
		expect(find(["/usr/lib/swift", "/opt/kit"], ["@rpath/libswiftCore.dylib"])).toEqual([]);
		expect(find([], ["/usr/lib/libSystem.B.dylib", "/System/Library/Frameworks/AppKit.framework/AppKit"])).toEqual(
			[]
		);
	});

	it("reports libraries that a folder outside the app comes first for, or is the only one with", () => {
		expect(find(["/opt/kit", "@loader_path/../Frameworks"], ["@rpath/Kit.dylib"])).toEqual([
			{ directory: "/opt/kit", libraries: ["@rpath/Kit.dylib"] }
		]);
		expect(find(["@loader_path/../Frameworks", "/opt/kit"], ["@rpath/Gone.dylib", "@rpath/Lost.dylib"])).toEqual([
			{ directory: "/opt/kit", libraries: ["@rpath/Gone.dylib", "@rpath/Lost.dylib"] }
		]);
		expect(find([], ["/usr/local/lib/libfoo.dylib"])).toEqual([
			{ directory: "/usr/local/lib", libraries: ["/usr/local/lib/libfoo.dylib"] }
		]);
	});

	it("cannot tell where @executable_path points for a library", () => {
		expect(find(["@executable_path/../Frameworks", "/opt/kit"], ["@rpath/Gone.dylib"], MH_DYLIB)).toEqual([]);
	});
});
