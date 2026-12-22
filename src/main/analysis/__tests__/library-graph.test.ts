import { describe, expect, it } from "bun:test";
import type { AnalysisResult } from "../../../shared/types";
import type { BinaryInfo } from "../../ipa/extractor";
import { buildLibraryGraph } from "../library-graph";

describe("buildLibraryGraph", () => {
	/** Targets of the edges from a tool, sitting in Home.app, that links `libNames`. */
	function targets(libNames: string[]): string[] {
		const binaries: BinaryInfo[] = [
			{ name: "Home", path: "/Home.app/Home", type: "main" },
			{ name: "Kit", path: "/Home.app/Frameworks/Kit.framework/Kit", type: "framework" },
			{ name: "libfoo.dylib", path: "/Home.app/Frameworks/libfoo.dylib", type: "framework" },
			{ name: "tool", path: "/Home.app/tool", type: "extension" }
		];
		const libraries = libNames.map((name) => ({ name, currentVersion: "1", compatVersion: "1", weak: false }));
		const graph = buildLibraryGraph(binaries, { libraries } as unknown as AnalysisResult, 3);
		return graph.edges.map((e) => e.target);
	}

	it("links to the embedded binary a library name refers to", () => {
		expect(targets(["@rpath/Kit.framework/Versions/A/Kit", "@rpath/libfoo.dylib"])).toEqual([
			"Kit",
			"libfoo.dylib"
		]);
	});

	it("does not mistake libraries whose path merely contains a binary's name", () => {
		const libraries = [
			"/System/Library/Frameworks/HomeKit.framework/HomeKit",
			"/System/Library/PrivateFrameworks/Home.framework/Home"
		];
		expect(targets(libraries)).toEqual(libraries);
	});

	it("links an embedded app to its own copy of a framework its host also ships", () => {
		const host = "/Home.app/Frameworks/Kit.framework/Kit";
		const embedded = "/Home.app/Watch/Mini.app/Frameworks/Kit.framework/Kit";
		const binaries: BinaryInfo[] = [
			{ name: "Home", path: "/Home.app/Home", type: "main" },
			{ name: "Kit", path: host, type: "framework" },
			{ name: "Mini", path: "/Home.app/Watch/Mini.app/Mini", type: "app" },
			{ name: "Kit", path: embedded, type: "framework" }
		];
		const libraries = [{ name: "@rpath/Kit.framework/Kit", currentVersion: "1", compatVersion: "1", weak: false }];
		const target = (index: number) =>
			buildLibraryGraph(binaries, { libraries } as unknown as AnalysisResult, index).edges[0]?.target;
		expect([target(0), target(2)]).toEqual([host, embedded]);
	});
});
