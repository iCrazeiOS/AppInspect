import { describe, expect, it } from "bun:test";
import { decodePunycode, encodePunycode } from "../swift-punycode";

describe("Swift Punycode", () => {
	it("round-trips names as swiftc 6.4 mangles them", () => {
		const names: Record<string, string> = {
			Café: "Caf_dma",
			日本語: "wgvHBaBBJe",
			A_é_: "A___cma",
			"𝔘ni🎉🎉": "ni_kBHAayAGea",
			Ünïcödé_Wörld: "ncd_Wrld_xxaHkrcvee",
			// Swift keeps the backticks of a raw identifier, which are not valid in a symbol
			"`1+é`": "1_bgaBDEGnJfad"
		};
		for (const [name, encoded] of Object.entries(names)) {
			expect(encodePunycode(name)).toBe(encoded);
			expect(decodePunycode(encoded)).toBe(name);
		}
	});
});
