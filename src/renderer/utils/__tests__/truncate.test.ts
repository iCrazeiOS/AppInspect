import { describe, expect, it } from "bun:test";
import { fitMiddle } from "../truncate";

describe("fitMiddle", () => {
	const fit = (text: string, width: number) => fitMiddle(text, width, (part) => Array.from(part).length);

	it("keeps as much of the start and end as fits", () => {
		expect(fit("v1/Sample", 9)).toBe("v1/Sample");
		expect(fit("old/Frameworks/Sample", 11)).toBe("old/F\u2026ample");
		expect(fit("abcdef", 4)).toBe("a\u2026ef");
		expect(fit("abcdef", 0)).toBe("\u2026");
	});

	it("does not split characters outside the basic plane", () => {
		expect(fit("\u{1F4E6}\u{1F4E6}\u{1F4E6}\u{1F4E6}", 3)).toBe("\u{1F4E6}\u2026\u{1F4E6}");
	});
});
