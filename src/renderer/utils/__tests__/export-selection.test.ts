import { afterEach, beforeEach, describe, expect, it } from "bun:test";
import { isSectionExported, setSectionExported } from "../export-selection";

describe("export selection", () => {
	const original = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
	let stored: Map<string, string>;

	beforeEach(() => {
		stored = new Map();
		Object.defineProperty(globalThis, "localStorage", {
			configurable: true,
			value: {
				getItem: (key: string) => stored.get(key) ?? null,
				setItem: (key: string, value: string) => stored.set(key, value)
			}
		});
	});

	afterEach(() => {
		if (original) Object.defineProperty(globalThis, "localStorage", original);
		else Reflect.deleteProperty(globalThis, "localStorage");
	});

	it("includes every section until one is unticked", () => {
		expect(isSectionExported("strings")).toBe(true);
		setSectionExported("strings", false);
		expect(isSectionExported("strings")).toBe(false);
		expect(isSectionExported("symbols")).toBe(true);
	});

	it("keeps a section's setting while others change", () => {
		setSectionExported("hooks", false);
		setSectionExported("strings", false);
		setSectionExported("strings", true);
		expect(isSectionExported("hooks")).toBe(false);
		expect(isSectionExported("strings")).toBe(true);
	});

	it("includes everything when the stored value is unreadable", () => {
		for (const value of ["not json", "null", "{}"]) {
			setSectionExported("strings", false);
			for (const key of stored.keys()) stored.set(key, value);
			expect(isSectionExported("strings"), value).toBe(true);
		}
	});
});
