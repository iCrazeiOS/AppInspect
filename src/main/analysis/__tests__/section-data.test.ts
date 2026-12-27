import { describe, expect, it } from "bun:test";
import type { AnalysisResult } from "../../../shared/types";
import { getSectionData } from "../section-data";

describe("getSectionData", () => {
	it("returns parsed entitlements alongside the raw XML blob", () => {
		const cached = {
			entitlements: [
				{ key: "get-task-allow", value: true },
				{ key: "__proto__", value: { polluted: true } }
			],
			entitlementsRaw: '<?xml version="1.0"?><plist><dict/></plist>'
		} as unknown as AnalysisResult;

		const section = getSectionData(cached, "entitlements");

		expect(section.raw).toBe('<?xml version="1.0"?><plist><dict/></plist>');
		expect(section.entries["get-task-allow"]).toBe(true);
		expect(Object.getPrototypeOf(section.entries)).toBeNull();
		expect(({} as Record<string, unknown>).polluted).toBeUndefined();
	});
});
