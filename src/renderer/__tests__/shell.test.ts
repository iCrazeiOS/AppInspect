/**
 * The window around the tabs, driven through the page the way a user would: opening, switching and
 * closing files, and switching binary, architecture and section.
 */

import { afterAll, beforeAll, beforeEach, describe, expect, it } from "bun:test";
import { readFileSync } from "node:fs";
import path from "node:path";
import { GlobalRegistrator } from "@happy-dom/global-registrator";
import { CPU_TYPE_ARM64, CPU_TYPE_X86_64 } from "../../shared/arch";
import { type AnalysisSummary, type DeferredProgressPayload, SECTION_NAMES } from "../../shared/ipc-types";
import type { AppInspectAPI } from "../global";
import { registerNavigationHost } from "../navigation";

const ARCHS = [
	{ cputype: CPU_TYPE_X86_64, cpusubtype: 3, offset: 0x1000, size: 2048, align: 12 },
	{ cputype: CPU_TYPE_ARM64, cpusubtype: 0, offset: 0x2000, size: 1024, align: 12 }
];

interface Options {
	/** What a dyld_shared_cache offers. */
	images?: string[];
	binaries?: string[];
	arch?: number;
	encrypted?: boolean;
	hidden?: string[];
	errors?: AnalysisSummary["errors"];
}

function summary(
	filePath: string,
	{ images, binaries = images ?? ["App"], arch = 1, encrypted, hidden = [], errors = [] }: Options = {}
) {
	const { cputype, cpusubtype } = ARCHS[arch]!;
	return {
		overview: {
			sourceType: images ? "dyldcache" : "app",
			filePath,
			header: { cputype, cpusubtype, filetype: 2 },
			fatArchs: ARCHS,
			hardening: { pie: true, arc: true, stackCanaries: true, encrypted: encrypted === true, stripped: true },
			ipa: {
				appName: "App",
				bundlePath: "",
				binaries: binaries.map((name) => ({ name, path: name, type: "main", size: 10 }))
			}
		},
		headers: {
			machO: {},
			fatArchs: ARCHS,
			loadCommands: [
				{
					type: "segment",
					segment: { segname: "__TEXT", fileoff: 0, filesize: 0x200, sections: [] }
				}
			]
		},
		hooks: { frameworks: [], targetBundles: [], hookedClasses: [], hookSymbols: [] },
		electron: null,
		errors,
		availableSections: Object.fromEntries(SECTION_NAMES.map((name) => [name, !hidden.includes(name)]))
	} as unknown as AnalysisSummary;
}

const calls: unknown[][] = [];
/** Answers of the main process, by file. */
let results: Record<string, Options | Error>;
let answerBinary: (index: number, cpuType?: number) => AnalysisSummary | null | Promise<AnalysisSummary | null>;
let sendDeferred: (data: DeferredProgressPayload) => void;
let nextFile = "";
let stringReferences: Awaited<ReturnType<AppInspectAPI["getStringReferences"]>> = {
	functions: [],
	byOffset: new Map()
};

const api = {
	listCacheImages: async (file) => (results[file] as Options).images ?? null,
	analyseFile: async (file, images) => {
		const options = results[file];
		if (options instanceof Error) return null;
		if (images) calls.push(["analyseFile", file, images]);
		return { sessionId: file, result: summary(file, images ? { ...options, images } : options) };
	},
	analyseBinary: async (...args) => {
		calls.push(["analyseBinary", ...args]);
		return answerBinary(args[1], args[2]);
	},
	getSectionData: async (sessionId, section) => {
		calls.push(["getSectionData", sessionId, section]);
		if (section === "strings") {
			const strings = [{ value: `string of ${sessionId}`, sectionSource: "__cstring", offset: 1 }];
			return [JSON.stringify({ section, data: { binary: strings, localisation: [] } })];
		}
		if (section === "security") {
			return [
				JSON.stringify({
					section,
					data: { findings: [], hardening: summary(sessionId).overview.hardening }
				})
			];
		}
		if (section === "overview") {
			const { overview, hooks, electron } = summary(sessionId);
			return [JSON.stringify({ section, data: { ...overview, hooks, electron } })];
		}
		return null;
	},
	getEndpoints: async () => [],
	getStringReferences: async () => stringReferences,
	readHex: async (_sessionId, offset, length) => ({
		offset,
		length,
		data: Array.from({ length }, (_, i) => (offset + i) & 0xff),
		fileSize: 0x200
	}),
	searchHex: async () => ({ matches: [] }),
	closeSession: async (sessionId) => {
		calls.push(["closeSession", sessionId]);
	},
	openFilePicker: async () => nextFile,
	getSettings: async () => ({ scanAllBinaries: false, maxBundleSizeMB: 200, maxFileSizeMB: 50 }),
	onDeferredProgress: (callback) => {
		sendDeferred = callback;
	},
	onProgress: () => {},
	onComplete: () => {},
	onError: () => {},
	onCloseActiveTab: () => {},
	onOpenFile: () => {},
	onOpenFolder: () => {}
} as Partial<AppInspectAPI> as AppInspectAPI;

const $ = <T extends HTMLElement>(selector: string) => document.querySelector(selector) as T;
const settle = () => new Promise((resolve) => setTimeout(resolve, 5));
const isShown = (selector: string) => !$(selector).classList.contains("hidden");
const openTabs = () => Array.from(document.querySelectorAll(".file-tab")) as HTMLElement[];

async function open(file: string): Promise<void> {
	nextFile = file;
	$("#btn-open-ipa").click();
	await settle();
}

async function showSection(tab: string): Promise<void> {
	$(`.tab-btn[data-tab="${tab}"]`).click();
	await settle();
}

async function choose(dropdown: "binary" | "arch", index: number): Promise<void> {
	const select = $<HTMLSelectElement>(`#${dropdown}-dropdown`);
	select.value = String(index);
	select.dispatchEvent(new Event("change"));
	await settle();
}

const chosen = (dropdown: "binary" | "arch") => $<HTMLSelectElement>(`#${dropdown}-dropdown`).value;

beforeAll(async () => {
	GlobalRegistrator.register();
	const html = readFileSync(path.join(import.meta.dir, "..", "index.html"), "utf8");
	document.body.innerHTML = /<body>([\s\S]*)<script/.exec(html)![1]!;
	// Not part of happy-dom
	HTMLElement.prototype.hidePopover ??= () => {};
	window.api = api;
	await import("../index");
	await settle();
});

afterAll(() => {
	registerNavigationHost(null);
	GlobalRegistrator.unregister();
});

beforeEach(async () => {
	for (const tab of openTabs()) tab.querySelector<HTMLElement>(".close-btn")!.click();
	await settle();
	calls.length = 0;
	results = { "/a": { binaries: ["Main", "Kit"] }, "/b": {} };
	stringReferences = { functions: [], byOffset: new Map() };
	answerBinary = (index, cpuType) =>
		summary("/a", { binaries: ["Main", "Kit"], arch: cpuType === CPU_TYPE_X86_64 ? 0 : 1, hidden: [`${index}`] });
});

describe("opening and closing files", () => {
	it("shows the overview with the selectors that apply", async () => {
		await open("/a");
		expect(isShown("#tab-content")).toBe(true);
		expect($("#tab-overview").textContent).toContain("Binary hardening");
		expect([isShown("#binary-selector"), isShown("#arch-selector")]).toEqual([true, true]);
		// The analysed slice, which is not the first
		expect(chosen("arch")).toBe("1");

		await open("/b");
		expect([isShown("#binary-selector"), isShown("#arch-selector")]).toEqual([false, true]);
	});

	it("goes back to the start screen when the analysis fails or the last file closes", async () => {
		results["/bad"] = new Error("unreadable");
		await open("/bad");
		expect(isShown("#empty-state")).toBe(true);

		await open("/a");
		openTabs()[1]!.querySelector<HTMLElement>(".close-btn")!.click();
		openTabs()[0]!.querySelector<HTMLElement>(".close-btn")!.click();
		expect(calls.filter(([name]) => name === "closeSession")).toEqual([
			["closeSession", "/a"],
			["closeSession", "/bad"]
		]);
		expect([isShown("#empty-state"), isShown("#sidebar-footer")]).toEqual([true, false]);
	});

	it("ignores what comes in for a tab that was closed, also when its file is open again", async () => {
		const { analyseFile, getSectionData } = api;
		const isLoading = () => isShown("#loading-screen") && isShown(".file-tab-loading");
		const close = () => openTabs()[0]!.querySelector<HTMLElement>(".close-btn")!.click();
		const answers: ((answer: Awaited<ReturnType<typeof analyseFile>>) => void)[] = [];
		api.analyseFile = () => new Promise((resolve) => answers.push(resolve));
		try {
			for (const answer of [{ sessionId: "/a", result: summary("/a") }, null]) {
				answers.length = 0;
				await open("/a");
				close();
				await open("/a");
				expect(isLoading()).toBe(true);
				answers[0]!(answer);
				await settle();
				expect(isLoading()).toBe(true);
				answers[1]!({ sessionId: "/a", result: summary("/a") });
				await settle();
				expect(isShown("#tab-content")).toBe(true);
				close();
			}

			// The same goes for its sections
			api.analyseFile = analyseFile;
			let answerSection = () => {};
			api.getSectionData = (...args) =>
				new Promise((resolve) => {
					answerSection = () => resolve(getSectionData(...args));
				});
			await open("/a");
			await showSection("strings");
			close();
			await open("/a");
			answerSection();
			await settle();
			expect($("#tab-strings").childElementCount).toBe(0);
		} finally {
			Object.assign(api, { analyseFile, getSectionData });
		}
	});

	it("keeps each file's section and content while another is shown", async () => {
		await open("/a");
		await showSection("strings");
		await open("/b");
		expect(isShown("#tab-overview")).toBe(true);
		expect($("#tab-strings").childElementCount).toBe(0);

		openTabs()[0]!.click();
		await settle();
		expect(isShown("#tab-strings")).toBe(true);
		expect($("#tab-strings").childElementCount).toBeGreaterThan(0);
		expect(calls.filter(([, , section]) => section === "strings")).toHaveLength(1);
	});
});

describe("choosing images of a dyld_shared_cache", () => {
	const button = (label: string) =>
		Array.from(document.querySelectorAll<HTMLButtonElement>("dialog .btn")).find((b) => b.textContent === label)!;
	const row = (image: string) => $(`dialog .dt-row:has([title="${image}"])`);
	const labels = () => Array.from(document.querySelectorAll("#binary-dropdown option")).map((o) => o.textContent);
	const analysed = () => calls.filter(([name]) => name === "analyseFile").map(([, , images]) => images);

	beforeEach(() => {
		results["/cache"] = { images: ["/usr/lib/a", "/usr/lib/b", "/usr/lib/c"] };
	});

	it("opens those chosen, and others later", async () => {
		await open("/cache");
		expect(analysed()).toEqual([]);
		expect(button("Open").disabled).toBe(true);
		const cells = Array.from(row("/usr/lib/c").querySelectorAll(".dt-cell")).map((cell) => cell.textContent);
		expect(cells).toEqual(["c", "/usr/lib/c"]);
		row("/usr/lib/c").click();
		row("/usr/lib/a").click();
		button("Open 2 images").click();
		await settle();
		expect(analysed()).toEqual([["/usr/lib/a", "/usr/lib/c"]]);
		expect([isShown("#tab-content"), isShown("#btn-choose-images")]).toEqual([true, true]);
		expect(labels()).toEqual(["/usr/lib/a", "/usr/lib/c"]);

		$("#btn-choose-images").click();
		await settle();
		row("/usr/lib/a").click();
		button("Open 1 image").click();
		await settle();
		expect(analysed()[1]).toEqual(["/usr/lib/c"]);
		expect(openTabs()).toHaveLength(1);

		await open("/b");
		expect(isShown("#btn-choose-images")).toBe(false);
	});

	it("closes the tab again when cancelled, but not one with images", async () => {
		await open("/cache");
		button("Cancel").click();
		await settle();
		expect([openTabs().length, isShown("#empty-state")]).toEqual([0, true]);

		await open("/cache");
		row("/usr/lib/b").click();
		button("Open 1 image").click();
		await settle();
		$("#btn-choose-images").click();
		await settle();
		button("Cancel").click();
		await settle();
		expect(analysed()).toEqual([["/usr/lib/b"]]);
		expect(openTabs()).toHaveLength(1);
	});
});

describe("sections", () => {
	it("hides those without data, and shows the overview instead of one that disappears", async () => {
		await open("/a");
		await showSection("symbols");
		answerBinary = () => summary("/a", { binaries: ["Main", "Kit"], hidden: ["symbols"] });
		await choose("binary", 1);
		expect(isShown('.tab-btn[data-tab="symbols"]')).toBe(false);
		expect(isShown("#tab-overview")).toBe(true);
	});

	it("warns about an encrypted binary until dismissed", async () => {
		results["/a"] = { encrypted: true };
		await open("/a");
		expect(isShown("#encryption-banner")).toBe(true);
		$("#encryption-banner .close-btn").click();
		expect(isShown("#encryption-banner")).toBe(false);
	});
});

describe("switching binary and architecture", () => {
	it("analyses a binary once and shows its slice", async () => {
		await open("/a");
		await choose("arch", 0);
		expect(chosen("arch")).toBe("0");
		calls.length = 0;
		// The main process stays on the chosen architecture
		answerBinary = () => summary("/a", { binaries: ["Main", "Kit"], arch: 0 });
		await choose("binary", 1);
		expect(calls.filter(([name]) => name === "analyseBinary")).toEqual([["analyseBinary", "/a", 1]]);
		expect([chosen("binary"), chosen("arch")]).toEqual(["1", "0"]);
	});

	it("loads the current section again", async () => {
		await open("/a");
		await showSection("strings");
		calls.length = 0;
		await choose("arch", 0);
		expect(calls).toEqual([
			["analyseBinary", "/a", 0, CPU_TYPE_X86_64, 3],
			["getSectionData", "/a", "strings"]
		]);
	});

	it("stays on the previous choice when the switch fails", async () => {
		await open("/a");
		answerBinary = () => null;
		await choose("binary", 1);
		await choose("arch", 0);
		expect([chosen("binary"), chosen("arch")]).toEqual(["0", "1"]);
		expect(document.getElementById("binary-loading-overlay")).toBeNull();
	});

	it("applies to the file it was started for", async () => {
		await open("/a");
		let finish: (result: AnalysisSummary) => void = () => {};
		answerBinary = () => new Promise((resolve) => (finish = resolve));
		await choose("binary", 1);
		expect(document.getElementById("binary-loading-overlay")).not.toBeNull();

		await open("/b");
		expect(document.getElementById("binary-loading-overlay")).toBeNull();
		finish(summary("/a", { binaries: ["Main", "Kit"], arch: 0 }));
		await settle();
		expect([isShown("#binary-selector"), chosen("arch")]).toEqual([false, "1"]);

		openTabs()[0]!.click();
		await settle();
		expect([chosen("binary"), chosen("arch")]).toEqual(["1", "0"]);
	});
});

describe("what could not be read", () => {
	const failure = { message: "Symbols could not be read", detail: "Out of bounds", sections: ["symbols" as const] };

	it("is said above the section it is for, and nowhere else", async () => {
		results = { "/damaged": { errors: [failure] }, "/fine": {} };
		await open("/damaged");
		expect($("#failure-banner")).toBeNull();
		await showSection("symbols");
		expect($("#failure-banner").textContent).toContain("Symbols could not be read. Out of bounds");
		await open("/fine");
		await showSection("symbols");
		expect($("#failure-banner")).toBeNull();
	});

	it("keeps an empty section listed, without claiming that the file has nothing of the kind", async () => {
		const lost = { ...failure, sections: ["security" as const] };
		results = { "/damaged": { errors: [lost], hidden: ["security", "swift"] } };
		await open("/damaged");
		expect(isShown('.tab-btn[data-tab="security"]')).toBe(true);
		expect(isShown('.tab-btn[data-tab="swift"]')).toBe(false);
		await showSection("security");
		expect($("#tab-security").textContent).toContain("could not be read");
	});

	it("appears when the scan in the background fails", async () => {
		results = { "/late": {} };
		await open("/late");
		await showSection("strings");
		const errors = [{ ...failure, message: "Short strings could not be read", sections: ["strings" as const] }];
		sendDeferred({ sessionId: "/late", phase: "", percent: 100, strings: [], sections: [], done: true, errors });
		expect($("#failure-banner").textContent).toContain("Short strings could not be read");
	});
});

describe("opening a function from the strings table", () => {
	it("selects the first bytes of a function without a symbol in Hex", async () => {
		stringReferences = {
			functions: [{ name: "sub_100000024", offset: 0x24 }],
			byOffset: new Map([[1, [0]]])
		};
		await open("/a");
		await showSection("strings");
		await settle();

		const link = Array.from(document.querySelectorAll<HTMLButtonElement>("#tab-strings button.link")).find(
			(button) => button.textContent === "sub_100000024"
		);
		expect(link).toBeDefined();
		link!.click();
		await settle();
		await new Promise((resolve) => setTimeout(resolve, 30));

		expect(isShown("#tab-hex")).toBe(true);
		const selected = Array.from(
			document.querySelectorAll<HTMLElement>("#tab-hex .hv-hex-byte.hv-byte--selected")
		).map((byte) => byte.textContent);
		expect(selected).toEqual(["24", "25", "26", "27"]);
	});
});

describe("strings found in the background", () => {
	const update = (done: boolean): DeferredProgressPayload => ({
		sessionId: "/a",
		phase: "Scanning inline strings...",
		percent: done ? 100 : 40,
		strings: [],
		sections: done ? ["security", "hooks", "overview"] : [],
		done
	});

	it("show progress, then reload the sections that depend on them", async () => {
		await open("/a");
		await showSection("security");
		sendDeferred(update(false));
		expect([isShown("#deferred-banner"), $("#deferred-banner-percent").textContent]).toEqual([true, "40%"]);
		await showSection("libraries");
		expect(isShown("#deferred-banner")).toBe(false);
		await showSection("security");

		calls.length = 0;
		sendDeferred(update(true));
		await settle();
		expect(isShown("#deferred-banner")).toBe(false);
		expect(calls).toEqual([["getSectionData", "/a", "security"]]);
		await showSection("overview");
		expect(calls).toContainEqual(["getSectionData", "/a", "overview"]);
	});
});
