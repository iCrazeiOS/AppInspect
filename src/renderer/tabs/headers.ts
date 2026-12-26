/**
 * Headers tab renderer — Mach-O header summary, load commands table, segments tree.
 */

import { CPU_SUBTYPE_X86_64_ALL, CPU_SUBTYPE_X86_ALL, CPU_TYPE_X86, CPU_TYPE_X86_64 } from "../../shared/arch";
import { decodeLCName } from "../../shared/macho";
import type { AnalysisResult, LoadCommand } from "../../shared/types";
import { buildCard, buildEmptyState, buildHint, buildKV, buildTag, buildTagList, caret } from "../components";
import { el } from "../utils/dom";
import { countTitle, formatCount, formatSize } from "../utils/format";
import { cpuSubtypeName, decodeCpuType, decodeFileType, hexStr } from "../utils/macho";

type HeadersData = AnalysisResult["headers"];

const MH_FLAGS: Record<number, string> = {
	1: "MH_NOUNDEFS",
	2: "MH_INCRLINK",
	4: "MH_DYLDLINK",
	8: "MH_BINDATLOAD",
	16: "MH_PREBOUND",
	32: "MH_SPLIT_SEGS",
	128: "MH_TWOLEVEL",
	256: "MH_FORCE_FLAT",
	512: "MH_NOMULTIDEFS",
	1024: "MH_NOFIXPREBINDING",
	2048: "MH_PREBINDABLE",
	4096: "MH_ALLMODSBOUND",
	8192: "MH_SUBSECTIONS_VIA_SYMBOLS",
	16384: "MH_CANONICAL",
	32768: "MH_WEAK_DEFINES",
	65536: "MH_BINDS_TO_WEAK",
	131072: "MH_ALLOW_STACK_EXECUTION",
	262144: "MH_ROOT_SAFE",
	524288: "MH_SETUID_SAFE",
	1048576: "MH_NO_REEXPORTED_DYLIBS",
	2097152: "MH_PIE",
	4194304: "MH_DEAD_STRIPPABLE_DYLIB",
	8388608: "MH_HAS_TLV_DESCRIPTORS",
	16777216: "MH_NO_HEAP_EXECUTION",
	33554432: "MH_APP_EXTENSION_SAFE"
};

function decodeCpuSubtype(cputype: number, cpusubtype: number): string {
	const sub = cpusubtype & 0x00ffffff;
	const name = cpuSubtypeName(cputype, cpusubtype);
	if (name) return name;
	if (sub === 0) return "ALL";
	if (cputype === CPU_TYPE_X86 && sub === CPU_SUBTYPE_X86_ALL) return "ALL";
	if (cputype === CPU_TYPE_X86_64 && sub === CPU_SUBTYPE_X86_64_ALL) return "ALL";
	return String(sub);
}

function decodeFlags(flags: number): string[] {
	const result: string[] = [];
	for (const [bit, name] of Object.entries(MH_FLAGS)) {
		if (flags & Number(bit)) result.push(name);
	}
	return result.length > 0 ? result : [`0x${flags.toString(16)}`];
}

function permStr(prot: number): string {
	const r = prot & 1 ? "r" : "-";
	const w = prot & 2 ? "w" : "-";
	const x = prot & 4 ? "x" : "-";
	return r + w + x;
}

// ── Load command detail extraction ──

function lcDetail(lc: LoadCommand): string {
	switch (lc.type) {
		case "segment":
			return lc.segment.name;
		case "dylib":
			return lc.library.name;
		case "symtab":
			return formatCount(lc.symtab.nsyms, "symbol");
		case "encryption_info":
			return `cryptid=${lc.encryption.cryptid}`;
		case "build_version":
			return `minos=${lc.buildVersion.minos} sdk=${lc.buildVersion.sdk}`;
		case "uuid":
			return lc.uuid;
		case "main":
			return `entry=0x${lc.entryoff.toString(16)}`;
		case "rpath":
			return lc.path;
		case "linker_option":
			return lc.options.join(" ");
		case "source_version":
			return lc.version;
		case "dyld_info":
			return `exports=${lc.exportSize}B bind=${lc.bindSize}B`;
		case "id_dylib":
			return `${lc.name} (${lc.currentVersion})`;
		case "generic":
			return "";
	}
}

// ── Cards ──

function buildLoadCommandsCard(loadCommands: LoadCommand[]): HTMLElement {
	const head = el("tr");
	for (const label of ["Type", "Size", "Details"]) head.appendChild(el("th", "heading", label));
	const thead = el("thead");
	thead.appendChild(head);

	const tbody = el("tbody");
	for (const lc of loadCommands) {
		const row = el("tr");
		row.append(
			el("td", undefined, decodeLCName(lc.cmd)),
			el("td", undefined, formatSize(lc.cmdsize)),
			el("td", undefined, lcDetail(lc))
		);
		tbody.appendChild(row);
	}

	const table = el("table", "hdr-table mono");
	table.append(thead, tbody);
	return buildCard(countTitle(loadCommands.length, "Load command"), table);
}

function buildSegmentsCard(loadCommands: LoadCommand[]): HTMLElement {
	const segments = loadCommands.flatMap((lc) => (lc.type === "segment" ? [lc.segment] : []));
	const nodes = segments.map((segment) => {
		const node = el("div", "mono");
		const toggle = el("span", "hdr-toggle", caret(false));
		const header = el("div", "hdr-segment");
		header.append(
			toggle,
			el("span", "hdr-segment-name", segment.name || "(unnamed)"),
			el(
				"span",
				"note mono spacer",
				`${formatSize(segment.filesize)} | offset ${hexStr(segment.fileoff)} | ${permStr(segment.initprot)}`
			)
		);

		const sections = el("div", "hdr-sections hidden");
		for (const section of segment.sections ?? []) {
			const row = el("div", "hdr-section");
			row.append(
				el("span", undefined, `${section.segname},${section.sectname}`),
				el("span", "note mono", `${formatSize(Number(section.size))} | offset ${hexStr(section.offset)}`)
			);
			sections.appendChild(row);
		}
		if (!segment.sections?.length) sections.appendChild(el("div", "note", "No sections"));

		header.addEventListener("click", () => {
			toggle.textContent = caret(!sections.classList.toggle("hidden"));
		});
		node.append(header, sections);
		return node;
	});
	return buildCard("Segments & sections", ...(nodes.length > 0 ? nodes : [buildHint("No segments found.")]));
}

// ── Main render ──

export function renderHeaders(container: HTMLElement, data: HeadersData | null): void {
	container.innerHTML = "";

	if (!data) {
		container.appendChild(buildEmptyState({ icon: "\u{1F4D1}", message: "No header data available." }));
		return;
	}

	const { machO, loadCommands } = data;
	const wrapper = el("div", "tab-view");
	wrapper.append(
		buildCard(
			"Mach-O header",
			buildKV("Magic", hexStr(machO.magic)),
			buildKV("CPU type", decodeCpuType(machO.cputype)),
			buildKV("CPU subtype", decodeCpuSubtype(machO.cputype, machO.cpusubtype)),
			buildKV("File type", decodeFileType(machO.filetype)),
			buildKV("Load commands", String(machO.ncmds)),
			buildKV("Size of commands", formatCount(machO.sizeofcmds, "byte")),
			buildKV("Flags", buildTagList(...decodeFlags(machO.flags).map((flag) => buildTag(flag, "accent"))))
		),
		buildLoadCommandsCard(loadCommands),
		buildSegmentsCard(loadCommands)
	);
	container.appendChild(wrapper);
}
