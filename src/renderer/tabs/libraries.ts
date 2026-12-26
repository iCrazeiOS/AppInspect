/**
 * Libraries tab renderer — linked libraries as a searchable list or a graph.
 */

import type { LinkedLibrary } from "../../shared/types";
import { buildEmptyState, buildStats, SearchTable, Segmented } from "../components";
import { getTabState, setTabState } from "../tab-state";
import { el } from "../utils/dom";
import { binaryLabel, plural } from "../utils/format";
import { mountGraphView } from "./graph";

type View = "list" | "graph";

/** Mounted graphs, kept so that switching view or binary doesn't rebuild the layout. */
const graphs = new Map<string, { element: HTMLElement; cleanup: () => void }>();

function classifyLibrary(name: string): "system" | "swift" | "embedded" {
	if (name.startsWith("/usr/lib/swift") || name.includes("libswift")) return "swift";
	if (name.startsWith("/") || name.startsWith("@rpath/libswift")) return "system";
	return "embedded";
}

function buildList(data: LinkedLibrary[], binaryCount: number, sessionId: string): HTMLElement {
	return new SearchTable({
		sessionId,
		section: "libraries",
		binaryCount,
		nouns: ["library", "libraries"],
		view: {
			columns: [
				{ key: "name", label: "Library name" },
				{ key: "currentVersion", label: "Version", width: "120px" },
				{ key: "type", label: "Type", width: "80px" }
			],
			storageKey: "cols:libraries",
			rows: data.map((lib) => ({
				name: lib.name.includes("@rpath") ? `\u26A0 ${lib.name}` : lib.name,
				currentVersion: lib.currentVersion ?? "",
				type: lib.weak ? "weak" : "strong"
			})),
			searchKeys: ["name"]
		},
		crossView: {
			columns: [
				{ key: "name", label: "Library name" },
				{ key: "binary", label: "Binary", width: "280px" }
			],
			toRow: ({ match, binaryName, binaryType }) => ({
				name: match,
				binary: binaryLabel(binaryName, binaryType)
			})
		}
	}).element;
}

function getGraph(sessionId: string): HTMLElement {
	const cached = graphs.get(sessionId);
	if (cached) return cached.element;
	const element = el("div", "fill");
	graphs.set(sessionId, { element, cleanup: mountGraphView(element, sessionId) });
	return element;
}

export function renderLibraries(
	container: HTMLElement,
	data: LinkedLibrary[] | null,
	binaryCount: number = 1,
	sessionId: string = ""
): void {
	container.innerHTML = "";

	if (!data || data.length === 0) {
		container.appendChild(buildEmptyState({ icon: "\u{1F4DA}", message: "No linked libraries found." }));
		return;
	}

	const counts = { system: 0, swift: 0, embedded: 0 };
	for (const lib of data) counts[classifyLibrary(lib.name)]++;

	const content = el("div", "fill");
	const show = (view: View): void => {
		setTabState(sessionId, "libraries", "view", view);
		content.replaceChildren(view === "graph" ? getGraph(sessionId) : buildList(data, binaryCount, sessionId));
	};
	const initial = getTabState<View>(sessionId, "libraries", "view") ?? "list";
	const views = new Segmented<View>(
		[
			{ value: "list", label: "List" },
			{ value: "graph", label: "Graph" }
		],
		initial,
		show
	);
	const toolbar = el("div", "toolbar");
	toolbar.appendChild(views.element);

	const wrapper = el("div", "tab-view tab-view--fill");
	wrapper.append(
		buildStats(
			{ value: data.length, label: plural(data.length, "Library", "Libraries") },
			{ value: counts.system, label: plural(counts.system, "System framework") },
			{ value: counts.swift, label: "Swift runtime" },
			{ value: counts.embedded, label: "Embedded" }
		),
		toolbar,
		content
	);
	container.appendChild(wrapper);
	show(initial);
}

/** Clean up the graph of a session (call when closing a file tab). */
export function cleanupLibrariesSession(sessionId: string): void {
	graphs.get(sessionId)?.cleanup();
	graphs.delete(sessionId);
}
