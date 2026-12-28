/**
 * Objective-C tab: three-panel layout — class/category/protocol list on the left,
 * a member list (properties, instance variables, instance + class methods) in the
 * middle, and an inspector for the selected member on the right.
 */

import { declareVariable } from "../../shared/objc";
import type {
	ObjCCategory,
	ObjCClass,
	ObjCIvar,
	ObjCMetadata,
	ObjCMethod,
	ObjCProperty,
	ObjCProtocol
} from "../../shared/types";
import type { ContextMenuItem } from "../components";
import {
	buildButton,
	buildEmptyState,
	buildHint,
	buildKV,
	buildSearchToggle,
	buildStats,
	buildTag,
	buildTagList,
	CollapsibleList,
	caret,
	closeContextMenu,
	copyItems,
	SearchBar,
	SplitView,
	showContextMenu,
	TypeList
} from "../components";
import { showToast } from "../components/toast";
import { copyText } from "../utils/clipboard";
import { formatDeclaration } from "../utils/declaration";
import { el } from "../utils/dom";
import { countTitle, formatCount, plural } from "../utils/format";
import { highlightLogos, highlightObjC } from "../utils/highlight";
import { generateLogosHook, parseMethodSignature } from "../utils/logos-hook";
import { compileSearchMatcher } from "../utils/search-matcher";

/** What the member list shows. */
type Selection =
	| { kind: "class"; value: ObjCClass }
	| { kind: "category"; value: ObjCCategory }
	| { kind: "protocol"; value: ObjCProtocol };

type Member =
	| { kind: "property"; value: ObjCProperty }
	| { kind: "ivar"; value: ObjCIvar }
	| { kind: "method"; value: ObjCMethod };

interface MemberGroup {
	nouns: [singular: string, plural: string];
	members: Member[];
}

const LOGOS_HOOK_COLLAPSED_KEY = "appinspect:objc:logos-hook-collapsed";

function loadLogosHookCollapsed(): boolean {
	try {
		return localStorage.getItem(LOGOS_HOOK_COLLAPSED_KEY) === "true";
	} catch {
		return false;
	}
}

function saveLogosHookCollapsed(value: boolean): void {
	try {
		localStorage.setItem(LOGOS_HOOK_COLLAPSED_KEY, String(value));
	} catch {}
}

// ── Describing what is selected ──

function categoryName({ className, name }: ObjCCategory): string {
	return `${className} (${name})`;
}

function selectionName({ kind, value }: Selection): string {
	if (kind === "category") return categoryName(value);
	return kind === "protocol" ? `@protocol ${value.name}` : value.name;
}

/** The member as it would be declared in a header. */
function declaration({ kind, value }: Member): string {
	if (kind === "method") return value.signature || value.selector;
	const variable = `${declareVariable(value.type || "id", value.name)};`;
	if (kind === "ivar") return variable;
	const attributes = value.attributeList.length > 0 ? ` (${value.attributeList.join(", ")})` : "";
	return `@property${attributes} ${variable}`;
}

function copyMemberItems(member: Member): ContextMenuItem[] {
	const text = declaration(member);
	if (member.kind === "method") {
		return copyItems(
			["selector", parseMethodSignature(text) ? member.value.selector : undefined],
			["signature", text]
		);
	}
	return copyItems(
		["name", member.value.name],
		["declaration", formatDeclaration(text)],
		["attributes", member.kind === "property" ? member.value.attributes : undefined]
	);
}

function listMembers(selection: Selection): MemberGroup[] {
	const properties = (values: ObjCProperty[] = []): MemberGroup => ({
		nouns: ["Property", "Properties"],
		members: values.map((value) => ({ kind: "property", value }))
	});
	const methods = (noun: string, values: ObjCMethod[]): MemberGroup => ({
		nouns: [noun, `${noun}s`],
		members: values.map((value) => ({ kind: "method", value }))
	});

	if (selection.kind === "protocol") {
		const protocol = selection.value;
		return [
			properties(protocol.properties),
			methods("Required instance method", protocol.instanceMethods),
			methods("Required class method", protocol.classMethods),
			methods("Optional instance method", protocol.optionalInstanceMethods),
			methods("Optional class method", protocol.optionalClassMethods)
		];
	}
	const { value } = selection;
	const ivars = selection.kind === "class" ? (selection.value.ivars ?? []) : [];
	return [
		properties(value.properties),
		{
			nouns: ["Instance variable", "Instance variables"],
			members: ivars.map((ivar) => ({ kind: "ivar", value: ivar }))
		},
		methods(
			"Instance method",
			value.methods.filter((method) => !method._isClassMethod)
		),
		methods(
			"Class method",
			value.methods.filter((method) => method._isClassMethod)
		)
	];
}

// ── Main render ──

export function renderObjC(
	container: HTMLElement,
	data: ObjCMetadata,
	binaryCount: number = 1,
	sessionId: string = "",
	isBrowsingOthers = false
): void {
	closeContextMenu();
	container.innerHTML = "";

	const isEmpty = !data.classes.length && !data.categories.length && !data.protocols.length;
	if (isEmpty && !isBrowsingOthers) {
		container.appendChild(
			buildEmptyState({
				icon: "\u{1F3D7}",
				message: "No Objective-C classes, categories or protocols in this binary.",
				...(binaryCount > 1 && {
					action: {
						label: `Browse classes in all ${formatCount(binaryCount, "binary", "binaries")}`,
						onClick: () => renderObjC(container, data, binaryCount, sessionId, true)
					}
				})
			})
		);
		return;
	}

	const classes = [...data.classes].sort((a, b) => a.name.localeCompare(b.name));
	const categories = [...data.categories].sort((a, b) => categoryName(a).localeCompare(categoryName(b)));
	// A binary can define the same protocol more than once
	const protocolNames = [...new Set(data.protocols)].sort((a, b) => a.localeCompare(b));
	const classByName = new Map(classes.map((cls) => [cls.name, cls]));
	const protocolByName = new Map(data.protocolDetails.map((protocol) => [protocol.name, protocol]));

	let selection: Selection | null = null;
	let member: Member | null = null;
	/** Row of the selected member. */
	let memberRow: HTMLElement | null = null;
	const memberOfRow = new WeakMap<HTMLElement, Member>();
	/** Titles of member groups the user has closed, which stay closed for other classes. */
	const closedGroups = new Set<string>();

	// ── History ──
	const history: Selection[] = [];
	let historyIndex = -1;

	const isSame = (a: Selection | null | undefined, b: Selection): boolean => a?.value === b.value;

	function goTo(index: number): void {
		const target = history[index];
		if (!target) return;
		historyIndex = index;
		open(target, false);
	}

	const backBtn = buildButton("\u2039", () => goTo(historyIndex - 1), { variant: "icon", title: "Back" });
	const forwardBtn = buildButton("\u203A", () => goTo(historyIndex + 1), { variant: "icon", title: "Forward" });

	// ── Header ──
	const header = el("div", "toolbar");
	const actions = el("div", "toolbar spacer");
	actions.append(backBtn, forwardBtn);
	if (isEmpty) {
		header.appendChild(el("p", "note", "Classes of every binary. This one defines none."));
	} else {
		const methodCount = classes.reduce((sum, cls) => sum + cls.methods.length, 0);
		header.appendChild(
			buildStats(
				{ value: classes.length, label: plural(classes.length, "Class", "Classes") },
				{ value: categories.length, label: plural(categories.length, "Category", "Categories") },
				{ value: protocolNames.length, label: plural(protocolNames.length, "Protocol") },
				{ value: methodCount, label: plural(methodCount, "Method") }
			)
		);
		const exportBtn = buildButton(
			"Export headers",
			async () => {
				exportBtn.disabled = true;
				try {
					const result = await window.api.exportHeaders(sessionId);
					if (result.success) {
						showToast(
							`Exported ${formatCount(result.files ?? 0, "header file")} to ${result.path}`,
							"success"
						);
					}
				} catch (err) {
					console.error("[AppInspect] Header export failed:", err);
					showToast("Header export failed", "error");
				} finally {
					exportBtn.disabled = false;
				}
			},
			{
				variant: "accent",
				title: "Write .h files for every class, category, and protocol in this binary to a folder"
			}
		);
		actions.appendChild(exportBtn);
	}
	header.appendChild(actions);

	const split = new SplitView({ storageKey: "panels:classes:left", inspectorKey: "panels:classes:sidebar" });
	const wrapper = el("div", "tab-view tab-view--fill");
	wrapper.append(header, split.element);
	wrapper.addEventListener("mouseup", (event) => {
		// The back and forward buttons of a mouse
		if (event.button !== 3 && event.button !== 4) return;
		event.preventDefault();
		goTo(historyIndex + (event.button === 3 ? -1 : 1));
	});
	container.appendChild(wrapper);

	// ── Lists ──
	const classList = new TypeList<ObjCClass>(split.side, {
		sessionId,
		section: "objc",
		binaryCount,
		nouns: ["class", "classes"],
		items: classes,
		nameOf: (cls) => cls.name,
		renderRow: (cls) => el("div", undefined, cls.name),
		isShown: (cls, matches) => !matches || matches(cls.name),
		findResult: (result) => classByName.get(result.match),
		openPart: ({ match }) => openMethod(match),
		onSelect: (cls, isOpened) => show({ kind: "class", value: cls }, isOpened),
		onLeaveOtherBinaries: isEmpty ? () => renderObjC(container, data, binaryCount, sessionId) : undefined,
		isWide: true
	});

	const protocolList = new CollapsibleList<string>({
		title: countTitle(protocolNames.length, "Protocol"),
		items: protocolNames,
		nameOf: (name) => name,
		menuOf: (name) => copyItems(["protocol name", name]),
		onSelect: openProtocol
	});
	if (protocolNames.length > 0) split.side.appendChild(protocolList.element);

	const categoryList = new CollapsibleList<ObjCCategory>({
		title: countTitle(categories.length, "Category", "Categories"),
		items: categories,
		nameOf: categoryName,
		menuOf: (category) => copyItems(["class name", category.className], ["category name", category.name]),
		onSelect: (category) => open({ kind: "category", value: category })
	});
	if (categories.length > 0) split.side.appendChild(categoryList.element);

	// ── Member list ──
	let matches: ((value: string) => boolean) | null = null;
	let isSearchingAll = false;

	const memberSearch = new SearchBar((term, isRegex, caseSensitive) => {
		matches = compileSearchMatcher(term, isRegex, caseSensitive);
		renderDetail();
	});
	const scopeToggle = buildSearchToggle("All classes", "Search across all classes", () =>
		setSearchingAll(!isSearchingAll)
	);
	memberSearch.addToggle(scopeToggle);
	memberSearch.mount(split.main);

	const detail = el("div", "detail");
	split.main.appendChild(detail);

	function setSearchingAll(isAll: boolean): void {
		isSearchingAll = isAll;
		scopeToggle.classList.toggle("sb-toggle--active", isAll);
		renderDetail();
	}

	/** Go to a class, category or protocol, and mark it in its list. */
	function open(target: Selection, isNew = true): void {
		if (target.kind === "class") {
			if (isNew) {
				classList.reveal(target.value);
				return;
			}
			classList.highlight(target.value);
		}
		show(target, isNew);
	}

	/** Open the class or category of a method given as `-[Class method:]`, and select it. */
	function openMethod(name: string): boolean {
		const [, sign, className, categoryName, selector] = /^([-+])\[(\S+?)(?:\(([^)]*)\))? (.+)\]$/.exec(name) ?? [];
		if (!selector) return false;
		const isMethod = (method: ObjCMethod): boolean =>
			method.selector === selector && !!method._isClassMethod === (sign === "+");
		const cls = categoryName === undefined ? classByName.get(className!) : undefined;
		const category = categories.find(
			(item) => item.className === className && item.name === categoryName && item.methods.some(isMethod)
		);
		const method = (cls ?? category)?.methods.find(isMethod);
		if (!method) return false;
		if (cls) open({ kind: "class", value: cls });
		else {
			classList.leaveOtherBinaries();
			open({ kind: "category", value: category! });
		}
		memberSearch.setValue("", false);
		// After the tab's stored scroll has been restored
		requestAnimationFrame(() => {
			if (cls) classList.highlight(cls);
			const row = Array.from(detail.querySelectorAll<HTMLElement>(".detail-row")).find(
				(element) => memberOfRow.get(element)?.value === method
			);
			if (!row) return;
			selectMember({ kind: "method", value: method }, row);
			row.scrollIntoView({ block: "center" });
		});
		return true;
	}

	function openProtocol(name: string): void {
		const protocol = protocolByName.get(name);
		if (protocol) open({ kind: "protocol", value: protocol });
		// Conformed to, but declared in another binary
		else if (protocolNames.includes(name)) protocolList.select(name);
	}

	/** Show the members of something. `isOpened` adds it to the history. */
	function show(target: Selection, isOpened: boolean): void {
		if (isOpened && !isSame(history[historyIndex], target)) {
			history.splice(++historyIndex, history.length, target);
		}
		backBtn.disabled = historyIndex <= 0;
		forwardBtn.disabled = historyIndex >= history.length - 1;

		selection = target;
		if (target.kind !== "class") classList.highlight(null);
		protocolList.select(target.kind === "protocol" ? target.value.name : null);
		categoryList.select(target.kind === "category" ? target.value : null);
		selectMember(null, null);
		// Return from the results of searching every class
		if (isSearchingAll && matches) {
			isSearchingAll = false;
			scopeToggle.classList.remove("sb-toggle--active");
			memberSearch.setValue("", false);
		} else {
			renderDetail();
		}
		detail.scrollTop = 0;
	}

	function isShown(item: Member): boolean {
		if (!matches || matches(declaration(item))) return true;
		return item.kind !== "method" && matches(item.value.name);
	}

	function buildMemberRow(item: Member, onSelect: (row: HTMLElement) => void): HTMLElement {
		const row = el("li", "detail-row mono");
		const text = declaration(item);
		memberOfRow.set(row, item);
		row.innerHTML = highlightObjC(text);
		row.title = item.kind === "ivar" ? `${text}  // offset ${item.value.offset}` : text;
		if (item.value === member?.value) {
			memberRow = row;
			row.classList.add("detail-row--selected");
		}
		row.addEventListener("click", () => onSelect(row));
		row.addEventListener("contextmenu", (event) => showContextMenu(event, copyMemberItems(item)));
		return row;
	}

	/** A group that a click on its title closes. */
	function buildGroup(name: string, title: string, content: HTMLElement): HTMLElement[] {
		const heading = el("button", "detail-group heading");
		heading.type = "button";
		const update = (): void => {
			const isOpen = !closedGroups.has(name);
			heading.textContent = `${caret(isOpen)} ${title}`;
			heading.setAttribute("aria-expanded", String(isOpen));
			content.classList.toggle("hidden", !isOpen);
		};
		heading.addEventListener("click", () => {
			if (!closedGroups.delete(name)) closedGroups.add(name);
			update();
		});
		update();
		return [heading, content];
	}

	function showMemberCount(shown: number, total: number): void {
		memberSearch.updateCount(shown, total, plural(total, "member"));
	}

	function renderDetail(): void {
		if (isSearchingAll && matches) {
			renderAllMatches();
			return;
		}
		if (!selection) {
			showMemberCount(0, 0);
			detail.replaceChildren(buildHint("Select a class to view its members."));
			return;
		}

		const { kind, value } = selection;
		const heading = el("h3", "detail-name mono", selectionName(selection));
		if (kind === "class" && value.superclass) {
			heading.append(" : ");
			const superclass = classByName.get(value.superclass);
			if (superclass) {
				const link = el("button", "link", value.superclass);
				link.type = "button";
				link.title = `Select ${value.superclass}`;
				link.addEventListener("click", () => open({ kind: "class", value: superclass }));
				heading.appendChild(link);
			} else {
				heading.append(value.superclass);
			}
		}
		detail.replaceChildren(heading);

		const protocols = value.protocols ?? [];
		if (protocols.length > 0) {
			const tags = protocols.map((name) => {
				const tag = buildTag(name, "accent");
				tag.classList.add("tag--clickable");
				tag.title = `View ${name}`;
				tag.addEventListener("click", () => openProtocol(name));
				tag.addEventListener("contextmenu", (event) =>
					showContextMenu(event, copyItems(["protocol name", name]))
				);
				return tag;
			});
			detail.append(...buildGroup("Conforms to", `Conforms to (${protocols.length})`, buildTagList(...tags)));
		}

		let shown = 0;
		let total = 0;
		for (const { nouns, members } of listMembers(selection)) {
			const found = members.filter(isShown);
			shown += found.length;
			total += members.length;
			if (found.length === 0) continue;
			const list = el("ul", "detail-list");
			list.append(...found.map((item) => buildMemberRow(item, (row) => selectMember(item, row))));
			detail.append(...buildGroup(nouns[1], countTitle(found.length, ...nouns), list));
		}
		showMemberCount(shown, total);
		if (shown === 0) {
			detail.appendChild(buildHint(total > 0 ? "Nothing matches the search." : `This ${kind} has no members.`));
		}
	}

	/** The members of every class that match the search. */
	function renderAllMatches(): void {
		let shown = 0;
		let total = 0;
		detail.replaceChildren();
		for (const cls of classes) {
			const members = listMembers({ kind: "class", value: cls }).flatMap((group) => group.members);
			const found = members.filter(isShown);
			shown += found.length;
			total += members.length;
			if (found.length === 0) continue;

			const title = el("button", "detail-group link mono", cls.name);
			title.type = "button";
			title.addEventListener("click", () => open({ kind: "class", value: cls }));
			const list = el("ul", "detail-list");
			list.append(
				...found.map((item) =>
					buildMemberRow(item, (row) => {
						// Keep the results, but show whose member it is
						selection = { kind: "class", value: cls };
						classList.highlight(cls);
						protocolList.select(null);
						categoryList.select(null);
						selectMember(item, row);
					})
				)
			);
			detail.append(title, list);
		}
		showMemberCount(shown, total);
		if (shown === 0) detail.appendChild(buildHint("Nothing matches the search."));
	}

	// ── Inspector ──
	function selectMember(item: Member | null, row: HTMLElement | null): void {
		memberRow?.classList.remove("detail-row--selected");
		member = item;
		memberRow = row;
		memberRow?.classList.add("detail-row--selected");
		split.setInspector(item && selection ? buildInspector(selection, item) : null);
	}

	function buildInspector(owner: Selection, item: Member): HTMLElement {
		const root = el("div", "inspector");
		const title = el("div", "inspector-title");
		const close = el("button", "close-btn", "\u00D7");
		close.type = "button";
		close.title = "Close";
		close.addEventListener("click", () => selectMember(null, null));
		title.append(el("span", "detail-name mono", selectionName(owner)), close);

		const code = el("div", "code inspector-declaration");
		code.innerHTML = highlightObjC(formatDeclaration(declaration(item)));
		root.append(title, code);

		const facts: HTMLElement[] = [];
		if (item.kind === "ivar") {
			facts.push(buildKV("Offset", `${item.value.offset} (0x${item.value.offset.toString(16)})`));
		} else if (item.kind === "property" && item.value.ivar) {
			facts.push(buildKV("Backing ivar", item.value.ivar));
		}
		if (facts.length > 0) {
			const body = el("div", "card-body inspector-facts");
			body.append(...facts);
			root.appendChild(body);
		}

		const ownerItem =
			owner.kind === "protocol"
				? copyItems(["protocol name", owner.value.name])
				: copyItems(["class name", owner.kind === "class" ? owner.value.name : owner.value.className]);
		const actions = el("div", "toolbar inspector-actions");
		for (const { label, action } of [...ownerItem, ...copyMemberItems(item)]) {
			actions.appendChild(buildButton(label, action));
		}
		root.appendChild(actions);

		if (item.kind === "method" && owner.kind !== "protocol") {
			const className = owner.kind === "class" ? owner.value.name : owner.value.className;
			root.append(...buildLogosHook(className, item.value));
		}
		return root;
	}

	function buildLogosHook(className: string, method: ObjCMethod): HTMLElement[] {
		const parsed = parseMethodSignature(method.signature);
		if (!parsed) return [];
		const title = el("button", "detail-group heading");
		title.type = "button";
		// A signature that lost an argument (vector types have no encoding) spells another selector
		const hook = parsed.selector === method.selector ? generateLogosHook(className, parsed) : null;
		const body: HTMLElement[] = [];
		if (hook) {
			const code = el("pre", "code inspector-hook");
			code.innerHTML = highlightLogos(hook);
			body.push(
				code,
				buildButton("Copy Logos hook", () => copyText(hook, "Copied Logos hook"), { variant: "accent" })
			);
		} else {
			body.push(
				el(
					"p",
					"note",
					"Not available: the binary does not record the full type of an argument or return value."
				)
			);
		}
		let collapsed = loadLogosHookCollapsed();
		const update = (): void => {
			title.textContent = `${caret(!collapsed)} Logos hook`;
			title.setAttribute("aria-expanded", String(!collapsed));
			for (const child of body) child.classList.toggle("hidden", collapsed);
		};
		title.addEventListener("click", () => {
			collapsed = !collapsed;
			saveLogosHookCollapsed(collapsed);
			update();
		});
		update();
		return [title, ...body];
	}

	backBtn.disabled = true;
	forwardBtn.disabled = true;
	renderDetail();
	classList.start();
}
