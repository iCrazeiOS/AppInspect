/**
 * Objective-C header export
 *
 * Generates standalone .h files from decoded class and protocol metadata.
 * Files are written flat into the user-selected directory.
 */

import { declareVariable } from "../../shared/objc";
import type { ObjCCategory, ObjCClass, ObjCIvar, ObjCMethod, ObjCProperty, ObjCProtocol } from "../../shared/types";

export interface HeaderExportInput {
	classes: ObjCClass[];
	categories?: ObjCCategory[];
	protocols: string[];
	protocolDetails: ObjCProtocol[];
	/** Binary name shown in the generated file banners. */
	binaryName?: string;
}

export interface HeaderFile {
	name: string;
	content: string;
}

/** Encodings name the tag of NSRange, which source code has to spell `struct _NSRange`. */
function sourceSpelling(declaration: string): string {
	return declaration.replace(/(?:\bstruct )?\b_NSRange\b/g, "NSRange");
}

/** Method signatures can be decorated with a trailing semicolon after enrichment. */
function methodDeclaration(method: ObjCMethod): string | null {
	// A method whose selector was never recovered (shared-cache selector pool absent)
	// can't be written as a valid declaration — its signature is only a decoded prototype.
	const selector = method.selector?.trim();
	// Neither can `.cxx_destruct` and `.cxx_construct`, which the compiler generates.
	if (!selector || selector.startsWith(".")) return null;
	const signature = (method.signature || selector).trim();
	const declaration = /^[-+]/.test(signature) ? signature : `-(id)${selector}`;
	return `${sourceSpelling(declaration.replace(/;\s*$/, "").trim())};`;
}

/** Declare `name` with its decoded type, which is empty when the encoding was not recovered. */
function typedName(type: string, name: string): string {
	return declareVariable(sourceSpelling(type.trim()) || "id", name);
}

/**
 * Render declarations with their trailing `// comment` aligned to the longest declaration
 * that carries one. Declarations without a comment are emitted as-is (no trailing padding).
 */
function withAlignedComments(entries: { decl: string; comment?: string }[]): string[] {
	const commented = entries.filter((e) => e.comment);
	const width = commented.length > 0 ? Math.max(...commented.map((e) => e.decl.length)) : 0;
	return entries.map((e) => (e.comment ? `${e.decl.padEnd(width)}  // ${e.comment}` : e.decl));
}

/** `@property (attrs) Type name;` */
function propertyDeclaration(property: ObjCProperty): string {
	// `@dynamic` belongs to the implementation
	const attributes = property.attributeList.filter((attribute) => attribute !== "dynamic");
	const attrs = attributes.length > 0 ? ` (${attributes.join(", ")})` : "";
	return `@property${attrs} ${typedName(property.type, property.name)};`;
}

/** Sorted, de-duplicated property declarations, each annotated with its backing ivar. */
function propertyDeclarations(properties: ObjCProperty[] | undefined): string[] {
	const seen = new Set<string>();
	const entries: { decl: string; comment?: string }[] = [];
	for (const property of properties ?? []) {
		if (!property.name) continue;
		const decl = propertyDeclaration(property);
		if (seen.has(decl)) continue;
		seen.add(decl);
		entries.push({ decl, comment: property.ivar ? `ivar: ${property.ivar}` : undefined });
	}
	entries.sort((a, b) => a.decl.localeCompare(b.decl));
	return withAlignedComments(entries);
}

/** Ivar block lines (`Type _name;  // offset: +0xN`) wrapped in braces, or [] when none. */
function ivarBlock(ivars: ObjCIvar[] | undefined): string[] {
	const seen = new Set<string>();
	const entries: { decl: string; comment?: string }[] = [];
	for (const ivar of ivars ?? []) {
		if (!ivar.name) continue;
		const decl = `    ${typedName(ivar.type, ivar.name)};`;
		if (seen.has(decl)) continue;
		seen.add(decl);
		entries.push({ decl, comment: `offset: +0x${ivar.offset.toString(16)}` });
	}
	if (entries.length === 0) return [];
	return ["{", ...withAlignedComments(entries), "}"];
}

/** Sorted, de-duplicated method declarations, split into class (+) and instance (-). */
function splitMethodDeclarations(methods: ObjCMethod[] | undefined): {
	classMethods: string[];
	instanceMethods: string[];
} {
	const seen = new Set<string>();
	const classMethods: string[] = [];
	const instanceMethods: string[] = [];
	for (const method of methods ?? []) {
		const declaration = methodDeclaration(method);
		if (!declaration || seen.has(declaration)) continue;
		seen.add(declaration);
		(declaration.startsWith("+") ? classMethods : instanceMethods).push(declaration);
	}
	classMethods.sort((a, b) => a.localeCompare(b));
	instanceMethods.sort((a, b) => a.localeCompare(b));
	return { classMethods, instanceMethods };
}

/** Sorted, de-duplicated method declarations (class methods first, then instance). */
function methodDeclarations(methods: ObjCMethod[] | undefined): string[] {
	const { classMethods, instanceMethods } = splitMethodDeclarations(methods);
	return [...classMethods, ...instanceMethods];
}

function sanitiseFileName(name: string): string {
	// "+" is kept so categories export as the class-dump "Class+Category.h" form.
	const safe = name.replace(/[^A-Za-z0-9_.+-]/g, "_");
	return safe || "Unnamed";
}

function banner(fileName: string, binaryName?: string): string[] {
	const lines = ["//", `//  ${fileName}`, "//  Generated by AppInspect"];
	if (binaryName) lines.push(`//  Binary: ${binaryName}`);
	lines.push("//", "");
	return lines;
}

/** C types a pointer can name; any other `X *` is an object, as struct pointers say `struct`. */
const C_TYPES = new Set(
	"BOOL Class IMP NSRange SEL __int128 char double float id int long short signed unsigned unknown void".split(" ")
);

/** Classes and protocols that declarations mention, e.g. `UIView` and `Foo` in `UIView<Foo> *`. */
function mentionedNames(declarations: string[]): { classes: string[]; protocols: string[] } {
	const classes: string[] = [];
	const protocols: string[] = [];
	for (const line of declarations) {
		const code = line.replace(/\/\/.*|\/\*.*?\*\//g, "");
		// C++ templates look like protocol lists, and no forward declaration makes them compile
		if (code.includes("::")) continue;
		for (const [, name] of code.matchAll(/(?<![\w$]|struct |union )([A-Za-z_$][\w$]*)(?:<[\w$, ]+>)? \*/g)) {
			if (!C_TYPES.has(name!)) classes.push(name!);
		}
		for (const [, names] of code.matchAll(/[\w$]<([\w$, ]+)>/g)) protocols.push(...names!.split(", "));
	}
	return { classes, protocols };
}

/**
 * Import what the interface needs in full, its class and protocols, from exported headers or the
 * class's system framework. Forward-declare the rest and every other type in `declarations`.
 */
function importSection(
	external: { name?: string; framework?: string },
	protocols: string[],
	declarations: string[],
	classFiles: Map<string, string>,
	protocolFiles: Map<string, string>
): string[] {
	const mentioned = mentionedNames(declarations);
	const classForwards = new Set(mentioned.classes);
	const protocolForwards = new Set(mentioned.protocols);
	const frameworks = new Set(["Foundation"]);
	const files: string[] = [];
	if (external.name) {
		const classFile = classFiles.get(external.name);
		if (classFile) files.push(classFile);
		// Swift classes have no Objective-C header
		else if (external.framework && !external.name.startsWith("_Tt")) frameworks.add(external.framework);
		else classForwards.add(external.name);
	}
	for (const protocol of protocols) {
		const protocolFile = protocolFiles.get(protocol);
		if (protocolFile) files.push(protocolFile);
		else protocolForwards.add(protocol);
	}

	const lines = [...frameworks].map((framework) => `#import <${framework}/${framework}.h>`);
	for (const file of files.sort()) lines.push(`#import "${file}"`);
	lines.push("");
	if (classForwards.size > 0) lines.push(`@class ${[...classForwards].sort().join(", ")};`);
	if (protocolForwards.size > 0) lines.push(`@protocol ${[...protocolForwards].sort().join(", ")};`);
	if (classForwards.size + protocolForwards.size > 0) lines.push("");
	return lines;
}

/**
 * Append an interface body — the ivar block, then the property, class-method and
 * instance-method sections — separating sections with a blank line but never leading the
 * first one that appears with a blank.
 */
function appendInterfaceBody(
	lines: string[],
	sections: {
		ivars: string[];
		properties: string[];
		classMethods: string[];
		instanceMethods: string[];
	}
): void {
	let wrote = false;
	if (sections.ivars.length > 0) {
		for (const line of sections.ivars) lines.push(line);
		wrote = true;
	}
	for (const group of [sections.properties, sections.classMethods, sections.instanceMethods]) {
		if (group.length === 0) continue;
		if (wrote) lines.push("");
		for (const item of group) lines.push(item);
		wrote = true;
	}
}

function classHeader(
	cls: ObjCClass,
	fileName: string,
	classFiles: Map<string, string>,
	protocolFiles: Map<string, string>,
	binaryName?: string
): string {
	const protocols = [...new Set((cls.protocols ?? []).filter(Boolean))].sort((a, b) => a.localeCompare(b));
	const superclass = cls.superclass?.trim();

	const lines = banner(fileName, binaryName);
	const { classMethods, instanceMethods } = splitMethodDeclarations(cls.methods);
	const sections = {
		ivars: ivarBlock(cls.ivars),
		properties: propertyDeclarations(cls.properties),
		classMethods,
		instanceMethods
	};
	const external = { name: superclass, framework: cls.superclassFramework };
	lines.push(...importSection(external, protocols, Object.values(sections).flat(), classFiles, protocolFiles));

	let declaration = `@interface ${cls.name}`;
	if (superclass) declaration += ` : ${superclass}`;
	if (protocols.length > 0) declaration += ` <${protocols.join(", ")}>`;
	lines.push(declaration);

	appendInterfaceBody(lines, sections);
	lines.push("@end", "");
	return lines.join("\n");
}

/**
 * Build a category header: `@interface Class (Category) ... @end`. A category needs the
 * class's full interface, so the class header is imported when it was exported.
 */
function categoryHeader(
	category: ObjCCategory,
	fileName: string,
	classFiles: Map<string, string>,
	protocolFiles: Map<string, string>,
	binaryName?: string
): string {
	const protocols = [...new Set(category.protocols.filter(Boolean))].sort((a, b) => a.localeCompare(b));

	const lines = banner(fileName, binaryName);
	const { classMethods, instanceMethods } = splitMethodDeclarations(category.methods);
	const sections = {
		ivars: [],
		properties: propertyDeclarations(category.properties),
		classMethods,
		instanceMethods
	};
	const external = { name: category.className, framework: category.classFramework };
	lines.push(...importSection(external, protocols, Object.values(sections).flat(), classFiles, protocolFiles));

	let declaration = `@interface ${category.className} (${category.name})`;
	if (protocols.length > 0) declaration += ` <${protocols.join(", ")}>`;
	lines.push(declaration);

	appendInterfaceBody(lines, sections);
	lines.push("@end", "");
	return lines.join("\n");
}

function protocolHeader(
	protocol: ObjCProtocol | null,
	name: string,
	fileName: string,
	protocolFiles: Map<string, string>,
	binaryName?: string
): string {
	const inherited = [...new Set((protocol?.protocols ?? []).filter(Boolean))]
		.filter((parent) => parent !== name)
		.sort((a, b) => a.localeCompare(b));

	const properties = propertyDeclarations(protocol?.properties);
	const groups = [
		{
			label: "@required",
			methods: [...methodDeclarations(protocol?.instanceMethods), ...methodDeclarations(protocol?.classMethods)]
		},
		{
			label: "@optional",
			methods: [
				...methodDeclarations(protocol?.optionalInstanceMethods),
				...methodDeclarations(protocol?.optionalClassMethods)
			]
		}
	];
	const declarations = [...properties, ...groups.flatMap((group) => group.methods)];

	const lines = banner(fileName, binaryName);
	lines.push(...importSection({}, inherited, declarations, new Map(), protocolFiles));

	let declaration = `@protocol ${name}`;
	if (inherited.length > 0) declaration += ` <${inherited.join(", ")}>`;
	lines.push(declaration, "");
	if (properties.length > 0) lines.push(...properties, "");
	for (const { label, methods } of groups) {
		if (methods.length > 0) lines.push(label, ...methods);
	}

	lines.push("@end", "");
	return lines.join("\n");
}

/** Allocate a unique, filesystem-safe file name per exported symbol. */
function allocator(): (base: string) => string {
	const used = new Set<string>();
	return (base: string) => {
		const safe = sanitiseFileName(base);
		let candidate = `${safe}.h`;
		for (let i = 2; used.has(candidate.toLowerCase()); i++) {
			candidate = `${safe}-${i}.h`;
		}
		used.add(candidate.toLowerCase());
		return candidate;
	};
}

/**
 * Build the header files for one binary. Protocols come first so class headers
 * can import the definitions they conform to.
 */
export function buildHeaders({
	classes,
	categories,
	protocols,
	protocolDetails,
	binaryName
}: HeaderExportInput): HeaderFile[] {
	const classMap = new Map<string, ObjCClass>();
	for (const cls of classes) {
		if (!cls.name || classMap.has(cls.name)) continue;
		classMap.set(cls.name, cls);
	}

	const protocolMap = new Map<string, ObjCProtocol>();
	for (const protocol of protocolDetails) {
		if (!protocol.name || protocolMap.has(protocol.name)) continue;
		protocolMap.set(protocol.name, protocol);
	}
	const protocolNames = new Set<string>([...protocols.filter(Boolean), ...protocolMap.keys()]);

	const allocate = allocator();
	const protocolFiles = new Map<string, string>();
	const classFiles = new Map<string, string>();

	const sortedProtocols = [...protocolNames].sort((a, b) => a.localeCompare(b));
	for (const name of sortedProtocols) protocolFiles.set(name, allocate(name));

	const sortedClasses = [...classMap.keys()].sort((a, b) => a.localeCompare(b));
	for (const name of sortedClasses) classFiles.set(name, allocate(name));

	const files: HeaderFile[] = [];

	for (const name of sortedProtocols) {
		const fileName = protocolFiles.get(name)!;
		files.push({
			name: fileName,
			content: protocolHeader(protocolMap.get(name) ?? null, name, fileName, protocolFiles, binaryName)
		});
	}

	for (const name of sortedClasses) {
		const fileName = classFiles.get(name)!;
		files.push({
			name: fileName,
			content: classHeader(classMap.get(name)!, fileName, classFiles, protocolFiles, binaryName)
		});
	}

	const sortedCategories = [...(categories ?? [])]
		.filter((category) => category.name)
		.sort((a, b) => `${a.className}+${a.name}`.localeCompare(`${b.className}+${b.name}`));
	for (const category of sortedCategories) {
		const fileName = allocate(`${category.className}+${category.name}`);
		files.push({
			name: fileName,
			content: categoryHeader(category, fileName, classFiles, protocolFiles, binaryName)
		});
	}

	return files;
}
