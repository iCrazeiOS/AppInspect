/**
 * ObjC method signature parsing and Logos hook code generation.
 *
 * Pure functions with no DOM dependencies — extracted from the classes tab
 * renderer so they can be reused or tested independently.
 */

// ── Method signature parsing helpers ──

interface ParsedMethod {
	isInstance: boolean;
	returnType: string;
	selector: string;
	parts: { label: string; type: string; argName: string }[];
}

/** Index of the parenthesis closing the one at `open`, or -1. Types such as `CGPoint (*)[4]` nest them. */
export function findClosingParen(text: string, open: number): number {
	let depth = 0;
	for (let i = open; i < text.length; i++) {
		if (text[i] === "(") depth++;
		else if (text[i] === ")" && --depth === 0) return i;
	}
	return -1;
}

export function parseMethodSignature(sig: string): ParsedMethod | null {
	const trimmed = sig.trim();
	if (!trimmed.startsWith("-") && !trimmed.startsWith("+")) return null;

	const isInstance = trimmed[0] === "-";
	let rest = trimmed.slice(1).trim();

	// Extract return type in parens
	let returnType = "void";
	if (rest.startsWith("(")) {
		const closeIdx = findClosingParen(rest, 0);
		if (closeIdx > 0) {
			returnType = rest.slice(1, closeIdx).trim();
			rest = rest.slice(closeIdx + 1).trim();
		}
	}

	// No-arg selector: e.g. "init" or "sharedInstance"
	if (!rest.includes(":")) {
		return { isInstance, returnType, selector: rest, parts: [] };
	}

	// Parse "label:(type)argName label2:(type2)argName2 ..."
	const parts: ParsedMethod["parts"] = [];
	const selectorParts: string[] = [];
	let pos = 0;
	for (;;) {
		const label = /^\s*(\w*)\s*:\s*/.exec(rest.slice(pos));
		if (!label) break;
		pos += label[0].length;
		let type = "id";
		const closeIdx = rest[pos] === "(" ? findClosingParen(rest, pos) : -1;
		if (closeIdx !== -1) {
			type = rest.slice(pos + 1, closeIdx).trim();
			pos = closeIdx + 1;
		}
		const argName = /^\s*(\w+)/.exec(rest.slice(pos));
		if (argName) pos += argName[0].length;
		selectorParts.push(`${label[1]}:`);
		parts.push({ label: label[1]!, type, argName: argName?.[1] ?? `arg${parts.length}` });
	}

	return { isInstance, returnType, selector: selectorParts.join(""), parts };
}

// ── Type formatting helpers ──

/** NS/UI-prefixed C structs, which the class name pattern would otherwise match. */
const PREFIXED_STRUCTS = new Set([
	"NSAffineTransformStruct",
	"NSDecimal",
	"NSDirectionalEdgeInsets",
	"NSEdgeInsets",
	"UIEdgeInsets",
	"UIFloatRange",
	"UIOffset"
]);

/**
 * Whether a pointer type refers to an Objective-C object. Decoded signatures spell a C
 * struct pointer (`CGPath *`) and an object (`NSString *`) alike, so only the name can tell:
 * objects are protocols, Swift classes, `knownClasses`, and NS/UI names. Any other
 * name is assumed to be C, because formatting a C pointer with %@ crashes.
 */
function isObjectPointer(type: string, knownClasses: ReadonlySet<string>): boolean {
	const match = /^(\w*)(<.+>)? \*$/.exec(type);
	if (!match) return false;
	const name = match[1]!;
	if (!name) return true;
	if (knownClasses.has(name) || name.startsWith("_Tt")) return true;
	return /^(NS|UI)[A-Z]/.test(name) && !PREFIXED_STRUCTS.has(name);
}

const SCALAR_SPECS: Record<string, string> = {
	id: "%@",
	char: "%c",
	"unsigned char": "%c",
	short: "%d",
	"unsigned short": "%d",
	int: "%d",
	"unsigned int": "%d",
	long: "%ld",
	"unsigned long": "%ld",
	"long long": "%lld",
	"unsigned long long": "%lld",
	float: "%f",
	double: "%f"
};

const STRING_FUNCTIONS: Record<string, string> = {
	SEL: "NSStringFromSelector",
	Class: "NSStringFromClass",
	CGRect: "NSStringFromCGRect",
	CGSize: "NSStringFromCGSize",
	CGPoint: "NSStringFromCGPoint",
	_NSRange: "NSStringFromRange"
};

/** NSLog format specifier and argument expression for a value of the given type. */
function logFormat(type: string, value: string, knownClasses: ReadonlySet<string>): { fmt: string; expr: string } {
	if (isObjectPointer(type, knownClasses)) return { fmt: "%@", expr: value };
	if (type === "char *") return { fmt: "%s", expr: value };
	if (type.endsWith("*")) return { fmt: "%p", expr: value };
	if (type === "BOOL") return { fmt: "%@", expr: `${value} ? @"YES" : @"NO"` };
	if (STRING_FUNCTIONS[type]) return { fmt: "%@", expr: `${STRING_FUNCTIONS[type]}(${value})` };
	if (SCALAR_SPECS[type]) return { fmt: SCALAR_SPECS[type], expr: value };
	// Another struct: passing it by value would misalign the arguments after it.
	return { fmt: "%p", expr: `&${value}` };
}

/** Replace decoded types that cannot appear in hook code, such as an unknown pointer. */
function sanitizeTypeForHook(type: string, knownClasses: ReadonlySet<string>): string {
	if (/^(\?|unknown)( \*)?$/.test(type)) return "void *";
	if (isObjectPointer(type, knownClasses)) return type.startsWith("<") ? "id" : type;
	// C++ names and other spellings that are not valid here
	if (type.endsWith("*") && /[^\w *]/.test(type)) return "void *";
	return type;
}

// ── Logos hook generation ──

/** `knownClasses` names classes seen in the binary, so pointers to them are logged as objects. */
export function generateLogosHook(
	className: string,
	parsed: ParsedMethod,
	knownClasses: ReadonlySet<string> = new Set()
): string {
	const prefix = parsed.isInstance ? "-" : "+";
	const retType = sanitizeTypeForHook(parsed.returnType, knownClasses);
	const isVoid = retType === "void";
	const args = parsed.parts.map((p) => {
		const type = sanitizeTypeForHook(p.type, knownClasses);
		return { ...p, type, ...logFormat(type, p.argName, knownClasses) };
	});

	const decl = args.map((a) => `${a.label}:(${a.type})${a.argName}`).join(" ") || parsed.selector;
	// e.g. "-[Class initWithStyle:%lld reuseIdentifier:%@]"
	const logSelector = args.map((a) => `${a.label}:${a.fmt}`).join(" ") || parsed.selector;
	const ret = isVoid ? null : logFormat(retType, "orig", knownClasses);

	const format = `${prefix}[${className} ${logSelector}]${ret ? ` -> ${ret.fmt}` : ""}`;
	const logArgs = [`@"${format}"`, ...args.map((a) => a.expr), ...(ret ? [ret.expr] : [])];

	return [
		`%hook ${className}`,
		`${prefix}(${retType})${decl} {`,
		isVoid ? "    %orig;" : `    ${retType} orig = %orig;`,
		`    NSLog(${logArgs.join(", ")});`,
		...(isVoid ? [] : ["    return orig;"]),
		"}",
		"%end"
	].join("\n");
}
