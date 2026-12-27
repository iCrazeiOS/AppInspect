import { describe, expect, it } from "bun:test";
import { generateLogosHook, parseMethodSignature } from "../logos-hook";

function logLine(signature: string): string {
	const hook = generateLogosHook("Foo", parseMethodSignature(signature)!)!;
	return hook
		.split("\n")
		.find((line) => line.includes("NSLog"))!
		.trim();
}

/** Specifier and argument a hook logs for a single argument of the given type. */
function logged(type: string): string {
	return logLine(`-(void)set:(${type})arg0`).replace('NSLog(@"-[Foo set:', "").replace(']"', "");
}

describe("parseMethodSignature", () => {
	it("keeps parentheses, commas and colons inside a type", () => {
		const types = ["CGPoint (*)[4]", "struct { unsigned int x0 : 3; }", "std::function<void (int, id)>"];
		const signature = `-(${types[0]})run:(${types[1]})arg0 then:(${types[2]})arg1 :(id)arg2`;
		const parsed = parseMethodSignature(signature)!;
		expect(parsed.selector).toBe("run:then::");
		expect([parsed.returnType, ...parsed.parts.map((p) => p.type)]).toEqual([...types, "id"]);
		expect(parsed.parts.map((p) => p.argName)).toEqual(["arg0", "arg1", "arg2"]);
	});
});

describe("generateLogosHook", () => {
	it("builds a complete hook", () => {
		const parsed = parseMethodSignature("-(BOOL)run:(id)arg0 count:(long long)arg1")!;
		expect(generateLogosHook("Foo", parsed)).toBe(
			[
				"%hook Foo",
				"-(BOOL)run:(id)arg0 count:(long long)arg1 {",
				"    BOOL orig = %orig;",
				'    NSLog(@"-[Foo run:%@ count:%lld] -> %@", arg0, arg1, orig ? @"YES" : @"NO");',
				"    return orig;",
				"}",
				"%end"
			].join("\n")
		);
		expect(logLine("+(void)reset")).toBe('NSLog(@"+[Foo reset]");');
	});

	it("declares the return value according to its type", () => {
		const declared = (type: string) =>
			/^ {4}(.+) = %orig;$/m.exec(generateLogosHook("Foo", parseMethodSignature(`-(${type})bar`)!)!)![1];
		expect(declared("NSString *")).toBe("NSString *orig");
		expect(declared("char **")).toBe("char **orig");
		expect(declared("void (*)(BOOL)")).toBe("void (*orig)(BOOL)");
	});

	it("logs objects with %@", () => {
		const types = ["id", "NSString *", "ABCThing *", "_TtC3App3Bar *", "id<Bar>", "NSView<A, B> *"];
		for (const type of [...types, "id /* block */", "void (^)(int, ABCThing *)", "void (^(^)(int))(BOOL)"]) {
			expect(logged(type)).toBe("%@, arg0);");
		}
	});

	it("never logs a C pointer as an object", () => {
		const types = ["struct CGPath *", "struct CGRect *", "BOOL *", "id *", "NSError **", "SEL *", "Class *"];
		for (const type of [
			...types,
			"void *",
			"char[16]",
			"CGPoint (*)[4]",
			"struct { id x0; } *",
			"struct std::vector<int> *",
			"void (^*)(int)",
			"id /* block */ *"
		]) {
			expect(logged(type)).toBe("%p, arg0);");
		}
		expect(logged("char *")).toBe("%s, arg0);");
		expect(logLine("-(void *)handle")).toBe('NSLog(@"-[Foo handle] -> %p", orig);');
	});

	it("logs structs without passing them by value", () => {
		expect(logged("CGRect")).toBe("%@, NSStringFromCGRect(arg0));");
		expect(logged("_NSRange")).toBe("%@, NSStringFromRange(arg0));");
		expect(logged("CGAffineTransform")).toBe("%p, &arg0);");
	});

	it("spells types that need no declaration from the app", () => {
		const declaration = (type: string) =>
			/set:\((.*)\)arg0/.exec(generateLogosHook("Foo", parseMethodSignature(`-(void)set:(${type})arg0`)!)!)![1];
		expect(declaration("NSView<A, B> *")).toBe("NSView *");
		expect(declaration("_TtC3App3Bar *")).toBe("id");
		expect(declaration("struct _NSZone *")).toBe("void *");
		expect(declaration("struct CGRect *")).toBe("struct CGRect *");
		expect(declaration("_NSRange")).toBe("NSRange");
		expect(declaration("struct _NSRange *")).toBe("NSRange *");
		expect(declaration("void (^)(ABCThing *)")).toBe("id");
	});

	it("names anonymous structs above the hook", () => {
		const type = "struct { _NSRange x0; id<A> x1; struct { NSString *x0; } x2; void **x3[2]; }";
		const hook = generateLogosHook("Foo", parseMethodSignature(`-(${type})move:(id)arg0 to:(${type})arg1`)!)!;
		const body = "struct { NSRange x0; void *x1; struct { void *x0; } x2; void *x3[2]; }";
		expect(hook.match(/typedef .*/g)).toEqual([
			`typedef ${body} Foo_move_to__ret;`,
			`typedef ${body} Foo_move_to__arg1;`
		]);
		// Logos needs the blank line to insert its own declarations below the typedefs
		expect(hook).toContain(
			"Foo_move_to__arg1;\n\n%hook Foo\n-(Foo_move_to__ret)move:(id)arg0 to:(Foo_move_to__arg1)arg1 {"
		);
		expect(hook).toContain('-> %p", arg0, &arg1, &orig);');
	});

	it("generates nothing when a by-value type is not described", () => {
		for (const type of ["?", "struct { unknown x0[4]; }", "struct { struct { } x0; }"]) {
			expect(generateLogosHook("Foo", parseMethodSignature(`-(void)set:(${type})arg0`)!)).toBeNull();
		}
		expect(logged("struct { unknown x0[4]; } *")).toBe("%p, arg0);");
	});
});
