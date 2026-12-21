import { describe, expect, it } from "bun:test";
import { generateLogosHook, parseMethodSignature } from "../logos-hook";

function logLine(signature: string, knownClasses?: Set<string>): string {
	const hook = generateLogosHook("Foo", parseMethodSignature(signature)!, knownClasses);
	return hook
		.split("\n")
		.find((line) => line.includes("NSLog"))!
		.trim();
}

/** Specifier and argument a hook logs for a single argument of the given type. */
function logged(type: string, knownClasses?: Set<string>): string {
	return logLine(`-(void)set:(${type})arg0`, knownClasses).replace('NSLog(@"-[Foo set:', "").replace(']"', "");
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

	it("logs objects with %@", () => {
		for (const type of ["id", "NSString *", "UIView *", "_TtC3App3Bar *", "NSObject<OS_dispatch_queue> *"]) {
			expect(logged(type)).toBe("%@, arg0);");
		}
		expect(logged("ABCThing *", new Set(["ABCThing"]))).toBe("%@, arg0);");
		expect(generateLogosHook("Foo", parseMethodSignature("-(void)set:(<Bar> *)arg0")!)).toContain("set:(id)arg0");
	});

	it("never logs a C pointer as an object", () => {
		const types = ["CGPath *", "CGRect *", "BOOL *", "id *", "NSError * *", "_NSZone *", "UIEdgeInsets *", "SEL *"];
		for (const type of [...types, "void *", "unknown *", "? *", "std::vector<int> *"]) {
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
});
