import { describe, expect, it } from "bun:test";
import { formatDeclaration } from "../declaration";

describe("formatDeclaration", () => {
	it("leaves declarations without struct bodies alone", () => {
		expect(formatDeclaration("NSString *_name;")).toBe("NSString *_name;");
		expect(formatDeclaration("@property (readonly) unsigned long hash;")).toBe(
			"@property (readonly) unsigned long hash;"
		);
	});

	it("puts struct members on separate lines", () => {
		expect(formatDeclaration("struct { double red; double green; } _colorComponents;")).toBe(
			["struct {", "  double red;", "  double green;", "} _colorComponents;"].join("\n")
		);
	});

	it("indents nested structs and unions", () => {
		expect(
			formatDeclaration(
				"struct { int x0; struct { char x0[4]; void *x1; } x1; union { unsigned int b : 3; float f; } x2; } *v"
			)
		).toBe(
			[
				"struct {",
				"  int x0;",
				"  struct {",
				"    char x0[4];",
				"    void *x1;",
				"  } x1;",
				"  union {",
				"    unsigned int b : 3;",
				"    float f;",
				"  } x2;",
				"} *v"
			].join("\n")
		);
	});

	it("keeps empty structs on one line", () => {
		expect(formatDeclaration("struct { } x0;")).toBe("struct { } x0;");
	});

	it("splits members around comments and inside method signatures", () => {
		expect(formatDeclaration("struct { /* origin */ double scale; id /* block */ x1; }")).toBe(
			["struct {", "  /* origin */ double scale;", "  id /* block */ x1;", "}"].join("\n")
		);
		expect(formatDeclaration("-(id)colorWith:(struct { double x0; double x1; })arg0")).toBe(
			["-(id)colorWith:(struct {", "  double x0;", "  double x1;", "})arg0"].join("\n")
		);
	});
});
