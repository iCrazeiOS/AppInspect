import { beforeAll, describe, expect, it } from "bun:test";
import { demangleSwiftSymbol, initSwiftDemangler } from "../swift-demangle";
import { expandSymbolicReferences, SYMBOLIC_REFERENCE as REF } from "../swift-symbolic-mangling";

const FOO = "4Main3FooV";
const BAR = "4Main3BarC";

function type(mangling: string, ...fragments: string[]): string | null {
	const expanded = expandSymbolicReferences(mangling, fragments);
	return expanded === null ? null : demangleSwiftSymbol(`$s${expanded}`);
}

describe("expandSymbolicReferences", () => {
	beforeAll(initSwiftDemangler);

	it("renumbers substitutions after a reference", () => {
		// The reference is entry 0, but its module, name and type are entries 0 to 2 once expanded
		expect(type(`${REF}_AAt`, FOO)).toBe("(Main.Foo, Main.Foo)");
		expect(type(`Say${REF}_${REF}AAtG`, FOO, BAR)).toBe("Swift.Array<(Main.Foo, Main.Bar, Main.Foo)>");
		expect(type(`${REF}Sg_AbAt`, FOO)).toBe("(Swift.Optional<Main.Foo>, Swift.Optional<Main.Foo>, Main.Foo)");
		expect(type(`${REF}_A2At`, FOO)).toBe("(Main.Foo, Main.Foo, Main.Foo)");
	});

	it("repeats a reference that has no substitution of its own", () => {
		expect(type(`${REF}_${REF}AbAt`, "Si", FOO)).toBe("(Swift.Int, Main.Foo, Main.Foo, Swift.Int)");
	});

	it("counts words separately from those of the expanded names", () => {
		expect(type(`${REF}8isOpaque_${REF}0B4Boldt`, FOO, BAR)).toBe("(isOpaque: Main.Foo, OpaqueBold: Main.Bar)");
	});

	it("uses the large index form once an expanded index passes 26", () => {
		const structs = [..."ABCDEFGHIJ"].map((name) => `4Main1${name}V`);
		const [first, ...rest] = structs;
		expect(type(`${REF}_${REF.repeat(rest.length)}AJt`, first!, ...rest)).toEndWith("Main.J, Main.J)");
		expect(type(`${REF}_${REF.repeat(rest.length)}AIt`, first!, ...rest)).toEndWith("Main.J, Main.I)");
	});

	it("gives no type when the numbering can't be followed", () => {
		expect(expandSymbolicReferences(`${REF}_ABt`, [FOO])).toBeNull();
		expect(expandSymbolicReferences(`${REF}_\u007eAAt`, [FOO])).toBeNull();
		expect(expandSymbolicReferences(`${REF}_A999999999At`, [FOO])).toBeNull();
	});
});
