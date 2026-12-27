/**
 * Tests for Swift 5 runtime metadata extraction.
 */

import { describe, expect, it } from "bun:test";
import { runSteps } from "../../util/steps";
import type { Section64, Segment64 } from "../load-commands";
import { extractSwiftMetadata } from "../swift";
import { initSwiftDemangler } from "../swift-demangle";

const BASE = 0x100000000n;
const MODULE_DESC = 0x100;
const PERSON_DESC = 0x120;
const ADDRESS_DESC = 0x180;
const EXTENSION_DESC = 0x1a0;
const NESTED_DESC = 0x1c0;
const NAMED_PROTO = 0x200;
const PERSON_FIELDS = 0x300;
const ADDRESS_FIELDS = 0x340;
const NESTED_FIELDS = 0x380;
const PERSON_CONFORMANCE = 0x400;
const SYMBOLIC_DESC = 0x1e0;
const ENV_DESC = 0x220;
const COLOR_DESC = 0x240;
const SYMBOLIC_FIELDS = 0x430;
const SYMBOLIC_COPY_DESC = 0x7c0;
const SYMBOLIC_TYPES_ENTRY = 0x1018;
const SLOT_ENV = 0x800;
const SLOT_COLOR = 0x808;
const SLOT_URL = 0x810;
const SLOT_INT8 = 0x818;
const SLOT_REBASE = 0x828;
const SLOT_PROTOCOL = 0x830;

function makeSection(segname: string, sectname: string, offset: number, size: number): Section64 {
	return {
		sectname,
		segname,
		addr: BASE + BigInt(offset),
		size: BigInt(size),
		offset,
		align: 2,
		reloff: 0,
		nreloc: 0,
		flags: 0,
		reserved1: 0,
		reserved2: 0,
		reserved3: 0
	};
}

function makeSegment(sections: Section64[]): Segment64 {
	return {
		cmd: 0x19,
		cmdsize: 72 + sections.length * 80,
		segname: "__TEXT",
		vmaddr: BASE,
		vmsize: 0x2000n,
		fileoff: 0n,
		filesize: 0x2000n,
		maxprot: 7,
		initprot: 5,
		nsects: sections.length,
		flags: 0,
		sections
	};
}

function writeCString(buffer: ArrayBuffer, offset: number, value: string): void {
	const bytes = new Uint8Array(buffer);
	for (let i = 0; i < value.length; i++) bytes[offset + i] = value.charCodeAt(i);
	bytes[offset + value.length] = 0;
}

/** Write a relative pointer stored at `fieldOffset` targeting `targetOffset`. */
function writeRelative(buffer: ArrayBuffer, fieldOffset: number, targetOffset: number): void {
	new DataView(buffer).setInt32(fieldOffset, targetOffset - fieldOffset, true);
}

function writeSymbolicRef(buffer: ArrayBuffer, kindOffset: number, kind: number, targetOffset: number): void {
	new DataView(buffer).setUint8(kindOffset, kind);
	writeRelative(buffer, kindOffset + 1, targetOffset);
}

function buildFixture(withSymbolic = false): { buffer: ArrayBuffer; segments: Segment64[] } {
	const buffer = new ArrayBuffer(0x2000);
	const view = new DataView(buffer);

	// Strings
	writeCString(buffer, 0x500, "Test");
	writeCString(buffer, 0x510, "Person");
	writeCString(buffer, 0x520, "Address");
	writeCString(buffer, 0x530, "Named");
	writeCString(buffer, 0x540, "So8NSObjectC");
	writeCString(buffer, 0x550, "SS");
	writeCString(buffer, 0x554, "Si");
	writeCString(buffer, 0x560, "name");
	writeCString(buffer, 0x568, "age");
	writeCString(buffer, 0x570, "street");
	writeCString(buffer, 0x580, "MyObjCClass");
	writeCString(buffer, 0x590, "4Test6PersonC");
	writeCString(buffer, 0x5a0, "Inner");

	// Module descriptor
	view.setUint32(MODULE_DESC, 0, true); // kind = module
	view.setInt32(MODULE_DESC + 4, 0, true);
	writeRelative(buffer, MODULE_DESC + 8, 0x500);

	// Class descriptor: Test.Person (generic)
	view.setUint32(PERSON_DESC, 16 | 0x80, true); // kind = class, generic
	writeRelative(buffer, PERSON_DESC + 4, MODULE_DESC);
	writeRelative(buffer, PERSON_DESC + 8, 0x510);
	view.setInt32(PERSON_DESC + 12, 0, true);
	writeRelative(buffer, PERSON_DESC + 16, PERSON_FIELDS);
	writeRelative(buffer, PERSON_DESC + 20, 0x540); // superclass mangled name

	// Struct descriptor: Test.Address
	view.setUint32(ADDRESS_DESC, 17, true); // kind = struct
	writeRelative(buffer, ADDRESS_DESC + 4, MODULE_DESC);
	writeRelative(buffer, ADDRESS_DESC + 8, 0x520);
	view.setInt32(ADDRESS_DESC + 12, 0, true);
	writeRelative(buffer, ADDRESS_DESC + 16, ADDRESS_FIELDS);

	// Extension of Test.Person, containing Test.Person.Inner.
	view.setUint32(EXTENSION_DESC, 1, true); // kind = extension
	writeRelative(buffer, EXTENSION_DESC + 4, MODULE_DESC);
	writeRelative(buffer, EXTENSION_DESC + 8, 0x590); // mangled extended type

	view.setUint32(NESTED_DESC, 17, true); // kind = struct
	writeRelative(buffer, NESTED_DESC + 4, EXTENSION_DESC);
	writeRelative(buffer, NESTED_DESC + 8, 0x5a0);
	view.setInt32(NESTED_DESC + 12, 0, true);
	writeRelative(buffer, NESTED_DESC + 16, NESTED_FIELDS);

	// Protocol descriptor: Test.Named
	view.setUint32(NAMED_PROTO, 3, true); // kind = protocol
	writeRelative(buffer, NAMED_PROTO + 4, MODULE_DESC);
	writeRelative(buffer, NAMED_PROTO + 8, 0x530);
	view.setUint32(NAMED_PROTO + 12, 1, true); // requirements in signature
	view.setUint32(NAMED_PROTO + 16, 1, true); // requirements

	// Person fields: name: String, age: Int
	view.setUint16(PERSON_FIELDS + 8, 1, true); // kind
	view.setUint16(PERSON_FIELDS + 10, 12, true); // record size
	view.setUint32(PERSON_FIELDS + 12, 2, true); // field count
	writeRelative(buffer, PERSON_FIELDS + 16 + 4, 0x550); // SS
	writeRelative(buffer, PERSON_FIELDS + 16 + 8, 0x560); // name
	writeRelative(buffer, PERSON_FIELDS + 28 + 4, 0x554); // Si
	writeRelative(buffer, PERSON_FIELDS + 28 + 8, 0x568); // age

	// Address fields: street: String
	view.setUint16(ADDRESS_FIELDS + 8, 1, true);
	view.setUint16(ADDRESS_FIELDS + 10, 12, true);
	view.setUint32(ADDRESS_FIELDS + 12, 1, true);
	writeRelative(buffer, ADDRESS_FIELDS + 16 + 4, 0x550); // SS
	writeRelative(buffer, ADDRESS_FIELDS + 16 + 8, 0x570); // street

	// Inner has no stored properties.
	view.setUint16(NESTED_FIELDS + 10, 12, true);
	view.setUint32(NESTED_FIELDS + 12, 0, true);

	if (withSymbolic) {
		writeCString(buffer, 0x5b0, "Symbolic");
		writeCString(buffer, 0x5c0, "Environment");
		writeCString(buffer, 0x5d0, "ColorScheme");
		writeCString(buffer, 0x5e0, "environment");
		writeCString(buffer, 0x5f0, "url");
		writeCString(buffer, 0x600, "pointer");
		writeCString(buffer, 0x610, "direct");
		writeCString(buffer, 0x620, "rebased");
		writeCString(buffer, 0x630, "padded");
		writeCString(buffer, 0x640, "negative");
		writeCString(buffer, 0x650, "case");
		writeCString(buffer, 0x660, "protocol");
		writeCString(buffer, 0x670, "extended");

		view.setUint32(SYMBOLIC_DESC, 17, true);
		writeRelative(buffer, SYMBOLIC_DESC + 4, MODULE_DESC);
		writeRelative(buffer, SYMBOLIC_DESC + 8, 0x5b0);
		view.setInt32(SYMBOLIC_DESC + 12, 0, true);
		writeRelative(buffer, SYMBOLIC_DESC + 16, SYMBOLIC_FIELDS);

		view.setUint32(ENV_DESC, 17, true);
		writeRelative(buffer, ENV_DESC + 4, MODULE_DESC);
		writeRelative(buffer, ENV_DESC + 8, 0x5c0);

		view.setUint32(COLOR_DESC, 18, true);
		writeRelative(buffer, COLOR_DESC + 4, MODULE_DESC);
		writeRelative(buffer, COLOR_DESC + 8, 0x5d0);

		view.setUint32(SYMBOLIC_COPY_DESC, 17, true);
		writeRelative(buffer, SYMBOLIC_COPY_DESC + 4, MODULE_DESC);
		writeRelative(buffer, SYMBOLIC_COPY_DESC + 8, 0x5c0);

		view.setUint16(SYMBOLIC_FIELDS + 8, 1, true);
		view.setUint16(SYMBOLIC_FIELDS + 10, 12, true);
		view.setUint32(SYMBOLIC_FIELDS + 12, 10, true);

		const fieldNames = [0x5e0, 0x5f0, 0x600, 0x610, 0x620, 0x630, 0x640, 0x660, 0x670, 0x650];
		const fieldTypes = [0x700, 0x720, 0x740, 0x760, 0x770, 0x790, 0x7a0, 0x7b0, 0x7b8, 0];
		for (let i = 0; i < fieldNames.length; i++) {
			const record = SYMBOLIC_FIELDS + 16 + i * 12;
			const typeOffset = fieldTypes[i]!;
			if (typeOffset === 0) view.setInt32(record + 4, 0, true);
			else writeRelative(buffer, record + 4, typeOffset);
			writeRelative(buffer, record + 8, fieldNames[i]!);
		}

		writeSymbolicRef(buffer, 0x700, 0x02, SLOT_ENV);
		view.setUint8(0x705, 0x79);
		writeSymbolicRef(buffer, 0x706, 0x02, SLOT_COLOR);
		view.setUint8(0x70b, 0x47);

		writeSymbolicRef(buffer, 0x720, 0x02, SLOT_URL);
		writeCString(buffer, 0x725, "Sg");

		writeCString(buffer, 0x740, "Spy");
		writeSymbolicRef(buffer, 0x743, 0x02, SLOT_INT8);
		writeCString(buffer, 0x748, "GSg");

		writeSymbolicRef(buffer, 0x760, 0x01, PERSON_DESC);
		writeSymbolicRef(buffer, 0x770, 0x02, SLOT_REBASE);

		view.setUint8(0x790, 0xff);
		view.setUint8(0x791, 0xff);
		writeSymbolicRef(buffer, 0x792, 0x01, PERSON_DESC);

		writeSymbolicRef(buffer, 0x7a0, 0x01, SYMBOLIC_COPY_DESC);
		writeSymbolicRef(buffer, 0x7b0, 0x02, SLOT_PROTOCOL);
		writeSymbolicRef(buffer, 0x7b8, 0x01, EXTENSION_DESC);

		writeRelative(buffer, SYMBOLIC_TYPES_ENTRY, SYMBOLIC_DESC);
	}

	// Person : Named conformance
	writeRelative(buffer, PERSON_CONFORMANCE, NAMED_PROTO);
	writeRelative(buffer, PERSON_CONFORMANCE + 4, PERSON_DESC);
	view.setInt32(PERSON_CONFORMANCE + 8, 0, true);
	view.setUint32(PERSON_CONFORMANCE + 12, 0, true); // typeReferenceKind = 0

	// Section entry tables
	writeRelative(buffer, 0x1000, PERSON_DESC);
	writeRelative(buffer, 0x1004, ADDRESS_DESC);
	writeRelative(buffer, 0x1008, EXTENSION_DESC);
	writeRelative(buffer, 0x100c, NESTED_DESC);
	writeRelative(buffer, 0x1010, NAMED_PROTO);
	writeRelative(buffer, 0x1020, PERSON_CONFORMANCE);

	const sections = [
		makeSection("__TEXT", "__swift5_fieldmd", 0x300, 0x100),
		makeSection("__TEXT", "__swift5_types", 0x1000, 16),
		makeSection("__TEXT", "__swift5_protos", 0x1010, 4),
		makeSection("__TEXT", "__swift5_proto", 0x1020, 4)
	];
	if (withSymbolic) {
		sections.push(makeSection("__TEXT", "__swift5_types2", SYMBOLIC_TYPES_ENTRY, 4));
	}

	return { buffer, segments: [makeSegment(sections)] };
}

function buildMethodAndWitnessFixture(lazy = false): {
	buffer: ArrayBuffer;
	segments: Segment64[];
	symbols: Array<{ name: string; demangled: string; address: bigint }>;
} {
	const buffer = new ArrayBuffer(0x2000);
	const view = new DataView(buffer);
	const MODULE = 0x100;
	const CLASS = 0x120;
	const PROTOCOL = 0x200;
	const FIELDS = 0x300;
	const CONFORMANCE = 0x400;

	writeCString(buffer, 0x500, "Test");
	writeCString(buffer, 0x510, "Service");
	writeCString(buffer, 0x520, "value");
	writeCString(buffer, 0x530, "Si");
	writeCString(buffer, 0x540, "Loadable");

	view.setUint32(MODULE, 0, true);
	writeRelative(buffer, MODULE + 4, 0);
	writeRelative(buffer, MODULE + 8, 0x500);

	// Class descriptor with a two-entry vtable.
	view.setUint32(CLASS, 0x80000010, true); // class | hasVTable
	writeRelative(buffer, CLASS + 4, MODULE);
	writeRelative(buffer, CLASS + 8, 0x510);
	view.setInt32(CLASS + 12, 0, true);
	writeRelative(buffer, CLASS + 16, FIELDS);
	view.setInt32(CLASS + 20, 0, true);
	view.setUint32(CLASS + 24, 3, true); // negative size in words
	view.setUint32(CLASS + 28, 13, true); // positive size in words
	view.setUint32(CLASS + 32, 4, true); // immediate members
	view.setUint32(CLASS + 36, 1, true); // fields
	view.setUint32(CLASS + 40, 10, true); // field-offset vector offset
	view.setUint32(CLASS + 0x2c, 11, true); // vtable offset in words
	view.setUint32(CLASS + 0x30, 2, true); // vtable size
	view.setUint32(CLASS + 0x34, 0x10, true); // instance method
	writeRelative(buffer, CLASS + 0x38, 0x900);
	view.setUint32(CLASS + 0x3c, 0x10, true);
	writeRelative(buffer, CLASS + 0x40, 0x920);

	// One stored property: value: Int
	view.setUint16(FIELDS + 8, 1, true);
	view.setUint16(FIELDS + 10, 12, true);
	view.setUint32(FIELDS + 12, 1, true);
	writeRelative(buffer, FIELDS + 20, 0x530);
	writeRelative(buffer, FIELDS + 24, 0x520);

	// Protocol with two method requirements.
	view.setUint32(PROTOCOL, 3, true);
	writeRelative(buffer, PROTOCOL + 4, MODULE);
	writeRelative(buffer, PROTOCOL + 8, 0x540);
	view.setUint32(PROTOCOL + 12, 0, true);
	view.setUint32(PROTOCOL + 16, 2, true);
	view.setInt32(PROTOCOL + 20, 0, true);
	view.setUint32(PROTOCOL + 0x18, 0x11, true);
	view.setUint32(PROTOCOL + 0x20, 0x11, true);

	const conformanceDescriptor = BASE + BigInt(CONFORMANCE);
	writeRelative(buffer, CONFORMANCE, PROTOCOL);
	writeRelative(buffer, CONFORMANCE + 4, CLASS);
	writeRelative(buffer, CONFORMANCE + 8, lazy ? CONFORMANCE + 8 : 0x800);
	view.setUint32(CONFORMANCE + 12, 0, true);

	// Witness table: header + two witness thunks.
	view.setBigUint64(0x800, conformanceDescriptor, true);
	view.setBigUint64(0x808, BASE + 0x940n, true);
	view.setBigUint64(0x810, BASE + 0x960n, true);

	// Class list -> class object, and runtime metadata.
	view.setBigUint64(0x1100, BASE + 0x1300n, true);
	view.setUint32(0x1330, 16, true); // instance size
	view.setUint32(0x1338, 80, true); // class size
	view.setBigUint64(0x1340, BASE + BigInt(CLASS), true); // description
	view.setBigUint64(0x1350, 8n, true); // field offset vector

	writeRelative(buffer, 0x1000, CLASS);
	writeRelative(buffer, 0x1010, PROTOCOL);
	writeRelative(buffer, 0x1020, CONFORMANCE);

	const symbols = [
		{
			name: "_$s4Test7ServiceC5fetchSiyFTq",
			demangled: "method descriptor for Test.Service.fetch() -> Swift.Int",
			address: BASE + 0x154n
		},
		{
			name: "_$s4Test7ServiceC5storeyyFTq",
			demangled: "method descriptor for Test.Service.store() -> ()",
			address: BASE + 0x15cn
		},
		{
			name: "_$s4Test7ServiceC5fetchSiyF",
			demangled: "Test.Service.fetch() -> Swift.Int",
			address: BASE + 0x900n
		},
		{
			name: "_$s4Test7ServiceC5storeyyF",
			demangled: "Test.Service.store() -> ()",
			address: BASE + 0x920n
		},
		{
			name: "_$s4Test7ServiceC4makeACyFZ",
			demangled: "static Test.Service.make() -> Test.Service",
			address: BASE + 0x980n
		},
		{
			name: "_$s4Test7ServiceCAA8LoadableA2aDP5fetchSiyFTW",
			demangled:
				"protocol witness for Test.Loadable.fetch() -> Swift.Int in conformance Test.Service : Test.Loadable in Test",
			address: BASE + 0x940n
		},
		{
			name: "_$s4Test7ServiceCAA8LoadableA2aDP5storeyyFTW",
			demangled:
				"protocol witness for Test.Loadable.store() -> () in conformance Test.Service : Test.Loadable in Test",
			address: BASE + 0x960n
		}
	];
	if (lazy) {
		symbols.push({
			name: "_$s4Test7ServiceCAA8LoadableAAWl",
			demangled:
				"lazy protocol witness table accessor for type Test.Service and conformance Test.Service : Test.Loadable in Test",
			address: BASE + 0x990n
		});
	}

	return {
		buffer,
		segments: [
			makeSegment([
				makeSection("__TEXT", "__swift5_fieldmd", FIELDS, 0x100),
				makeSection("__TEXT", "__swift5_types", 0x1000, 4),
				makeSection("__TEXT", "__swift5_protos", 0x1010, 4),
				makeSection("__TEXT", "__swift5_proto", 0x1020, 4),
				makeSection("__DATA_CONST", "__objc_classlist", 0x1100, 8)
			])
		],
		symbols
	};
}

function buildGenericVTableFixture(): {
	buffer: ArrayBuffer;
	segments: Segment64[];
	symbols: Array<{ name: string; demangled: string; address: bigint }>;
} {
	const buffer = new ArrayBuffer(0x1000);
	const view = new DataView(buffer);
	const CLASS = 0x100;

	writeCString(buffer, 0x300, "Box");
	view.setUint32(CLASS, 0x80000090, true); // class | generic | hasVTable
	view.setInt32(CLASS + 4, 0, true);
	writeRelative(buffer, CLASS + 8, 0x300);
	view.setInt32(CLASS + 12, 0, true);
	view.setInt32(CLASS + 16, 0, true);
	view.setInt32(CLASS + 20, 0, true);
	view.setUint32(CLASS + 24, 3, true);
	view.setUint32(CLASS + 28, 12, true);
	view.setUint32(CLASS + 32, 3, true);
	view.setUint32(CLASS + 36, 0, true);
	view.setUint32(CLASS + 40, 0, true);

	// Generic header: one parameter, no requirements.
	view.setUint16(CLASS + 0x2c + 8, 1, true);
	view.setUint16(CLASS + 0x2c + 10, 0, true);
	view.setUint16(CLASS + 0x2c + 12, 0, true);
	view.setUint16(CLASS + 0x2c + 14, 0, true);
	view.setUint16(CLASS + 0x2c + 16, 0x80, true); // generic parameter descriptor
	view.setUint32(CLASS + 0x40, 11, true); // vtable offset
	view.setUint32(CLASS + 0x44, 1, true); // vtable size
	view.setUint32(CLASS + 0x48, 0x10, true); // instance method
	writeRelative(buffer, CLASS + 0x4c, 0x400);

	writeRelative(buffer, 0x800, CLASS);

	return {
		buffer,
		segments: [makeSegment([makeSection("__TEXT", "__swift5_types", 0x800, 4)])],
		symbols: [
			{
				name: "_$s3BoxC3getxyFTq",
				demangled: "method descriptor for Box.get() -> A",
				address: BASE + 0x148n
			},
			{
				name: "_$s3BoxC3getxyF",
				demangled: "Box.get() -> A",
				address: BASE + 0x400n
			}
		]
	};
}

describe("extractSwiftMetadata", () => {
	it("returns an empty result when Swift sections are missing", () => {
		const result = runSteps(extractSwiftMetadata(new ArrayBuffer(0x100), [makeSegment([])], true, true));
		expect(result.present).toBe(false);
		expect(result.types).toEqual([]);
		expect(result.protocols).toEqual([]);
		expect(result.conformances).toEqual([]);
	});

	it("extracts nominal types, stored properties, and superclasses", async () => {
		await initSwiftDemangler();
		const { buffer, segments } = buildFixture();
		const result = runSteps(extractSwiftMetadata(buffer, segments, true, true));

		expect(result.present).toBe(true);
		expect(result.types).toHaveLength(3);

		const person = result.types.find((t) => t.fullName === "Test.Person");
		expect(person).toBeDefined();
		expect(person?.kind).toBe("class");
		expect(person?.module).toBe("Test");
		expect(person?.generic).toBe(true);
		expect(person?.superclass).toBe("__C.NSObject");
		expect(person?.fields).toEqual([
			{ name: "name", type: "Swift.String" },
			{ name: "age", type: "Swift.Int" }
		]);

		const address = result.types.find((t) => t.fullName === "Test.Address");
		expect(address?.kind).toBe("struct");
		expect(address?.fields).toEqual([{ name: "street", type: "Swift.String" }]);
	});

	it("keeps nesting for a type declared inside an extension", async () => {
		await initSwiftDemangler();
		const { buffer, segments } = buildFixture();
		const result = runSteps(extractSwiftMetadata(buffer, segments, true, true));

		const nested = result.types.find((t) => t.fullName === "Test.Person.Inner");
		expect(nested).toBeDefined();
		expect(nested?.module).toBe("Test");
		expect(nested?.name).toBe("Inner");
	});

	it("resolves symbolic field type manglings", async () => {
		await initSwiftDemangler();
		const { buffer, segments } = buildFixture(true);
		const bindMap = new Map([
			[SLOT_ENV, { ordinal: 0, symbolName: "_$s4Test11EnvironmentVMn", addend: 0n }],
			[SLOT_COLOR, { ordinal: 1, symbolName: "_$s4Test11ColorSchemeOMn", addend: 0n }],
			[SLOT_URL, { ordinal: 2, symbolName: "_$s10Foundation3URLVMn", addend: 0n }],
			[SLOT_INT8, { ordinal: 3, symbolName: "_$ss4Int8VMn", addend: 0n }],
			[SLOT_PROTOCOL, { ordinal: 4, symbolName: "_$s4Test5NamedMp", addend: 0n }]
		]);
		const rebaseMap = new Map([[SLOT_REBASE, BASE + BigInt(ADDRESS_DESC)]]);

		const result = runSteps(extractSwiftMetadata(buffer, segments, true, true, bindMap, rebaseMap));
		const symbolic = result.types.find((t) => t.fullName === "Test.Symbolic");

		expect(symbolic).toBeDefined();
		expect(symbolic?.fields).toEqual([
			{ name: "environment", type: "Test.Environment<Test.ColorScheme>" },
			{ name: "url", type: "Swift.Optional<Foundation.URL>" },
			{ name: "pointer", type: "Swift.Optional<Swift.UnsafeMutablePointer<Swift.Int8>>" },
			{ name: "direct", type: "Test.Person" },
			{ name: "rebased", type: "Test.Address" },
			{ name: "padded", type: "Test.Person" },
			{ name: "negative", type: "Test.Environment" },
			{ name: "protocol", type: "Test.Named" },
			{ name: "extended", type: "Test.Person" },
			{ name: "case" }
		]);
	});

	it("keeps a local type apart from a type with the same full name", async () => {
		await initSwiftDemangler();
		const { buffer, segments } = buildFixture();
		const view = new DataView(buffer);
		const ANONYMOUS = 0x1e0;
		view.setUint32(ANONYMOUS, 2, true);
		writeRelative(buffer, ANONYMOUS + 4, MODULE_DESC);
		// Person becomes a second Test.Address, declared inside a function
		writeRelative(buffer, PERSON_DESC + 4, ANONYMOUS);
		writeRelative(buffer, PERSON_DESC + 8, 0x520);

		const symbols = [
			{ name: "_$s4Test7AddressV4sendyyF", demangled: "Test.Address.send() -> ()", address: BASE + 0x900n }
		];
		const result = runSteps(extractSwiftMetadata(buffer, segments, true, true, new Map(), new Map(), symbols));
		const summary = result.types
			.filter((type) => type.fullName === "Test.Address")
			.map((type) => [type.fields.map((field) => field.name), type.protocols, type.methods?.length ?? 0]);
		expect(summary).toEqual([
			[["name", "age"], ["Test.Named"], 0],
			[["street"], [], 1]
		]);
		expect(result.conformances.map((c) => c.typeDescriptorAddress)).toEqual(["0x100000120"]);
	});

	it("links a private nested type to the type it is declared in", () => {
		const { buffer, segments } = buildFixture();
		const ANONYMOUS = 0x1e0;
		new DataView(buffer).setUint32(ANONYMOUS, 2, true);
		writeRelative(buffer, ANONYMOUS + 4, ADDRESS_DESC);
		writeRelative(buffer, PERSON_DESC + 4, ANONYMOUS);

		const { types } = runSteps(extractSwiftMetadata(buffer, segments, true, true));
		expect(types.find((type) => type.name === "Person")?.parentAddress).toBe("0x100000180");
		expect(types.find((type) => type.name === "Address")?.parentAddress).toBeUndefined();
	});

	it("lists an imported C type once", () => {
		const { buffer, segments } = buildFixture();
		writeCString(buffer, 0x500, "__C");
		writeRelative(buffer, PERSON_DESC + 8, 0x520);

		const { types, conformances } = runSteps(extractSwiftMetadata(buffer, segments, true, true));
		expect(types.filter((type) => type.fullName === "__C.Address")).toHaveLength(1);
		expect(conformances).toHaveLength(1);
	});

	it("resolves references to types with non-ASCII names", async () => {
		await initSwiftDemangler();
		const { buffer, segments } = buildFixture(true);
		new Uint8Array(buffer).set(new TextEncoder().encode("Café\0"), 0x510);

		const symbolic = runSteps(extractSwiftMetadata(buffer, segments, true, true)).types.find(
			(t) => t.fullName === "Test.Symbolic"
		);
		expect(symbolic?.fields.find((f) => f.name === "direct")?.type).toBe("Test.Café");
	});

	it("resolves an indirect parent through the chained-fixup rebase map", async () => {
		await initSwiftDemangler();
		const { buffer, segments } = buildFixture();
		const view = new DataView(buffer);

		// Address's parent is an indirect pointer into a chained-fixup slot.
		// The raw slot value is an encoded rebase, not a usable pointer.
		view.setInt32(ADDRESS_DESC + 4, (0x700 - (ADDRESS_DESC + 4)) | 1, true);
		view.setBigUint64(0x700, 0xdeadbeefn, true);

		const rebaseMap = new Map([[0x700, BASE + BigInt(MODULE_DESC)]]);
		const result = runSteps(extractSwiftMetadata(buffer, segments, true, true, new Map(), rebaseMap));

		const address = result.types.find((t) => t.fullName === "Test.Address");
		expect(address).toBeDefined();
		expect(address?.module).toBe("Test");
	});

	it("extracts protocols and attaches resolved conformances", async () => {
		await initSwiftDemangler();
		const { buffer, segments } = buildFixture();
		const result = runSteps(extractSwiftMetadata(buffer, segments, true, true));

		const protocol = result.protocols.find((p) => p.fullName === "Test.Named");
		expect(protocol).toBeDefined();
		expect(protocol?.requirementCount).toBe(1);
		expect(protocol?.conformingTypes).toEqual(["Test.Person"]);

		expect(result.conformances).toEqual([
			{
				typeName: "Test.Person",
				typeDescriptorAddress: "0x100000120",
				protocolName: "Test.Named",
				protocolDescriptorAddress: "0x100000200",
				descriptorAddress: "0x100000400"
			}
		]);

		const person = result.types.find((t) => t.fullName === "Test.Person");
		expect(person?.protocols).toEqual(["Test.Named"]);
		expect(result.unresolvedConformances).toBe(0);
	});

	it("resolves an indirect protocol through the chained-fixup rebase map", async () => {
		await initSwiftDemangler();
		const { buffer, segments } = buildFixture();
		const view = new DataView(buffer);

		view.setInt32(PERSON_CONFORMANCE, (0x700 - PERSON_CONFORMANCE) | 1, true);
		view.setBigUint64(0x700, 0xdeadbeefn, true);

		const rebaseMap = new Map([[0x700, BASE + BigInt(NAMED_PROTO)]]);
		const result = runSteps(extractSwiftMetadata(buffer, segments, true, true, new Map(), rebaseMap));

		expect(result.conformances).toContainEqual({
			typeName: "Test.Person",
			typeDescriptorAddress: "0x100000120",
			protocolName: "Test.Named",
			protocolDescriptorAddress: "0x100000200",
			descriptorAddress: "0x100000400"
		});
	});

	it("resolves external protocols through the chained-fixup bind map", async () => {
		await initSwiftDemangler();
		const { buffer, segments } = buildFixture();
		const view = new DataView(buffer);

		// Person : Swift.RawRepresentable, with an indirect protocol pointer bound
		// at load time (the pointer value itself is not present in the file).
		view.setInt32(PERSON_CONFORMANCE + 0x20, (0x600 - (PERSON_CONFORMANCE + 0x20)) | 1, true);
		writeRelative(buffer, PERSON_CONFORMANCE + 0x24, PERSON_DESC);
		view.setUint32(PERSON_CONFORMANCE + 0x2c, 0, true);

		const protoSection = segments[0]!.sections.find((s) => s.sectname === "__swift5_proto")!;
		protoSection.size = 8n;
		writeRelative(buffer, 0x1024, PERSON_CONFORMANCE + 0x20);

		const bindMap = new Map([[0x600, { ordinal: 0, symbolName: "_$sSYMp", addend: 0n }]]);

		const result = runSteps(extractSwiftMetadata(buffer, segments, true, true, bindMap));
		expect(result.conformances).toContainEqual({
			typeName: "Test.Person",
			typeDescriptorAddress: "0x100000120",
			protocolName: "Swift.RawRepresentable",
			descriptorAddress: "0x100000420"
		});
		expect(result.unresolvedConformances).toBe(0);
	});

	it("resolves ObjC class-name conformances (typeReferenceKind 2)", async () => {
		await initSwiftDemangler();
		const { buffer, segments } = buildFixture();
		const view = new DataView(buffer);

		writeRelative(buffer, PERSON_CONFORMANCE + 4, 0x580);
		view.setUint32(PERSON_CONFORMANCE + 12, 2 << 3, true); // DirectObjCClassName

		const result = runSteps(extractSwiftMetadata(buffer, segments, true, true));
		expect(result.conformances).toContainEqual({
			typeName: "MyObjCClass",
			protocolName: "Test.Named",
			protocolDescriptorAddress: "0x100000200",
			descriptorAddress: "0x100000400",
			typeReferenceKind: "objc-name"
		});
		expect(result.unresolvedConformances).toBe(0);
	});

	it("does not treat an indirect ObjC class object as a class name", () => {
		const { buffer, segments } = buildFixture();
		const view = new DataView(buffer);

		// TypeRef points at a location holding the class object pointer. The
		// bytes at that pointer happen to look like a valid C string, but that
		// name is not the class name.
		writeRelative(buffer, PERSON_CONFORMANCE + 4, 0x600);
		view.setBigUint64(0x600, BASE + 0x580n, true);
		view.setUint32(PERSON_CONFORMANCE + 12, 3 << 3, true); // IndirectObjCClass

		const result = runSteps(extractSwiftMetadata(buffer, segments, true, true));
		expect(result.conformances).toEqual([]);
		expect(result.unresolvedConformances).toBe(1);
	});

	it("reports present when only protocol sections exist", () => {
		const { buffer, segments } = buildFixture();
		const typesSection = segments[0]!.sections.find((s) => s.sectname === "__swift5_types")!;
		typesSection.size = 0n;

		const result = runSteps(extractSwiftMetadata(buffer, segments, true, true));
		expect(result.present).toBe(true);
		expect(result.types).toEqual([]);
		expect(result.protocols).toHaveLength(1);
	});

	it("skips a truncated protocol descriptor without throwing", () => {
		const { buffer, segments } = buildFixture();
		const view = new DataView(buffer);
		const descriptorOffset = buffer.byteLength - 18;

		view.setUint32(descriptorOffset, 3, true); // kind = protocol
		writeRelative(buffer, descriptorOffset + 4, MODULE_DESC);
		writeRelative(buffer, descriptorOffset + 8, 0x530);
		writeRelative(buffer, 0x1010, descriptorOffset);

		const result = runSteps(extractSwiftMetadata(buffer, segments, true, true));
		expect(result.protocols).toEqual([]);
	});

	it("skips malformed type entries without throwing", () => {
		const { buffer, segments } = buildFixture();
		new DataView(buffer).setInt32(0x1000, 0x7fffffff, true);

		const result = runSteps(extractSwiftMetadata(buffer, segments, true, true));
		expect(result.types.some((t) => t.fullName === "Test.Address")).toBe(true);
	});
});

describe("Swift methods, vtables, and witness tables", () => {
	it("recovers class vtable methods, metadata, field offsets, and extra symbol methods", async () => {
		await initSwiftDemangler();
		const { buffer, segments, symbols } = buildMethodAndWitnessFixture();
		const result = runSteps(extractSwiftMetadata(buffer, segments, true, true, new Map(), new Map(), symbols));

		const service = result.types.find((type) => type.fullName === "Test.Service");
		expect(service).toBeDefined();
		expect(service?.descriptorAddress).toBe("0x100000120");
		expect(service?.metadataAddress).toBe("0x100001300");
		expect(service?.instanceSize).toBe(16);
		expect(service?.classSize).toBe(80);
		expect(service?.fields).toEqual([{ name: "value", type: "Swift.Int", offset: 8 }]);

		expect(service?.methods).toContainEqual({
			name: "Test.Service.fetch() -> Swift.Int",
			symbol: "_$s4Test7ServiceC5fetchSiyF",
			address: "0x100000900",
			slot: 0,
			kind: "method",
			instance: true,
			source: "vtable"
		});
		expect(service?.methods).toContainEqual({
			name: "Test.Service.store() -> ()",
			symbol: "_$s4Test7ServiceC5storeyyF",
			address: "0x100000920",
			slot: 1,
			kind: "method",
			instance: true,
			source: "vtable"
		});
		expect(service?.methods).toContainEqual({
			name: "Test.Service.make() -> Test.Service",
			symbol: "_$s4Test7ServiceC4makeACyFZ",
			address: "0x100000980",
			kind: "method",
			static: true,
			source: "symbol"
		});
	});

	it("finds the vtable after a singleton metadata initialisation record", async () => {
		await initSwiftDemangler();
		const { buffer, segments, symbols } = buildMethodAndWitnessFixture();
		const view = new DataView(buffer);
		const CLASS = 0x120;
		view.setUint32(CLASS, 0x80010010, true); // class | hasVTable | singleton initialisation
		// Cache, incomplete metadata and completion function come before the vtable header
		for (let field = CLASS + 0x2c; field < CLASS + 0x38; field += 4) writeRelative(buffer, field, 0xa00);
		view.setUint32(CLASS + 0x38, 11, true); // vtable offset in words
		view.setUint32(CLASS + 0x3c, 1, true); // vtable size
		view.setUint32(CLASS + 0x40, 0x10, true); // instance method
		writeRelative(buffer, CLASS + 0x44, 0x900);

		const service = runSteps(extractSwiftMetadata(buffer, segments, true, true, new Map(), new Map(), symbols))
			.types[0];
		const slots = service?.methods?.filter((method) => method.source === "vtable");
		expect(slots?.map((method) => method.address)).toEqual(["0x100000900"]);
	});

	it("resolves witness-table entries and enriches protocol requirement names", async () => {
		await initSwiftDemangler();
		const { buffer, segments, symbols } = buildMethodAndWitnessFixture();
		const result = runSteps(extractSwiftMetadata(buffer, segments, true, true, new Map(), new Map(), symbols));

		const convention = result.conformances.find(
			(conformance) => conformance.typeName === "Test.Service" && conformance.protocolName === "Test.Loadable"
		);
		expect(convention?.descriptorAddress).toBe("0x100000400");
		expect(convention?.witnessTable).toEqual({
			address: "0x100000800",
			lazy: false,
			entries: [
				{
					index: 0,
					address: "0x100000940",
					symbol: "_$s4Test7ServiceCAA8LoadableA2aDP5fetchSiyFTW",
					name: "protocol witness for Test.Loadable.fetch() -> Swift.Int in conformance Test.Service : Test.Loadable in Test",
					kind: "method"
				},
				{
					index: 1,
					address: "0x100000960",
					symbol: "_$s4Test7ServiceCAA8LoadableA2aDP5storeyyFTW",
					name: "protocol witness for Test.Loadable.store() -> () in conformance Test.Service : Test.Loadable in Test",
					kind: "method"
				}
			]
		});

		const protocol = result.protocols.find((item) => item.fullName === "Test.Loadable");
		expect(protocol?.descriptorAddress).toBe("0x100000200");
		expect(protocol?.requirements).toEqual([
			{
				index: 0,
				kind: "method",
				flags: 0x11,
				instance: true,
				name: "fetch() -> Swift.Int"
			},
			{
				index: 1,
				kind: "method",
				flags: 0x11,
				instance: true,
				name: "store() -> ()"
			}
		]);
	});

	it("names stripped base-protocol witnesses from the base conformance's table", async () => {
		await initSwiftDemangler();
		const { buffer, symbols } = buildMethodAndWitnessFixture();
		const view = new DataView(buffer);
		const BASE_PROTOCOL = 0x600;
		const BASE_CONFORMANCE = 0x440;
		const BASE_TABLE = 0x840;

		// Protocol Test.Named with no requirements, and Service's conformance to it.
		writeCString(buffer, 0x550, "Named");
		view.setUint32(BASE_PROTOCOL, 3, true);
		writeRelative(buffer, BASE_PROTOCOL + 4, 0x100);
		writeRelative(buffer, BASE_PROTOCOL + 8, 0x550);
		writeRelative(buffer, BASE_CONFORMANCE, BASE_PROTOCOL);
		writeRelative(buffer, BASE_CONFORMANCE + 4, 0x120);
		writeRelative(buffer, BASE_CONFORMANCE + 8, BASE_TABLE);
		view.setBigUint64(BASE_TABLE, BASE + BigInt(BASE_CONFORMANCE), true);

		// Loadable's first requirement becomes its base protocol, Named.
		view.setUint32(0x200 + 0x18, 0, true);
		view.setBigUint64(0x808, BASE + BigInt(BASE_TABLE), true);
		writeRelative(buffer, 0x1014, BASE_PROTOCOL);
		writeRelative(buffer, 0x1024, BASE_CONFORMANCE);

		const segments = [
			makeSegment([
				makeSection("__TEXT", "__swift5_fieldmd", 0x300, 0x100),
				makeSection("__TEXT", "__swift5_types", 0x1000, 4),
				makeSection("__TEXT", "__swift5_protos", 0x1010, 8),
				makeSection("__TEXT", "__swift5_proto", 0x1020, 8),
				makeSection("__DATA_CONST", "__objc_classlist", 0x1100, 8)
			])
		];
		const result = runSteps(extractSwiftMetadata(buffer, segments, true, true, new Map(), new Map(), symbols));

		const conformance = result.conformances.find((item) => item.protocolName === "Test.Loadable");
		expect(conformance?.witnessTable?.entries[0]).toEqual({
			index: 0,
			address: "0x100000840",
			kind: "base-protocol",
			name: "protocol witness table for Test.Service : Test.Named"
		});
		const protocol = result.protocols.find((item) => item.fullName === "Test.Loadable");
		expect(protocol?.requirements?.[0]).toEqual({
			index: 0,
			kind: "base-protocol",
			flags: 0,
			name: "Test.Named"
		});
	});

	it("records lazy witness tables and their accessors", async () => {
		await initSwiftDemangler();
		const { buffer, segments, symbols } = buildMethodAndWitnessFixture(true);
		const result = runSteps(extractSwiftMetadata(buffer, segments, true, true, new Map(), new Map(), symbols));

		const conformance = result.conformances.find(
			(item) => item.typeName === "Test.Service" && item.protocolName === "Test.Loadable"
		);
		expect(conformance?.witnessTable).toEqual({
			lazy: true,
			accessor: "_$s4Test7ServiceCAA8LoadableAAWl",
			accessorAddress: "0x100000990",
			accessorName:
				"lazy protocol witness table accessor for type Test.Service and conformance Test.Service : Test.Loadable in Test",
			entries: []
		});
	});

	it("matches a lazy accessor to its own type, not to a nested one", async () => {
		await initSwiftDemangler();
		const { buffer, segments, symbols } = buildMethodAndWitnessFixture(true);
		const accessorFor = (type: string, conformance: string) => {
			const demangled = `lazy protocol witness table accessor for type ${type} and conformance ${conformance} : Test.Loadable in Test`;
			const renamed = symbols.map((symbol) => (symbol.name.endsWith("Wl") ? { ...symbol, demangled } : symbol));
			const result = runSteps(extractSwiftMetadata(buffer, segments, true, true, new Map(), new Map(), renamed));
			return result.conformances.find((item) => item.typeName === "Test.Service")?.witnessTable?.accessor;
		};

		expect(accessorFor("Test.Service.Kind", "Test.Service.Kind")).toBeUndefined();
		expect(accessorFor("Test.ServiceKind", "Test.ServiceKind")).toBeUndefined();
		expect(
			accessorFor("Test.Service<(Test.A<Test.B>) -> ()>", "<A where A: Test.P> Test.Service<A>")
		).toBeDefined();
	});

	it("finds a generic class vtable after the generic header", async () => {
		await initSwiftDemangler();
		const { buffer, segments, symbols } = buildGenericVTableFixture();
		const result = runSteps(extractSwiftMetadata(buffer, segments, true, true, new Map(), new Map(), symbols));

		const box = result.types.find((type) => type.fullName === "Box");
		expect(box?.generic).toBe(true);
		expect(box?.methods).toContainEqual({
			name: "Box.get() -> A",
			symbol: "_$s3BoxC3getxyF",
			address: "0x100000400",
			slot: 0,
			kind: "method",
			instance: true,
			source: "vtable"
		});
	});

	it("marks generic lazy conformances without an accessor as runtime-instantiated", async () => {
		await initSwiftDemangler();
		const { buffer, segments, symbols } = buildMethodAndWitnessFixture(true);
		new DataView(buffer).setUint32(0x400 + 12, 0x20000, true);
		const withoutAccessor = symbols.filter((symbol) => !symbol.name.endsWith("Wl"));
		const result = runSteps(
			extractSwiftMetadata(buffer, segments, true, true, new Map(), new Map(), withoutAccessor)
		);

		const conformance = result.conformances.find(
			(item) => item.typeName === "Test.Service" && item.protocolName === "Test.Loadable"
		);
		expect(conformance?.genericWitnessTable).toBe(true);
		expect(conformance?.witnessTable).toEqual({ lazy: true, entries: [] });
	});
});
