/**
 * Tests for ObjC class + method name extraction.
 */

import { describe, expect, it } from "bun:test";
import { declareVariable } from "../../../shared/objc";
import { runSteps } from "../../util/steps";
import type { Section64, Segment64 } from "../load-commands";
import {
	buildMethodSignature,
	buildMsgSendSelectorMap,
	decodePropertyAttributes,
	describeUnnamedMethod,
	enrichMethodsFromSymbols,
	extractObjCMetadata,
	type ObjCCategory,
	type ObjCClass,
	type ObjCMethod,
	type ObjCProperty,
	type ObjCProtocol,
	refineMethodTypes,
	resolvePointer
} from "../objc";

// ── Fixture Helpers ──────────────────────────────────────────────────

/** Write a null-terminated C string into a DataView. */
function writeCString(view: DataView, offset: number, str: string): void {
	for (let i = 0; i < str.length; i++) {
		view.setUint8(offset + i, str.charCodeAt(i));
	}
	view.setUint8(offset + str.length, 0);
}

/** Create a minimal Segment64 for testing. */
function makeSegment(
	segname: string,
	vmaddr: bigint,
	vmsize: bigint,
	fileoff: bigint,
	filesize: bigint,
	sections: Section64[] = []
): Segment64 {
	return {
		cmd: 0x19,
		cmdsize: 72 + sections.length * 80,
		segname,
		vmaddr,
		vmsize,
		fileoff,
		filesize,
		maxprot: 7,
		initprot: 3,
		nsects: sections.length,
		flags: 0,
		sections
	};
}

/** Create a minimal Section64. */
function makeSection(segname: string, sectname: string, addr: bigint, size: bigint, offset: number): Section64 {
	return {
		sectname,
		segname,
		addr,
		size,
		offset,
		align: 3,
		reloff: 0,
		nreloc: 0,
		flags: 0,
		reserved1: 0,
		reserved2: 0,
		reserved3: 0
	};
}

// ── Tests ────────────────────────────────────────────────────────────

describe("objc", () => {
	describe("resolvePointer", () => {
		it("returns rebaseMap value when present", () => {
			const buf = new ArrayBuffer(64);
			const view = new DataView(buf);
			view.setBigUint64(8, 0xdeadbeefn, true);

			const rebaseMap = new Map<number, bigint>([[8, 0x100004000n]]);
			const result = resolvePointer(view, 8, rebaseMap, true);
			expect(result).toBe(0x100004000n);
		});

		it("reads raw value when not in rebaseMap", () => {
			const buf = new ArrayBuffer(64);
			const view = new DataView(buf);
			view.setBigUint64(16, 0xcafebaben, true);

			const rebaseMap = new Map<number, bigint>();
			const result = resolvePointer(view, 16, rebaseMap, true);
			expect(result).toBe(0xcafebaben);
		});

		it("returns 0n when file offset is beyond buffer", () => {
			const buf = new ArrayBuffer(16);
			const view = new DataView(buf);

			const rebaseMap = new Map<number, bigint>();
			const result = resolvePointer(view, 100, rebaseMap, true);
			expect(result).toBe(0n);
		});
	});

	describe("extractObjCMetadata", () => {
		it("returns empty result when __objc_classlist section is missing", () => {
			const buf = new ArrayBuffer(256);
			const segments = [makeSegment("__TEXT", 0n, 0x100n, 0n, 0x100n)];
			const sections: Section64[] = [];
			const rebaseMap = new Map<number, bigint>();

			const result = runSteps(extractObjCMetadata(buf, sections, segments, rebaseMap, true));
			expect(result.classes).toEqual([]);
			expect(result.protocols).toEqual([]);
		});

		it("returns empty classes for zero-size __objc_classlist", () => {
			const buf = new ArrayBuffer(256);
			const classlistSection = makeSection(
				"__DATA",
				"__objc_classlist",
				0x100n,
				0n, // zero size
				0x100
			);
			const segments = [makeSegment("__DATA", 0n, 0x1000n, 0n, 0x1000n)];
			const rebaseMap = new Map<number, bigint>();

			const result = runSteps(extractObjCMetadata(buf, [classlistSection], segments, rebaseMap, true));
			expect(result.classes).toEqual([]);
		});

		it("extracts a class name from a crafted class_t + class_ro_t", () => {
			// Layout:
			//   0x0000 - 0x0008: __objc_classlist (1 pointer at file offset 0)
			//   0x1000 - 0x1028: class_t (40 bytes)
			//   0x2000 - 0x2040: class_ro_t
			//   0x3000 - 0x300F: class name string "MyClass\0"
			//
			// Segments: single __DATA covering vmaddr 0x100000000, fileoff 0

			const buf = new ArrayBuffer(0x4000);
			const view = new DataView(buf);
			const le = true;

			const baseVmaddr = 0x100000000n;

			// class_t at file offset 0x1000
			// isa(8) + superclass(8) + cache(8) + vtable(8) + data(8)
			const classFileOff = 0x1000;
			const roVmaddr = baseVmaddr + 0x2000n;
			// data pointer at offset 32
			view.setBigUint64(classFileOff + 32, roVmaddr, le);

			// class_ro_t at file offset 0x2000
			// flags(4) + instanceStart(4) + instanceSize(4) + reserved(4) + ivarLayout(8) + name(8) + baseMethods(8)
			const roFileOff = 0x2000;
			const nameVmaddr = baseVmaddr + 0x3000n;
			// name pointer at offset 24
			view.setBigUint64(roFileOff + 24, nameVmaddr, le);
			// baseMethods = 0 (no methods)
			view.setBigUint64(roFileOff + 32, 0n, le);

			// Class name string at file offset 0x3000
			writeCString(view, 0x3000, "MyClass");

			// __objc_classlist at file offset 0 — one pointer to class_t vmaddr
			const classVmaddr = baseVmaddr + BigInt(classFileOff);
			view.setBigUint64(0, classVmaddr, le);

			const classlistSection = makeSection(
				"__DATA",
				"__objc_classlist",
				baseVmaddr, // addr
				8n, // size (1 pointer)
				0 // file offset
			);

			const segments = [makeSegment("__DATA", baseVmaddr, 0x4000n, 0n, 0x4000n)];

			const rebaseMap = new Map<number, bigint>();
			const result = runSteps(extractObjCMetadata(buf, [classlistSection], segments, rebaseMap, le));

			expect(result.classes.length).toBe(1);
			expect(result.classes[0]!.name).toBe("MyClass");
			expect(result.classes[0]!.methods).toEqual([]);
		});

		it("extracts a class with absolute method list", () => {
			const buf = new ArrayBuffer(0x5000);
			const view = new DataView(buf);
			const le = true;
			const baseVmaddr = 0x100000000n;

			// Classlist at file offset 0x0000
			const classVmaddr = baseVmaddr + 0x1000n;
			view.setBigUint64(0, classVmaddr, le);

			// class_t at file offset 0x1000
			const classFileOff = 0x1000;
			const roVmaddr = baseVmaddr + 0x2000n;
			view.setBigUint64(classFileOff + 32, roVmaddr, le);

			// class_ro_t at file offset 0x2000
			const roFileOff = 0x2000;
			const nameVmaddr = baseVmaddr + 0x3000n;
			const methodsVmaddr = baseVmaddr + 0x3100n;
			view.setBigUint64(roFileOff + 24, nameVmaddr, le);
			view.setBigUint64(roFileOff + 32, methodsVmaddr, le);

			// Class name at 0x3000
			writeCString(view, 0x3000, "AppDelegate");

			// method_list_t at 0x3100
			// entsizeAndFlags = 24 (absolute, no relative flag)
			// count = 2
			const mlFileOff = 0x3100;
			view.setUint32(mlFileOff, 24, le); // entsizeAndFlags (entsize=24, no flags)
			view.setUint32(mlFileOff + 4, 2, le); // count = 2

			// Method entries (absolute): name_ptr(8) + types_ptr(8) + imp_ptr(8)
			// Method 1 name at 0x3200
			const method1NameVmaddr = baseVmaddr + 0x3200n;
			view.setBigUint64(mlFileOff + 8, method1NameVmaddr, le); // name_ptr
			writeCString(view, 0x3200, "viewDidLoad");

			// Method 2 name at 0x3220
			const method2NameVmaddr = baseVmaddr + 0x3220n;
			view.setBigUint64(mlFileOff + 8 + 24, method2NameVmaddr, le); // name_ptr
			writeCString(view, 0x3220, "applicationDidFinishLaunching:");

			const classlistSection = makeSection("__DATA", "__objc_classlist", baseVmaddr, 8n, 0);

			const segments = [makeSegment("__DATA", baseVmaddr, 0x5000n, 0n, 0x5000n)];

			const rebaseMap = new Map<number, bigint>();
			const result = runSteps(extractObjCMetadata(buf, [classlistSection], segments, rebaseMap, le));

			expect(result.classes.length).toBe(1);
			expect(result.classes[0]!.name).toBe("AppDelegate");
			expect(result.classes[0]!.methods.map((m) => m.selector)).toEqual([
				"viewDidLoad",
				"applicationDidFinishLaunching:"
			]);
		});

		it("uses rebaseMap to resolve class pointer in classlist", () => {
			const buf = new ArrayBuffer(0x5000);
			const view = new DataView(buf);
			const le = true;
			const baseVmaddr = 0x100000000n;

			// Classlist at file offset 0x0000
			// The raw value in the buffer is garbage — rebaseMap provides the real pointer
			view.setBigUint64(0, 0xffffffffffffffffn, le); // garbage raw value

			// class_t at file offset 0x1000
			const classFileOff = 0x1000;
			const roVmaddr = baseVmaddr + 0x2000n;
			view.setBigUint64(classFileOff + 32, roVmaddr, le);

			// class_ro_t at 0x2000
			const roFileOff = 0x2000;
			const nameVmaddr = baseVmaddr + 0x3000n;
			view.setBigUint64(roFileOff + 24, nameVmaddr, le);
			view.setBigUint64(roFileOff + 32, 0n, le); // no methods

			// Class name at 0x3000
			writeCString(view, 0x3000, "RebasedClass");

			const classlistSection = makeSection("__DATA", "__objc_classlist", baseVmaddr, 8n, 0);

			const segments = [makeSegment("__DATA", baseVmaddr, 0x5000n, 0n, 0x5000n)];

			// rebaseMap resolves file offset 0 to the correct class_t vmaddr
			const classVmaddr = baseVmaddr + 0x1000n;
			const rebaseMap = new Map<number, bigint>([[0, classVmaddr]]);

			const result = runSteps(extractObjCMetadata(buf, [classlistSection], segments, rebaseMap, le));

			expect(result.classes.length).toBe(1);
			expect(result.classes[0]!.name).toBe("RebasedClass");
		});

		// objc.ts's findObjCSection scans a fixed list of candidate segments, not
		// just __DATA. A single hand-written case would leave four of the five
		// untested, so drive the shared fixture over the whole list.
		const OBJC_SEGMENTS = ["__DATA", "__DATA_CONST", "__AUTH_CONST", "__AUTH", "__DATA_DIRTY"];

		for (const segname of OBJC_SEGMENTS) {
			it(`finds __objc_classlist in the ${segname} segment`, () => {
				const buf = new ArrayBuffer(0x5000);
				const view = new DataView(buf);
				const le = true;
				const baseVmaddr = 0x100000000n;

				// class_t at file offset 0x1000
				const classVmaddr = baseVmaddr + 0x1000n;
				view.setBigUint64(0x0, classVmaddr, le);

				const classFileOff = 0x1000;
				const roVmaddr = baseVmaddr + 0x2000n;
				view.setBigUint64(classFileOff + 32, roVmaddr, le);

				// class_ro_t
				const nameVmaddr = baseVmaddr + 0x3000n;
				view.setBigUint64(0x2000 + 24, nameVmaddr, le);
				view.setBigUint64(0x2000 + 32, 0n, le);

				writeCString(view, 0x3000, "SegClass");

				const classlistSection = makeSection(segname, "__objc_classlist", baseVmaddr, 8n, 0);
				const segments = [makeSegment(segname, baseVmaddr, 0x5000n, 0n, 0x5000n)];

				const rebaseMap = new Map<number, bigint>();
				const result = runSteps(extractObjCMetadata(buf, [classlistSection], segments, rebaseMap, le));

				expect(result.classes.length).toBe(1);
				expect(result.classes[0]!.name).toBe("SegClass");
			});
		}

		it("extracts protocol names from __objc_protolist", () => {
			const buf = new ArrayBuffer(0x5000);
			const view = new DataView(buf);
			const le = true;
			const baseVmaddr = 0x100000000n;

			// protocol_t at file offset 0x1000
			// isa(8) + mangledName(8)
			const protoVmaddr = baseVmaddr + 0x1000n;
			const protoNameVmaddr = baseVmaddr + 0x2000n;
			view.setBigUint64(0x1000 + 8, protoNameVmaddr, le); // mangledName
			writeCString(view, 0x2000, "NSCoding");

			// __objc_protolist at file offset 0x0000 — one pointer
			view.setBigUint64(0, protoVmaddr, le);

			const protolistSection = makeSection("__DATA", "__objc_protolist", baseVmaddr, 8n, 0);

			// No classlist section — we just want to test protocol extraction
			const segments = [makeSegment("__DATA", baseVmaddr, 0x5000n, 0n, 0x5000n)];

			const rebaseMap = new Map<number, bigint>();
			const result = runSteps(extractObjCMetadata(buf, [protolistSection], segments, rebaseMap, le));

			expect(result.classes).toEqual([]);
			expect(result.protocols.length).toBe(1);
			expect(result.protocols[0]).toBe("NSCoding");
		});

		it("strips low 3 bits from class pointer (flag bits)", () => {
			const buf = new ArrayBuffer(0x5000);
			const view = new DataView(buf);
			const le = true;
			const baseVmaddr = 0x100000000n;

			// class_t at file offset 0x1000
			const classVmaddrClean = baseVmaddr + 0x1000n;
			// Set low bits (flags) on the pointer in classlist
			const classVmaddrWithFlags = classVmaddrClean | 0x5n;
			view.setBigUint64(0, classVmaddrWithFlags, le);

			const classFileOff = 0x1000;
			const roVmaddr = baseVmaddr + 0x2000n;
			// Also set flags on data pointer
			view.setBigUint64(classFileOff + 32, roVmaddr | 0x3n, le);

			const nameVmaddr = baseVmaddr + 0x3000n;
			view.setBigUint64(0x2000 + 24, nameVmaddr, le);
			view.setBigUint64(0x2000 + 32, 0n, le);

			writeCString(view, 0x3000, "FlaggedClass");

			const classlistSection = makeSection("__DATA", "__objc_classlist", baseVmaddr, 8n, 0);

			const segments = [makeSegment("__DATA", baseVmaddr, 0x5000n, 0n, 0x5000n)];

			const rebaseMap = new Map<number, bigint>();
			const result = runSteps(extractObjCMetadata(buf, [classlistSection], segments, rebaseMap, le));

			expect(result.classes.length).toBe(1);
			expect(result.classes[0]!.name).toBe("FlaggedClass");
		});

		it("strips the Swift flags from a 32-bit class's data pointer", () => {
			const buf = new ArrayBuffer(0x5000);
			const view = new DataView(buf);
			view.setUint32(0, 0x1000, true);
			view.setUint32(0x1000 + 16, 0x2004 | 0x2, true); // data, only 4-byte aligned
			view.setUint32(0x2004 + 16, 0x3000, true); // name
			writeCString(view, 0x3000, "SwiftClass");

			const classlist = makeSection("__DATA", "__objc_classlist", 0n, 4n, 0);
			const segments = [makeSegment("__DATA", 0n, 0x5000n, 0n, 0x5000n)];
			const result = runSteps(extractObjCMetadata(buf, [classlist], segments, new Map(), true, false));
			expect(result.classes.map((c) => c.name)).toEqual(["SwiftClass"]);
		});

		it("handles relative method lists", () => {
			const buf = new ArrayBuffer(0x6000);
			const view = new DataView(buf);
			const le = true;
			const baseVmaddr = 0x100000000n;

			// Classlist at 0x0000
			const classVmaddr = baseVmaddr + 0x1000n;
			view.setBigUint64(0, classVmaddr, le);

			// class_t at 0x1000
			const roVmaddr = baseVmaddr + 0x2000n;
			view.setBigUint64(0x1000 + 32, roVmaddr, le);

			// class_ro_t at 0x2000
			const nameVmaddr = baseVmaddr + 0x3000n;
			const methodsVmaddr = baseVmaddr + 0x4000n;
			view.setBigUint64(0x2000 + 24, nameVmaddr, le);
			view.setBigUint64(0x2000 + 32, methodsVmaddr, le);

			writeCString(view, 0x3000, "RelativeClass");

			// method_list_t at 0x4000 (relative methods)
			const mlOff = 0x4000;
			// entsizeAndFlags: bit 31 set (relative), entsize=12
			view.setUint32(mlOff, 0x80000000 | 12, le);
			view.setUint32(mlOff + 4, 1, le); // count = 1

			// Relative method entry at mlOff + 8:
			// name_offset(int32) + types_offset(int32) + imp_offset(int32)
			const entryOffset = mlOff + 8;

			// The name_offset is relative to its own position.
			// It points to a selector reference (a pointer to the actual string).
			// Put the selector ref at file offset 0x5000.
			const selectorRefFileOffset = 0x5000;
			const nameRelOff = selectorRefFileOffset - entryOffset; // relative offset
			view.setInt32(entryOffset, nameRelOff, le);

			// The selector reference at 0x5000 is a pointer to the actual string
			const selectorStringVmaddr = baseVmaddr + 0x5100n;
			view.setBigUint64(selectorRefFileOffset, selectorStringVmaddr, le);

			writeCString(view, 0x5100, "initWithFrame:");

			const classlistSection = makeSection("__DATA", "__objc_classlist", baseVmaddr, 8n, 0);

			const segments = [makeSegment("__DATA", baseVmaddr, 0x6000n, 0n, 0x6000n)];

			const rebaseMap = new Map<number, bigint>();
			const result = runSteps(extractObjCMetadata(buf, [classlistSection], segments, rebaseMap, le));

			expect(result.classes.length).toBe(1);
			expect(result.classes[0]!.name).toBe("RelativeClass");
			expect(result.classes[0]!.methods.map((m) => m.selector)).toEqual(["initWithFrame:"]);
		});

		it("reads a library whose names stayed behind in a shared cache", () => {
			const view = new DataView(new ArrayBuffer(0x3000));
			const [text, data] = [0x180000000n, 0x1a0000000n];
			// Closer together in the file than in memory
			const segments = [
				makeSegment("__TEXT", text, 0x1000n, 0n, 0x1000n),
				makeSegment("__DATA", data, 0x2000n, 0x1000n, 0x2000n)
			];
			const classVmaddr = data + 0x100n;
			view.setBigUint64(0x1000, classVmaddr, true);
			view.setBigUint64(0x1100 + 32, data + 0x200n, true);
			// The class's name is elsewhere in the cache
			view.setBigUint64(0x1200 + 24, 0x190000000n, true);
			view.setBigUint64(0x1200 + 32, text + 0x100n, true);

			view.setUint32(0x100, 0x80000000 | 12, true);
			view.setUint32(0x104, 1, true);
			view.setInt32(0x108, Number(data + 0x300n - (text + 0x108n)), true);
			view.setInt32(0x10c, 0x200 - 0x10c, true);
			view.setInt32(0x110, 0x400 - 0x110, true);
			view.setBigUint64(0x1300, text + 0x300n, true);
			writeCString(view, 0x200, "v16@0:8");
			writeCString(view, 0x300, "start");

			const section = makeSection("__DATA", "__objc_classlist", data, 8n, 0x1000);
			const symbols = [{ name: "_OBJC_CLASS_$_Demo", address: classVmaddr }];
			const { classes } = runSteps(
				extractObjCMetadata(view.buffer, [section], segments, new Map(), true, true, undefined, [], symbols)
			);
			expect(classes.map((c) => c.name)).toEqual(["Demo"]);
			expect(classes[0]!.methods.map((m) => m.signature)).toEqual(["-(void)start"]);
			expect(classes[0]!.methods[0]!._imp).toBe(text + 0x400n);
		});

		it("keeps binaries of a shared cache apart when reading them at the same time", () => {
			// Pointers are offsets from the start of the cache, which differs between the two
			const read = (images: [base: bigint, className: string][]) => {
				const view = new DataView(new ArrayBuffer(images.length * 0x1000));
				const segments = images.map(([base, className], i) => {
					const start = i * 0x1000;
					view.setBigUint64(start, 0x100n, true);
					view.setBigUint64(start + 0x100 + 32, 0x200n, true);
					view.setBigUint64(start + 0x200 + 24, 0x300n, true);
					writeCString(view, start + 0x300, className);
					return makeSegment(`__SEG${i}`, base, 0x1000n, BigInt(start), 0x1000n);
				});
				const section = makeSection("__DATA", "__objc_classlist", images[0]![0], 8n, 0);
				return extractObjCMetadata(view.buffer, [section], segments, new Map(), true);
			};
			const first = read([[0x200000000n, "First"]]);
			const second = read([
				[0x180000000n, "Second"],
				[0x200000000n, "Wrong"]
			]);
			const names: string[][] = [];
			for (let left = [first, second]; left.length > 0; ) {
				left = left.filter((steps) => {
					const step = steps.next();
					if (step.done) names.push(step.value.classes.map((cls) => cls.name));
					return !step.done;
				});
			}
			expect(names).toEqual([["First"], ["Second"]]);
		});

		it("extracts class protocol conformances from baseProtocols", () => {
			// Layout:
			//   0x0000 - 0x0008: __objc_classlist (1 pointer)
			//   0x1000 - 0x1028: class_t (40 bytes)
			//   0x2000 - 0x2040: class_ro_t (with baseProtocols at offset 40)
			//   0x3000 - 0x300F: class name string "MyViewController\0"
			//   0x4000 - 0x4018: protocol_list_t (count + 2 protocol pointers)
			//   0x5000 - 0x5010: protocol_t #1 (isa + mangledName)
			//   0x5100 - 0x5110: protocol_t #2 (isa + mangledName)
			//   0x6000 - 0x600F: protocol name #1 "UITableViewDelegate\0"
			//   0x6100 - 0x610F: protocol name #2 "UITableViewDataSource\0"

			const buf = new ArrayBuffer(0x7000);
			const view = new DataView(buf);
			const le = true;
			const baseVmaddr = 0x100000000n;

			// __objc_classlist at file offset 0 — one pointer to class_t vmaddr
			const classVmaddr = baseVmaddr + 0x1000n;
			view.setBigUint64(0, classVmaddr, le);

			// class_t at file offset 0x1000
			// data pointer at offset 32
			const roVmaddr = baseVmaddr + 0x2000n;
			view.setBigUint64(0x1000 + 32, roVmaddr, le);

			// class_ro_t at file offset 0x2000
			// name pointer at offset 24
			const nameVmaddr = baseVmaddr + 0x3000n;
			view.setBigUint64(0x2000 + 24, nameVmaddr, le);
			// baseMethods = 0 (no methods)
			view.setBigUint64(0x2000 + 32, 0n, le);
			// baseProtocols at offset 40
			const protocolsVmaddr = baseVmaddr + 0x4000n;
			view.setBigUint64(0x2000 + 40, protocolsVmaddr, le);

			// Class name string at file offset 0x3000
			writeCString(view, 0x3000, "MyViewController");

			// protocol_list_t at file offset 0x4000
			// count (8 bytes) + protocol_t* array
			view.setBigUint64(0x4000, 2n, le); // count = 2

			// Protocol pointers at 0x4008 and 0x4010
			const proto1Vmaddr = baseVmaddr + 0x5000n;
			const proto2Vmaddr = baseVmaddr + 0x5100n;
			view.setBigUint64(0x4000 + 8, proto1Vmaddr, le);
			view.setBigUint64(0x4000 + 16, proto2Vmaddr, le);

			// protocol_t #1 at 0x5000: isa(8) + mangledName(8)
			const proto1NameVmaddr = baseVmaddr + 0x6000n;
			view.setBigUint64(0x5000 + 8, proto1NameVmaddr, le);

			// protocol_t #2 at 0x5100: isa(8) + mangledName(8)
			const proto2NameVmaddr = baseVmaddr + 0x6100n;
			view.setBigUint64(0x5100 + 8, proto2NameVmaddr, le);

			// Protocol name strings
			writeCString(view, 0x6000, "UITableViewDelegate");
			writeCString(view, 0x6100, "UITableViewDataSource");

			const classlistSection = makeSection("__DATA", "__objc_classlist", baseVmaddr, 8n, 0);

			const segments = [makeSegment("__DATA", baseVmaddr, 0x7000n, 0n, 0x7000n)];

			const rebaseMap = new Map<number, bigint>();
			const result = runSteps(extractObjCMetadata(buf, [classlistSection], segments, rebaseMap, le));

			expect(result.classes.length).toBe(1);
			expect(result.classes[0]!.name).toBe("MyViewController");
			expect(result.classes[0]!.protocols).toEqual(["UITableViewDelegate", "UITableViewDataSource"]);
		});

		it("extracts protocol details with instance and class methods", () => {
			// Layout:
			//   0x0000 - 0x0008: __objc_protolist (1 pointer)
			//   0x1000 - 0x1040: protocol_t (full structure with method lists)
			//   0x2000 - 0x200F: protocol name "MyProtocol\0"
			//   0x3000 - 0x3020: instance method_list_t (1 method)
			//   0x3100 - 0x3120: class method_list_t (1 method)
			//   0x4000 - 0x400F: selector "doSomething:\0"
			//   0x4100 - 0x410F: selector "sharedInstance\0"
			//   0x5000 - 0x500F: type encoding "v@:@?\0"
			//   0x5100 - 0x510F: type encoding "@:\0"

			const buf = new ArrayBuffer(0x8000);
			const view = new DataView(buf);
			const le = true;
			const baseVmaddr = 0x100000000n;

			// __objc_protolist at file offset 0
			const protoVmaddr = baseVmaddr + 0x1000n;
			view.setBigUint64(0, protoVmaddr, le);

			// protocol_t at 0x1000:
			// isa(8) + mangledName(8) + protocols(8) + instanceMethods(8) + classMethods(8) + ...
			const nameVmaddr = baseVmaddr + 0x2000n;
			const protocolsVmaddr = baseVmaddr + 0x6000n;
			const instMethodsVmaddr = baseVmaddr + 0x3000n;
			const classMethodsVmaddr = baseVmaddr + 0x3100n;
			const propertiesVmaddr = baseVmaddr + 0x7000n;

			view.setBigUint64(0x1000 + 0, 0n, le); // isa
			view.setBigUint64(0x1000 + 8, nameVmaddr, le); // mangledName
			view.setBigUint64(0x1000 + 16, protocolsVmaddr, le); // inherited protocols
			view.setBigUint64(0x1000 + 24, instMethodsVmaddr, le); // instanceMethods
			view.setBigUint64(0x1000 + 32, classMethodsVmaddr, le); // classMethods
			view.setBigUint64(0x1000 + 40, 0n, le); // optionalInstanceMethods
			view.setBigUint64(0x1000 + 48, 0n, le); // optionalClassMethods
			view.setBigUint64(0x1000 + 56, propertiesVmaddr, le); // instanceProperties
			view.setUint32(0x1000 + 64, 96, le); // size
			view.setBigUint64(0x1000 + 72, baseVmaddr + 0x7400n, le); // extendedMethodTypes
			view.setBigUint64(0x1000 + 88, baseVmaddr + 0x7100n, le); // classProperties

			// Extended types: one pointer per method, instance methods first
			view.setBigUint64(0x7400, baseVmaddr + 0x7500n, le);
			view.setBigUint64(0x7408, baseVmaddr + 0x7600n, le);
			writeCString(view, 0x7500, 'v24@0:8@?<v@?@"NSError">16');
			writeCString(view, 0x7600, '@"NSCache"16@0:8');

			// Class property list at 0x7100: "value", the same entry as the instance property
			view.setUint32(0x7100, 16, le);
			view.setUint32(0x7104, 1, le);
			view.setBigUint64(0x7108, baseVmaddr + 0x7200n, le);
			view.setBigUint64(0x7110, baseVmaddr + 0x7300n, le);

			// Protocol name
			writeCString(view, 0x2000, "MyProtocol");

			// Inherited protocol_list_t at 0x6000 → ParentProtocol at 0x6200
			view.setBigUint64(0x6000, 1n, le); // count
			view.setBigUint64(0x6008, baseVmaddr + 0x6200n, le); // protocol_t*
			view.setBigUint64(0x6200 + 8, baseVmaddr + 0x6300n, le); // mangledName
			writeCString(view, 0x6300, "ParentProtocol");

			// Property list at 0x7000: one property "value" (T@"NSString",R,N)
			view.setUint32(0x7000, 16, le); // entsize
			view.setUint32(0x7004, 1, le); // count
			view.setBigUint64(0x7008, baseVmaddr + 0x7200n, le); // name
			view.setBigUint64(0x7010, baseVmaddr + 0x7300n, le); // attributes
			writeCString(view, 0x7200, "value");
			writeCString(view, 0x7300, 'T@"NSString",R,N');

			// Instance method_list_t at 0x3000 (absolute format):
			// entsize_and_flags(4) + count(4) + [method entries]
			// method entry: name_ptr(8) + types_ptr(8) + imp_ptr(8) = 24 bytes
			view.setUint32(0x3000, 24, le); // entsize (24 bytes per entry)
			view.setUint32(0x3004, 1, le); // count = 1

			const instSelVmaddr = baseVmaddr + 0x4000n;
			const instTypesVmaddr = baseVmaddr + 0x5000n;
			view.setBigUint64(0x3000 + 8, instSelVmaddr, le); // selector
			view.setBigUint64(0x3000 + 16, instTypesVmaddr, le); // types
			view.setBigUint64(0x3000 + 24, 0n, le); // imp (not needed)

			// Class method_list_t at 0x3100
			view.setUint32(0x3100, 24, le); // entsize
			view.setUint32(0x3104, 1, le); // count = 1

			const classSelVmaddr = baseVmaddr + 0x4100n;
			const classTypesVmaddr = baseVmaddr + 0x5100n;
			view.setBigUint64(0x3100 + 8, classSelVmaddr, le);
			view.setBigUint64(0x3100 + 16, classTypesVmaddr, le);
			view.setBigUint64(0x3100 + 24, 0n, le);

			// Selector strings
			writeCString(view, 0x4000, "doSomething:");
			writeCString(view, 0x4100, "sharedInstance");

			// Type encodings
			writeCString(view, 0x5000, "v@:@?");
			writeCString(view, 0x5100, "@:");

			const protolistSection = makeSection("__DATA", "__objc_protolist", baseVmaddr, 8n, 0);

			const segments = [makeSegment("__DATA", baseVmaddr, 0x8000n, 0n, 0x8000n)];

			const rebaseMap = new Map<number, bigint>();
			const result = runSteps(extractObjCMetadata(buf, [protolistSection], segments, rebaseMap, le));

			expect(result.protocols).toEqual(["MyProtocol"]);
			expect(result.protocolDetails.length).toBe(1);

			const proto = result.protocolDetails[0]!;
			expect(proto.name).toBe("MyProtocol");
			expect(proto.instanceMethods.length).toBe(1);
			expect(proto.instanceMethods[0]!.selector).toBe("doSomething:");
			expect(proto.instanceMethods[0]!.signature).toBe("-(void)doSomething:(void (^)(NSError *))arg0");
			expect(proto.classMethods.length).toBe(1);
			expect(proto.classMethods[0]!.selector).toBe("sharedInstance");
			expect(proto.classMethods[0]!.signature).toBe("+(NSCache *)sharedInstance");
			expect(proto.protocols).toEqual(["ParentProtocol"]);
			expect(proto.properties).toHaveLength(2);
			expect(proto.properties?.[0]?.name).toBe("value");
			expect(proto.properties?.[0]?.type).toBe("NSString *");
			expect(proto.properties?.map((p) => p.attributeList)).toEqual([
				["readonly", "nonatomic"],
				["class", "readonly", "nonatomic"]
			]);
			expect(proto.optionalInstanceMethods).toEqual([]);
			expect(proto.optionalClassMethods).toEqual([]);
		});

		it("extracts superclass, ivars, and properties from class_ro_t", () => {
			// Layout:
			//   0x0000 __objc_classlist (1 pointer → class_t)
			//   0x1000 class_t (superclass@8 → 0x1800, data@32 → 0x2000)
			//   0x1800 superclass class_t (data@32 → 0x1900)
			//   0x1900 superclass class_ro_t (name@24 → 0x1A00 "BaseClass")
			//   0x2000 class_ro_t (name@24, ivars@48, baseProperties@64)
			//   0x3000 "MyClass"
			//   0x4000 ivar_list_t (1 ivar: _count @offset 16, type "i")
			//   0x5000 property_list_t (1 property: count, attrs "Ti,N,V_count")
			const buf = new ArrayBuffer(0x6000);
			const view = new DataView(buf);
			const le = true;
			const base = 0x100000000n;

			view.setBigUint64(0, base + 0x1000n, le); // classlist[0]

			// class_t
			view.setBigUint64(0x1000 + 8, base + 0x1800n, le); // superclass
			view.setBigUint64(0x1000 + 32, base + 0x2000n, le); // data → ro

			// superclass class_t + ro
			view.setBigUint64(0x1800 + 32, base + 0x1900n, le); // data → superRo
			view.setBigUint64(0x1900 + 24, base + 0x1a00n, le); // name
			writeCString(view, 0x1a00, "BaseClass");

			// class_ro_t
			view.setBigUint64(0x2000 + 24, base + 0x3000n, le); // name
			view.setBigUint64(0x2000 + 32, 0n, le); // baseMethods
			view.setBigUint64(0x2000 + 40, 0n, le); // baseProtocols
			view.setBigUint64(0x2000 + 48, base + 0x4000n, le); // ivars
			view.setBigUint64(0x2000 + 64, base + 0x5000n, le); // baseProperties
			writeCString(view, 0x3000, "MyClass");

			// ivar_list_t
			view.setUint32(0x4000, 32, le); // entsize
			view.setUint32(0x4004, 1, le); // count
			view.setBigUint64(0x4008 + 0, base + 0x4100n, le); // offset_ptr
			view.setUint32(0x4100, 16, le); // offset value
			view.setBigUint64(0x4008 + 8, base + 0x4200n, le); // name
			writeCString(view, 0x4200, "_count");
			view.setBigUint64(0x4008 + 16, base + 0x4300n, le); // type
			writeCString(view, 0x4300, "i");

			// property_list_t
			view.setUint32(0x5000, 16, le); // entsize
			view.setUint32(0x5004, 1, le); // count
			view.setBigUint64(0x5008 + 0, base + 0x5200n, le); // name
			writeCString(view, 0x5200, "count");
			view.setBigUint64(0x5008 + 8, base + 0x5300n, le); // attributes
			writeCString(view, 0x5300, "Ti,N,V_count");

			const classlistSection = makeSection("__DATA", "__objc_classlist", base, 8n, 0);
			const segments = [makeSegment("__DATA", base, 0x6000n, 0n, 0x6000n)];
			const result = runSteps(extractObjCMetadata(buf, [classlistSection], segments, new Map(), le));

			expect(result.classes.length).toBe(1);
			const cls = result.classes[0]!;
			expect(cls.name).toBe("MyClass");
			expect(cls.superclass).toBe("BaseClass");
			expect(cls.ivars).toEqual([{ name: "_count", type: "int", offset: 16 }]);
			expect(cls.properties).toEqual([
				{
					name: "count",
					type: "int",
					attributes: "Ti,N,V_count",
					attributeList: ["nonatomic"],
					ivar: "_count"
				}
			]);
		});

		it("names an external superclass from the bind map", () => {
			const buf = new ArrayBuffer(0x4000);
			const view = new DataView(buf);
			const le = true;
			const base = 0x100000000n;

			view.setBigUint64(0, base + 0x1000n, le); // classlist[0]
			view.setBigUint64(0x1000 + 32, base + 0x2000n, le); // data → ro
			// superclass@8 is an external bind (raw value irrelevant)
			view.setBigUint64(0x2000 + 24, base + 0x3000n, le); // name
			writeCString(view, 0x3000, "MyView");

			const classlistSection = makeSection("__DATA", "__objc_classlist", base, 8n, 0);
			const segments = [makeSegment("__DATA", base, 0x4000n, 0n, 0x4000n)];
			const bindMap = new Map([[0x1000 + 8, { symbolName: "_OBJC_CLASS_$_UIView", ordinal: 2 }]]);
			const libraries = ["/usr/lib/libobjc.A.dylib", "/System/Library/Frameworks/UIKit.framework/UIKit"];

			const result = runSteps(
				extractObjCMetadata(buf, [classlistSection], segments, new Map(), le, true, bindMap, libraries)
			);

			expect(result.classes[0]!.name).toBe("MyView");
			expect(result.classes[0]!.superclass).toBe("UIView");
			expect(result.classes[0]!.superclassFramework).toBe("UIKit");
		});

		it("extracts categories from __objc_catlist with an in-file target class", () => {
			// 0x0000 __objc_catlist (1 pointer → category_t)
			//   category_t: name@0, cls@8 → class_t@0x1000, instanceMethods@16 → list@0x4000
			// 0x1000 class_t (data@32 → ro@0x1100); ro name@24 → "TargetClass"
			const buf = new ArrayBuffer(0x6000);
			const view = new DataView(buf);
			const le = true;
			const base = 0x100000000n;

			view.setBigUint64(0, base + 0x2000n, le); // catlist[0] → category_t

			// target class_t + ro
			view.setBigUint64(0x1000 + 32, base + 0x1100n, le); // data → ro
			view.setBigUint64(0x1100 + 24, base + 0x1200n, le); // name
			writeCString(view, 0x1200, "TargetClass");

			// category_t @0x2000
			view.setBigUint64(0x2000 + 0, base + 0x2100n, le); // name
			writeCString(view, 0x2100, "MyCategory");
			view.setBigUint64(0x2000 + 8, base + 0x1000n, le); // cls → target class_t
			view.setBigUint64(0x2000 + 16, base + 0x4000n, le); // instanceMethods

			// method_list_t @0x4000 (absolute, 1 method)
			view.setUint32(0x4000, 24, le); // entsize
			view.setUint32(0x4004, 1, le); // count
			view.setBigUint64(0x4008, base + 0x4100n, le); // name
			writeCString(view, 0x4100, "extraMethod");

			const catlistSection = makeSection("__DATA", "__objc_catlist", base, 8n, 0);
			const segments = [makeSegment("__DATA", base, 0x6000n, 0n, 0x6000n)];
			const result = runSteps(extractObjCMetadata(buf, [catlistSection], segments, new Map(), le));

			expect(result.categories.length).toBe(1);
			const cat = result.categories[0]!;
			expect(cat.name).toBe("MyCategory");
			expect(cat.className).toBe("TargetClass");
			expect(cat.methods.map((m) => m.selector)).toEqual(["extraMethod"]);
		});

		it("names an external category target class from the bind map", () => {
			const buf = new ArrayBuffer(0x4000);
			const view = new DataView(buf);
			const le = true;
			const base = 0x100000000n;

			view.setBigUint64(0, base + 0x2000n, le); // catlist[0]
			view.setBigUint64(0x2000 + 0, base + 0x2100n, le); // name
			writeCString(view, 0x2100, "MD5");
			// cls@8 is an external bind

			const catlistSection = makeSection("__DATA", "__objc_catlist", base, 8n, 0);
			const segments = [makeSegment("__DATA", base, 0x4000n, 0n, 0x4000n)];
			const bindMap = new Map([[0x2000 + 8, { symbolName: "_OBJC_CLASS_$_NSString" }]]);

			const result = runSteps(extractObjCMetadata(buf, [catlistSection], segments, new Map(), le, true, bindMap));

			expect(result.categories[0]!.name).toBe("MD5");
			expect(result.categories[0]!.className).toBe("NSString");
		});

		it("names an external Swift category target class by its ObjC runtime name", () => {
			const categoryOn = (symbolName: string) => {
				const buf = new ArrayBuffer(0x4000);
				const view = new DataView(buf);
				const base = 0x100000000n;
				view.setBigUint64(0, base + 0x2000n, true); // catlist[0]
				view.setBigUint64(0x2000 + 0, base + 0x2100n, true); // name
				writeCString(view, 0x2100, "Persistence");
				const catlistSection = makeSection("__DATA", "__objc_catlist", base, 8n, 0);
				const segments = [makeSegment("__DATA", base, 0x4000n, 0n, 0x4000n)];
				const bindMap = new Map([[0x2000 + 8, { symbolName }]]);
				return runSteps(extractObjCMetadata(buf, [catlistSection], segments, new Map(), true, true, bindMap))
					.categories[0]!.className;
			};

			// Class metadata for Kit.Config, a Swift class in another module
			expect(categoryOn("_$s3Kit6ConfigCN")).toBe("_TtC3Kit6Config");
			// Struct metadata is not a class
			expect(categoryOn("_$s3Kit6HolderVN")).toBe("?");
		});
	});

	describe("buildMethodSignature", () => {
		it("reads a block as a single argument", () => {
			// - (void)load:(void (^)(void (^)(void), int))cb count:(int)n name:(NSString *)s
			const signature = (block: string) => buildMethodSignature("load:count:name:", `v36@0:8${block}16i24@28`);
			expect(signature("@?")).toBe("-(void)load:(id /* block */)arg0 count:(int)arg1 name:(id)arg2");
			// Protocols can record the block's own signature
			expect(signature("@?<v@?@?<v@?>i>")).toBe(
				"-(void)load:(void (^)(void (^)(void), int))arg0 count:(int)arg1 name:(id)arg2"
			);
		});

		it("nests blocks, arrays and pointers the way C does", () => {
			const argument = (type: string) =>
				/\((?!void\)s)(.*)\)arg0/.exec(buildMethodSignature("s:", `v@:${type}`))![1];
			expect(argument('@?<@?<B@?i>@?@"NSURL">')).toBe("BOOL (^(^)(NSURL *))(int)");
			expect(argument("^@?<v@?>")).toBe("void (^*)(void)");
			expect(argument("^@?")).toBe("id /* block */ *");
			expect(argument("^^[4{CGPoint=dd}]")).toBe("CGPoint (**)[4]");
			expect(argument("^{?=i@?}")).toBe("struct { int x0; id /* block */ x1; } *");
		});

		it("tells pointers to structs from objects", () => {
			expect(buildMethodSignature("a:b:c:", 'v@:r^{CGPath=}^^{CGRect={CGPoint=dd}}@"CGPath"')).toBe(
				"-(void)a:(struct CGPath *)arg0 b:(struct CGRect **)arg1 c:(CGPath *)arg2"
			);
		});

		it("decodes _Atomic, _Complex and extended scalar types", () => {
			// _Atomic(BOOL) *, _Complex double, long double, unsigned __int128, then an int
			expect(buildMethodSignature("a:b:c:d:e:", "v88@0:8^AB16jd24D40T56i72")).toBe(
				"-(void)a:(BOOL *)arg0 b:(_Complex double)arg1 c:(long double)arg2 d:(unsigned __int128)arg3 e:(int)arg4"
			);
		});
	});

	describe("refineMethodTypes", () => {
		const method = (selector: string, encoding: string, plain?: string): ObjCMethod => ({
			selector,
			signature: buildMethodSignature(selector, encoding, !selector.startsWith("shared")),
			...(plain && { _plainTypes: plain })
		});
		const property = (name: string, attributes: string, isClass = false): ObjCProperty => {
			const { attributeList, ...decoded } = decodePropertyAttributes(attributes);
			return { name, attributes, ...decoded, attributeList: [...(isClass ? ["class"] : []), ...attributeList] };
		};
		const loader: ObjCProtocol = {
			name: "Loader",
			instanceMethods: [method("load:", 'v@:@?<v@?@"NSData">', "v@:@?"), method("done", "@?<v@?>@:", "@?@:")],
			classMethods: [],
			optionalInstanceMethods: [],
			optionalClassMethods: []
		};
		const signatures = (owner: ObjCClass | ObjCCategory) => owner.methods.map((m) => m.signature);

		it("types implementations from inherited protocols and superclasses", () => {
			const child: ObjCProtocol = { ...loader, name: "Child", protocols: ["Loader"], instanceMethods: [] };
			const base: ObjCClass = { name: "Base", methods: [method("load:", "v@:@?")], protocols: ["Child"] };
			const sub: ObjCClass = { name: "Sub", superclass: "Base", methods: [method("load:", "v@:@?")] };
			const category: ObjCCategory = {
				name: "Extra",
				className: "Sub",
				methods: [method("load:", "v@:@?")],
				properties: [],
				protocols: []
			};
			const other: ObjCClass = { name: "Other", methods: [method("load:", "v@:@?")] };
			runSteps(refineMethodTypes([sub, base, other], [category], [loader, child]));
			for (const owner of [base, sub, category]) {
				expect(signatures(owner)).toEqual(["-(void)load:(void (^)(NSData *))arg0"]);
			}
			expect(signatures(other)).toEqual(["-(void)load:(id /* block */)arg0"]);
		});

		it("leaves a method alone when its own types differ from the declaration", () => {
			const cls: ObjCClass = { name: "A", methods: [method("load:", "v@:i")], protocols: ["Loader"] };
			runSteps(refineMethodTypes([cls], [], [loader]));
			expect(signatures(cls)).toEqual(["-(void)load:(int)arg0"]);
		});

		it("types accessors from their properties", () => {
			const cls: ObjCClass = {
				name: "A",
				methods: [
					method("isOn", "@@:"),
					method("putOn:", "v@:@"),
					method("url", "@@:"),
					method("setUrl:", "v@:@"),
					method("shared", "@@:")
				],
				properties: [
					property("on", 'T@"NSDate",&,GisOn,SputOn:'),
					property("url", 'T@"NSURL",R'),
					property("shared", 'T@"A",R', true)
				]
			};
			runSteps(refineMethodTypes([cls], [], []));
			expect(signatures(cls)).toEqual([
				"-(NSDate *)isOn",
				"-(void)putOn:(NSDate *)arg0",
				"-(NSURL *)url",
				// Written by hand: the property has no setter
				"-(void)setUrl:(id)arg0",
				"+(A *)shared"
			]);
		});

		it("gives block properties and their ivars the signature of the protocol's accessor", () => {
			const cls: ObjCClass = {
				name: "A",
				methods: [method("done", "@?@:")],
				protocols: ["Loader"],
				properties: [property("done", "T@?,R,V_done")],
				ivars: [{ name: "_done", type: "id /* block */", offset: 8 }]
			};
			runSteps(refineMethodTypes([cls], [], [loader]));
			expect([cls.properties![0]!.type, cls.ivars![0]!.type]).toEqual(["void (^)(void)", "void (^)(void)"]);
		});

		it("stops at a superclass cycle", () => {
			const classes: ObjCClass[] = [
				{ name: "A", superclass: "B", methods: [] },
				{ name: "B", superclass: "A", methods: [] }
			];
			expect(() => runSteps(refineMethodTypes(classes, [], []))).not.toThrow();
		});
	});

	describe("declareVariable", () => {
		const declare = (encoding: string) => declareVariable(decodePropertyAttributes(`T${encoding}`).type, "v");

		it("places the name according to the type", () => {
			expect(declare("i")).toBe("int v");
			expect(declare('@"NSString"')).toBe("NSString *v");
			expect(declare('^@"NSError"')).toBe("NSError **v");
			expect(declare('@"<NSCopying><NSCoding>"')).toBe("id<NSCopying, NSCoding> v");
			expect(declare('@"NSView<NSCopying><NSCoding>"')).toBe("NSView<NSCopying, NSCoding> *v");
			expect(declare("[2[3i]]")).toBe("int v[2][3]");
			expect(declare("[5^i]")).toBe("int *v[5]");
			expect(declare("^[4c]")).toBe("char (*v)[4]");
			expect(declare("[2^[4c]]")).toBe("char (*v[2])[4]");
			expect(declare("b3")).toBe("unsigned int v : 3");
			expect(declare("@?")).toBe("id /* block */ v");
			expect(declare("@?<v@?i>")).toBe("void (^v)(int)");
			expect(declare("[2@?<v@?>]")).toBe("void (^v[2])(void)");
			expect(declare("b40")).toBe("unsigned long long v : 40");
		});

		it("declares function pointers and opaque anonymous structs as void *", () => {
			expect(declare("^?")).toBe("void *v");
			expect(declare("^{?}")).toBe("void *v");
		});

		it("spells out anonymous structs and unions", () => {
			expect(declare("^{?=i{?=[4c]^?}}")).toBe("struct { int x0; struct { char x0[4]; void *x1; } x1; } *v");
			expect(declare("(Value=if)")).toBe("union Value v");
			expect(declare('{?="a"i"o"@"s"@"NSString"""(?="b"b3"f"f)}')).toBe(
				"struct { int a; id o; NSString *s; union { unsigned int b : 3; float f; }; } v"
			);
			// A vector member has no encoding
			expect(declare('{?="origin""scale"d}')).toBe("struct { /* origin */ double scale; } v");
		});
	});

	describe("decodePropertyAttributes", () => {
		it("keeps commas inside a C++ template name", () => {
			expect(decodePropertyAttributes("T{pair<int, Color>=i{Color=i}},N,V_pr")).toEqual({
				type: "pair<int, Color>",
				attributeList: ["nonatomic"],
				ivar: "_pr"
			});
		});
	});

	describe("describeUnnamedMethod", () => {
		it("decodes return and argument types with placeholder selector segments", () => {
			// v24@0:8@16 → void return, one object argument
			expect(describeUnnamedMethod("v24@0:8@16", true)).toBe("-(void)…:(id)arg0");
			// Q16@0:8 → NSUInteger return, no arguments (e.g. -hash)
			expect(describeUnnamedMethod("Q16@0:8", true)).toBe("-(unsigned long long)…");
			// Class method prefix
			expect(describeUnnamedMethod("B16@0:8", false)).toBe("+(BOOL)…");
		});

		it("falls back to an id prototype for an empty encoding", () => {
			expect(describeUnnamedMethod("", true)).toBe("-(id)…");
		});
	});

	describe("enrichMethodsFromSymbols shared-cache selector recovery", () => {
		/** A relative-method entry left unnamed, carrying its selector-pool offset. */
		const unnamed = (encoding: string, nameOffset: number, isClassMethod = false) => ({
			selector: "",
			signature: encoding,
			...(isClassMethod && { _isClassMethod: true as const }),
			_nameOffset: nameOffset
		});

		it("pairs same-arity methods by implementation address and carries the result to protocols", () => {
			const encoding = "v48@0:8@16@24@32@40";
			const classes: ObjCClass[] = [
				{
					name: "Foo",
					methods: [
						{ selector: "", signature: encoding, _imp: 0x2000n, _nameOffset: 200 },
						{ selector: "", signature: encoding, _imp: 0x3000n, _nameOffset: 300 }
					]
				}
			];
			const protocols: ObjCProtocol[] = [
				{
					name: "Barable",
					instanceMethods: [unnamed(encoding, 200)],
					classMethods: [],
					optionalInstanceMethods: [],
					optionalClassMethods: []
				}
			];
			runSteps(
				enrichMethodsFromSymbols(
					classes,
					[
						{
							name: "-[Foo observeValueForKeyPath:ofObject:change:context:]",
							address: 0x3000n
						},
						{
							name: "-[Foo itemCollection:item:representation:beganDataTransferWithProgress:]",
							address: 0x2000n
						}
					],
					[],
					protocols
				)
			);

			// Argument-count ordering would have swapped these, but the IMP addresses pin
			// each selector to its method exactly.
			expect(classes[0]!.methods.map((m) => m.selector)).toEqual([
				"itemCollection:item:representation:beganDataTransferWithProgress:",
				"observeValueForKeyPath:ofObject:change:context:"
			]);
			expect(protocols[0]!.instanceMethods[0]!.selector).toBe(
				"itemCollection:item:representation:beganDataTransferWithProgress:"
			);
		});

		it("recovers category selectors from external Class(Category) symbols", () => {
			const categories: ObjCCategory[] = [
				{
					name: "Pasteboard",
					className: "?",
					methods: [{ selector: "", signature: "B16@0:8", _imp: 0x7000n, _nameOffset: 700 }],
					properties: [],
					protocols: []
				}
			];
			runSteps(
				enrichMethodsFromSymbols(
					[],
					[{ name: "-[NSURL(Pasteboard) _pb_isDirectory]", address: 0x7000n }],
					categories,
					[]
				)
			);

			expect(categories[0]!.methods[0]!.selector).toBe("_pb_isDirectory");
			expect(categories[0]!.className).toBe("NSURL");
		});

		it("carries a class-recovered selector to a protocol sharing its name offset", () => {
			const classes: ObjCClass[] = [{ name: "Foo", methods: [unnamed("v24@0:8@16", 100)] }];
			const protocols: ObjCProtocol[] = [
				{
					name: "Barable",
					instanceMethods: [unnamed("v24@0:8@16", 100)],
					classMethods: [],
					optionalInstanceMethods: [],
					optionalClassMethods: []
				}
			];
			runSteps(enrichMethodsFromSymbols(classes, [{ name: "-[Foo doThing:]" }], [], protocols));

			expect(classes[0]!.methods[0]!.selector).toBe("doThing:");
			expect(protocols[0]!.instanceMethods[0]!.selector).toBe("doThing:");
			expect(protocols[0]!.instanceMethods[0]!.signature).toBe("-(void)doThing:(id)arg0");
		});

		it("drops an offset that resolves to conflicting selectors across classes", () => {
			const classes: ObjCClass[] = [
				{ name: "A", methods: [unnamed("v24@0:8@16", 100)] },
				{ name: "B", methods: [unnamed("v24@0:8@16", 100)] }
			];
			const protocols: ObjCProtocol[] = [
				{
					name: "P",
					instanceMethods: [unnamed("v24@0:8@16", 100)],
					classMethods: [],
					optionalInstanceMethods: [],
					optionalClassMethods: []
				}
			];
			runSteps(enrichMethodsFromSymbols(classes, [{ name: "-[A one:]" }, { name: "-[B two:]" }], [], protocols));

			// Offset 100 maps to two different selectors, so it is untrusted: the protocol
			// method stays unnamed rather than guessing.
			expect(protocols[0]!.instanceMethods[0]!.selector).toBe("");
		});

		it("names a protocol-only method from the image's selector-pool delta", () => {
			const classes: ObjCClass[] = [
				{
					name: "Foo",
					methods: [{ selector: "", signature: "v24@0:8@16", _imp: 0x1000n, _nameOffset: 100 }]
				}
			];
			const protocols: ObjCProtocol[] = [
				{
					name: "ServerProtocol",
					instanceMethods: [unnamed("v24@0:8@16", 2500)],
					classMethods: [],
					optionalInstanceMethods: [],
					optionalClassMethods: []
				}
			];
			// Exact IMP match names `foo:` and pins the delta: pool offset = nameOffset + 10400.
			// `bar:` is implemented nowhere in this image, only reachable through the pool.
			const pool = new Map<bigint, string>([
				[10500n, "foo:"],
				[12900n, "bar:"]
			]);
			runSteps(
				enrichMethodsFromSymbols(classes, [{ name: "-[Foo foo:]", address: 0x1000n }], [], protocols, pool)
			);

			expect(classes[0]!.methods[0]!.selector).toBe("foo:");
			expect(protocols[0]!.instanceMethods[0]!.selector).toBe("bar:");
			expect(protocols[0]!.instanceMethods[0]!.signature).toBe("-(void)bar:(id)arg0");
		});
	});

	describe("buildMsgSendSelectorMap", () => {
		it("maps the selector-pool offset loaded by an arm64 msgSend stub", () => {
			const view = new DataView(new ArrayBuffer(0x4000));
			const segments = [makeSegment("__TEXT", 0x100000000n, 0x4000n, 0n, 0x4000n)];
			const selrefs = makeSection("__DATA_CONST", "__objc_selrefs", 0x100002000n, 8n, 0x2000);

			// adrp x1, 0x100002000; ldr x1, [x1]
			view.setUint32(0x1000, 0xb0000001, true);
			view.setUint32(0x1004, 0xf9400021, true);
			// Low 36 bits are the shared-cache selector-pool offset.
			view.setBigUint64(0x2000, 0x1000000001234n, true);

			const map = buildMsgSendSelectorMap(
				view,
				[selrefs],
				segments,
				[{ name: "_objc_msgSend$bar:", address: 0x100001000n }],
				true,
				true
			);

			expect(map.get(0x1234n)).toBe("bar:");
		});
	});
});
