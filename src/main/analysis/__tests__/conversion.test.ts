import { describe, expect, it } from "bun:test";
import { LC_ID_DYLIB, LC_LOAD_DYLIB, parseLoadCommands } from "../../parser/load-commands";
import { convertLoadCommands } from "../conversion";

/** A dylib command of 24 header bytes plus a 16-byte name. */
function dylibCommand(cmd: number, name: string): Uint8Array {
	const bytes = new Uint8Array(40);
	const view = new DataView(bytes.buffer);
	view.setUint32(0, cmd, true);
	view.setUint32(4, bytes.length, true);
	view.setUint32(8, 24, true);
	view.setUint32(16, 0x10000, true);
	view.setUint32(20, 0x10000, true);
	bytes.set(new TextEncoder().encode(name), 24);
	return bytes;
}

describe("convertLoadCommands", () => {
	it("keeps a dylib's own identity beside the libraries it links", () => {
		const commands = Buffer.concat([
			dylibCommand(LC_ID_DYLIB, "@rpath/libme.a"),
			dylibCommand(LC_LOAD_DYLIB, "/usr/lib/libz")
		]);
		const buffer = new Uint8Array(commands).buffer;
		const converted = convertLoadCommands(parseLoadCommands(buffer, 0, 2, commands.length, true));
		expect(converted.map((lc) => lc.type)).toEqual(["dylib", "id_dylib"]);
	});
});
