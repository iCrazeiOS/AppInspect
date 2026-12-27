/** Which functions use each string, for the Strings tab and the MCP server. */

import type { LoadCommand, StringReferences } from "../../shared/types";
import { vmaddrToFileOffset } from "../parser/address";
import { demangleSwiftSymbol } from "../parser/swift-demangle";
import { formatFunctionName } from "../parser/xrefs";

/** The name `buildStringXrefMap` gives a function without a symbol. */
const UNNAMED_FUNCTION = /^sub_([0-9a-f]+)$/;

export function functionDisplayName(symbol: string): string {
	return demangleSwiftSymbol(symbol) ?? formatFunctionName(symbol);
}

/** Give the functions of `xrefs`, which most of the strings share, a readable name and a place to jump to. */
export function describeStringReferences(
	xrefs: ReadonlyMap<number, readonly string[]>,
	loadCommands: readonly LoadCommand[]
): StringReferences {
	const segments = loadCommands.flatMap((command) => (command.type === "segment" ? [command.segment] : []));
	const functions: StringReferences["functions"] = [];
	const indexes = new Map<string, number>();
	const indexOf = (symbol: string): number => {
		let index = indexes.get(symbol);
		if (index === undefined) {
			index = functions.length;
			indexes.set(symbol, index);
			const address = UNNAMED_FUNCTION.exec(symbol)?.[1];
			functions.push(
				address
					? { name: symbol, offset: vmaddrToFileOffset(BigInt(`0x${address}`), segments) ?? undefined }
					: { name: functionDisplayName(symbol), symbol }
			);
		}
		return index;
	};
	const byOffset = new Map<number, number[]>();
	for (const [offset, symbols] of xrefs) byOffset.set(offset, symbols.map(indexOf));
	return { functions, byOffset };
}
