/**
 * Reads the signer's certificate out of a CMS (PKCS#7) signature. Nothing is verified.
 *
 * Apple's tools write BER with indefinite lengths, which DER parsers reject.
 */

import { X509Certificate } from "node:crypto";

const TAG_SEQUENCE = 0x30;
/** `[0]`, which holds both the signed data and its certificates. */
const TAG_CONTEXT_0 = 0xa0;
const MAX_DEPTH = 32;

interface Element {
	tag: number;
	start: number;
	contentStart: number;
	contentEnd: number;
	/** Where the next element starts. */
	end: number;
}

/** Read the element at `start`, or return null when it does not fit before `limit`. */
function readElement(bytes: Uint8Array, start: number, limit: number, depth = 0): Element | null {
	if (start + 2 > limit || depth > MAX_DEPTH) return null;
	const tag = bytes[start]!;
	const first = bytes[start + 1]!;
	let contentStart = start + 2;
	if (first === 0x80) {
		// Indefinite length: elements up to an empty one of tag 0
		let at = contentStart;
		while (bytes[at] !== 0 || bytes[at + 1] !== 0) {
			const child = readElement(bytes, at, limit, depth + 1);
			if (!child) return null;
			at = child.end;
		}
		return at + 2 <= limit ? { tag, start, contentStart, contentEnd: at, end: at + 2 } : null;
	}
	let length = first;
	if (first > 0x80) {
		const lengthBytes = first & 0x7f;
		if (lengthBytes > 4 || contentStart + lengthBytes > limit) return null;
		length = 0;
		for (let i = 0; i < lengthBytes; i++) length = length * 256 + bytes[contentStart + i]!;
		contentStart += lengthBytes;
	}
	const end = contentStart + length;
	return end <= limit ? { tag, start, contentStart, contentEnd: end, end } : null;
}

function readChildren(bytes: Uint8Array, parent: Element): Element[] {
	const children: Element[] = [];
	for (let at = parent.contentStart; at < parent.contentEnd; ) {
		const child = readElement(bytes, at, parent.contentEnd);
		if (!child) break;
		children.push(child);
		at = child.end;
	}
	return children;
}

/** The common name of the certificate that signed, or null when the signature carries none. */
export function parseSignerName(cms: Uint8Array): string | null {
	const contentInfo = readElement(cms, 0, cms.length);
	if (contentInfo?.tag !== TAG_SEQUENCE) return null;
	const content = readChildren(cms, contentInfo).find(({ tag }) => tag === TAG_CONTEXT_0);
	const signedData = content && readChildren(cms, content)[0];
	const certificateSet = signedData && readChildren(cms, signedData).find(({ tag }) => tag === TAG_CONTEXT_0);
	if (!certificateSet) return null;

	const certificates = readChildren(cms, certificateSet).flatMap(({ tag, start, end }) => {
		if (tag !== TAG_SEQUENCE) return [];
		try {
			return [new X509Certificate(cms.subarray(start, end))];
		} catch {
			return [];
		}
	});
	// The others are the authorities that issued it
	const signer = certificates.find(
		(certificate) => !certificates.some((other) => other !== certificate && other.issuer === certificate.subject)
	);
	// Has every subject field, by its short name
	const name: unknown = signer?.toLegacyObject().subject?.CN;
	return typeof name === "string" ? name : null;
}
