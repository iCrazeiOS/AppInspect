/** Builds the CMS signatures that code signatures hold. */

/** Common name of the `leaf` certificate, which `authority` issued. */
export const LEAF_NAME = "Apple Development: Zoë Example (ABCDE12345)";

const CERTIFICATES = {
	authority:
		"MIIBaTCCARCgAwIBAgIUShtReVcl+F0eExqR4rVb7wMQJIcwCgYIKoZIzj0EAwIwGjEYMBYGA1UEAwwPRXhhbXBsZSBSb290IENB" +
		"MCAXDTI2MTIyNzE4MDk0M1oYDzIxMjYxMjAzMTgwOTQzWjAaMRgwFgYDVQQDDA9FeGFtcGxlIFJvb3QgQ0EwWTATBgcqhkjOPQIB" +
		"BggqhkjOPQMBBwNCAASwEKkeIlptdIbCMcP7ZOT96sn0RUxwJXMw1/ncBcmg7T81r5Fk1lGuhlelouJtSwOrWTmDEwhNDUz8N+43" +
		"8umVozIwMDAdBgNVHQ4EFgQUsgsy/IbEZ+Jnb9MVwmeXCdv2auQwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBEAiAt" +
		"sEyRDWt6x5Ka0AyaqGeEfpWTZtnQ/l3cZb/ddxWzqgIgVVwIau0NGhAkqtr8K8jG9VTdqE0KsqdMUZzBwfHpknE=",
	leaf:
		"MIIBqzCCAVKgAwIBAgIBBzAKBggqhkjOPQQDAjAaMRgwFgYDVQQDDA9FeGFtcGxlIFJvb3QgQ0EwIBcNMjYxMjI3MTgwOTQzWhgP" +
		"MjEyNjEyMDMxODA5NDNaMF8xETAPBgoJkiaJk/IsZAEBDAFYMTUwMwYDVQQDDCxBcHBsZSBEZXZlbG9wbWVudDogWm/DqyBFeGFt" +
		"cGxlIChBQkNERTEyMzQ1KTETMBEGA1UECwwKQUJDREUxMjM0NTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABNN/tNSptAqUygcV" +
		"eVYWBnbZmJv1FOLjsCv8aS5W4TnP1QuSuweD1yRRSdZUGwID/k+QQthhq/NnaQcbS5y4QuCjQjBAMB0GA1UdDgQWBBRHJirCp0/s" +
		"Gm7eQ/l1mOauOxFtnzAfBgNVHSMEGDAWgBSyCzL8hsRn4mdv0xXCZ5cJ2/Zq5DAKBggqhkjOPQQDAgNHADBEAiAVBV2Kfdb+2mFi" +
		"eh+/1H2EQBdPBNQExse1du1JD1lEFwIgRDWRQ0iZP0MXpLYaYFSBnUFbURrfC0slxQbWoJbwtg0="
};

function element(tag: number, contents: Uint8Array[], isIndefinite: boolean): Uint8Array {
	const length = contents.reduce((sum, { byteLength }) => sum + byteLength, 0);
	const header = isIndefinite ? [tag, 0x80] : [tag, 0x82, length >> 8, length & 0xff];
	return new Uint8Array(Buffer.concat([new Uint8Array(header), ...contents, new Uint8Array(isIndefinite ? 2 : 0)]));
}

/** A signature with these certificates and no signer details, which are not looked at. */
export function buildCms(certificates: (keyof typeof CERTIFICATES)[], isIndefinite = false): Uint8Array {
	const build = (tag: number, ...contents: Uint8Array[]) => element(tag, contents, isIndefinite);
	const version = new Uint8Array([0x02, 0x01, 0x01]);
	const signedDataType = new Uint8Array([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]);
	const certificateSet = certificates.map((name) => new Uint8Array(Buffer.from(CERTIFICATES[name], "base64")));
	const signedData = build(0x30, version, ...(certificateSet.length > 0 ? [build(0xa0, ...certificateSet)] : []));
	return build(0x30, signedDataType, build(0xa0, signedData));
}
