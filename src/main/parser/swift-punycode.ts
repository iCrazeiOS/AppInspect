/**
 * Swift's Punycode variant, which spells non-ASCII identifiers in manglings: digits are `a-z` then
 * `A-J`, the delimiter is `_`, and ASCII that is not valid in a symbol is shifted to U+D800.
 */

const BASE = 36;
const T_MIN = 1;
const T_MAX = 26;
const INITIAL_N = 128;
const INITIAL_BIAS = 72;
const SHIFTED_ASCII = 0xd800;
const DIGITS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ";

function adapt(delta: number, points: number, first: boolean): number {
	let d = first ? Math.floor(delta / 700) : Math.floor(delta / 2);
	d += Math.floor(d / points);
	let k = 0;
	while (d > ((BASE - T_MIN) * T_MAX) / 2) {
		d = Math.floor(d / (BASE - T_MIN));
		k += BASE;
	}
	return k + Math.floor(((BASE - T_MIN + 1) * d) / (d + 38));
}

function threshold(k: number, bias: number): number {
	return Math.min(Math.max(k - bias, T_MIN), T_MAX);
}

export function encodePunycode(name: string): string {
	const points = Array.from(name, (c) => (/[^\w$]/.test(c) && c < "\x80" ? SHIFTED_ASCII : 0) + c.codePointAt(0)!);
	const basic = points.filter((c) => c < INITIAL_N);
	let out = basic.length > 0 ? `${String.fromCharCode(...basic)}_` : "";
	let n = INITIAL_N;
	let delta = 0;
	let bias = INITIAL_BIAS;
	let handled = basic.length;
	while (handled < points.length) {
		const next = Math.min(...points.filter((c) => c >= n));
		delta += (next - n) * (handled + 1);
		n = next;
		for (const c of points) {
			if (c < n) delta++;
			if (c !== n) continue;
			let q = delta;
			for (let k = BASE; ; k += BASE) {
				const t = threshold(k, bias);
				if (q < t) break;
				out += DIGITS[t + ((q - t) % (BASE - t))];
				q = Math.floor((q - t) / (BASE - t));
			}
			out += DIGITS[q];
			bias = adapt(delta, handled + 1, handled === basic.length);
			delta = 0;
			handled++;
		}
		delta++;
		n++;
	}
	return out;
}

export function decodePunycode(input: string): string | null {
	const out: number[] = [];
	const delimiter = input.lastIndexOf("_");
	if (delimiter >= 0) {
		for (const c of input.slice(0, delimiter)) out.push(c.charCodeAt(0));
		input = input.slice(delimiter + 1);
	}
	let n = INITIAL_N;
	let i = 0;
	let bias = INITIAL_BIAS;
	let pos = 0;
	while (pos < input.length) {
		const oldI = i;
		let w = 1;
		for (let k = BASE; ; k += BASE) {
			const digit = DIGITS.indexOf(input[pos++] ?? " ");
			if (digit < 0) return null;
			i += digit * w;
			const t = threshold(k, bias);
			if (digit < t) break;
			w *= BASE - t;
		}
		bias = adapt(i - oldI, out.length + 1, oldI === 0);
		n += Math.floor(i / (out.length + 1));
		i %= out.length + 1;
		if (n < INITIAL_N) return null;
		out.splice(i++, 0, n);
	}
	return String.fromCodePoint(
		...out.map((c) => (c >= SHIFTED_ASCII && c < SHIFTED_ASCII + 0x80 ? c - SHIFTED_ASCII : c))
	);
}
