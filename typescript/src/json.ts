/**
 * JSON read without losing what a digest binds, and numbers written as Milliframe's canonical form writes them.
 *
 * A custody receipt binds the SHA-256 of canonical JSON (keys sorted by code point, two-space indent, one trailing
 * newline), and that form keeps an integer and a float of the same value apart: `1` and `1.0` are two spellings, and
 * a float is written as Python's `repr` writes it (`1e-05`, `1e+16`, `0.1`). `JSON.parse` reads `1.0` as `1` and
 * `Number.prototype.toString` writes `1e-7`, so a document read and written again by them alone is not the document
 * the engine hashed. `parseJson` reads it as `JSON.parse` does, into ordinary objects, arrays and numbers, and keeps
 * beside them, out of sight, which numbers were written as floats (and the digits of an integer past 2^53), so that
 * `canonicalJson` writes them back exactly.
 */

/** The deepest nesting `parseJson` reads, as the engine's own reader does. */
export const MAX_JSON_DEPTH = 64;

/**
 * Every object and array `parseJson` made, and, by member, the literal of each number that was written as a float or
 * as an integer past 2^53. A container held here was read losslessly: its other numbers were written as integers.
 */
const READ = new WeakMap<object, Map<string, string>>();

/** A JSON number, matched where the reader stands (sticky). */
const NUMBER = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;

/** The members of a container read by `parseJson` whose numbers were floats or unsafe integers, by member name. */
export function numberLiterals(container: object): Map<string, string> | undefined {
	return READ.get(container);
}

/** Whether a container was read by `parseJson`, so that every number in it is known to be an integer or a float. */
export function readLosslessly(container: object): boolean {
	return READ.has(container);
}

/**
 * Hand `from`'s knowledge of these members' numbers to `to` (a container built from `from`'s members). `to` then
 * counts as read losslessly exactly when `from` was.
 */
export function carryNumberLiterals(from: object, to: object, members: readonly string[]): void {
	const known = READ.get(from);
	if (known === undefined) return;
	const kept = new Map<string, string>();
	for (const member of members) {
		const literal = known.get(member);
		if (literal !== undefined) kept.set(member, literal);
	}
	READ.set(to, kept);
}

/** Whether a number literal is a float: it has a fraction or an exponent. */
export function isFloatLiteral(literal: string): boolean {
	return /[.eE]/.test(literal);
}

/**
 * A copy of `values` in which every number is a float, as a custody record binds the sides of a doc-redact box: a whole
 * number gains its fraction (`132` is written `132.0`, a whole zero `0.0`), and a float stays the float it was (`-0.0`
 * included). Any other member is kept as it is.
 */
export function asFloats(values: readonly unknown[]): unknown[] {
	const known = READ.get(values);
	const literals = new Map<string, string>();
	const floats = values.map((value, index) => {
		if (typeof value !== 'number' || !Number.isFinite(value)) return value;
		const literal = known?.get(String(index));
		// A whole number has no sign of zero: `-0` reads as one, and JSON.stringify sends a JavaScript -0 as `0`.
		const float = Object.is(value, -0) && (literal === undefined || !isFloatLiteral(literal)) ? 0 : value;
		literals.set(String(index), pythonFloatRepr(float));
		return float;
	});
	READ.set(floats, literals);
	return floats;
}

/** Mark a container this SDK built as read losslessly: every number in it is the integer it shows. */
export function asLossless<T extends object>(container: T): T {
	READ.set(container, new Map());
	return container;
}

class Reader {
	private at = 0;

	constructor(private readonly text: string) {}

	fail(what: string): never {
		throw new SyntaxError(`${what} at character ${this.at} of the JSON text.`);
	}

	private skipSpace(): void {
		while (this.at < this.text.length) {
			const code = this.text.charCodeAt(this.at);
			if (code !== 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) return;
			this.at += 1;
		}
	}

	document(): unknown {
		this.skipSpace();
		const value = this.value(0);
		this.skipSpace();
		if (this.at !== this.text.length) this.fail('Unexpected data after the JSON value');
		return value;
	}

	/** One value; `literal` receives a number's own spelling where it must be kept. */
	private value(depth: number, literal?: (text: string) => void): unknown {
		const code = this.text.charCodeAt(this.at);
		if (code === 0x7b) return this.object(depth + 1);
		if (code === 0x5b) return this.array(depth + 1);
		if (code === 0x22) return this.string();
		if (code === 0x2d || (code >= 0x30 && code <= 0x39)) return this.number(literal);
		for (const [word, meaning] of [
			['true', true],
			['false', false],
			['null', null]
		] as const) {
			if (this.text.startsWith(word, this.at)) {
				this.at += word.length;
				return meaning;
			}
		}
		return this.fail(this.at >= this.text.length ? 'The JSON text ends where a value was expected' : 'Unexpected character');
	}

	private object(depth: number): Record<string, unknown> {
		if (depth > MAX_JSON_DEPTH) this.fail(`The JSON text nests deeper than ${MAX_JSON_DEPTH} levels`);
		this.at += 1;
		const object: Record<string, unknown> = {};
		const literals = new Map<string, string>();
		this.skipSpace();
		if (this.text.charCodeAt(this.at) === 0x7d) {
			this.at += 1;
			READ.set(object, literals);
			return object;
		}
		while (true) {
			this.skipSpace();
			if (this.text.charCodeAt(this.at) !== 0x22) this.fail('Expected a member name');
			const name = this.string();
			if (Object.prototype.hasOwnProperty.call(object, name)) this.fail(`The member ${JSON.stringify(name)} is stated twice`);
			this.skipSpace();
			if (this.text.charCodeAt(this.at) !== 0x3a) this.fail("Expected ':'");
			this.at += 1;
			this.skipSpace();
			const value = this.value(depth, (text) => literals.set(name, text));
			// As JSON.parse defines it: a member named __proto__ is a member, never the object's prototype.
			Object.defineProperty(object, name, { value, writable: true, enumerable: true, configurable: true });
			this.skipSpace();
			const next = this.text.charCodeAt(this.at);
			this.at += 1;
			if (next === 0x7d) break;
			if (next !== 0x2c) {
				this.at -= 1;
				this.fail("Expected ',' or '}'");
			}
		}
		READ.set(object, literals);
		return object;
	}

	private array(depth: number): unknown[] {
		if (depth > MAX_JSON_DEPTH) this.fail(`The JSON text nests deeper than ${MAX_JSON_DEPTH} levels`);
		this.at += 1;
		const array: unknown[] = [];
		const literals = new Map<string, string>();
		this.skipSpace();
		if (this.text.charCodeAt(this.at) === 0x5d) {
			this.at += 1;
			READ.set(array, literals);
			return array;
		}
		while (true) {
			this.skipSpace();
			const index = String(array.length);
			array.push(this.value(depth, (text) => literals.set(index, text)));
			this.skipSpace();
			const next = this.text.charCodeAt(this.at);
			this.at += 1;
			if (next === 0x5d) break;
			if (next !== 0x2c) {
				this.at -= 1;
				this.fail("Expected ',' or ']'");
			}
		}
		READ.set(array, literals);
		return array;
	}

	private number(literal?: (text: string) => void): number {
		NUMBER.lastIndex = this.at;
		const match = NUMBER.exec(this.text);
		if (match === null) return this.fail('Malformed number');
		const text = match[0];
		this.at += text.length;
		const value = Number(text);
		if (!Number.isFinite(value)) this.fail(`The number ${text.slice(0, 24)} is too large for a double`);
		if (isFloatLiteral(text)) {
			literal?.(text);
		} else if (!Number.isSafeInteger(value)) {
			// The integer itself, digit for digit: a double holds no more than 2^53 exactly.
			literal?.(text === '-0' ? '0' : text);
		}
		return value;
	}

	private string(): string {
		this.at += 1;
		let out = '';
		let start = this.at;
		while (true) {
			if (this.at >= this.text.length) this.fail('Unterminated string');
			const code = this.text.charCodeAt(this.at);
			if (code === 0x22) {
				out += this.text.slice(start, this.at);
				this.at += 1;
				return out;
			}
			if (code < 0x20) this.fail('A control character stands unescaped inside a string');
			if (code >= 0xd800 && code <= 0xdfff) {
				const low = this.text.charCodeAt(this.at + 1);
				if (code > 0xdbff || !(low >= 0xdc00 && low <= 0xdfff)) this.fail('A lone surrogate stands inside a string');
				this.at += 2;
				continue;
			}
			if (code !== 0x5c) {
				this.at += 1;
				continue;
			}
			out += this.text.slice(start, this.at);
			const escape = this.text[this.at + 1];
			this.at += 2;
			switch (escape) {
				case '"':
					out += '"';
					break;
				case '\\':
					out += '\\';
					break;
				case '/':
					out += '/';
					break;
				case 'b':
					out += '\b';
					break;
				case 'f':
					out += '\f';
					break;
				case 'n':
					out += '\n';
					break;
				case 'r':
					out += '\r';
					break;
				case 't':
					out += '\t';
					break;
				case 'u': {
					const unit = this.hex4();
					if (unit >= 0xd800 && unit <= 0xdbff) {
						if (this.text.slice(this.at, this.at + 2) !== '\\u') this.fail('A lone surrogate escape stands inside a string');
						this.at += 2;
						const low = this.hex4();
						if (low < 0xdc00 || low > 0xdfff) this.fail('A lone surrogate escape stands inside a string');
						out += String.fromCharCode(unit, low);
					} else if (unit >= 0xdc00 && unit <= 0xdfff) {
						this.fail('A lone surrogate escape stands inside a string');
					} else {
						out += String.fromCharCode(unit);
					}
					break;
				}
				default:
					this.at -= 2;
					this.fail('Invalid escape');
			}
			start = this.at;
		}
	}

	private hex4(): number {
		const digits = this.text.slice(this.at, this.at + 4);
		if (!/^[0-9a-fA-F]{4}$/.test(digits)) this.fail('Invalid \\u escape');
		this.at += 4;
		return Number.parseInt(digits, 16);
	}
}

const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/**
 * Read a JSON document as `JSON.parse` does (ordinary objects, arrays, strings, numbers), keeping out of sight which
 * numbers were written as floats, so that `canonicalJson` and `verifyCustodyDigest` can hold the document to the
 * digest the engine took of it. Bytes are read as strict UTF-8 (a byte-order mark is no JSON). Refused, as the
 * engine refuses them: a member stated twice, a lone surrogate, a number too large for a double, nesting deeper than
 * 64 levels. Throws `SyntaxError`.
 */
export function parseJson(source: string | Uint8Array | ArrayBuffer): unknown {
	let text: string;
	if (typeof source === 'string') {
		text = source;
	} else {
		try {
			text = utf8.decode(source);
		} catch (cause) {
			throw new SyntaxError('The JSON text is not UTF-8.', { cause });
		}
	}
	return new Reader(text).document();
}

/** The shortest decimal digits that read back to `value` (positive, finite), and the exponent of the first one. */
function shortestDigits(value: number): { digits: string; exponent: number } {
	// `Number.prototype.toString` gives the shortest digits that read back, the nearer of two and, at a tie, the even one:
	// Python's repr chooses the same.
	const text = String(value);
	const mark = text.indexOf('e');
	const mantissa = mark < 0 ? text : text.slice(0, mark);
	const shift = mark < 0 ? 0 : Number(text.slice(mark + 1));
	const point = mantissa.indexOf('.');
	const whole = point < 0 ? mantissa : mantissa.slice(0, point);
	let digits = whole + (point < 0 ? '' : mantissa.slice(point + 1));
	let decimalPoint = whole.length + shift;
	const leading = /^0*/.exec(digits)?.[0].length ?? 0;
	digits = digits.slice(leading).replace(/0+$/, '');
	decimalPoint -= leading;
	return { digits: digits === '' ? '0' : digits, exponent: decimalPoint - 1 };
}

/**
 * A float as Python's `repr` writes it, and so as the canonical form does: the shortest digits that read back to the
 * same double, positional for a decimal exponent from -4 to 15 (`0.0001`, `1000000000000000.0`, always with a
 * fraction) and `d.ddde±XX` outside it (`1e-05`, `1e+16`).
 */
export function pythonFloatRepr(value: number): string {
	if (!Number.isFinite(value)) throw new RangeError('Canonical JSON does not allow NaN or Infinity.');
	if (value === 0) return Object.is(value, -0) ? '-0.0' : '0.0';
	const sign = value < 0 ? '-' : '';
	const { digits, exponent } = shortestDigits(Math.abs(value));
	const point = exponent + 1;
	const count = digits.length;
	let body: string;
	if (point <= -4 || point > 16) {
		const fraction = count > 1 ? `.${digits.slice(1)}` : '';
		body = `${digits[0]}${fraction}e${exponent < 0 ? '-' : '+'}${String(Math.abs(exponent)).padStart(2, '0')}`;
	} else if (point <= 0) {
		body = `0.${'0'.repeat(-point)}${digits}`;
	} else if (point >= count) {
		body = `${digits}${'0'.repeat(point - count)}.0`;
	} else {
		body = `${digits.slice(0, point)}.${digits.slice(point)}`;
	}
	return sign + body;
}
