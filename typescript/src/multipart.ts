/**
 * Reading an answer in parts (`multipart/form-data`, RFC 7578).
 *
 * A self-hosted server asked for the payload a pack hands on answers in parts: the event, then the payload. This
 * reader takes such a body exactly as RFC 2046 writes one, on bytes and with nothing but the language, and refuses
 * whatever it cannot read that way: a body cut short, a part without its disposition, two parts of one name. Nothing
 * is guessed, so a body that reads at all reads as it was written.
 */

/** A body that is not `multipart/form-data` this reader can read exactly. */
export class MultipartError extends Error {
	constructor(message: string) {
		super(message);
		this.name = 'MultipartError';
	}
}

/** One part of an answer in parts. */
export interface FormPart {
	name: string;
	filename: string | null;
	contentType: string | null;
	/** The part's own bytes, in a buffer of their own. */
	bytes: Uint8Array;
}

const TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const BOUNDARY = /^[0-9A-Za-z'()+_,\-./:=? ]{0,69}[0-9A-Za-z'()+_,\-./:=?]$/;
const CRLF = new Uint8Array([13, 10]);
const HEAD_END = new Uint8Array([13, 10, 13, 10]);

/** A header value of the form `value; name=token; name="quoted"`: its value and its parameters (names in lower case). */
function parameters(text: string): [string, Map<string, string>] {
	const pieces: string[] = [];
	let current = '';
	let quoted = false;
	let escaped = false;
	for (const char of text) {
		if (escaped) {
			escaped = false;
		} else if (quoted && char === '\\') {
			escaped = true;
		} else if (char === '"') {
			quoted = !quoted;
		} else if (char === ';' && !quoted) {
			pieces.push(current);
			current = '';
			continue;
		}
		current += char;
	}
	if (quoted) throw new MultipartError(`An unclosed quoted string in ${JSON.stringify(text)}.`);
	pieces.push(current);
	const found = new Map<string, string>();
	for (const piece of pieces.slice(1)) {
		const trimmed = piece.trim();
		const equals = trimmed.indexOf('=');
		const name = (equals < 0 ? trimmed : trimmed.slice(0, equals)).trim().toLowerCase();
		let raw = equals < 0 ? '' : trimmed.slice(equals + 1).trim();
		if (equals < 0 || !TOKEN.test(name)) throw new MultipartError(`${JSON.stringify(trimmed)} is no parameter.`);
		if (raw.startsWith('"')) {
			if (raw.length < 2 || !raw.endsWith('"')) throw new MultipartError(`${JSON.stringify(trimmed)} is no parameter.`);
			let unquoted = '';
			let pending = false;
			for (const char of raw.slice(1, -1)) {
				if (pending) {
					unquoted += char;
					pending = false;
				} else if (char === '\\') {
					pending = true;
				} else if (char === '"') {
					throw new MultipartError(`${JSON.stringify(trimmed)} is no parameter.`);
				} else {
					unquoted += char;
				}
			}
			raw = unquoted;
		} else if (!TOKEN.test(raw)) {
			throw new MultipartError(`${JSON.stringify(trimmed)} is no parameter.`);
		}
		if (found.has(name)) throw new MultipartError(`The parameter ${name} is given twice in ${JSON.stringify(text)}.`);
		found.set(name, raw);
	}
	return [pieces[0].trim(), found];
}

/** The boundary of a `multipart/form-data` media type; `null` for any other type (or none). */
export function formDataBoundary(contentType: string | null | undefined): string | null {
	if (!contentType || contentType.split(';', 1)[0].trim().toLowerCase() !== 'multipart/form-data') return null;
	const boundary = parameters(contentType)[1].get('boundary');
	if (boundary === undefined || !BOUNDARY.test(boundary)) {
		throw new MultipartError(`${JSON.stringify(contentType)} names no boundary RFC 2046 allows.`);
	}
	return boundary;
}

/** `needle`'s first place in `haystack` at or after `from`, or -1. */
function find(haystack: Uint8Array, needle: Uint8Array, from: number): number {
	const last = haystack.length - needle.length;
	for (let at = haystack.indexOf(needle[0], from); at >= 0 && at <= last; at = haystack.indexOf(needle[0], at + 1)) {
		let index = 1;
		while (index < needle.length && haystack[at + index] === needle[index]) index += 1;
		if (index === needle.length) return at;
	}
	return -1;
}

function startsWith(haystack: Uint8Array, needle: Uint8Array, at: number): boolean {
	if (at + needle.length > haystack.length) return false;
	for (let index = 0; index < needle.length; index += 1) {
		if (haystack[at + index] !== needle[index]) return false;
	}
	return true;
}

function ascii(bytes: Uint8Array): string {
	let text = '';
	for (const byte of bytes) {
		if (byte > 0x7f) throw new MultipartError("A part's headers are not ASCII.");
		text += String.fromCharCode(byte);
	}
	return text;
}

function part(raw: Uint8Array): FormPart {
	const headEnd = find(raw, HEAD_END, 0);
	if (headEnd < 0) throw new MultipartError('A part has no empty line after its headers.');
	const headers = new Map<string, string>();
	for (const line of ascii(raw.subarray(0, headEnd)).split('\r\n')) {
		const colon = line.indexOf(':');
		const name = (colon < 0 ? '' : line.slice(0, colon)).trim().toLowerCase();
		if (colon < 0 || line.startsWith(' ') || line.startsWith('\t') || !TOKEN.test(name)) {
			throw new MultipartError(`${JSON.stringify(line)} is no header.`);
		}
		if (headers.has(name)) throw new MultipartError(`A part states ${name} twice.`);
		headers.set(name, line.slice(colon + 1).trim());
	}
	const disposition = headers.get('content-disposition');
	if (disposition === undefined) throw new MultipartError('A part has no Content-Disposition.');
	const [kind, given] = parameters(disposition);
	const name = given.get('name');
	if (kind.toLowerCase() !== 'form-data' || name === undefined) {
		throw new MultipartError(`${JSON.stringify(disposition)} is not the disposition of a named form-data part.`);
	}
	return {
		name,
		filename: given.get('filename') ?? null,
		contentType: headers.get('content-type') ?? null,
		bytes: raw.slice(headEnd + HEAD_END.length)
	};
}

/**
 * The parts of a `multipart/form-data` body, in order. A preamble before the first delimiter and an epilogue after
 * the close delimiter are allowed and skipped, as RFC 2046 has it. Throws `MultipartError` for a body that does not
 * open with a delimiter, ends before its close delimiter, holds no part, or holds two parts of one name.
 */
export function readFormData(body: Uint8Array, boundary: string): FormPart[] {
	const dash = new TextEncoder().encode(`--${boundary}`);
	const delimiter = new Uint8Array([...CRLF, ...dash]);
	let position: number;
	if (startsWith(body, dash, 0)) {
		position = dash.length;
	} else {
		const found = find(body, delimiter, 0);
		if (found < 0) throw new MultipartError('The body holds no delimiter of its boundary.');
		position = found + delimiter.length;
	}
	const parts: FormPart[] = [];
	for (;;) {
		if (body[position] === 0x2d && body[position + 1] === 0x2d) {
			if (parts.length === 0) throw new MultipartError('The body closes before its first part.');
			return parts;
		}
		// Transport padding, then the line end of the delimiter.
		while (body[position] === 0x20 || body[position] === 0x09) position += 1;
		if (!startsWith(body, CRLF, position)) throw new MultipartError('A delimiter is not followed by the end of its line.');
		const start = position + CRLF.length;
		const end = find(body, delimiter, start);
		if (end < 0) throw new MultipartError('The body ends before its close delimiter.');
		const next = part(body.subarray(start, end));
		if (parts.some((earlier) => earlier.name === next.name)) {
			throw new MultipartError(`Two parts are named ${JSON.stringify(next.name)}.`);
		}
		parts.push(next);
		position = end + delimiter.length;
	}
}
