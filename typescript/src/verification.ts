/** Offline chain-of-custody SHA-256 and webhook HMAC-SHA256 verification using WebCrypto. */

import { carryNumberLiterals, isFloatLiteral, numberLiterals, parseJson, pythonFloatRepr, readLosslessly } from './json.js';
import type {
	AnalysisMode,
	BatchJob,
	CustodyReceipt,
	CustodyVerification,
	InferenceEvent,
	OutputMode
} from './types.js';

export const CUSTODY_SCHEMA = 'milliframe.custody.v1';
export const DIGEST_MEMBERS = [
	'input_sha256',
	'output_sha256',
	'outputs_sha256',
	'bundle_sha256s',
	'pipeline_sha256s',
	'params_sha256'
] as const;

const SHA256_RE = /^sha256:[a-f0-9]{64}$/;
const HEX_64_RE = /^[a-f0-9]{64}$/;
const KEY_ID_RE = /^[a-z0-9][a-z0-9_-]{6,62}[a-z0-9]$/;
const SIGNATURE_B64_RE = /^[A-Za-z0-9+/]{86}==$/;
const UTC_SECONDS_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/;
const RESERVED_KEY_PREFIXES = ['lic-key-', 'rcpt-key-', 'mfpack-key-'];

const textEncoder = new TextEncoder();

/** Copy or slice bytes into a standalone `ArrayBuffer` (safe across strict BufferSource checks). */
export function toArrayBuffer(data: Uint8Array | ArrayBuffer): ArrayBuffer {
	if (data instanceof ArrayBuffer) return data;
	const copy = new Uint8Array(data.byteLength);
	copy.set(data);
	return copy.buffer;
}

export function toUint8Array(data: Uint8Array | ArrayBuffer): Uint8Array {
	return data instanceof Uint8Array ? data : new Uint8Array(data);
}

function compareCodePoints(left: string, right: string): number {
	const leftIter = left[Symbol.iterator]();
	const rightIter = right[Symbol.iterator]();
	while (true) {
		const a = leftIter.next();
		const b = rightIter.next();
		if (a.done && b.done) return 0;
		if (a.done) return -1;
		if (b.done) return 1;
		const cpA = a.value.codePointAt(0) ?? 0;
		const cpB = b.value.codePointAt(0) ?? 0;
		if (cpA !== cpB) return cpA - cpB;
	}
}

/**
 * A number in the canonical form. `literal` is its own spelling where `parseJson` kept it: a float's (written as Python's
 * `repr` writes the double), or an integer's past 2^53 (written digit for digit). A number without one is a float
 * exactly when it has a fraction, so a float such as `1.0` that `JSON.parse` read keeps no mark of having been one.
 */
function formatNumber(value: number, literal: string | undefined, allowFloats: boolean): string {
	if (!Number.isFinite(value)) {
		throw new RangeError('Canonical JSON does not allow NaN or Infinity.');
	}
	if (literal !== undefined && !isFloatLiteral(literal)) return literal;
	if (literal !== undefined || !Number.isInteger(value)) {
		if (!allowFloats) {
			throw new RangeError('Canonical custody JSON must not contain floating-point numbers.');
		}
		return pythonFloatRepr(value);
	}
	if (Object.is(value, -0)) return '0';
	return Number.isSafeInteger(value) ? String(value) : BigInt(value).toString();
}

function formatCanonical(value: unknown, depth: number, allowFloats: boolean, literal?: string): string {
	if (value === null) return 'null';
	if (typeof value === 'boolean') return value ? 'true' : 'false';
	if (typeof value === 'string') return JSON.stringify(value);
	if (typeof value === 'number') return formatNumber(value, literal, allowFloats);
	if (Array.isArray(value)) {
		if (value.length === 0) return '[]';
		const literals = numberLiterals(value);
		const childIndent = '  '.repeat(depth + 1);
		const closeIndent = '  '.repeat(depth);
		const items = value.map(
			(item, index) => `${childIndent}${formatCanonical(item, depth + 1, allowFloats, literals?.get(String(index)))}`
		);
		return `[\n${items.join(',\n')}\n${closeIndent}]`;
	}
	if (typeof value === 'object') {
		const record = value as Record<string, unknown>;
		const literals = numberLiterals(record);
		const keys = Object.keys(record).sort(compareCodePoints);
		if (keys.length === 0) return '{}';
		const childIndent = '  '.repeat(depth + 1);
		const closeIndent = '  '.repeat(depth);
		const entries = keys.map(
			(key) =>
				`${childIndent}${JSON.stringify(key)}: ${formatCanonical(record[key], depth + 1, allowFloats, literals?.get(key))}`
		);
		return `{\n${entries.join(',\n')}\n${closeIndent}}`;
	}
	throw new TypeError(`Unsupported value type for canonical JSON: ${typeof value}`);
}

/**
 * Serialize a value in Milliframe's canonical UTF-8 JSON form: object keys sorted by Unicode code point, two-space
 * indentation, non-ASCII preserved, one trailing newline, and floats as Python's `repr` writes them (`1.0`, `1e-05`).
 * An integer and a float of the same value are two spellings (`1` and `1.0`): a document read by `parseJson` keeps
 * which each number was; one read by `JSON.parse` does not, and its `1.0` is written as `1`.
 */
export function canonicalJson(value: unknown, options: { allowFloats?: boolean } = {}): string {
	return `${formatCanonical(value, 0, options.allowFloats ?? false)}\n`;
}

/** Whether some number in `value` may have been a float written without a fraction (`1.0`) that `JSON.parse` read as `1`. */
function mayHaveLostFloats(value: unknown): boolean {
	if (value === null || typeof value !== 'object') return false;
	const members: unknown[] = Array.isArray(value) ? value : Object.values(value as Record<string, unknown>);
	if (!readLosslessly(value) && members.some((member) => typeof member === 'number' && Number.isInteger(member))) {
		return true;
	}
	return members.some(mayHaveLostFloats);
}

/** The members of an event its deterministic result is made of (`outputs_sha256.result`). */
const RESULT_MEMBERS = [
	'fused_verdict',
	'ok',
	'recommended_action',
	'reason_codes',
	'models',
	'model_versions',
	'unavailable_modalities'
] as const;

/** An event's deterministic result: what `outputs_sha256.result` is the SHA-256 of the canonical JSON of. */
function eventResult(event: Record<string, unknown>): Record<string, unknown> {
	const stated = (member: string, otherwise: unknown) => (member in event ? event[member] : otherwise);
	const result: Record<string, unknown> = {
		fused_verdict: stated('fused_verdict', null),
		ok: stated('ok', null),
		// An event that leaves recommended_action out states it as null, unavailable_modalities as an empty list.
		recommended_action: stated('recommended_action', null),
		reason_codes: stated('reason_codes', []),
		models: stated('models', {}),
		model_versions: stated('model_versions', {}),
		unavailable_modalities: stated('unavailable_modalities', [])
	};
	carryNumberLiterals(event, result, RESULT_MEMBERS);
	return result;
}

/**
 * Compute `outputs_sha256.result` of an inference event: the SHA-256 of the canonical JSON of its `fused_verdict`, `ok`,
 * `recommended_action`, `reason_codes`, `models`, `model_versions` and `unavailable_modalities`. Give the event as read
 * by `parseJson` (or as its text): one read by `JSON.parse` has lost which of its numbers were floats such as `1.0`.
 */
export async function computeEventResultSha256(
	event: InferenceEvent | Record<string, unknown> | string | Uint8Array | ArrayBuffer
): Promise<string> {
	const read = typeof event === 'string' || event instanceof Uint8Array || event instanceof ArrayBuffer ? parseJson(event) : event;
	if (read === null || typeof read !== 'object' || Array.isArray(read)) {
		throw new TypeError('An inference event is a JSON object.');
	}
	return sha256Bytes(textEncoder.encode(canonicalJson(eventResult(read as Record<string, unknown>), { allowFloats: true })));
}

function bytesToHex(bytes: Uint8Array): string {
	let hex = '';
	for (let i = 0; i < bytes.length; i += 1) {
		hex += bytes[i].toString(16).padStart(2, '0');
	}
	return hex;
}

function timingSafeEqualAscii(left: string, right: string): boolean {
	if (left.length !== right.length) return false;
	let diff = 0;
	for (let i = 0; i < left.length; i += 1) {
		diff |= left.charCodeAt(i) ^ right.charCodeAt(i);
	}
	return diff === 0;
}

/** Compute `sha256:<64-hex>` using WebCrypto `SubtleCrypto`. */
export async function sha256Bytes(data: Uint8Array | ArrayBuffer): Promise<string> {
	const digest = await globalThis.crypto.subtle.digest('SHA-256', toArrayBuffer(data));
	return `sha256:${bytesToHex(new Uint8Array(digest))}`;
}

/** Compute `params_sha256` over normalized request parameters. */
export async function computeParamsSha256(params: {
	models: string[];
	modelOptions?: Record<string, Record<string, unknown>>;
	output?: OutputMode;
	mode?: AnalysisMode;
}): Promise<string> {
	const normalizedOptions: Record<string, Record<string, unknown>> = {};
	const optsIn = params.modelOptions ?? {};
	for (const modelId of params.models) {
		normalizedOptions[modelId] = { ...(optsIn[modelId] ?? {}) };
	}
	const payload = {
		models: [...params.models],
		model_options: normalizedOptions,
		output: params.output ?? 'both',
		mode: params.mode ?? 'enforce'
	};
	return sha256Bytes(textEncoder.encode(canonicalJson(payload, { allowFloats: true })));
}

/** Compute `digest_sha256` from a custody receipt's six bound members. */
export async function computeCustodyDigest(
	receipt: CustodyReceipt | Record<string, unknown>
): Promise<string> {
	const rec = receipt as Record<string, unknown>;
	const payload: Record<string, unknown> = { schema: CUSTODY_SCHEMA };
	for (const member of DIGEST_MEMBERS) {
		payload[member] = rec[member] ?? null;
	}
	return sha256Bytes(textEncoder.encode(canonicalJson(payload, { allowFloats: false })));
}

export interface VerifyCustodyOptions {
	inputBytes?: Uint8Array | ArrayBuffer;
	outputBytes?: Uint8Array | ArrayBuffer;
	/** Output files by the name the receipt binds them under (`events_jsonl`, `redacted_pdf`, `sanitized_payload`, ...). */
	outputs?: Record<string, Uint8Array | ArrayBuffer>;
	packs?: Record<string, Uint8Array | ArrayBuffer>;
	/**
	 * The event whose deterministic result the receipt binds (`outputs_sha256.result`), where the document is a receipt
	 * or a job: an event read by `parseJson`, or its text or bytes (a line of a job's `events.jsonl`). An event given as
	 * the document itself is held to its own receipt without this.
	 */
	event?: InferenceEvent | Record<string, unknown> | string | Uint8Array | ArrayBuffer;
}

type CustodyDocument = CustodyReceipt | InferenceEvent | BatchJob | Record<string, unknown>;

function readDocument(document: CustodyDocument | string | Uint8Array | ArrayBuffer): unknown {
	return typeof document === 'string' || document instanceof Uint8Array || document instanceof ArrayBuffer
		? parseJson(document)
		: document;
}

function isEvent(document: unknown): document is Record<string, unknown> {
	return (
		document !== null &&
		typeof document === 'object' &&
		!Array.isArray(document) &&
		'custody' in document &&
		'fused_verdict' in document &&
		'reason_codes' in document
	);
}

function extractReceipt(receiptOrDoc: unknown): Record<string, unknown> | null {
	if (receiptOrDoc === null || typeof receiptOrDoc !== 'object' || Array.isArray(receiptOrDoc)) {
		return null;
	}
	const doc = receiptOrDoc as Record<string, unknown>;
	if ('custody' in doc && !('digest_sha256' in doc)) {
		const embedded = doc.custody;
		return embedded !== null && typeof embedded === 'object' && !Array.isArray(embedded)
			? (embedded as Record<string, unknown>)
			: null;
	}
	return doc;
}

/**
 * Verify a custody receipt's canonical SHA-256 digest, cross-member bindings, signer metadata structure, and optional
 * input/output/pack bytes offline. The document is a receipt, an `InferenceEvent` or a `BatchJob`, as an object or as
 * its JSON text or bytes. An event's deterministic result is held to `outputs_sha256.result` too (`checkedFiles.result`):
 * the event's own, or `options.event` beside a receipt or a job.
 *
 * Hold an event as this SDK read it (every client call, `parseJson`) or as its text. An event read by `JSON.parse` has
 * lost which of its numbers were floats written without a fraction (`1.0`), and its result digest cannot be taken
 * again from it: where it holds such a number and the digest does not match, the result is listed in `unchecked`,
 * never reported as matched.
 */
export async function verifyCustodyDigest(
	receiptOrDoc: CustodyDocument | string | Uint8Array | ArrayBuffer,
	options: VerifyCustodyOptions = {}
): Promise<CustodyVerification> {
	let document: unknown;
	let event: unknown;
	try {
		document = readDocument(receiptOrDoc);
		event = options.event !== undefined ? readDocument(options.event) : isEvent(document) ? document : undefined;
	} catch (cause) {
		return {
			ok: false,
			computedDigest: null,
			expectedDigest: null,
			problems: [`The document is not JSON: ${cause instanceof Error ? cause.message : String(cause)}`],
			checkedFiles: {},
			unchecked: []
		};
	}
	const receipt = extractReceipt(document);
	if (!receipt) {
		return {
			ok: false,
			computedDigest: null,
			expectedDigest: null,
			problems: ['Document does not contain a custody receipt.'],
			checkedFiles: {},
			unchecked: []
		};
	}

	const problems: string[] = [];
	const checkedFiles: Record<string, boolean> = {};
	const unchecked: string[] = [];

	let expectedDigest: string | null =
		typeof receipt.digest_sha256 === 'string' && SHA256_RE.test(receipt.digest_sha256)
			? receipt.digest_sha256
			: null;
	if (!expectedDigest) {
		problems.push('digest_sha256 is missing or not a valid sha256:<64-hex> digest.');
	}

	for (const field of ['input_sha256', 'params_sha256'] as const) {
		const value = receipt[field];
		if (typeof value !== 'string' || !SHA256_RE.test(value)) {
			problems.push(`${field} is missing or not a valid sha256:<64-hex> digest.`);
		}
	}

	const outSha = receipt.output_sha256 ?? null;
	if (outSha !== null && (typeof outSha !== 'string' || !SHA256_RE.test(outSha))) {
		problems.push('output_sha256 must be null or a valid sha256:<64-hex> digest.');
	}

	const bundles = receipt.bundle_sha256s;
	const pipelines = receipt.pipeline_sha256s;
	const validBundles =
		bundles !== null &&
		typeof bundles === 'object' &&
		!Array.isArray(bundles) &&
		Object.keys(bundles as Record<string, unknown>).length > 0;
	const validPipelines =
		pipelines !== null &&
		typeof pipelines === 'object' &&
		!Array.isArray(pipelines) &&
		Object.keys(pipelines as Record<string, unknown>).length > 0;

	if (!validBundles) {
		problems.push('bundle_sha256s must be a non-empty object.');
	} else {
		for (const [modelId, digestVal] of Object.entries(bundles as Record<string, unknown>)) {
			if (typeof digestVal !== 'string' || !SHA256_RE.test(digestVal)) {
				problems.push(`bundle_sha256s[${JSON.stringify(modelId)}] is not a valid sha256 digest.`);
			}
		}
	}

	if (!validPipelines) {
		problems.push('pipeline_sha256s must be a non-empty object.');
	} else {
		for (const [modelId, digestVal] of Object.entries(pipelines as Record<string, unknown>)) {
			if (typeof digestVal !== 'string' || !SHA256_RE.test(digestVal)) {
				problems.push(`pipeline_sha256s[${JSON.stringify(modelId)}] is not a valid sha256 digest.`);
			}
		}
	}

	if (validBundles && validPipelines) {
		const bundleKeys = Object.keys(bundles as Record<string, unknown>).sort();
		const pipeKeys = Object.keys(pipelines as Record<string, unknown>).sort();
		if (bundleKeys.length !== pipeKeys.length || bundleKeys.some((k, i) => k !== pipeKeys[i])) {
			problems.push('bundle_sha256s and pipeline_sha256s do not name the same packs.');
		}
	}

	const outputsMap = receipt.outputs_sha256 ?? null;
	if (outputsMap !== null) {
		if (
			typeof outputsMap !== 'object' ||
			Array.isArray(outputsMap) ||
			Object.keys(outputsMap as Record<string, unknown>).length === 0
		) {
			problems.push('outputs_sha256 must be null or a non-empty object.');
		} else {
			const outRecord = outputsMap as Record<string, unknown>;
			for (const [label, digestVal] of Object.entries(outRecord)) {
				if (typeof digestVal !== 'string' || !SHA256_RE.test(digestVal)) {
					problems.push(`outputs_sha256[${JSON.stringify(label)}] is not a valid sha256 digest.`);
				}
			}
			if ('output_media' in outRecord && outRecord.output_media !== outSha) {
				problems.push('outputs_sha256.output_media does not match output_sha256.');
			}
		}
	}

	const signerKind = receipt.signer_kind;
	const signingKeyId = receipt.signing_key_id ?? null;
	const signature = receipt.signature ?? null;
	const signedAtUtc = receipt.signed_at_utc ?? null;

	if (typeof signerKind !== 'string' || signerKind.length === 0) {
		problems.push('signer_kind is missing or invalid.');
	} else if (signerKind === 'none') {
		if (signingKeyId !== null || signature !== null || signedAtUtc !== null) {
			problems.push(
				"Unsigned receipt (signer_kind='none') must have null signing_key_id, signature, and signed_at_utc."
			);
		}
	} else {
		if (typeof signingKeyId !== 'string' || !KEY_ID_RE.test(signingKeyId)) {
			problems.push('Signed receipt has missing or malformed signing_key_id.');
		} else {
			if (signerKind.startsWith('milliframe_cloud_') && !signingKeyId.startsWith('rcpt-key-')) {
				problems.push("Cloud-signed receipt must use a key ID with prefix 'rcpt-key-'.");
			}
			if (
				signerKind.startsWith('customer_') &&
				RESERVED_KEY_PREFIXES.some((prefix) => signingKeyId.startsWith(prefix))
			) {
				problems.push('Customer-signed receipt must not use a reserved Milliframe key ID prefix.');
			}
		}
		if (typeof signature !== 'string' || !SIGNATURE_B64_RE.test(signature)) {
			problems.push('Signed receipt has missing or malformed padded base64 signature.');
		}
		if (typeof signedAtUtc !== 'string' || !UTC_SECONDS_RE.test(signedAtUtc)) {
			problems.push('Signed receipt has missing or malformed signed_at_utc timestamp.');
		}
	}

	let computedDigest: string | null = null;
	try {
		computedDigest = await computeCustodyDigest(receipt);
	} catch (err) {
		problems.push(`Could not canonicalize custody payload: ${err instanceof Error ? err.message : String(err)}`);
	}

	if (computedDigest !== null && expectedDigest !== null) {
		if (!timingSafeEqualAscii(computedDigest, expectedDigest)) {
			problems.push(`digest_sha256 mismatch: expected ${expectedDigest}, computed ${computedDigest}.`);
		}
	}

	if (options.inputBytes !== undefined) {
		const actual = await sha256Bytes(options.inputBytes);
		const matched = typeof receipt.input_sha256 === 'string' && timingSafeEqualAscii(actual, receipt.input_sha256);
		checkedFiles.input = matched;
		if (!matched) {
			problems.push(`Input SHA-256 mismatch: hashed to ${actual}.`);
		}
	}

	if (options.outputBytes !== undefined) {
		const actual = await sha256Bytes(options.outputBytes);
		const matched = typeof outSha === 'string' && timingSafeEqualAscii(actual, outSha);
		checkedFiles.output_media = matched;
		if (!matched) {
			problems.push(`Output SHA-256 mismatch: hashed to ${actual}.`);
		}
	}

	if (options.outputs) {
		const outRecord =
			outputsMap !== null && typeof outputsMap === 'object' && !Array.isArray(outputsMap)
				? (outputsMap as Record<string, unknown>)
				: {};
		for (const [label, bytes] of Object.entries(options.outputs)) {
			const actual = await sha256Bytes(bytes);
			const expected = outRecord[label];
			const matched = typeof expected === 'string' && timingSafeEqualAscii(actual, expected);
			checkedFiles[`output:${label}`] = matched;
			if (!matched) {
				problems.push(`Output ${JSON.stringify(label)} SHA-256 mismatch: hashed to ${actual}.`);
			}
		}
	}

	if (options.packs) {
		const bundleRecord = validBundles ? (bundles as Record<string, unknown>) : {};
		for (const [modelId, bytes] of Object.entries(options.packs)) {
			const actual = await sha256Bytes(bytes);
			const expected = bundleRecord[modelId];
			const matched = typeof expected === 'string' && timingSafeEqualAscii(actual, expected);
			checkedFiles[`pack:${modelId}`] = matched;
			if (!matched) {
				problems.push(`Pack ${JSON.stringify(modelId)} SHA-256 mismatch: hashed to ${actual}.`);
			}
		}
	}

	const boundResult =
		outputsMap !== null && typeof outputsMap === 'object' && !Array.isArray(outputsMap)
			? (outputsMap as Record<string, unknown>).result
			: undefined;
	if (event !== undefined && boundResult !== undefined) {
		if (event === null || typeof event !== 'object' || Array.isArray(event)) {
			problems.push('The event to hold to outputs_sha256.result is not a JSON object.');
		} else {
			const result = eventResult(event as Record<string, unknown>);
			let actual: string | null = null;
			try {
				actual = await sha256Bytes(textEncoder.encode(canonicalJson(result, { allowFloats: true })));
			} catch (err) {
				problems.push(`Could not canonicalize the event's result: ${err instanceof Error ? err.message : String(err)}`);
			}
			if (actual !== null) {
				const matched = typeof boundResult === 'string' && timingSafeEqualAscii(actual, boundResult);
				if (matched || !mayHaveLostFloats(result)) {
					checkedFiles.result = matched;
					if (!matched) {
						problems.push(
							`Event deterministic result SHA-256 mismatch: expected ${String(boundResult)}, computed ${actual}.`
						);
					}
				} else {
					unchecked.push(
						'result: the event was read without its number literals (JSON.parse reads 1.0 as 1), so its result digest cannot be taken again; read it with parseJson() or pass its text.'
					);
				}
			}
		}
	}

	return {
		ok: problems.length === 0,
		computedDigest,
		expectedDigest,
		problems,
		checkedFiles,
		unchecked
	};
}

export interface VerifyWebhookOptions {
	/** Maximum allowed age/skew in seconds (default 300; pass `null` to skip clock check). */
	toleranceSec?: number | null;
	/** Explicit Unix epoch timestamp in seconds for deterministic tests. */
	nowSec?: number;
}

/**
 * Verify a Milliframe webhook `X-Milliframe-Signature` header using WebCrypto HMAC-SHA256.
 *
 * Signs `"<timestamp>." + rawPayloadBytes` with the organization's webhook secret.
 */
export async function verifyWebhookSignature(
	payload: Uint8Array | string,
	signature: string,
	timestamp: string | number,
	secret: string,
	options: VerifyWebhookOptions = {}
): Promise<boolean> {
	if (typeof secret !== 'string' || secret.length === 0) return false;
	if (typeof signature !== 'string') return false;
	const sigClean = signature.trim().toLowerCase();
	if (!HEX_64_RE.test(sigClean)) return false;

	let tsStr: string;
	let tsNum: number;
	if (typeof timestamp === 'number') {
		if (!Number.isInteger(timestamp)) return false;
		tsNum = timestamp;
		tsStr = String(timestamp);
	} else if (typeof timestamp === 'string') {
		tsStr = timestamp.trim();
		if (!/^-?\d+$/.test(tsStr)) return false;
		tsNum = Number(tsStr);
		if (!Number.isSafeInteger(tsNum)) return false;
	} else {
		return false;
	}

	const tolerance = options.toleranceSec === undefined ? 300 : options.toleranceSec;
	if (tolerance !== null) {
		if (tolerance < 0) return false;
		const now = options.nowSec ?? Math.floor(Date.now() / 1000);
		if (Math.abs(now - tsNum) > tolerance) return false;
	}

	const payloadBytes = typeof payload === 'string' ? textEncoder.encode(payload) : payload;
	const prefixBytes = textEncoder.encode(`${tsStr}.`);
	const message = new Uint8Array(prefixBytes.byteLength + payloadBytes.byteLength);
	message.set(prefixBytes, 0);
	message.set(payloadBytes, prefixBytes.byteLength);

	const key = await globalThis.crypto.subtle.importKey(
		'raw',
		toArrayBuffer(textEncoder.encode(secret)),
		{ name: 'HMAC', hash: 'SHA-256' },
		false,
		['sign']
	);
	const mac = await globalThis.crypto.subtle.sign('HMAC', key, toArrayBuffer(message));
	const expectedHex = bytesToHex(new Uint8Array(mac));
	return timingSafeEqualAscii(expectedHex, sigClean);
}

/** Extract `X-Milliframe-Signature` and `X-Milliframe-Timestamp` from headers and verify. */
export async function verifyWebhookHeaders(
	payload: Uint8Array | string,
	headers: Headers | Record<string, string | string[] | undefined>,
	secret: string,
	options: VerifyWebhookOptions = {}
): Promise<boolean> {
	let sig: string | null = null;
	let ts: string | null = null;

	if (typeof Headers !== 'undefined' && headers instanceof Headers) {
		sig = headers.get('x-milliframe-signature');
		ts = headers.get('x-milliframe-timestamp');
	} else {
		for (const [key, value] of Object.entries(headers)) {
			const lower = key.toLowerCase();
			const single = Array.isArray(value) ? value[0] : value;
			if (lower === 'x-milliframe-signature' && typeof single === 'string') sig = single;
			if (lower === 'x-milliframe-timestamp' && typeof single === 'string') ts = single;
		}
	}

	if (sig === null || ts === null) return false;
	return verifyWebhookSignature(payload, sig, ts, secret, options);
}
