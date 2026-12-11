/** Offline chain-of-custody SHA-256 and webhook HMAC-SHA256 verification using WebCrypto. */

import {
	asFloats,
	asLossless,
	carryNumberLiterals,
	isFloatLiteral,
	numberLiterals,
	parseJson,
	pythonFloatRepr,
	readLosslessly
} from './json.js';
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
/** What a document read by `JSON.parse` may have lost, said beside a digest that does not match. */
const LOST_LITERALS =
	'{what} was read without its number literals: JSON.parse reads 1.0 as 1 (a box such as [0.0, 0.85, 1.0, 1.0] included) and rounds a whole number past 2^53. Read it with parseJson() or pass its text.';
/** The mode a job runs in: its receipt binds its request in this mode. */
const JOB_MODE: AnalysisMode = 'enforce';
/** The pack whose options a custody record binds in a form of their own (`boundOptions`). */
const DOC_REDACT = 'doc-redact';

const textEncoder = new TextEncoder();

function isRecord(value: unknown): value is Record<string, unknown> {
	return value !== null && typeof value === 'object' && !Array.isArray(value);
}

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

function formatCanonical(value: unknown, depth: number, allowFloats: boolean, literal?: string, compact = false): string {
	if (value === null) return 'null';
	if (typeof value === 'boolean') return value ? 'true' : 'false';
	if (typeof value === 'string') return JSON.stringify(value);
	if (typeof value === 'number') return formatNumber(value, literal, allowFloats);
	if (Array.isArray(value)) {
		if (value.length === 0) return '[]';
		const literals = numberLiterals(value);
		const items = value.map((item, index) => formatCanonical(item, depth + 1, allowFloats, literals?.get(String(index)), compact));
		if (compact) return `[${items.join(',')}]`;
		const childIndent = '  '.repeat(depth + 1);
		const closeIndent = '  '.repeat(depth);
		return `[\n${items.map((item) => `${childIndent}${item}`).join(',\n')}\n${closeIndent}]`;
	}
	if (typeof value === 'object') {
		const record = value as Record<string, unknown>;
		const literals = numberLiterals(record);
		const keys = Object.keys(record).sort(compareCodePoints);
		if (keys.length === 0) return '{}';
		const members = keys.map((key) => [JSON.stringify(key), formatCanonical(record[key], depth + 1, allowFloats, literals?.get(key), compact)]);
		if (compact) return `{${members.map(([key, member]) => `${key}:${member}`).join(',')}}`;
		const childIndent = '  '.repeat(depth + 1);
		const closeIndent = '  '.repeat(depth);
		return `{\n${members.map(([key, member]) => `${childIndent}${key}: ${member}`).join(',\n')}\n${closeIndent}}`;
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

/** A request as `computeParamsSha256` takes it. */
export interface ParamsRequest {
	models: string[];
	modelOptions?: Record<string, Record<string, unknown>>;
	output?: OutputMode;
	mode?: AnalysisMode;
}

function boundRegion(region: unknown): unknown {
	if (!isRecord(region) || !Array.isArray(region.bbox_pt)) return region;
	const bound: Record<string, unknown> = { ...region };
	carryNumberLiterals(region, bound, Object.keys(region));
	bound.bbox_pt = asFloats(region.bbox_pt);
	return bound;
}

/**
 * One pack's options as a custody record binds them, by the engine's own rule. Every pack's options are bound as they
 * came, except doc-redact's: the terms it is asked to cut out (`deny_terms`) by their number alone, `{"count": n}`, so
 * a receipt proves how many terms were asked for and nothing of what they were; and every side of a box
 * (`regions[].bbox_pt`) as a number with a fraction, `132` as `132.0`, so a request has one digest whichever way its
 * host wrote a whole number (JavaScript writes `132.0` as `132`). Binding what is bound changes nothing, so a request
 * that lists its terms and a job that states their number bind alike. A number's spelling is kept where `parseJson`
 * read it.
 */
function boundOptions(modelId: string, options: Record<string, unknown>): Record<string, unknown> {
	if (modelId !== DOC_REDACT) return options;
	const terms = options.deny_terms;
	const regions = options.regions;
	const bound: Record<string, unknown> = { ...options };
	carryNumberLiterals(
		options,
		bound,
		Object.keys(options).filter((member) => member !== 'deny_terms' || !Array.isArray(terms))
	);
	if (Array.isArray(terms)) bound.deny_terms = asLossless({ count: terms.length });
	if (Array.isArray(regions)) {
		const boundRegions = regions.map(boundRegion);
		carryNumberLiterals(regions, boundRegions, regions.map((_, index) => String(index)));
		bound.regions = boundRegions;
	}
	return bound;
}

/**
 * A pack's options as the engine reads them. Options read by `parseJson` are taken as they are, every number with its own
 * spelling. Options a caller built are what `JSON.stringify` sends of them, read again: `2 ** 60` as its digits
 * `1152921504606847000`, `1e21` as a float, `NaN` as `null`, a `Date` as its text, an `undefined` member left out.
 */
function asRead(stated: unknown): unknown {
	if (!isRecord(stated) || readLosslessly(stated)) return stated;
	const text = JSON.stringify(stated);
	return text === undefined ? undefined : parseJson(text);
}

/**
 * `modelOptions` as this SDK sends them, and so as the engine reads them: each pack's options as `computeParamsSha256`
 * reads them (`asRead`), any other member as `JSON.stringify` sends it, one written as `undefined` left out. Written by
 * `wireJson`, a float read by `parseJson` keeps its fraction on the wire, so the request sent and the request hashed
 * are one request. Throws `TypeError` for what has no JSON form (a BigInt, a cycle).
 */
export function wireOptions(modelOptions: Record<string, unknown>): Record<string, unknown> {
	const sent: Record<string, unknown> = {};
	for (const name of Object.keys(modelOptions)) {
		const stated = asRead(modelOptions[name]);
		const text = isRecord(stated) || stated === undefined ? undefined : JSON.stringify(stated);
		const value = isRecord(stated) ? stated : text === undefined ? undefined : parseJson(text);
		if (value !== undefined) Object.defineProperty(sent, name, { value, writable: true, enumerable: true, configurable: true });
	}
	return sent;
}

/** One line of JSON (sorted keys, no spaces) with every number as `canonicalJson` writes it: the options header. */
export function wireJson(value: unknown): string {
	return formatCanonical(value, 0, true, undefined, true);
}

/** The request a custody record binds (`params_sha256`), with each pack's options bound as the engine binds them. */
function boundParams(params: ParamsRequest): Record<string, unknown> {
	const given: Record<string, unknown> = isRecord(params.modelOptions) ? params.modelOptions : {};
	const options: Record<string, unknown> = {};
	for (const modelId of params.models.map(String)) {
		const stated = asRead(Object.prototype.hasOwnProperty.call(given, modelId) ? given[modelId] : undefined);
		// As JSON.parse defines it: a member named __proto__ is a member, never the object's prototype.
		Object.defineProperty(options, modelId, {
			value: isRecord(stated) ? boundOptions(modelId, stated) : {},
			writable: true,
			enumerable: true,
			configurable: true
		});
	}
	return {
		models: params.models.map(String),
		model_options: options,
		output: params.output ?? 'both',
		mode: params.mode ?? 'enforce'
	};
}

/**
 * Compute `params_sha256`: the SHA-256 of the request a custody record binds. The request is
 * `{models, model_options, output, mode}` in canonical JSON: the packs in the order they ran, one options object for each
 * of them and for no other (an empty one for a pack given none), the output asked for and the mode. Each pack's options
 * are bound as the engine binds them. For doc-redact that means its terms by their number alone and the sides of its
 * boxes as numbers with a fraction. Pass the options as you sent them, terms listed, or as a job states them, terms
 * counted: both give the digest the engine signed. A self-hosted server binds `output: 'json'` for its JSON answer and
 * `'both'` for an answer in parts. A job binds its own `output` in mode `enforce`. Options read by `parseJson` keep
 * their floats (`1.0`); ones read by `JSON.parse` have lost them.
 */
export async function computeParamsSha256(params: ParamsRequest): Promise<string> {
	return sha256Bytes(textEncoder.encode(canonicalJson(boundParams(params), { allowFloats: true })));
}

/**
 * The request a job states and its receipt binds: its packs, their options, the output asked for. `null` for any other
 * document. A job is told apart as the engine tells it: a `job_id` and a `status`, no `session_id`.
 */
function jobRequest(document: unknown): ParamsRequest | null {
	if (!isRecord(document) || !('job_id' in document) || !('status' in document) || 'session_id' in document || 'digest_sha256' in document) {
		return null;
	}
	return {
		models: Array.isArray(document.models) ? document.models.filter((model): model is string => typeof model === 'string') : [],
		modelOptions: isRecord(document.model_options) ? (document.model_options as Record<string, Record<string, unknown>>) : undefined,
		output: typeof document.output === 'string' ? (document.output as OutputMode) : 'both',
		mode: JOB_MODE
	};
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
 * the event's own, or `options.event` beside a receipt or a job. A job's own request (its models, model_options and
 * output, in mode `enforce`) is held to `params_sha256` as well (`checkedFiles.request`): a receipt of another request
 * is refused, whether the job states doc-redact's terms or their number.
 *
 * Hold a document as this SDK read it (every client call, `parseJson`) or as its text. One read by `JSON.parse` has lost
 * which of its numbers were floats written without a fraction (`1.0`): a digest that then does not match is refused,
 * never passed, and the problem says why.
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
			checkedFiles: {}
		};
	}
	const receipt = extractReceipt(document);
	if (!receipt) {
		return {
			ok: false,
			computedDigest: null,
			expectedDigest: null,
			problems: ['Document does not contain a custody receipt.'],
			checkedFiles: {}
		};
	}

	const problems: string[] = [];
	const checkedFiles: Record<string, boolean> = {};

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

	const request = jobRequest(document);
	const statedParams = receipt.params_sha256;
	if (request !== null && typeof statedParams === 'string' && SHA256_RE.test(statedParams)) {
		// As the engine's verifier holds a job: the receipt names the job's packs and binds the job's own request.
		let held = true;
		const jobPacks = [...new Set(request.models)].sort();
		for (const [member, stated] of [
			['bundle_sha256s', bundles],
			['pipeline_sha256s', pipelines]
		] as const) {
			const named = isRecord(stated) ? Object.keys(stated).sort() : null;
			if (named !== null && (named.length !== jobPacks.length || named.some((name, index) => name !== jobPacks[index]))) {
				held = false;
				problems.push(`${member} names ${JSON.stringify(named)}, and the job's models are ${JSON.stringify(request.models)}.`);
			}
		}
		try {
			const wanted = await sha256Bytes(textEncoder.encode(canonicalJson(boundParams(request), { allowFloats: true })));
			if (!timingSafeEqualAscii(wanted, statedParams)) {
				// No digest is printed: one taken over a request that states its terms in a shape no rule binds would be a
				// digest of those terms. A job read by JSON.parse may have lost a float (1.0 read as 1): it is refused all
				// the same, never passed, and the problem says so.
				held = false;
				problems.push(
					"params_sha256 is not the hash of the job's own request (its models, model_options, output and mode enforce)." +
						(mayHaveLostFloats(request.modelOptions ?? {}) ? ` ${LOST_LITERALS.replace('{what}', 'The job')}` : '')
				);
			}
		} catch (err) {
			held = false;
			problems.push(`The job's request has no canonical form: ${err instanceof Error ? err.message : String(err)}`);
		}
		checkedFiles.request = held;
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
				// Refused, never passed: an event read by JSON.parse may have lost a float (1.0 read as 1), and then the problem
				// says so.
				const matched = typeof boundResult === 'string' && timingSafeEqualAscii(actual, boundResult);
				checkedFiles.result = matched;
				if (!matched) {
					problems.push(
						`Event deterministic result SHA-256 mismatch: expected ${String(boundResult)}, computed ${actual}.` +
							(mayHaveLostFloats(result) ? ` ${LOST_LITERALS.replace('{what}', 'The event')}` : '')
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
		checkedFiles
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
