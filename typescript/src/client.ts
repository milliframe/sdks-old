/** Unified JavaScript/TypeScript client for Cloud API, self-hosted containers, and browser WASM. */

import {
	ApiError,
	AuthenticationError,
	JobTimeoutError,
	LocalRuntimeError,
	MilliframeError,
	RateLimitError,
	ServiceUnavailableError,
	ValidationError,
	VerificationError,
	apiErrorFromResponse
} from './errors.js';
import {
	type Analysis,
	type AnalyzeOptions,
	type AnalyzeResult,
	type BatchJob,
	type ClientOptions,
	type ClientRuntime,
	type CreateJobOptions,
	type CreateUploadOptions,
	type CustodyReceipt,
	type DownloadOutputOptions,
	type InferenceEvent,
	type LocalAnalyzeAdapter,
	type AnalysisMode,
	type MediaKind,
	type OutputMode,
	type Payload,
	type PayloadOption,
	type Status,
	type StatusOptions,
	type StatusResult,
	type UploadBytesOptions,
	type UploadTarget,
	type WaitForJobOptions,
	normalizeModels,
	validateMediaKind,
	validateMode,
	validateOutput
} from './types.js';
import { parseJson } from './json.js';
import { type FormPart, MultipartError, formDataBoundary, readFormData } from './multipart.js';
import { unixSocketFetch } from './unix.js';
import { computeParamsSha256, sha256Bytes, toArrayBuffer, verifyCustodyDigest, wireJson, wireOptions } from './verification.js';
import { BASE_URL, LOCAL_SERVER_URL } from './version.js';

const RETRYABLE_STATUSES = new Set([429, 502, 503, 504]);
/** The host a request over a Unix socket names: the socket, not the name, decides where it goes. */
const UNIX_SOCKET_BASE_URL = 'http://localhost';
const VIDEO_EXTS = new Set(['.mp4', '.mov', '.mkv', '.avi', '.webm', '.m4v', '.ts', '.mts', '.m2ts', '.mpg', '.mpeg']);
const AUDIO_EXTS = new Set(['.wav', '.mp3', '.flac', '.ogg', '.oga', '.m4a', '.aac', '.opus', '.wma']);
const IMAGE_EXTS = new Set(['.jpg', '.jpeg', '.png', '.webp', '.tif', '.tiff', '.bmp', '.gif', '.heic', '.avif']);
const DOCUMENT_EXTS = new Set(['.pdf', '.docx', '.xlsx', '.pptx', '.eml', '.dcm', '.ddd', '.geojson', '.dxf', '.json', '.txt']);

const MIME_BY_EXT: Record<string, string> = {
	'.mp4': 'video/mp4',
	'.mov': 'video/quicktime',
	'.mkv': 'video/x-matroska',
	'.avi': 'video/x-msvideo',
	'.webm': 'video/webm',
	'.wav': 'audio/wav',
	'.mp3': 'audio/mpeg',
	'.flac': 'audio/flac',
	'.ogg': 'audio/ogg',
	'.jpg': 'image/jpeg',
	'.jpeg': 'image/jpeg',
	'.png': 'image/png',
	'.webp': 'image/webp',
	'.tif': 'image/tiff',
	'.tiff': 'image/tiff',
	'.pdf': 'application/pdf',
	'.json': 'application/json',
	'.txt': 'text/plain'
};

function readEnv(name: string): string | undefined {
	const proc = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
	const value = proc?.env?.[name];
	return typeof value === 'string' && value.trim().length > 0 ? value.trim() : undefined;
}

function validateHttpUrl(url: string): string {
	if (typeof url !== 'string' || !/^https?:\/\//.test(url)) {
		throw new MilliframeError(`${JSON.stringify(url)} is not an http or https address.`);
	}
	let parsed: URL;
	try {
		parsed = new URL(url);
	} catch {
		throw new MilliframeError(`${JSON.stringify(url)} is not a valid URL.`);
	}
	if (!parsed.host) {
		throw new MilliframeError(`${JSON.stringify(url)} is missing a host.`);
	}
	return url.replace(/\/+$/, '');
}

function extensionOf(filename?: string): string {
	if (!filename) return '';
	const clean = filename.split('?')[0].split('#')[0];
	const slash = Math.max(clean.lastIndexOf('/'), clean.lastIndexOf('\\'));
	const base = slash >= 0 ? clean.slice(slash + 1) : clean;
	const dot = base.lastIndexOf('.');
	return dot > 0 ? base.slice(dot).toLowerCase() : '';
}

function guessContentType(filename?: string): string | undefined {
	const ext = extensionOf(filename);
	return ext ? MIME_BY_EXT[ext] : undefined;
}

function inferMediaKind(filename?: string, contentType?: string): MediaKind | undefined {
	if (contentType) {
		const ct = contentType.split(';')[0].trim().toLowerCase();
		if (ct.startsWith('video/')) return 'video';
		if (ct.startsWith('audio/')) return 'audio';
		if (ct.startsWith('image/')) return 'image';
		if (ct === 'application/pdf' || ct === 'application/json' || ct === 'application/dicom' || ct.startsWith('text/')) {
			return 'document';
		}
	}
	const ext = extensionOf(filename);
	if (VIDEO_EXTS.has(ext)) return 'video';
	if (AUDIO_EXTS.has(ext)) return 'audio';
	if (IMAGE_EXTS.has(ext)) return 'image';
	if (DOCUMENT_EXTS.has(ext)) return 'document';
	return undefined;
}

async function normalizeBytes(input: Uint8Array | ArrayBuffer | Blob): Promise<Uint8Array> {
	if (input instanceof Uint8Array) return input;
	if (input instanceof ArrayBuffer) return new Uint8Array(input);
	return new Uint8Array(await input.arrayBuffer());
}

function sleepMs(ms: number): Promise<void> {
	return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * What a self-hosted server is asked for when the payload is wanted too: the answer in parts, which a server from
 * before payload delivery does not make; its JSON answer is then held to the same record, and refused where the event
 * binds a payload it did not hand back.
 */
const PARTS_ACCEPT = 'multipart/form-data, application/json;q=0.9';

/** A payload as a server handed it back, before it is held to the event. */
interface HandedBack {
	name: string;
	filename: string | null;
	contentType: string | null;
	bytes: Uint8Array;
}

/**
 * What a call asked a self-hosted server to run, as the server read it: the packs it named (none where it named none,
 * and the server ran every pack it mounts), the options as sent (read back from the header) and the mode.
 */
interface SentRequest {
	models: string[];
	modelOptions: Record<string, Record<string, unknown>> | undefined;
	mode: AnalysisMode;
}

/**
 * A server runs the packs a call names in that order, and where it names none every pack it mounts, in the order it
 * mounted them. No event states that order, so a request that named no pack is held in each order of the packs the
 * event states, up to this many packs (720 orders).
 */
const MAX_UNNAMED_PACKS = 6;

/**
 * `modelOptions` as the `x-mf-model-options` header carries them: the options as the engine reads them (`wireOptions`:
 * a float read by `parseJson` keeps its fraction, a caller's own object goes as `JSON.stringify` sends it), on one line
 * in visible ASCII, every other character escaped (`\u00e9`), since a header value holds no other. A term in any
 * script reaches the server as written. Options with no JSON form (a BigInt, a cycle) are a `ValidationError`.
 */
function optionsHeader(modelOptions: Record<string, unknown>): string {
	let text: string;
	try {
		text = wireJson(wireOptions(modelOptions));
	} catch (cause) {
		throw new ValidationError(`modelOptions cannot be sent as JSON: ${cause instanceof Error ? cause.message : String(cause)}`, {
			code: 'invalid_request'
		});
	}
	return text.replace(/[\u007f-\uffff]/g, (unit) => `\\u${unit.charCodeAt(0).toString(16).padStart(4, '0')}`);
}

/** Each order of `items`, the order given first. */
function* ordersOf<T>(items: readonly T[]): Generator<T[]> {
	if (items.length <= 1) {
		yield [...items];
		return;
	}
	for (let index = 0; index < items.length; index += 1) {
		const rest = [...items.slice(0, index), ...items.slice(index + 1)];
		for (const tail of ordersOf(rest)) yield [items[index], ...tail];
	}
}

/**
 * Why the event's custody record does not bind the request that was sent (`params_sha256`), or nothing. A server that
 * ran with other options than the ones sent (a proxy that dropped the header, say) hands back a document made from
 * another request, which every other digest would still vouch for. doc-redact's terms are bound by their number, so
 * this holds a request that names terms without any record of them.
 */
async function requestProblems(event: Record<string, unknown>, request: SentRequest, output: OutputMode): Promise<string[]> {
	const custody = event.custody;
	const stated =
		custody !== null && typeof custody === 'object' && !Array.isArray(custody)
			? (custody as Record<string, unknown>).params_sha256
			: undefined;
	if (typeof stated !== 'string') return []; // verifyCustodyDigest has said so already
	const ran = event.models;
	const packs =
		request.models.length > 0 ? request.models : ran !== null && typeof ran === 'object' && !Array.isArray(ran) ? Object.keys(ran) : [];
	// A server refuses options for a pack it does not run, and options that are no object. An answer from a run that left
	// out a pack the options name is the answer to a request without them: the header did not reach the server.
	const sent: unknown = request.modelOptions;
	if (sent !== undefined && (sent === null || typeof sent !== 'object' || Array.isArray(sent))) {
		return ['model_options was sent as no object, and no server runs such a request: the answer is to another one'];
	}
	const given = (sent ?? {}) as Record<string, unknown>;
	const unrun = Object.keys(given).filter((name) => !packs.includes(name)).sort();
	if (unrun.length > 0) {
		return [
			`model_options names ${unrun.join(', ')}, which did not run: the options did not reach the server (a proxy ` +
				'may have dropped the x-mf-model-options header), so the answer is to another request'
		];
	}
	const shapeless = Object.keys(given)
		.filter((name) => given[name] === null || typeof given[name] !== 'object' || Array.isArray(given[name]))
		.sort();
	if (shapeless.length > 0) {
		return [`model_options.${shapeless[0]} was sent as no object, and no server runs such a request`];
	}
	let orders: Iterable<string[]>;
	if (request.models.length > 0) {
		orders = [request.models];
	} else {
		if (packs.length > MAX_UNNAMED_PACKS) {
			return [
				`${packs.length} packs ran that the call did not name, in an order the event does not state: name them ` +
					'(models: [...]) to have the request held to params_sha256'
			];
		}
		orders = ordersOf(packs);
	}
	try {
		for (const order of orders) {
			if ((await computeParamsSha256({ models: order, modelOptions: request.modelOptions, output, mode: request.mode })) === stated) {
				return [];
			}
		}
	} catch (cause) {
		return [`the request that was sent has no canonical form: ${cause instanceof Error ? cause.message : String(cause)}`];
	}
	return [
		`params_sha256 is not the hash of the request that was sent (its packs, model_options, output ${output}, ` +
			`mode ${request.mode}): the server ran another request`
	];
}

/**
 * The event and the payload `source` handed back, held to the event's own custody record. The record must bind the
 * event's result and the input that was sent, and its digest must be the one of what it binds. A payload must be the
 * one the record binds, by name and by SHA-256; a record that binds a payload nobody handed back, or two, is refused.
 * The record must bind `request` as well (`params_sha256`, with `output`). Throws `VerificationError` with every
 * reason; nothing that fails is returned.
 */
async function heldToCustody(
	eventValue: unknown,
	handed: HandedBack | null,
	input: Uint8Array,
	source: string,
	request: SentRequest,
	output: OutputMode
): Promise<Analysis> {
	if (eventValue === null || typeof eventValue !== 'object' || Array.isArray(eventValue)) {
		throw new MilliframeError(`${source} did not answer with an event.`);
	}
	const event = eventValue as Record<string, unknown>;
	const custody = event.custody;
	const outputs =
		custody !== null && typeof custody === 'object' && !Array.isArray(custody)
			? (custody as Record<string, unknown>).outputs_sha256
			: undefined;
	if (outputs === null || typeof outputs !== 'object' || Array.isArray(outputs) || !('result' in outputs)) {
		throw new VerificationError(`${source} answered with an event whose custody record binds no result: nothing vouches for it.`, {
			problems: ['custody.outputs_sha256.result is missing']
		});
	}
	const bound = Object.entries(outputs as Record<string, unknown>).filter(([name]) => name !== 'result');
	if (bound.length > 1) {
		const names = bound.map(([name]) => name).sort();
		throw new VerificationError(`The event binds ${bound.length} payloads (${names.join(', ')}): a run hands on one.`, {
			problems: names.map((name) => `outputs_sha256.${name} is one of several payloads bound`)
		});
	}
	if (handed === null && bound.length === 1) {
		const [missing] = bound[0];
		throw new VerificationError(
			`The event binds a payload (${missing}) that ${source} did not hand back. A server from before payload delivery ` +
				'answers with the event alone: run a newer engine image to have it handed back.',
			{ problems: [`outputs_sha256.${missing} is bound and was not handed back`] }
		);
	}
	if (handed !== null && (bound.length === 0 || bound[0][0] !== handed.name)) {
		throw new VerificationError(`${source} handed back a payload (${handed.name}) that the event binds nothing under.`, {
			problems: [`outputs_sha256.${handed.name} is not bound`]
		});
	}
	const check = await verifyCustodyDigest(event, {
		inputBytes: input,
		...(handed !== null ? { outputs: { [handed.name]: handed.bytes } } : {})
	});
	const held = ['input', 'result', ...(handed !== null ? [`output:${handed.name}`] : [])];
	const unheld = held.filter((key) => !(key in check.checkedFiles)).map((key) => `${key} was not checked`);
	const unbound = await requestProblems(event, request, output);
	if (!check.ok || unheld.length > 0 || unbound.length > 0) {
		throw new VerificationError(`The answer of ${source} does not hold to its own custody record.`, {
			problems: [...check.problems, ...unheld, ...unbound]
		});
	}
	const payload: Payload | null =
		handed === null
			? null
			: {
					name: handed.name,
					filename: handed.filename,
					contentType: handed.contentType ?? 'application/octet-stream',
					sha256: String(bound[0][1]),
					bytes: handed.bytes
				};
	return { event: event as unknown as InferenceEvent, payload };
}

function isTerminalStatus(state: string): boolean {
	return state === 'completed' || state === 'failed' || state === 'expired';
}

/**
 * Asks the API whether it is open: one GET request to `/v1/status`.
 *
 * Nothing about you or your machine is sent beyond what any HTTP request
 * carries. Rejects with a `MilliframeError` if the API cannot be reached or
 * answers with anything but a status.
 */
export async function status(options: StatusOptions = {}): Promise<Status> {
	const base = options.baseUrl ?? BASE_URL;
	if (!/^https?:\/\//.test(base)) {
		throw new MilliframeError(`${JSON.stringify(base)} is not an http or https address.`);
	}
	const url = base.replace(/\/+$/, '') + '/v1/status';
	const send = options.fetch ?? globalThis.fetch;

	let response: Response;
	try {
		response = await send(url, {
			headers: { accept: 'application/json' },
			signal: AbortSignal.timeout(options.timeoutMs ?? 10_000)
		});
	} catch (cause) {
		const reason = cause instanceof Error ? cause.message : String(cause);
		throw new MilliframeError(`${url} could not be reached: ${reason}`, { cause });
	}
	if (!response.ok) {
		throw new MilliframeError(`${url} answered with HTTP ${response.status}.`);
	}

	let body: unknown;
	try {
		body = await response.json();
	} catch (cause) {
		throw new MilliframeError(`${url} did not answer with JSON.`, { cause });
	}
	if (
		typeof body !== 'object' ||
		body === null ||
		Array.isArray(body) ||
		typeof (body as Record<string, unknown>).status !== 'string' ||
		typeof (body as Record<string, unknown>).message !== 'string'
	) {
		throw new MilliframeError(`${url} answered without a status.`);
	}
	const { status: state, message } = body as { status: string; message: string };
	return { status: state, message, open: state === 'ok' };
}

/**
 * Unified Milliframe client for Cloud API, self-hosted containers, and browser WASM runtimes. The runtime is
 * also the type parameter (inferred from `runtime`, `'cloud'` when none is given), so `analyze()` is typed as
 * what that runtime gives back: a `BatchJob` on the Cloud, an `InferenceEvent` from a server or a browser pack.
 */
export class MilliframeClient<R extends ClientRuntime = 'cloud'> {
	readonly runtime: R;
	readonly baseUrl: string;
	readonly timeoutMs: number;
	readonly transferTimeoutMs: number | null;
	readonly maxRetries: number;
	readonly retryBackoffMs: number;
	/** The socket `mf-server --unix` listens on, when requests go there instead of to a TCP address. */
	readonly unixSocket?: string;

	private readonly apiKey?: string;
	private readonly fetchImpl: typeof fetch;
	private readonly extraHeaders: Record<string, string>;
	private readonly localAdapter?: LocalAnalyzeAdapter;

	constructor(options: ClientOptions<R> = {}) {
		const runtime = (options.runtime ?? 'cloud') as R;
		if (runtime !== 'cloud' && runtime !== 'self_hosted' && runtime !== 'browser_wasm') {
			throw new ValidationError(`Invalid runtime ${JSON.stringify(runtime)}.`, { code: 'invalid_request' });
		}
		const timeoutMs = options.timeoutMs ?? 30_000;
		if (timeoutMs <= 0) {
			throw new ValidationError('timeoutMs must be > 0.', { code: 'invalid_request' });
		}
		const maxRetries = options.maxRetries ?? 2;
		if (maxRetries < 0) {
			throw new ValidationError('maxRetries must be >= 0.', { code: 'invalid_request' });
		}

		const transferTimeoutMs = options.transferTimeoutMs ?? null;
		if (transferTimeoutMs !== null && transferTimeoutMs <= 0) {
			throw new ValidationError('transferTimeoutMs must be > 0.', { code: 'invalid_request' });
		}

		if (options.unixSocket !== undefined) {
			if (runtime !== 'self_hosted') {
				throw new ValidationError(
					"unixSocket is for a self-hosted server (runtime: 'self_hosted'); the Cloud API is reached over HTTPS.",
					{ code: 'invalid_request' }
				);
			}
			if (typeof options.unixSocket !== 'string' || options.unixSocket.length === 0) {
				throw new ValidationError('unixSocket must be the path of a socket file.', { code: 'invalid_request' });
			}
			if (options.fetch !== undefined) {
				throw new ValidationError('Pass unixSocket or fetch, not both.', { code: 'invalid_request' });
			}
		}

		this.runtime = runtime;
		this.unixSocket = options.unixSocket;
		this.timeoutMs = timeoutMs;
		this.transferTimeoutMs = transferTimeoutMs;
		this.maxRetries = maxRetries;
		this.retryBackoffMs = options.retryBackoffMs ?? 500;
		this.fetchImpl = options.fetch ?? globalThis.fetch;
		this.extraHeaders = { ...(options.headers ?? {}) };
		this.localAdapter = options.localAdapter;

		const rawKey = options.apiKey !== undefined ? options.apiKey : readEnv('MILLIFRAME_API_KEY');
		this.apiKey = rawKey && rawKey.trim().length > 0 ? rawKey.trim() : undefined;

		const envBase = readEnv('MILLIFRAME_BASE_URL');
		const resolvedBase =
			options.baseUrl ??
			(runtime !== 'browser_wasm' && envBase ? envBase : runtime === 'self_hosted' ? LOCAL_SERVER_URL : BASE_URL);
		this.baseUrl = runtime === 'browser_wasm' ? resolvedBase.replace(/\/+$/, '') : validateHttpUrl(resolvedBase);
		if (this.unixSocket !== undefined) {
			// Over the socket go only the server's own addresses; any other is reached as usual.
			const overSocket = unixSocketFetch(this.unixSocket);
			const origin = new URL(this.baseUrl).origin;
			const direct = globalThis.fetch.bind(globalThis);
			this.fetchImpl = ((input: RequestInfo | URL, init?: RequestInit) =>
				new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url).origin === origin
					? overSocket(input, init)
					: direct(input, init)) as typeof fetch;
		}
	}

	/**
	 * Create a client targeting a local self-hosted Milliframe HTTP container server: at `baseUrl` (default
	 * `http://127.0.0.1:8080`), or over `options.unixSocket`, the socket file `mf-server --unix PATH` listens on.
	 */
	static fromLocalServer(
		baseUrl?: string,
		options: Omit<ClientOptions, 'baseUrl' | 'runtime' | 'apiKey'> = {}
	): MilliframeClient<'self_hosted'> {
		return new MilliframeClient<'self_hosted'>({
			...options,
			baseUrl: baseUrl ?? (options.unixSocket !== undefined ? UNIX_SOCKET_BASE_URL : LOCAL_SERVER_URL),
			runtime: 'self_hosted',
			apiKey: undefined,
			timeoutMs: options.timeoutMs ?? 60_000,
			maxRetries: options.maxRetries ?? 1
		});
	}

	private requireApiKey(): string {
		if (!this.apiKey) {
			throw new AuthenticationError(
				'An API key is required for hosted Cloud API calls. Pass apiKey or set MILLIFRAME_API_KEY.',
				{ statusCode: 401, code: 'missing_api_key' }
			);
		}
		return this.apiKey;
	}

	private buildHeaders(opts: {
		authenticated?: boolean;
		contentType?: string;
		accept?: string;
		extra?: Record<string, string>;
	}): Record<string, string> {
		const headers: Record<string, string> = {
			accept: opts.accept ?? 'application/json',
			...this.extraHeaders
		};
		if (opts.contentType) {
			headers['content-type'] = opts.contentType;
		}
		if (opts.authenticated) {
			headers.authorization = `Bearer ${this.requireApiKey()}`;
		}
		if (opts.extra) {
			Object.assign(headers, opts.extra);
		}
		return headers;
	}

	private async requestRaw(
		method: string,
		url: string,
		options: {
			body?: BodyInit;
			headers?: Record<string, string>;
			/** `null`: no limit at all (a transfer whose length nobody knows beforehand). */
			timeoutMs?: number | null;
			retryable?: boolean;
		} = {}
	): Promise<Response> {
		validateHttpUrl(url);
		const attempts = options.retryable ? this.maxRetries + 1 : 1;
		const timeout = options.timeoutMs === undefined ? this.timeoutMs : options.timeoutMs;

		for (let attempt = 0; attempt < attempts; attempt += 1) {
			let response: Response;
			try {
				response = await this.fetchImpl(url, {
					method,
					body: options.body,
					headers: options.headers,
					...(timeout === null ? {} : { signal: AbortSignal.timeout(timeout) })
				});
			} catch (cause) {
				if (options.retryable && attempt + 1 < attempts) {
					await sleepMs(Math.min(this.retryBackoffMs * 2 ** attempt, 30_000));
					continue;
				}
				const reason = cause instanceof Error ? cause.message : String(cause);
				const where = this.unixSocket !== undefined && new URL(url).origin === new URL(this.baseUrl).origin ? ` over the Unix socket ${this.unixSocket}` : '';
				throw new MilliframeError(`${url} could not be reached${where}: ${reason}`, { cause });
			}

			if (response.ok) {
				return response;
			}

			const rawText = await response.text();
			const err = apiErrorFromResponse(response.status, rawText, url, response.headers);
			// `not_open` is a state of the service, not a blip: asking again in a second changes nothing.
			const transient = !(err instanceof ServiceUnavailableError && err.code === 'not_open');
			if (options.retryable && transient && attempt + 1 < attempts && RETRYABLE_STATUSES.has(response.status)) {
				const retryDelayMs =
					err instanceof RateLimitError && err.retryAfterSec !== undefined
						? err.retryAfterSec * 1000
						: this.retryBackoffMs * 2 ** attempt;
				await sleepMs(Math.min(retryDelayMs, 30_000));
				continue;
			}
			throw err;
		}

		throw new MilliframeError(`${url} failed after ${attempts} attempts.`);
	}

	private async requestJson(
		method: string,
		path: string,
		options: {
			jsonBody?: Record<string, unknown>;
			rawBody?: Uint8Array;
			authenticated?: boolean;
			contentType?: string;
			extraHeaders?: Record<string, string>;
			retryable?: boolean;
			timeoutMs?: number;
		} = {}
	): Promise<unknown> {
		const url = this.baseUrl + path;
		let body: BodyInit | undefined;
		let contentType = options.contentType;
		if (options.jsonBody !== undefined) {
			body = JSON.stringify(options.jsonBody);
			contentType = contentType ?? 'application/json';
		} else if (options.rawBody !== undefined) {
			body = toArrayBuffer(options.rawBody);
		}
		const headers = this.buildHeaders({
			authenticated: options.authenticated,
			contentType,
			extra: options.extraHeaders
		});
		const response = await this.requestRaw(method, url, {
			body,
			headers,
			retryable: options.retryable,
			timeoutMs: options.timeoutMs
		});
		const text = await response.text();
		try {
			// Read with every number literal kept, so that an event's result digest can be taken again from it.
			return parseJson(text);
		} catch (cause) {
			throw new MilliframeError(`${url} did not answer with valid JSON.`, { cause });
		}
	}

	/** Query `GET /v1/status` (or local WASM adapter readiness). */
	async status(): Promise<StatusResult> {
		if (this.runtime === 'browser_wasm') {
			if (!this.localAdapter) {
				const message = 'No browser WASM pack is mounted on this client.';
				return { status: 'unavailable', message, open: false, delivery_mode: 'browser_wasm', raw: { status: 'unavailable', message } };
			}
			const models = this.localAdapter.models();
			return {
				status: 'ok',
				message: `Browser WASM pack ready (${Object.keys(models).join(', ')}).`,
				open: true,
				models,
				delivery_mode: 'browser_wasm',
				raw: { status: 'ok', models, delivery_mode: 'browser_wasm' }
			};
		}

		const body = await this.requestJson('GET', '/v1/status', { authenticated: false, retryable: true });
		if (typeof body !== 'object' || body === null || Array.isArray(body)) {
			throw new MilliframeError(`${this.baseUrl}/v1/status answered without a status.`);
		}
		const obj = body as Record<string, unknown>;
		if (typeof obj.status !== 'string') {
			throw new MilliframeError(`${this.baseUrl}/v1/status answered without a status.`);
		}
		if (this.runtime === 'cloud' && typeof obj.message !== 'string') {
			throw new MilliframeError(`${this.baseUrl}/v1/status answered without a status.`);
		}
		const message = typeof obj.message === 'string' ? obj.message : '';
		return {
			status: obj.status,
			message,
			open: obj.status === 'ok',
			models:
				obj.models && typeof obj.models === 'object' && !Array.isArray(obj.models)
					? (obj.models as Record<string, string>)
					: undefined,
			delivery_mode: typeof obj.delivery_mode === 'string' ? obj.delivery_mode : undefined,
			engine_bundle: typeof obj.engine_bundle === 'string' ? obj.engine_bundle : undefined,
			engine_bundle_hash: typeof obj.engine_bundle_hash === 'string' ? obj.engine_bundle_hash : undefined,
			license:
				obj.license === null || (typeof obj.license === 'object' && !Array.isArray(obj.license))
					? (obj.license as Record<string, unknown> | null)
					: undefined,
			receipts: typeof obj.receipts === 'string' ? obj.receipts : undefined,
			dev_keys: typeof obj.dev_keys === 'boolean' ? obj.dev_keys : undefined,
			raw: obj
		};
	}

	/** Query `GET /health` on the configured endpoint. */
	async health(): Promise<Record<string, unknown>> {
		if (this.runtime === 'browser_wasm') {
			return { status: this.localAdapter ? 'ok' : 'unavailable', delivery_mode: 'browser_wasm' };
		}
		const body = await this.requestJson('GET', '/health', { authenticated: false, retryable: true });
		if (typeof body !== 'object' || body === null || Array.isArray(body)) {
			throw new MilliframeError(`${this.baseUrl}/health did not answer with a JSON object.`);
		}
		return body as Record<string, unknown>;
	}

	/** Request a presigned direct-to-storage upload URL via `POST /v1/uploads`. */
	async createUpload(options: CreateUploadOptions): Promise<UploadTarget> {
		if (this.runtime !== 'cloud') {
			throw new ValidationError("createUpload() is only supported for runtime='cloud'.", {
				code: 'invalid_request'
			});
		}
		if (!options.filename || options.filename.trim().length === 0) {
			throw new ValidationError('filename must be a non-empty string.', { code: 'invalid_request' });
		}
		if (!Number.isInteger(options.sizeBytes) || options.sizeBytes < 1) {
			throw new ValidationError('sizeBytes must be a positive integer.', { code: 'invalid_request' });
		}
		const jsonBody: Record<string, unknown> = {
			filename: options.filename,
			size_bytes: options.sizeBytes
		};
		if (options.contentType !== undefined) {
			jsonBody.content_type = options.contentType;
		}
		const payload = await this.requestJson('POST', '/v1/uploads', {
			jsonBody,
			authenticated: true,
			retryable: true
		});
		if (typeof payload !== 'object' || payload === null || Array.isArray(payload)) {
			throw new MilliframeError('POST /v1/uploads returned an unexpected payload.');
		}
		return payload as UploadTarget;
	}

	/** Create a presigned upload link and `PUT` raw bytes with exact signed headers. */
	async uploadBytes(data: Uint8Array | ArrayBuffer | Blob, options: UploadBytesOptions): Promise<UploadTarget> {
		const bytes = await normalizeBytes(data);
		if (bytes.byteLength < 1) {
			throw new ValidationError('Cannot upload an empty 0-byte payload.', { code: 'invalid_request' });
		}
		const contentType = options.contentType ?? guessContentType(options.filename);
		const target = await this.createUpload({
			filename: options.filename,
			sizeBytes: bytes.byteLength,
			contentType
		});

		const putHeaders: Record<string, string> = { ...(target.upload_headers ?? {}) };
		if (!putHeaders['Content-Length'] && !putHeaders['content-length']) {
			putHeaders['Content-Length'] = String(bytes.byteLength);
		}
		const signedLength = putHeaders['Content-Length'] ?? putHeaders['content-length'];
		if (signedLength !== String(bytes.byteLength)) {
			throw new MilliframeError(
				`Presigned upload Content-Length (${signedLength}) does not match payload size (${bytes.byteLength}).`
			);
		}

		// Never leak Authorization to the presigned storage URL.
		await this.requestRaw(target.upload_method || 'PUT', target.upload_url, {
			body: toArrayBuffer(bytes),
			headers: putHeaders,
			// `timeoutMs` is the wait for an answer: it would cut off any upload that takes longer to send.
			timeoutMs: this.transferTimeoutMs,
			retryable: false
		});
		return target;
	}

	private parseJobResponse(payload: unknown): BatchJob {
		if (typeof payload !== 'object' || payload === null || Array.isArray(payload)) {
			throw new MilliframeError('Expected a JSON object for batch job response.');
		}
		const obj = payload as Record<string, unknown>;
		if (obj.job && typeof obj.job === 'object' && !Array.isArray(obj.job)) {
			const job = { ...(obj.job as BatchJob) };
			if (typeof obj.funding === 'string') job.funding = obj.funding;
			if (typeof obj.watermark === 'boolean') job.watermark = obj.watermark;
			if (typeof obj.max_duration_sec === 'number' || obj.max_duration_sec === null) {
				job.max_duration_sec = obj.max_duration_sec;
			}
			return job;
		}
		return obj as unknown as BatchJob;
	}

	/** Queue a Cloud batch job via `POST /v1/analyze`. */
	async createJob(options: CreateJobOptions): Promise<BatchJob> {
		if (this.runtime !== 'cloud') {
			throw new ValidationError("createJob() requires runtime='cloud'.", { code: 'invalid_request' });
		}
		if (options.sourceUri !== undefined && options.data !== undefined) {
			throw new ValidationError("Pass either 'sourceUri' or 'data', not both.", { code: 'invalid_request' });
		}
		if (options.sourceUri === undefined && options.data === undefined) {
			throw new ValidationError("Either 'sourceUri' or 'data' is required.", { code: 'invalid_request' });
		}

		const { models, modelVersions } = normalizeModels({
			model: options.model,
			models: options.models,
			modelVersions: options.modelVersions,
			defaultModel: 'pii-video'
		});
		const output = validateOutput(options.output ?? 'both');

		if (options.modelOptions) {
			const modelSet = new Set(models);
			for (const key of Object.keys(options.modelOptions)) {
				if (!modelSet.has(key)) {
					throw new ValidationError(`modelOptions references ${JSON.stringify(key)}, which is not in models.`, {
						code: 'invalid_request'
					});
				}
			}
		}

		let sourceUri = options.sourceUri;
		let filename = options.filename;
		let contentType = options.contentType;
		if (options.data !== undefined) {
			filename = filename ?? 'input.bin';
			contentType = contentType ?? guessContentType(filename);
			const uploaded = await this.uploadBytes(options.data, { filename, contentType });
			sourceUri = uploaded.source_uri;
		} else if (!filename && sourceUri) {
			try {
				filename = new URL(sourceUri).pathname;
			} catch {
				filename = sourceUri;
			}
		}

		const mediaKind = options.mediaKind ?? inferMediaKind(filename, contentType);
		if (!mediaKind) {
			throw new ValidationError(
				"Could not infer mediaKind from filename or contentType; pass mediaKind: 'video' | 'audio' | 'image' | 'document'.",
				{ code: 'invalid_request' }
			);
		}
		validateMediaKind(mediaKind);

		const jsonBody: Record<string, unknown> = {
			models,
			media_kind: mediaKind,
			source_uri: sourceUri,
			output
		};
		if (modelVersions) jsonBody.model_versions = modelVersions;
		if (options.modelOptions) jsonBody.model_options = options.modelOptions;
		if (options.preset !== undefined) jsonBody.preset = options.preset;
		if (options.chunkSec !== undefined) jsonBody.chunk_sec = options.chunkSec;
		if (options.outputTtlSec !== undefined) jsonBody.output_ttl_sec = options.outputTtlSec;
		if (options.webhookUrl !== undefined) jsonBody.webhook_url = options.webhookUrl;
		if (options.maxDurationSec !== undefined) jsonBody.max_duration_sec = options.maxDurationSec;
		if (options.sandbox !== undefined) jsonBody.sandbox = options.sandbox;

		const extraHeaders: Record<string, string> = {};
		if (options.idempotencyKey !== undefined) {
			if (options.idempotencyKey.length < 8 || options.idempotencyKey.length > 200) {
				throw new ValidationError('idempotencyKey must be between 8 and 200 characters.', {
					code: 'invalid_idempotency_key'
				});
			}
			extraHeaders['Idempotency-Key'] = options.idempotencyKey;
		}

		const payload = await this.requestJson('POST', '/v1/analyze', {
			jsonBody,
			authenticated: true,
			extraHeaders: Object.keys(extraHeaders).length > 0 ? extraHeaders : undefined,
			retryable: options.idempotencyKey !== undefined
		});
		return this.parseJobResponse(payload);
	}

	/** List recent batch jobs via `GET /v1/jobs`. */
	async listJobs(options: { limit?: number } = {}): Promise<BatchJob[]> {
		if (this.runtime !== 'cloud') {
			throw new ValidationError("listJobs() requires runtime='cloud'.", { code: 'invalid_request' });
		}
		const limit = options.limit ?? 20;
		if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
			throw new ValidationError('limit must be an integer between 1 and 100.', { code: 'invalid_request' });
		}
		const payload = await this.requestJson('GET', `/v1/jobs?limit=${limit}`, {
			authenticated: true,
			retryable: true
		});
		if (typeof payload !== 'object' || payload === null || !Array.isArray((payload as { jobs?: unknown }).jobs)) {
			throw new MilliframeError('GET /v1/jobs returned an unexpected payload.');
		}
		return (payload as { jobs: BatchJob[] }).jobs;
	}

	/** Fetch one batch job via `GET /v1/jobs/{job_id}` (with freshly signed artifact URLs). */
	async getJob(jobId: string): Promise<BatchJob> {
		if (this.runtime !== 'cloud') {
			throw new ValidationError("getJob() requires runtime='cloud'.", { code: 'invalid_request' });
		}
		if (!jobId || jobId.trim().length === 0) {
			throw new ValidationError('jobId must be a non-empty string.', { code: 'invalid_request' });
		}
		const payload = await this.requestJson('GET', `/v1/jobs/${encodeURIComponent(jobId.trim())}`, {
			authenticated: true,
			retryable: true
		});
		return this.parseJobResponse(payload);
	}

	/** Fetch the standalone custody receipt via `GET /v1/jobs/{job_id}/receipt`. */
	async getReceipt(jobId: string): Promise<CustodyReceipt> {
		if (this.runtime !== 'cloud') {
			throw new ValidationError("getReceipt() requires runtime='cloud'.", { code: 'invalid_request' });
		}
		if (!jobId || jobId.trim().length === 0) {
			throw new ValidationError('jobId must be a non-empty string.', { code: 'invalid_request' });
		}
		const payload = await this.requestJson('GET', `/v1/jobs/${encodeURIComponent(jobId.trim())}/receipt`, {
			authenticated: true,
			retryable: true
		});
		if (typeof payload !== 'object' || payload === null || Array.isArray(payload)) {
			throw new MilliframeError('GET /v1/jobs/{job_id}/receipt returned an unexpected payload.');
		}
		return payload as CustodyReceipt;
	}

	/** Poll `GET /v1/jobs/{job_id}` with bounded exponential backoff until terminal state. */
	async waitForJob(jobId: string, options: WaitForJobOptions = {}): Promise<BatchJob> {
		const pollIntervalMs = options.pollIntervalMs ?? 1_000;
		const maxPollIntervalMs = options.maxPollIntervalMs ?? 10_000;
		const backoffFactor = options.backoffFactor ?? 1.5;
		const timeoutMs = options.timeoutMs ?? 600_000;
		if (pollIntervalMs <= 0 || maxPollIntervalMs <= 0 || timeoutMs <= 0) {
			throw new ValidationError('pollIntervalMs, maxPollIntervalMs, and timeoutMs must be > 0.', {
				code: 'invalid_request'
			});
		}
		if (backoffFactor < 1) {
			throw new ValidationError('backoffFactor must be >= 1.', { code: 'invalid_request' });
		}

		const deadline = Date.now() + timeoutMs;
		let delay = pollIntervalMs;

		while (true) {
			const job = await this.getJob(jobId);
			if (isTerminalStatus(job.status)) {
				if (options.throwOnFailure && job.status === 'failed') {
					const code = job.error?.code ?? 'job_failed';
					const message = job.error?.message ?? `Job ${job.job_id} failed.`;
					throw new ApiError(`Job ${job.job_id} failed (${code}): ${message}`, {
						code,
						body: job
					});
				}
				return job;
			}
			const remaining = deadline - Date.now();
			if (remaining <= 0) {
				throw new JobTimeoutError(
					`Timed out after ${timeoutMs}ms waiting for job ${jobId} (last status: ${job.status}).`
				);
			}
			await sleepMs(Math.min(delay, remaining));
			delay = Math.min(delay * backoffFactor, maxPollIntervalMs);
		}
	}

	/** Download an artifact from a URL or completed `BatchJob`, optionally verifying its SHA-256 digest. */
	async downloadOutput(
		urlOrJob: string | BatchJob,
		options: DownloadOutputOptions = {}
	): Promise<Uint8Array> {
		const artifact = options.artifact ?? 'output_media';
		const verifyDigest = options.verifyDigest ?? true;
		let url: string;
		let expectedDigest: string | null = null;

		if (typeof urlOrJob === 'string') {
			url = urlOrJob;
		} else {
			const resolved = this.resolveJobArtifact(urlOrJob, artifact);
			url = resolved.url;
			expectedDigest = resolved.digest;
		}

		validateHttpUrl(url);
		const headers: Record<string, string> = {};
		if (this.runtime === 'cloud' && this.apiKey) {
			try {
				if (new URL(url).origin === new URL(this.baseUrl).origin) {
					headers.authorization = `Bearer ${this.apiKey}`;
				}
			} catch {
				// Ignore malformed comparison; validateHttpUrl already verified.
			}
		}

		const response = await this.requestRaw('GET', url, { headers, timeoutMs: this.transferTimeoutMs, retryable: true });
		let bytes: Uint8Array;
		try {
			bytes = new Uint8Array(await response.arrayBuffer());
		} catch (cause) {
			const reason = cause instanceof Error ? cause.message : String(cause);
			throw new MilliframeError(`${url} could not be read to its end: ${reason}`, { cause });
		}

		if (verifyDigest && expectedDigest !== null) {
			const actual = await sha256Bytes(bytes);
			if (actual !== expectedDigest) {
				throw new VerificationError(
					`Downloaded artifact ${JSON.stringify(artifact)} failed SHA-256 verification: expected ${expectedDigest}, got ${actual}.`,
					{ problems: [`${artifact} is not the file the job's custody record binds`] }
				);
			}
		}
		return bytes;
	}

	private resolveJobArtifact(job: BatchJob, artifact: string): { url: string; digest: string | null } {
		if (!job.artifacts) {
			throw new ValidationError(`Job ${job.job_id} has no downloadable artifacts (status: ${job.status}).`, {
				code: 'artifacts_unavailable'
			});
		}
		const outputsSha = job.custody?.outputs_sha256 ?? null;
		let url: string | null | undefined;
		let digest: string | null = null;

		if (artifact === 'output_media') {
			url = job.artifacts.output_media_url;
			digest = outputsSha?.output_media ?? job.custody?.output_sha256 ?? null;
		} else if (artifact === 'events_jsonl') {
			url = job.artifacts.events_jsonl_url;
			digest = outputsSha?.events_jsonl ?? null;
		} else if (artifact === 'audit_certificate') {
			url = job.artifacts.audit_certificate_url;
			digest = null;
		} else {
			url = job.artifacts.output_media_urls?.[artifact] ?? job.artifacts.structured_urls?.[artifact];
			digest = outputsSha?.[artifact] ?? null;
		}

		if (!url) {
			throw new ValidationError(`Artifact ${JSON.stringify(artifact)} is not present on job ${job.job_id}.`, {
				code: 'artifact_not_found'
			});
		}
		return { url, digest };
	}

	/**
	 * Run analysis across Cloud API, self-hosted containers, or local browser WASM:
	 * - `browser_wasm`: executes in-process via the attached `localAdapter` (`InferenceEvent`).
	 * - `self_hosted`: posts raw bytes to `POST /v1/analyze` (`InferenceEvent`).
	 * - `cloud`: uploads local bytes (if needed), submits `POST /v1/analyze` (`BatchJob`),
	 *   and optionally polls to completion when `wait: true`.
	 *
	 * `payload: true` (a self-hosted server) answers with an `Analysis`: the event, and what a pack handed on in place
	 * of the input (doc-redact's redacted PDF, agent-payload-cdr's sanitized message) as a `Payload`, or `null` where
	 * the event binds none. Before it is returned, the payload's SHA-256 is held to `custody.outputs_sha256.<name>`,
	 * the event to its own result digest and custody digest, the input to `input_sha256`, and the request it was sent
	 * (packs, `modelOptions`, `mode`) to `params_sha256`, so a document made from other options than yours is refused;
	 * doc-redact's terms are bound by their number, never hashed. Anything that does not hold throws
	 * `VerificationError`. On a self-hosted server `output` is not sent: the server answers with the event, and with
	 * the payload as well under `payload: true`.
	 */
	analyze(options: AnalyzeOptions & { payload: true }): Promise<Analysis>;
	analyze(options: AnalyzeOptions & { payload?: false }): Promise<AnalyzeResult<R>>;
	analyze(options: AnalyzeOptions & PayloadOption): Promise<AnalyzeResult<R> | Analysis>;
	async analyze(options: AnalyzeOptions & PayloadOption): Promise<AnalyzeResult<R> | Analysis> {
		const mode = validateMode(options.mode ?? 'enforce');
		validateOutput(options.output ?? 'both');
		if (options.payload !== undefined && typeof options.payload !== 'boolean') {
			throw new ValidationError('payload must be true or false.', { code: 'invalid_request' });
		}
		const payload = options.payload === true;

		if (this.runtime === 'browser_wasm') {
			if (!this.localAdapter) {
				throw new LocalRuntimeError(
					"runtime='browser_wasm' requires a mounted localAdapter (e.g. from WasmRuntime.mount(...))."
				);
			}
			if (options.data === undefined) {
				throw new ValidationError("'data' is required for browser_wasm analysis.", { code: 'invalid_request' });
			}
			if (payload) {
				throw new ValidationError(
					'payload: true is for a self-hosted server; a browser pack answers with its event alone here.',
					{ code: 'invalid_request' }
				);
			}
			const bytes = await normalizeBytes(options.data);
			const modelSpec =
				options.model !== undefined || options.models !== undefined
					? normalizeModels({
							model: options.model,
							models: options.models,
							modelVersions: options.modelVersions
						}).models
					: undefined;
			return (await this.localAdapter.analyze(bytes, {
				models: modelSpec,
				modelOptions: options.modelOptions,
				mode,
				sessionId: options.sessionId
			})) as AnalyzeResult<R>;
		}

		if (this.runtime === 'self_hosted') {
			if (options.sourceUri !== undefined) {
				throw new ValidationError(
					'Self-hosted HTTP POST /v1/analyze accepts raw bytes in data, not a remote sourceUri.',
					{ code: 'invalid_request' }
				);
			}
			if (options.data === undefined) {
				throw new ValidationError("'data' is required for self-hosted analysis.", { code: 'invalid_request' });
			}
			const bytes = await normalizeBytes(options.data);
			const resolvedModels =
				options.model !== undefined || options.models !== undefined
					? normalizeModels({
							model: options.model,
							models: options.models,
							modelVersions: options.modelVersions
						}).models
					: [];

			const params = new URLSearchParams();
			if (resolvedModels.length > 0) params.set('models', resolvedModels.join(','));
			if (mode !== 'enforce') params.set('mode', mode);
			const query = params.toString() ? `?${params.toString()}` : '';

			const extraHeaders: Record<string, string> = {};
			let sentOptions: string | undefined;
			if (options.modelOptions) {
				sentOptions = optionsHeader(options.modelOptions as Record<string, unknown>);
				extraHeaders['x-mf-model-options'] = sentOptions;
			}
			if (options.sessionId) {
				extraHeaders['x-mf-session-id'] = options.sessionId;
			}
			const contentType = options.contentType ?? guessContentType(options.filename) ?? 'application/octet-stream';

			if (payload) {
				let modelOptions: Record<string, Record<string, unknown>> | undefined;
				try {
					modelOptions = sentOptions === undefined ? undefined : (parseJson(sentOptions) as Record<string, Record<string, unknown>>);
				} catch (cause) {
					// The options read back as the server reads them: what this reader refuses (a lone surrogate, nesting past
					// 64 levels), the server refuses too.
					throw new ValidationError(`modelOptions is not JSON a server reads: ${cause instanceof Error ? cause.message : String(cause)}`, {
						code: 'invalid_request'
					});
				}
				const request: SentRequest = { models: resolvedModels, modelOptions, mode };
				return this.analyzeInParts(`/v1/analyze${query}`, bytes, contentType, extraHeaders, request);
			}
			const answer = await this.requestJson('POST', `/v1/analyze${query}`, {
				rawBody: bytes,
				authenticated: false,
				contentType,
				extraHeaders: Object.keys(extraHeaders).length > 0 ? extraHeaders : undefined,
				retryable: false
			});
			return answer as AnalyzeResult<R>;
		}

		if (payload) {
			throw new ValidationError(
				'payload: true is for a self-hosted server. A Cloud job hands its payload on as an output of the job: ' +
					"downloadOutput(job, { artifact: 'redacted_pdf' }) fetches it and checks its digest.",
				{ code: 'invalid_request' }
			);
		}
		if (mode !== 'enforce' || options.sessionId !== undefined) {
			// The Cloud API takes neither (it answers 422 to both): said here, never dropped in silence.
			throw new ValidationError('mode and sessionId are settings of a self-hosted server; the Cloud API has neither.', {
				code: 'invalid_request'
			});
		}
		const job = await this.createJob(options);
		if (options.wait) {
			return (await this.waitForJob(job.job_id, {
				pollIntervalMs: options.pollIntervalMs,
				timeoutMs: options.waitTimeoutMs
			})) as AnalyzeResult<R>;
		}
		return job as AnalyzeResult<R>;
	}

	/**
	 * `POST /v1/analyze` asking for the answer in parts: the event, and the payload a pack handed on. An answer in parts
	 * binds the request with output both (the event and the document), a JSON answer with output json.
	 */
	private async analyzeInParts(
		path: string,
		input: Uint8Array,
		contentType: string,
		extraHeaders: Record<string, string>,
		request: SentRequest
	): Promise<Analysis> {
		const url = this.baseUrl + path;
		const headers = this.buildHeaders({
			contentType,
			accept: PARTS_ACCEPT,
			extra: Object.keys(extraHeaders).length > 0 ? extraHeaders : undefined
		});
		const response = await this.requestRaw('POST', url, { body: toArrayBuffer(input), headers, retryable: false });
		const body = new Uint8Array(await response.arrayBuffer());
		let parts: FormPart[] | null;
		try {
			const boundary = formDataBoundary(response.headers.get('content-type'));
			parts = boundary === null ? null : readFormData(body, boundary);
		} catch (cause) {
			if (!(cause instanceof MultipartError)) throw cause;
			throw new MilliframeError(`${url} did not answer with a readable answer in parts: ${cause.message}`, { cause });
		}
		if (parts === null) {
			// In JSON: a server from before answers in parts. Its event is held to the same record, and refused where it
			// binds a payload it did not hand back.
			let eventValue: unknown;
			try {
				eventValue = parseJson(body);
			} catch (cause) {
				throw new MilliframeError(`${url} did not answer with valid JSON.`, { cause });
			}
			return heldToCustody(eventValue, null, input, url, request, 'json');
		}
		const events = parts.filter((part) => part.name === 'event');
		if (events.length !== 1 || events[0].filename !== null) {
			throw new MilliframeError(`${url} answered in parts without its one event part.`);
		}
		const [eventPart] = events;
		if ((eventPart.contentType ?? '').split(';', 1)[0].trim().toLowerCase() !== 'application/json') {
			throw new MilliframeError(`${url} answered with an event part that is not JSON (${eventPart.contentType}).`);
		}
		let eventValue: unknown;
		try {
			// Read with every number literal kept, so that the event's result digest can be taken again from it.
			eventValue = parseJson(eventPart.bytes);
		} catch (cause) {
			throw new MilliframeError(`${url} answered with an event part that is not valid JSON.`, { cause });
		}
		const others = parts.filter((part) => part !== eventPart);
		if (others.length > 1) {
			throw new VerificationError(
				`${url} handed back ${others.length} payloads (${others.map((part) => part.name).join(', ')}): a run hands on one.`,
				{ problems: others.map((part) => `${part.name} is one of several payloads handed back`) }
			);
		}
		return heldToCustody(eventValue, others[0] ?? null, input, url, request, 'both');
	}
}
