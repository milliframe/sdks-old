/**
 * Run every tool result of a Vercel AI SDK agent through Milliframe's agent-payload-cdr before the model reads it.
 *
 *     import { guardTools } from 'milliframe-ai-sdk';
 *     const tools = guardTools(await mcpClient.tools());   // MILLIFRAME_UNIX_SOCKET, MILLIFRAME_SERVER_URL or MILLIFRAME_API_KEY
 *     const result = await generateText({ model, tools, prompt });
 *
 * A tool that reads a web page, a file or another MCP server hands the model what came back, and the model reads
 * what a person would not see: Unicode tag characters that spell an instruction, an HTML comment, a terminal escape,
 * an image whose address carries data out. The pack takes those stretches out and adds nothing of its own. The
 * result is rebuilt here from the input and the answer's list of removals, and its SHA-256 is held to the digest
 * the answer and its custody receipt state before anything is handed on. Text your own server hands back must be
 * that rebuild byte for byte, and the receipt must bind the answer's result and the request this package sent.
 */

import {
	MilliframeClient,
	MilliframeError,
	ServiceUnavailableError,
	VerificationError,
	computeParamsSha256,
	parseJson,
	sha256Bytes,
	verifyCustodyDigest,
	type Analysis,
	type BatchJob,
	type CustodyReceipt,
	type InferenceEvent,
	type Payload
} from 'milliframe';

export const VERSION = '0.1.0';
const MODEL = 'agent-payload-cdr';
const PAYLOAD_OUTPUT = 'sanitized_payload';

/** One stretch the pack took out: where it stood and what kind it was, never its bytes. */
export interface Removal {
	code: string;
	kind: string;
	jsonPointer: string;
	byteOffset: number;
	bytes: number;
}

/** What agent-payload-cdr answered about one payload, and what to hand on in its place. */
export interface SanitizeResult {
	/** `pass` (hand on the input as it came), `sanitized` (hand on `text`) or `quarantine` (hand on nothing). */
	verdict: 'pass' | 'sanitized' | 'quarantine';
	/** What to hand on; `null` when quarantined. */
	text: string | null;
	removed: Removal[];
	summary: string;
	custody: {
		digestSha256: string;
		inputSha256: string;
		signed: boolean;
		/** What this client recomputed and found equal: `receipt`, `input`, `result`, `request`, and as the answer allows `sanitized_payload` and `events_jsonl`. */
		checked: string[];
		jobId: string | null;
	};
	where: 'cloud' | 'self_hosted';
}

export interface PayloadGuardOptions {
	/** How long to wait for a Cloud job, in milliseconds [300000]. */
	waitTimeoutMs?: number;
	/** How often to ask about a Cloud job, in milliseconds [1000]. */
	pollIntervalMs?: number;
}

export interface SanitizeOptions {
	/** Read the payload as text even if it begins like JSON. */
	asText?: boolean;
	/** Hosts whose images may stay (`docs.example.org`, or `*.example.org` for a whole domain). */
	imageHosts?: string[];
	/** The text is not Markdown or HTML. */
	plain?: boolean;
}

/** An answer whose digests do not add up: nothing from it is handed on. It is the SDK's `VerificationError` too. */
export class UnverifiedAnswerError extends VerificationError {
	constructor(message: string, problems: readonly string[] = []) {
		super(message, { problems });
		this.name = 'UnverifiedAnswerError';
	}
}
/** The environment does not say where payloads go, or says it two ways. */
export class GuardConfigError extends MilliframeError {}

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

/** This process's environment, where there is one (Node.js), without a dependency on Node's types. */
function processEnv(): Record<string, string | undefined> {
	return (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env ?? {};
}

function readEnv(env: Record<string, string | undefined>, name: string): string | undefined {
	const value = env[name];
	return value !== undefined && value.trim().length > 0 ? value.trim() : undefined;
}

/** The SDK's word that an answer does not hold, as this package's error. Anything else stays as it was. */
function asUnverified(err: unknown): unknown {
	if (err instanceof VerificationError && !(err instanceof UnverifiedAnswerError)) {
		return new UnverifiedAnswerError(`The answer does not hold to its custody record, so nothing from it is used: ${err.message}`, err.problems);
	}
	return err;
}

function sameBytes(left: Uint8Array, right: Uint8Array): boolean {
	return left.length === right.length && left.every((byte, index) => byte === right[index]);
}

function plural(count: number, word: string, many = `${word}s`): string {
	return `${count} ${count === 1 ? word : many}`;
}

const WORDS: Record<string, string> = {
	MCP_STRIPPED_UNICODE_BIDI_TAG: 'hidden Unicode tag or direction characters',
	MCP_STRIPPED_ANSI_ESCAPE: 'terminal escape sequences',
	MCP_STRIPPED_HTML_COMMENT: 'HTML comments',
	MCP_NEUTRALIZED_MARKDOWN_IMAGE_EXFIL: 'remote image markup'
};

/** The payload the pack hands on: the input with the answer's actions taken out. */
export function rebuildPayload(input: Uint8Array, details: Record<string, unknown>): Uint8Array {
	const actions = details.actions;
	if (!Array.isArray(actions)) {
		throw new UnverifiedAnswerError('The answer lists no removals, so the sanitized payload cannot be rebuilt from it.');
	}
	if (typeof details.actions_total === 'number' && details.actions_total !== actions.length) {
		throw new UnverifiedAnswerError(`The answer lists ${actions.length} of ${details.actions_total} removals, so the sanitized payload cannot be rebuilt from it.`);
	}
	const parts: Uint8Array[] = [];
	let position = 0;
	for (const action of actions as Array<Record<string, unknown>>) {
		const offset = action.byte_offset;
		const length = action.bytes;
		if (!Number.isInteger(offset) || !Number.isInteger(length) || (length as number) < 1 || (offset as number) < position || (offset as number) + (length as number) > input.length) {
			throw new UnverifiedAnswerError("The answer's removals do not fit the input, so nothing from it is handed on.");
		}
		parts.push(input.subarray(position, offset as number));
		position = (offset as number) + (length as number);
	}
	parts.push(input.subarray(position));
	const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
	let at = 0;
	for (const part of parts) {
		out.set(part, at);
		at += part.length;
	}
	return out;
}

/** agent-payload-cdr through one `MilliframeClient`, the same on the Cloud API and on your own server. */
export class PayloadGuard {
	readonly client: MilliframeClient<'cloud' | 'self_hosted'>;
	private readonly waitTimeoutMs: number;
	private readonly pollIntervalMs: number;
	private queue: Promise<unknown> = Promise.resolve();

	constructor(client: MilliframeClient<'cloud' | 'self_hosted'>, options: PayloadGuardOptions = {}) {
		if (client.runtime !== 'cloud' && client.runtime !== 'self_hosted') {
			throw new GuardConfigError('The guard runs on the Cloud API or on your own server.');
		}
		this.client = client;
		this.waitTimeoutMs = options.waitTimeoutMs ?? 300_000;
		this.pollIntervalMs = options.pollIntervalMs ?? 1_000;
	}

	/** A guard for the one destination the environment names (`MILLIFRAME_UNIX_SOCKET`, `MILLIFRAME_SERVER_URL` or `MILLIFRAME_API_KEY`). */
	static fromEnv(env: Record<string, string | undefined> = processEnv(), options: PayloadGuardOptions = {}): PayloadGuard {
		const socket = readEnv(env, 'MILLIFRAME_UNIX_SOCKET');
		const server = readEnv(env, 'MILLIFRAME_SERVER_URL');
		const key = readEnv(env, 'MILLIFRAME_API_KEY');
		const set = [['MILLIFRAME_UNIX_SOCKET', socket], ['MILLIFRAME_SERVER_URL', server], ['MILLIFRAME_API_KEY', key]].filter(([, value]) => value !== undefined).map(([name]) => name);
		if (set.length > 1) {
			throw new GuardConfigError(`${set.join(' and ')} are both set. Each sends payloads to a different place: keep one of them.`);
		}
		if (socket !== undefined) {
			return new PayloadGuard(MilliframeClient.fromLocalServer(undefined, { unixSocket: socket, maxRetries: 0 }), options);
		}
		if (server !== undefined) {
			return new PayloadGuard(MilliframeClient.fromLocalServer(server, { maxRetries: 0 }), options);
		}
		if (key !== undefined) {
			return new PayloadGuard(new MilliframeClient({ apiKey: key, baseUrl: readEnv(env, 'MILLIFRAME_BASE_URL') }), options);
		}
		throw new GuardConfigError('Say where payloads go: set MILLIFRAME_UNIX_SOCKET to your own server\'s socket, MILLIFRAME_SERVER_URL to its address, or MILLIFRAME_API_KEY for the Milliframe Cloud API.');
	}

	get where(): 'cloud' | 'self_hosted' {
		return this.client.runtime === 'cloud' ? 'cloud' : 'self_hosted';
	}

	/** Sanitize one payload: an MCP message, any JSON, or text. */
	async sanitize(payload: string, options: SanitizeOptions = {}): Promise<SanitizeResult> {
		const input = encoder.encode(payload);
		if (input.length === 0) {
			throw new MilliframeError('The payload is empty.');
		}
		const modelOptions: Record<string, unknown> = { input: options.asText ? 'text' : 'payload' };
		if (options.imageHosts !== undefined) modelOptions.image_hosts = [...options.imageHosts];
		if (options.plain !== undefined) modelOptions.plain = options.plain;
		const asJson = !options.asText && /^\s*[[{]/.test(payload);
		const request = {
			data: input,
			filename: asJson ? 'payload.json' : 'payload.txt',
			contentType: asJson ? 'application/json' : 'text/plain; charset=utf-8',
			model: MODEL,
			mediaKind: 'document' as const,
			modelOptions: { [MODEL]: modelOptions },
			output: 'both' as const
		};
		if (this.client.runtime === 'cloud') {
			// One Cloud job at a time from one guard: the free Sandbox runs one at once.
			const run = this.queue.then(() => this.runCloud(input, request));
			this.queue = run.catch(() => undefined);
			return run;
		}
		// Your own server hands the sanitized text back too. The SDK holds it to its digest, and the answer to the
		// request it sent, before it returns.
		let analysis: Analysis;
		try {
			analysis = await this.client.analyze({ ...request, payload: true });
		} catch (err) {
			throw asUnverified(err);
		}
		return this.answer(input, analysis.event, analysis.event, null, {}, analysis.payload, modelOptions, false);
	}

	private async runCloud(input: Uint8Array, request: Record<string, unknown>): Promise<SanitizeResult> {
		const upload = await this.client.uploadBytes(input, { filename: request.filename as string, contentType: request.contentType as string });
		let job: BatchJob = await this.client.createJob({
			sourceUri: upload.source_uri,
			model: MODEL,
			mediaKind: 'document',
			modelOptions: request.modelOptions as Record<string, Record<string, unknown>>,
			output: 'both',
			idempotencyKey: `guard-${globalThis.crypto.randomUUID()}`
		});
		if (!['completed', 'failed', 'expired'].includes(job.status)) {
			job = await this.client.waitForJob(job.job_id, { pollIntervalMs: this.pollIntervalMs, timeoutMs: this.waitTimeoutMs });
		}
		if (job.status !== 'completed') {
			throw new MilliframeError(`The Cloud job ${job.job_id} ended ${job.status} (${job.error?.code ?? job.status}): ${job.error?.message ?? 'it gave no answer'}`);
		}
		let events: Uint8Array;
		try {
			events = await this.client.downloadOutput(job, { artifact: 'events_jsonl' });
		} catch (err) {
			throw asUnverified(err);
		}
		const lines = decoder.decode(events).split('\n').filter((line) => line.trim().length > 0);
		if (lines.length !== 1) {
			throw new MilliframeError(`A payload job answers with one event; its events.jsonl holds ${lines.length}.`);
		}
		// parseJson keeps each number as the engine wrote it, so the event's result digest can be recomputed.
		const event = parseJson(lines[0]) as InferenceEvent;
		const modelOptions = (request.modelOptions as Record<string, Record<string, unknown>>)[MODEL];
		return this.answer(input, event, job, job.job_id, { events_jsonl: events }, null, modelOptions, true);
	}

	/**
	 * One answer, held to its custody record: `record` is the event on your own server and the job on the Cloud API.
	 * `handed` is the text your own server handed back. With `holdRequest`, the record's `params_sha256` must be the
	 * hash of the request sent (your own server's answer was held to it by the SDK already).
	 */
	private async answer(
		input: Uint8Array,
		event: InferenceEvent,
		record: InferenceEvent | BatchJob,
		jobId: string | null,
		outputs: Record<string, Uint8Array>,
		handed: Payload | null,
		modelOptions: Record<string, unknown>,
		holdRequest: boolean
	): Promise<SanitizeResult> {
		const custody: CustodyReceipt | null = record.custody ?? null;
		if (custody === null) {
			throw new UnverifiedAnswerError('The answer carries no custody record, so it cannot be vouched for.');
		}
		if (handed !== null && handed.name !== PAYLOAD_OUTPUT) {
			throw new UnverifiedAnswerError(`agent-payload-cdr hands on ${PAYLOAD_OUTPUT}, and the answer handed back ${handed.name}.`);
		}
		const receipt = custody as unknown as Record<string, unknown>;
		const details = (event.models?.[MODEL] ?? {}) as Record<string, unknown>;
		const verdict = details.verdict;
		if (verdict !== 'pass' && verdict !== 'sanitized' && verdict !== 'quarantine') {
			throw new MilliframeError(`agent-payload-cdr answered a verdict this client does not know: ${JSON.stringify(verdict)}.`);
		}
		let text: string | null = null;
		const checked = new Set<string>();
		const bound = (receipt.outputs_sha256 as Record<string, string> | null | undefined)?.[PAYLOAD_OUTPUT];
		if (verdict !== 'quarantine') {
			const rebuilt = rebuildPayload(input, details);
			const digest = await sha256Bytes(rebuilt);
			const stated = (details.sanitized as { sha256?: string } | null | undefined)?.sha256;
			if (verdict === 'sanitized' && (stated === undefined || bound === undefined)) {
				throw new UnverifiedAnswerError("The answer does not state the sanitized payload's digest, so it is not handed on.");
			}
			for (const expected of [stated, bound]) {
				if (expected !== undefined && expected !== digest) {
					throw new UnverifiedAnswerError('The rebuilt payload does not match the digest the answer states for it.');
				}
			}
			if (handed !== null && !sameBytes(handed.bytes, rebuilt)) {
				throw new UnverifiedAnswerError('The payload handed back is not the input with the listed removals taken out.');
			}
			if (bound !== undefined) {
				outputs = { ...outputs, [PAYLOAD_OUTPUT]: rebuilt };
			}
			text = decoder.decode(rebuilt);
		}
		const verification = await verifyCustodyDigest(record, { inputBytes: input, outputs, event });
		if (!verification.ok) {
			throw new UnverifiedAnswerError(
				`The answer's custody record does not hold, so nothing from it is used: ${verification.problems.slice(0, 3).join('; ')}`,
				verification.problems
			);
		}
		if (verification.checkedFiles.result !== true) {
			throw new UnverifiedAnswerError("The custody record does not bind the answer's result, so the answer cannot be vouched for.");
		}
		if (holdRequest) {
			const wanted = await computeParamsSha256({ models: [MODEL], modelOptions: { [MODEL]: modelOptions }, output: 'both', mode: 'enforce' });
			if (wanted !== receipt.params_sha256) {
				throw new UnverifiedAnswerError(
					`The custody record binds another request than the one sent (${MODEL}, its options, output both). What ran is not what was asked, so nothing from the answer is used.`,
					['params_sha256 is not the hash of the request that was sent']
				);
			}
		}
		checked.add('receipt');
		checked.add('request');
		for (const [name, matched] of Object.entries(verification.checkedFiles)) {
			if (matched) checked.add(name.replace(/^output:/, ''));
		}
		const removed: Removal[] = ((details.actions as Array<Record<string, unknown>> | undefined) ?? []).map((action) => ({
			code: String(action.code),
			kind: String(action.kind),
			jsonPointer: String(action.json_pointer ?? ''),
			byteOffset: Number(action.byte_offset),
			bytes: Number(action.bytes)
		}));
		return {
			verdict,
			text,
			removed,
			summary: summarize(verdict, removed, text, event),
			custody: {
				digestSha256: String(receipt.digest_sha256),
				inputSha256: String(receipt.input_sha256),
				signed: receipt.signer_kind !== 'none' && receipt.signature !== null,
				checked: [...checked],
				jobId
			},
			where: this.where
		};
	}
}

function summarize(verdict: string, removed: Removal[], text: string | null, event: InferenceEvent): string {
	if (verdict === 'pass') {
		return `agent-payload-cdr found nothing to take out. The payload passes as it came (${encoder.encode(text ?? '').length} bytes).`;
	}
	if (text === null) {
		const codes = [...new Set(event.reason_codes.map((reason) => reason.code))].join(', ') || 'no finding named';
		return `agent-payload-cdr quarantined this payload (${codes}). Hand on nothing from it.`;
	}
	const kinds = new Map<string, number>();
	for (const removal of removed) {
		const words = WORDS[removal.code] ?? removal.code;
		kinds.set(words, (kinds.get(words) ?? 0) + 1);
	}
	const listed = [...kinds].map(([words, count]) => `${words} (${count})`).join(', ');
	const taken = removed.reduce((total, removal) => total + removal.bytes, 0);
	return `agent-payload-cdr took out ${plural(removed.length, 'stretch', 'stretches')} (${taken} bytes): ${listed}. Hand on the sanitized payload (${encoder.encode(text).length} bytes).`;
}

export interface GuardToolsOptions {
	/** The guard to use; default `PayloadGuard.fromEnv()`. */
	guard?: PayloadGuard;
	/** Guard only the tools named. */
	only?: string[];
	/** When the check cannot run, hand the result on unchecked. Off: it is withheld. An answer that does not hold to its custody record is withheld either way. */
	failOpen?: boolean;
	/** Hosts whose images may stay. */
	imageHosts?: string[];
	/** Called once a tool result was checked, with what was done (for a log of your own). */
	onResult?: (tool: string, result: SanitizeResult) => void;
}

type AnyTool = { execute?: (input: never, options: never) => unknown } & Record<string, unknown>;

function looksLikeJson(text: string): boolean {
	if (!/^\s*[[{]/.test(text)) return false;
	try {
		JSON.parse(text);
		return true;
	} catch {
		return false;
	}
}

/** A note the model reads in place of a result it may not see. */
function withheld(note: string): { content: Array<{ type: 'text'; text: string }>; isError: true } {
	return { content: [{ type: 'text', text: note }], isError: true };
}

/**
 * The same tools, each one's result run through agent-payload-cdr before the model reads it.
 *
 * A string result is sanitized as text. Any other result (an MCP tool's `{ content: [...] }`, an object) is sanitized
 * as the JSON it serializes to, which keeps its shape: the pack takes stretches out of the strings inside and leaves
 * the JSON valid. A quarantined result, or one that could not be checked (unless `failOpen`), is replaced by a short
 * note marked as an error.
 */
export function guardTools<T extends Record<string, AnyTool>>(tools: T, options: GuardToolsOptions = {}): T {
	const guard = options.guard ?? PayloadGuard.fromEnv();
	const only = options.only === undefined ? undefined : new Set(options.only);
	const out: Record<string, AnyTool> = {};
	for (const [name, tool] of Object.entries(tools)) {
		const execute = tool.execute;
		if (typeof execute !== 'function' || (only !== undefined && !only.has(name))) {
			out[name] = tool;
			continue;
		}
		out[name] = {
			...tool,
			execute: async (input: never, callOptions: never) => {
				const result = await (execute as (input: never, options: never) => unknown)(input, callOptions);
				const isText = typeof result === 'string';
				const serialized = isText ? (result as string) : JSON.stringify(result);
				// A string that is JSON goes as a payload, so that the pack reads its strings as JSON reads them.
				const asText = isText && !looksLikeJson(serialized ?? '');
				if (serialized === undefined || serialized.length === 0) {
					return result;
				}
				let checked: SanitizeResult;
				try {
					checked = await guard.sanitize(serialized, { asText, imageHosts: options.imageHosts });
				} catch (err) {
					// failOpen is for a check that could not run. An answer that does not hold is never passed on.
					if (err instanceof VerificationError) {
						return withheld(`The tool result was withheld: Milliframe's answer about it does not hold. ${err.message}`);
					}
					if (options.failOpen) return result;
					const reason = err instanceof ServiceUnavailableError && err.code === 'not_open'
						? 'The Milliframe Cloud API is not open yet.'
						: err instanceof Error ? err.message : String(err);
					return withheld(`The tool result was withheld: Milliframe could not check it. ${reason}`);
				}
				options.onResult?.(name, checked);
				if (checked.text === null) {
					return withheld(`The tool result was withheld. ${checked.summary}`);
				}
				if (checked.verdict === 'pass') {
					return result;
				}
				return isText ? checked.text : JSON.parse(checked.text);
			}
		};
	}
	return out as T;
}
