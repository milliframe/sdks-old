/** Strict TypeScript data models for the Milliframe SDK wire contracts. */

import { ValidationError } from './errors.js';

export type MediaKind = 'video' | 'audio' | 'image' | 'document';
export type AnalysisMode = 'enforce' | 'shadow';
export type OutputMode = 'media' | 'json' | 'both';
export type DeliveryMode =
	| 'local_nano'
	| 'cloud_batch'
	| 'live_stream'
	| 'browser_webgpu'
	| 'browser_wasm'
	| 'self_hosted_container';

export type Verdict = 'ok' | 'review' | 'flag_segment' | 'block' | 'fail_open_timeout';
export type ReasonSeverity = 'info' | 'warning' | 'medium' | 'high' | 'critical';
export type ReasonLayer =
	| 'layer_a_media'
	| 'layer_a_binary'
	| 'layer_c_tracker'
	| 'layer_c_symbolic'
	| 'ml_audio'
	| 'ml_vision'
	| 'ml_document'
	| 'ml_crossmodal'
	| 'ml_kinematics';

export type SpanFlag =
	| 'shot_cut'
	| 'blur'
	| 'dark'
	| 'frozen'
	| 'hands_out_of_view'
	| 'flash_transition'
	| 'corrupt_gop'
	| 'vfr_jitter';

export type JobStatus = 'queued' | 'processing' | 'completed' | 'failed' | 'expired';
export type ClientRuntime = 'cloud' | 'self_hosted' | 'browser_wasm';

/** What `analyze()` gives back on each runtime: a Cloud batch job, or the finished event of a self-hosted server or a browser pack. */
export type AnalyzeResult<R extends ClientRuntime> = R extends 'cloud' ? BatchJob : InferenceEvent;

/** Normalized [x1, y1, x2, y2] bounding box with coordinates in [0.0, 1.0]. */
export type NormalizedBBox = [number, number, number, number];

export interface PiiVideoOptions {
	classes?: Array<'face' | 'plate' | 'screen' | 'badge'>;
	blur_style?: 'blur' | 'pixelate' | 'solid' | 'noise';
	blur_target?: 'face' | 'head';
	screen_mode?: 'full' | 'selective_pii';
	compliance_preset?: 'default' | 'gdpr' | 'hipaa' | 'foia';
	exclude_track_ids?: number[];
	roi_exclude_zones?: NormalizedBBox[];
	roi_always_blur_zones?: NormalizedBBox[];
}

/**
 * The contract's options for doc-forensics (batch-job.v1 `$defs.doc_forensics_options`). The doc-forensics engine takes
 * no `model_options` today: a request or job that sets any of these is refused (`request_refused`). The type is kept
 * for 0.1.x compatibility and will follow the contract when the two are aligned.
 */
export interface DocForensicsOptions {
	/** @deprecated Refused by the doc-forensics engine, which runs every check of its pack. */
	checks?: Array<
		| 'xref_revisions'
		| 'fonts'
		| 'fake_redactions'
		| 'hidden_text'
		| 'arithmetic'
		| 'image_exif_dqt'
		| 'c2pa'
	>;
	/** @deprecated Refused by the doc-forensics engine. */
	suppress_benign_resaves?: boolean;
	/** @deprecated Refused by the doc-forensics engine. */
	include_visible_text?: boolean;
	/** @deprecated Refused by the doc-forensics engine. */
	max_pages?: number;
}

export interface VideoInpaintMaskRegion {
	start_ms: number;
	end_ms: number;
	bbox: NormalizedBBox;
}

export interface VideoInpaintOptions {
	mask_mode?: 'user' | 'auto_subtitle' | 'auto_bug' | 'auto_both';
	mask_uri?: string;
	mask_regions?: VideoInpaintMaskRegion[];
	output_codec?: 'h264' | 'hevc' | 'prores_422';
	preserve_c2pa?: boolean;
	append_c2pa_edited?: boolean;
}

export interface ModelOptionsMap {
	'pii-video'?: PiiVideoOptions;
	'doc-forensics'?: DocForensicsOptions;
	'video-inpaint'?: VideoInpaintOptions;
	[modelId: string]: PiiVideoOptions | DocForensicsOptions | VideoInpaintOptions | Record<string, unknown> | undefined;
}

/** What the Milliframe status endpoint says about itself (backwards-compatible with 0.0.1). */
export interface Status {
	/** `"not_open"` until the API opens, `"ok"` once it has. */
	status: string;
	/** The same in a sentence. */
	message: string;
	/** True once the API can be called. */
	open: boolean;
}

/** Richer status object returned by `MilliframeClient.status()` across Cloud and self-hosted servers. */
export interface StatusResult extends Status {
	models?: Record<string, string>;
	delivery_mode?: string;
	engine_bundle?: string;
	engine_bundle_hash?: string;
	license?: Record<string, unknown> | null;
	receipts?: string;
	dev_keys?: boolean;
	raw: Record<string, unknown>;
}

export interface StatusOptions {
	/** Another address than the API's own, for a test. */
	baseUrl?: string;
	/** How long to wait for the answer, in milliseconds. */
	timeoutMs?: number;
	/** Another `fetch` than the global one, for a test or an older runtime. */
	fetch?: typeof fetch;
}

export interface ReasonCode {
	code: string;
	layer: ReasonLayer;
	severity: ReasonSeverity;
	confidence: number;
	model_id?: string | null;
	evidence?: Record<string, unknown> | null;
}

export interface UsableSpan {
	start_ms: number;
	end_ms: number;
	usable: boolean;
	flags: SpanFlag[];
}

export interface EventArtifacts {
	output_media_url?: string | null;
	output_media_urls?: Record<string, string> | null;
	audit_certificate_url?: string | null;
}

/** Standalone or embedded chain-of-custody receipt binding input, outputs, packs, and parameters. */
export interface CustodyReceipt {
	digest_sha256: string;
	input_sha256: string;
	output_sha256: string | null;
	outputs_sha256: Record<string, string> | null;
	bundle_sha256s: Record<string, string>;
	pipeline_sha256s: Record<string, string>;
	params_sha256: string;
	signer_kind: string;
	signing_key_id: string | null;
	signature: string | null;
	signed_at_utc: string | null;
}

/** Canonical deterministic analysis event emitted by Milliframe runtimes. */
export interface InferenceEvent {
	schema_version: '1.0.0';
	session_id: string;
	job_id?: string | null;
	delivery_mode: DeliveryMode;
	pts_ms?: number | null;
	mode: AnalysisMode;
	runtime_ms: number;
	engine_bundle: string;
	engine_bundle_hash: string;
	model_versions: Record<string, string>;
	unavailable_modalities?: Array<'audio' | 'video' | 'image' | 'document'>;
	usable_spans?: UsableSpan[] | null;
	models: Record<string, Record<string, unknown>>;
	ok: boolean;
	fused_verdict: Verdict;
	recommended_action?: string | null;
	reason_codes: ReasonCode[];
	artifacts?: EventArtifacts | null;
	custody?: CustodyReceipt | null;
}

/**
 * What a pack handed on in place of its input, as a self-hosted server handed it back: doc-redact's redacted PDF,
 * agent-payload-cdr's sanitized message. Its SHA-256 was checked against the event's custody record before it got here.
 */
export interface Payload {
	/** The name its digest goes by under `custody.outputs_sha256`: `redacted_pdf`, `sanitized_payload`. */
	name: string;
	/** The file name the server gave it (`redacted.pdf`, `sanitized`), where it gave one. */
	filename: string | null;
	/** Its media type as the server stated it (`application/pdf`, `application/json`, `text/plain; charset=utf-8`). */
	contentType: string;
	/** `sha256:<64 hex>` of `bytes`: the digest the event binds it by. */
	sha256: string;
	bytes: Uint8Array;
}

/**
 * A self-hosted server's answer when asked for the payload as well (`analyze({ payload: true })`): the event, and the
 * payload a pack handed on in place of the input, held to the event's custody record. `payload` is `null` exactly when
 * the event binds none: a pack that answers in JSON alone, or a run that handed nothing on.
 */
export interface Analysis {
	event: InferenceEvent;
	payload: Payload | null;
}

/** Presigned direct-to-storage upload target returned by `POST /v1/uploads`. */
export interface UploadTarget {
	upload_id: string;
	upload_url: string;
	upload_method: string;
	upload_headers: Record<string, string>;
	upload_expires_in_sec: number;
	source_uri: string;
}

export interface JobBilling {
	billing_unit: 'minute' | 'scan';
	billable_units: number;
	media_duration_sec: number | null;
	chunks_processed: number | null;
	source_fps: number | null;
	billed_usd: number;
}

export interface JobArtifacts {
	events_jsonl_url?: string | null;
	output_media_url?: string | null;
	output_media_urls?: Record<string, string> | null;
	structured_urls?: Record<string, string> | null;
	audit_certificate_url?: string | null;
}

export interface JobError {
	code: string;
	message: string;
	retryable?: boolean;
}

/** Async Cloud batch job returned by `POST /v1/analyze` and `GET /v1/jobs/{job_id}`. */
export interface BatchJob {
	schema_version: '1.0.0';
	job_id: string;
	status: JobStatus;
	delivery_mode: 'cloud_batch' | 'self_hosted_container';
	source_uri: string;
	media_kind: MediaKind;
	preset?: string | null;
	models: string[];
	model_versions?: Record<string, string> | null;
	resolved_model_versions?: Record<string, string> | null;
	output?: OutputMode;
	model_options?: ModelOptionsMap | null;
	chunk_sec: number | null;
	output_ttl_sec: number;
	webhook_url?: string | null;
	created_at_utc: string;
	completed_at_utc?: string | null;
	expires_at_utc?: string | null;
	billing?: JobBilling | null;
	artifacts?: JobArtifacts | null;
	custody?: CustodyReceipt | null;
	error?: JobError | null;
	/** Optional submission envelope metadata echoed on creation. */
	funding?: string;
	watermark?: boolean;
	max_duration_sec?: number | null;
}

/** Result of offline chain-of-custody digest and artifact hash verification. */
export interface CustodyVerification {
	ok: boolean;
	computedDigest: string | null;
	expectedDigest: string | null;
	problems: string[];
	/** Each file or member held to the receipt, and whether it matched (`input`, `output:<name>`, `pack:<id>`, `result`). */
	checkedFiles: Record<string, boolean>;
	/**
	 * What the receipt binds that could not be checked from what was given, each with its reason: an event read by
	 * `JSON.parse` has lost which of its numbers were floats (`1.0`), so its `result` cannot be recomputed. Present on
	 * every value `verifyCustodyDigest` returns.
	 */
	unchecked?: string[];
}

/** Local in-process adapter interface (implemented by `MountedPack` for zero-upload browser WASM). */
export interface LocalAnalyzeAdapter {
	models(): Record<string, string>;
	analyze(
		input: Uint8Array | ArrayBuffer,
		options?: {
			models?: string[];
			modelOptions?: ModelOptionsMap;
			mode?: AnalysisMode;
			sessionId?: string;
		}
	): InferenceEvent | Promise<InferenceEvent>;
}

export interface ClientOptions<R extends ClientRuntime = ClientRuntime> {
	apiKey?: string;
	baseUrl?: string;
	runtime?: R;
	/** How long one request may wait for its answer, in milliseconds [30000]. */
	timeoutMs?: number;
	/**
	 * The longest one upload or download may take, in milliseconds. Unset: no limit, since `timeoutMs`
	 * would cut off every transfer that takes longer than a request's answer may.
	 */
	transferTimeoutMs?: number;
	fetch?: typeof fetch;
	/**
	 * The socket file `mf-server --unix PATH` listens on (Node.js, `runtime: 'self_hosted'` only). A container
	 * started with `--network=none` and that folder mounted then answers this process with no network at all;
	 * `baseUrl` only names the `Host` header (default `http://localhost`).
	 */
	unixSocket?: string;
	maxRetries?: number;
	retryBackoffMs?: number;
	headers?: Record<string, string>;
	localAdapter?: LocalAnalyzeAdapter;
}

export interface CreateUploadOptions {
	filename: string;
	sizeBytes: number;
	contentType?: string;
}

export interface UploadBytesOptions {
	filename: string;
	contentType?: string;
}

export interface CreateJobOptions {
	sourceUri?: string;
	data?: Uint8Array | ArrayBuffer | Blob;
	filename?: string;
	contentType?: string;
	model?: string;
	models?: string[];
	mediaKind?: MediaKind;
	modelVersions?: Record<string, string>;
	modelOptions?: ModelOptionsMap;
	preset?: string;
	output?: OutputMode;
	chunkSec?: number;
	outputTtlSec?: number;
	webhookUrl?: string;
	maxDurationSec?: number;
	sandbox?: boolean;
	idempotencyKey?: string;
}

export interface WaitForJobOptions {
	pollIntervalMs?: number;
	maxPollIntervalMs?: number;
	backoffFactor?: number;
	timeoutMs?: number;
	throwOnFailure?: boolean;
}

export interface DownloadOutputOptions {
	artifact?: string;
	verifyDigest?: boolean;
}

export interface AnalyzeOptions extends CreateJobOptions {
	mode?: AnalysisMode;
	sessionId?: string;
	wait?: boolean;
	pollIntervalMs?: number;
	waitTimeoutMs?: number;
}

/**
 * `analyze()` asked for the payload as well (a self-hosted server only): what a pack handed on in place of the input
 * (doc-redact's redacted PDF, agent-payload-cdr's sanitized message), held to the event's custody record before it is
 * returned in an `Analysis`. A Cloud job hands its payload on as an output of the job instead:
 * `downloadOutput(job, { artifact: 'redacted_pdf' })`. Kept apart from `AnalyzeOptions`, so options typed as those
 * are the call of before.
 */
export interface PayloadOption {
	payload?: boolean;
}

const MODEL_ID_RE = /^[a-z0-9]+(-[a-z0-9]+)*$/;
const VERSION_RE = /^(latest-stable|[0-9]{4}\.[0-9]{2}(\.[0-9]+)?)$/;
const VALID_MODES: readonly AnalysisMode[] = ['enforce', 'shadow'];
const VALID_OUTPUTS: readonly OutputMode[] = ['media', 'json', 'both'];
const VALID_MEDIA_KINDS: readonly MediaKind[] = ['video', 'audio', 'image', 'document'];

export function normalizeModels(input: {
	model?: string;
	models?: string[];
	modelVersions?: Record<string, string>;
	defaultModel?: string;
}): { models: string[]; modelVersions?: Record<string, string> } {
	if (input.model !== undefined && input.models !== undefined) {
		throw new ValidationError("Pass either 'model' or 'models', not both.", { code: 'invalid_request' });
	}
	let rawList: string[];
	if (input.models !== undefined) {
		rawList = [...input.models];
	} else if (input.model !== undefined) {
		rawList = [input.model];
	} else if (input.defaultModel !== undefined) {
		rawList = [input.defaultModel];
	} else {
		throw new ValidationError('At least one model must be specified.', { code: 'invalid_request' });
	}

	if (rawList.length < 1 || rawList.length > 32) {
		throw new ValidationError('models must contain between 1 and 32 model IDs.', { code: 'invalid_request' });
	}

	const versions: Record<string, string> = { ...(input.modelVersions ?? {}) };
	const resolvedModels: string[] = [];
	const seen = new Set<string>();

	for (const entry of rawList) {
		if (typeof entry !== 'string' || entry.trim().length === 0) {
			throw new ValidationError('Each model entry must be a non-empty string.', { code: 'invalid_request' });
		}
		const trimmed = entry.trim();
		const atIndex = trimmed.indexOf('@');
		const modelId = atIndex === -1 ? trimmed : trimmed.slice(0, atIndex);
		const inlineVersion = atIndex === -1 ? undefined : trimmed.slice(atIndex + 1);

		if (!MODEL_ID_RE.test(modelId) || modelId.length > 40) {
			throw new ValidationError(
				`Invalid model ID ${JSON.stringify(modelId)}: expected kebab-case lowercase letters and digits.`,
				{ code: 'invalid_request' }
			);
		}
		if (seen.has(modelId)) {
			throw new ValidationError(`Duplicate model ID ${JSON.stringify(modelId)} in models.`, {
				code: 'invalid_request'
			});
		}
		seen.add(modelId);
		resolvedModels.push(modelId);

		if (inlineVersion !== undefined) {
			if (!VERSION_RE.test(inlineVersion)) {
				throw new ValidationError(
					`Invalid version pin ${JSON.stringify(inlineVersion)} for model ${JSON.stringify(modelId)}.`,
					{ code: 'invalid_request' }
				);
			}
			if (versions[modelId] !== undefined && versions[modelId] !== inlineVersion) {
				throw new ValidationError(
					`Conflicting version pins for ${JSON.stringify(modelId)}: ${inlineVersion} vs ${versions[modelId]}.`,
					{ code: 'invalid_request' }
				);
			}
			versions[modelId] = inlineVersion;
		}
	}

	for (const [key, value] of Object.entries(versions)) {
		if (!seen.has(key)) {
			throw new ValidationError(`modelVersions references ${JSON.stringify(key)}, which is not in models.`, {
				code: 'invalid_request'
			});
		}
		if (!VERSION_RE.test(value)) {
			throw new ValidationError(
				`Invalid version pin ${JSON.stringify(value)} for model ${JSON.stringify(key)}.`,
				{ code: 'invalid_request' }
			);
		}
	}

	return {
		models: resolvedModels,
		modelVersions: Object.keys(versions).length > 0 ? versions : undefined
	};
}

export function validateMode(mode: AnalysisMode): AnalysisMode {
	if (!VALID_MODES.includes(mode)) {
		throw new ValidationError(`mode must be 'enforce' or 'shadow', got ${JSON.stringify(mode)}.`, {
			code: 'invalid_request'
		});
	}
	return mode;
}

export function validateOutput(output: OutputMode): OutputMode {
	if (!VALID_OUTPUTS.includes(output)) {
		throw new ValidationError(`output must be 'media', 'json', or 'both', got ${JSON.stringify(output)}.`, {
			code: 'invalid_request'
		});
	}
	return output;
}

export function validateMediaKind(mediaKind: MediaKind): MediaKind {
	if (!VALID_MEDIA_KINDS.includes(mediaKind)) {
		throw new ValidationError(
			`mediaKind must be one of ${VALID_MEDIA_KINDS.join(', ')}, got ${JSON.stringify(mediaKind)}.`,
			{ code: 'invalid_request' }
		);
	}
	return mediaKind;
}
