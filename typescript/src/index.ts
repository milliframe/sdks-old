/**
 * Official Apache-2.0 JavaScript and TypeScript client for Milliframe.
 *
 * Supports hosted Cloud API batch workflows, self-hosted `--network=none`
 * container servers, client-side WebAssembly packs, webhook HMAC verification,
 * and offline chain-of-custody SHA-256 verification with zero runtime dependencies.
 */

export { BASE_URL, LOCAL_SERVER_URL, VERSION } from './version.js';

export {
	ApiError,
	AuthenticationError,
	ConflictError,
	JobTimeoutError,
	LocalRuntimeError,
	MilliframeError,
	NotFoundError,
	PaymentRequiredError,
	PermissionDeniedError,
	RateLimitError,
	ServiceUnavailableError,
	ValidationError,
	VerificationError,
	type ApiErrorOptions
} from './errors.js';

export {
	type Analysis,
	type AnalysisMode,
	type AnalyzeOptions,
	type AnalyzeResult,
	type BatchJob,
	type ClientOptions,
	type ClientRuntime,
	type CreateJobOptions,
	type CreateUploadOptions,
	type CustodyReceipt,
	type CustodyVerification,
	type DeliveryMode,
	type DocForensicsOptions,
	type DownloadOutputOptions,
	type EventArtifacts,
	type InferenceEvent,
	type JobArtifacts,
	type JobBilling,
	type JobError,
	type JobStatus,
	type LocalAnalyzeAdapter,
	type MediaKind,
	type ModelOptionsMap,
	type NormalizedBBox,
	type OutputMode,
	type Payload,
	type PayloadOption,
	type PiiVideoOptions,
	type ReasonCode,
	type ReasonLayer,
	type ReasonSeverity,
	type SpanFlag,
	type Status,
	type StatusOptions,
	type StatusResult,
	type UploadBytesOptions,
	type UploadTarget,
	type UsableSpan,
	type Verdict,
	type VideoInpaintMaskRegion,
	type VideoInpaintOptions,
	type WaitForJobOptions
} from './types.js';

export { MilliframeClient, status } from './client.js';

export { MAX_JSON_DEPTH, parseJson } from './json.js';

export {
	CUSTODY_SCHEMA,
	DIGEST_MEMBERS,
	canonicalJson,
	computeCustodyDigest,
	computeEventResultSha256,
	computeParamsSha256,
	sha256Bytes,
	verifyCustodyDigest,
	verifyWebhookHeaders,
	verifyWebhookSignature,
	type ParamsRequest,
	type VerifyCustodyOptions,
	type VerifyWebhookOptions
} from './verification.js';

export * as browser from './browser/index.js';
