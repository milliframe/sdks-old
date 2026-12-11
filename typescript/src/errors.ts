/** Typed error hierarchy for the Milliframe JavaScript/TypeScript SDK. */

export interface ApiErrorOptions {
	cause?: unknown;
	statusCode?: number;
	code?: string;
	reasons?: readonly string[];
	extra?: Record<string, unknown>;
	body?: unknown;
}

/** Base error thrown by the Milliframe SDK. */
export class MilliframeError extends Error {
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = 'MilliframeError';
	}
}

/** Structured error returned by the Milliframe Cloud API or a self-hosted server. */
export class ApiError extends MilliframeError {
	readonly statusCode?: number;
	readonly code?: string;
	readonly reasons: readonly string[];
	readonly extra: Record<string, unknown>;
	readonly body?: unknown;

	constructor(message: string, options: ApiErrorOptions = {}) {
		super(message, options.cause !== undefined ? { cause: options.cause } : undefined);
		this.name = 'ApiError';
		this.statusCode = options.statusCode;
		this.code = options.code;
		this.reasons = options.reasons ? [...options.reasons] : [];
		this.extra = options.extra ? { ...options.extra } : {};
		this.body = options.body;
	}
}

/** Raised on HTTP 401 when the API key is missing, invalid, or revoked. */
export class AuthenticationError extends ApiError {
	constructor(message: string, options: ApiErrorOptions = {}) {
		super(message, options);
		this.name = 'AuthenticationError';
	}
}

/** Raised on HTTP 402 when available credit or billing status blocks a job. */
export class PaymentRequiredError extends ApiError {
	constructor(message: string, options: ApiErrorOptions = {}) {
		super(message, options);
		this.name = 'PaymentRequiredError';
	}
}

/** Raised on HTTP 403 when the account lacks permission or terms acceptance. */
export class PermissionDeniedError extends ApiError {
	constructor(message: string, options: ApiErrorOptions = {}) {
		super(message, options);
		this.name = 'PermissionDeniedError';
	}
}

/** Raised on HTTP 404 when the requested job, receipt, or resource does not exist. */
export class NotFoundError extends ApiError {
	constructor(message: string, options: ApiErrorOptions = {}) {
		super(message, options);
		this.name = 'NotFoundError';
	}
}

/** Raised on HTTP 409 on state conflicts (unavailable model, reused idempotency key). */
export class ConflictError extends ApiError {
	constructor(message: string, options: ApiErrorOptions = {}) {
		super(message, options);
		this.name = 'ConflictError';
	}
}

/** Raised on HTTP 400/422 or invalid client arguments. */
export class ValidationError extends ApiError {
	constructor(message: string, options: ApiErrorOptions = {}) {
		super(message, options);
		this.name = 'ValidationError';
	}
}

/** Raised on HTTP 429 when concurrency caps or quotas are exceeded. */
export class RateLimitError extends ApiError {
	readonly retryAfterSec?: number;

	constructor(message: string, options: ApiErrorOptions & { retryAfterSec?: number } = {}) {
		super(message, options);
		this.name = 'RateLimitError';
		this.retryAfterSec = options.retryAfterSec;
	}
}

/**
 * Raised on HTTP 503. `code === 'not_open'`: the hosted API is not open yet (`status()` says the same), and
 * asking again changes nothing until it opens; any other code is a passing outage.
 */
export class ServiceUnavailableError extends ApiError {
	constructor(message: string, options: ApiErrorOptions = {}) {
		super(message, options);
		this.name = 'ServiceUnavailableError';
	}
}

/** Raised when local browser WASM or local edge execution fails. */
export class LocalRuntimeError extends MilliframeError {
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = 'LocalRuntimeError';
	}
}

/** Raised when polling a batch job exceeds the caller's timeout. */
export class JobTimeoutError extends MilliframeError {
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = 'JobTimeoutError';
	}
}

/**
 * Raised when an answer does not hold to its own custody record, and never returned. `analyze({ payload: true })`
 * throws it for a payload whose SHA-256 is not the one the event binds, a payload the event binds and the server did
 * not hand back, a part the event binds nothing under, an event whose own digests do not hold, or an event about other
 * bytes than the input sent. `problems` lists every reason.
 */
export class VerificationError extends MilliframeError {
	readonly problems: readonly string[];

	constructor(message: string, options: { cause?: unknown; problems?: readonly string[] } = {}) {
		super(message, options.cause !== undefined ? { cause: options.cause } : undefined);
		this.name = 'VerificationError';
		this.problems = options.problems ? [...options.problems] : [];
	}
}

function parseRetryAfter(headers?: Headers): number | undefined {
	if (!headers) return undefined;
	const raw = headers.get('retry-after')?.trim();
	if (!raw) return undefined;
	const asNum = Number(raw);
	if (Number.isFinite(asNum) && asNum >= 0) return asNum;
	const parsedDate = Date.parse(raw);
	if (!Number.isNaN(parsedDate)) {
		return Math.max(0, (parsedDate - Date.now()) / 1000);
	}
	return undefined;
}

function extractReasons(value: unknown): string[] {
	if (!Array.isArray(value)) return [];
	return value.filter((item) => item !== null && item !== undefined).map((item) => String(item));
}

/** Parse an HTTP error response from either Cloud API or a self-hosted server. */
export function apiErrorFromResponse(
	statusCode: number,
	rawText: string,
	url: string,
	headers?: Headers
): ApiError {
	let parsed: unknown = undefined;
	if (rawText.trim().length > 0) {
		try {
			parsed = JSON.parse(rawText);
		} catch {
			parsed = undefined;
		}
	}

	let code: string | undefined;
	let detail: string | undefined;
	let reasons: string[] = [];
	const extra: Record<string, unknown> = {};

	if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) {
		const obj = parsed as Record<string, unknown>;
		const errField = obj.error;
		if (errField !== null && typeof errField === 'object' && !Array.isArray(errField)) {
			// Self-hosted server format: {"error": {"code": ..., "message": ..., "reasons": [...]}}
			const nested = errField as Record<string, unknown>;
			if (typeof nested.code === 'string') code = nested.code;
			if (typeof nested.message === 'string' && nested.message.trim().length > 0) {
				detail = nested.message.trim();
			}
			reasons = extractReasons(nested.reasons);
			for (const [key, val] of Object.entries(nested)) {
				if (key !== 'code' && key !== 'message' && key !== 'reasons') {
					extra[key] = val;
				}
			}
		} else {
			// Cloud API format: {"error": "<code_str>", "message": "...", ...extra}
			if (typeof errField === 'string') code = errField;
			if (typeof obj.message === 'string' && obj.message.trim().length > 0) {
				detail = obj.message.trim();
			}
			if ('problems' in obj) {
				reasons = extractReasons(obj.problems);
			} else if ('reasons' in obj) {
				reasons = extractReasons(obj.reasons);
			}
			for (const [key, val] of Object.entries(obj)) {
				if (key !== 'error' && key !== 'message') {
					extra[key] = val;
				}
			}
		}
	}

	let message: string;
	if (detail && code) {
		message = `HTTP ${statusCode} (${code}): ${detail}`;
	} else if (detail) {
		message = `HTTP ${statusCode}: ${detail}`;
	} else if (code) {
		message = `HTTP ${statusCode} (${code}) from ${url}.`;
	} else {
		message = `${url} answered with HTTP ${statusCode}.`;
	}

	const options: ApiErrorOptions = {
		statusCode,
		code,
		reasons,
		extra,
		body: parsed !== undefined ? parsed : rawText || undefined
	};

	switch (statusCode) {
		case 400:
		case 422:
			return new ValidationError(message, options);
		case 401:
			return new AuthenticationError(message, options);
		case 402:
			return new PaymentRequiredError(message, options);
		case 403:
			return new PermissionDeniedError(message, options);
		case 404:
			return new NotFoundError(message, options);
		case 409:
			return new ConflictError(message, options);
		case 429:
			return new RateLimitError(message, { ...options, retryAfterSec: parseRetryAfter(headers) });
		case 503:
			return new ServiceUnavailableError(message, options);
		default:
			return new ApiError(message, options);
	}
}
