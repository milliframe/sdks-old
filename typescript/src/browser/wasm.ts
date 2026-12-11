/**
 * Zero-dependency TypeScript wrapper for the Milliframe WebAssembly core.
 *
 * Runs verified local document and pure-WASM packs entirely on the client
 * with zero media uploads, matching the native engine's deterministic output.
 */

import { LocalRuntimeError, ValidationError } from '../errors.js';
import { parseJson } from '../json.js';
import type { AnalysisMode, DeliveryMode, InferenceEvent, LocalAnalyzeAdapter, ModelOptionsMap } from '../types.js';
import { sha256Bytes, toUint8Array } from '../verification.js';

/** Raw instance exposed by a mounted pack inside the WebAssembly module. */
export interface WasmMountedInstance {
	models(): string;
	trial_notice(): string | undefined | null;
	analyze(input: Uint8Array, requestJson: string): string;
	free?: () => void;
}

/** Raw exports exposed by the compiled Milliframe WebAssembly module. */
export interface WasmCoreBindings {
	version(): string;
	dev_keys(): boolean;
	verify_pack(bundle: Uint8Array, runGolden: boolean): string;
	verify_license(token: string, nowUnix: number, hostname?: string | null): string;
	Mounted: new (bundle: Uint8Array, optionsJson: string) => WasmMountedInstance;
}

export interface WasmRuntimeInitOptions {
	/** Raw `.wasm` binary bytes used to compute `engine_bundle_hash` via SubtleCrypto. */
	wasmBytes?: Uint8Array | ArrayBuffer;
	/** Pre-computed `"sha256:<64-hex>"` digest of the `.wasm` binary. */
	wasmHash?: string;
	/** Explicitly permit a development WASM build that trusts test keys (default `false`). */
	allowDevKeys?: boolean;
}

export interface PackVerificationResult {
	ok: boolean;
	report?: Record<string, unknown>;
	problems: string[];
}

export interface LicenseVerificationResult {
	ok: boolean;
	jti?: string;
	tier?: string;
	models?: string[];
	watermark?: boolean;
	max_clip_sec?: number | null;
	exp?: number;
	terms?: Record<string, unknown>;
	problems: string[];
}

export interface MountPackOptions {
	/** Optional offline signed browser license token. */
	license?: string | null;
	/** Explicit Unix epoch timestamp in seconds (defaults to current clock). */
	nowUnix?: number;
	/** Page hostname bound by `allowed_domains` (defaults to `location.hostname` in browsers). */
	hostname?: string | null;
	/** Override delivery mode reported in emitted events (default `"browser_wasm"`). */
	deliveryMode?: DeliveryMode;
	/** Override engine bundle label (defaults to `bindings.version()`). */
	engineBundle?: string;
	/** Override engine bundle SHA-256 digest (defaults to the runtime's computed hash). */
	engineBundleHash?: string;
}

export interface WasmAnalyzeOptions {
	models?: string[];
	modelOptions?: ModelOptionsMap;
	mode?: AnalysisMode;
	sessionId?: string;
}

function defaultHostname(): string | null {
	const loc = (globalThis as { location?: { hostname?: string } }).location;
	return typeof loc?.hostname === 'string' && loc.hostname.length > 0 ? loc.hostname : null;
}

function parseJsonObject(raw: string, label: string): Record<string, unknown> {
	let parsed: unknown;
	try {
		parsed = parseJson(raw);
	} catch (cause) {
		throw new LocalRuntimeError(`WASM ${label} returned invalid JSON.`, { cause });
	}
	if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
		throw new LocalRuntimeError(`WASM ${label} did not return a JSON object.`);
	}
	return parsed as Record<string, unknown>;
}

/** Verified, mounted pack executing inside the client-side WebAssembly runtime. */
export class MountedPack implements LocalAnalyzeAdapter {
	private instance: WasmMountedInstance | null;
	private readonly cachedModels: Record<string, string>;

	constructor(instance: WasmMountedInstance) {
		this.instance = instance;
		this.cachedModels = parseJsonObject(instance.models(), 'Mounted.models()') as Record<string, string>;
	}

	/** Whether `dispose()` has already freed the underlying WASM memory. */
	get isDisposed(): boolean {
		return this.instance === null;
	}

	/** Mounted pack versions (`model_id -> version`). */
	models(): Record<string, string> {
		return { ...this.cachedModels };
	}

	/** Optional trial notice banner line, or `null`. */
	trialNotice(): string | null {
		if (!this.instance) {
			throw new LocalRuntimeError('MountedPack has already been disposed.');
		}
		const notice = this.instance.trial_notice();
		return typeof notice === 'string' && notice.length > 0 ? notice : null;
	}

	/** Analyze raw bytes locally with zero uploads and return a deterministic `InferenceEvent`. */
	analyze(input: Uint8Array | ArrayBuffer, options: WasmAnalyzeOptions = {}): InferenceEvent {
		if (!this.instance) {
			throw new LocalRuntimeError('MountedPack has already been disposed.');
		}
		const request: Record<string, unknown> = {};
		if (options.models !== undefined) request.models = options.models;
		if (options.modelOptions !== undefined) request.model_options = options.modelOptions;
		if (options.mode !== undefined) request.mode = options.mode;
		if (options.sessionId !== undefined) request.session_id = options.sessionId;

		const raw = this.instance.analyze(toUint8Array(input), JSON.stringify(request));
		const parsed = parseJsonObject(raw, 'Mounted.analyze()');
		if (parsed.error && typeof parsed.error === 'object' && !Array.isArray(parsed.error)) {
			const err = parsed.error as Record<string, unknown>;
			const reasons = Array.isArray(err.reasons) ? err.reasons.map(String) : [];
			const code = typeof err.code === 'string' ? err.code : 'request_refused';
			const detail = reasons.length > 0 ? reasons.join('; ') : 'WASM analysis refused.';
			throw new ValidationError(`WASM analysis refused (${code}): ${detail}`, {
				code,
				reasons,
				body: parsed
			});
		}
		return parsed as unknown as InferenceEvent;
	}

	/** Release the underlying WebAssembly instance memory. */
	dispose(): void {
		if (this.instance) {
			try {
				this.instance.free?.();
			} finally {
				this.instance = null;
			}
		}
	}
}

/** High-level wrapper around the Milliframe WebAssembly bindings. */
export class WasmRuntime {
	private readonly bindings: WasmCoreBindings;
	private readonly bundleHash: string;

	private constructor(bindings: WasmCoreBindings, bundleHash: string) {
		this.bindings = bindings;
		this.bundleHash = bundleHash;
	}

	/** Initialize a `WasmRuntime` from loaded WebAssembly bindings. */
	static async init(bindings: WasmCoreBindings, options: WasmRuntimeInitOptions = {}): Promise<WasmRuntime> {
		if (bindings.dev_keys() && !options.allowDevKeys) {
			throw new LocalRuntimeError(
				'Refusing to initialize a WebAssembly build compiled with development test keys. ' +
					'Use a production release build, or pass { allowDevKeys: true } explicitly for local testing.'
			);
		}
		let bundleHash = options.wasmHash ?? '';
		if (!bundleHash && options.wasmBytes !== undefined) {
			bundleHash = await sha256Bytes(options.wasmBytes);
		}
		return new WasmRuntime(bindings, bundleHash);
	}

	/** Runtime release identifier reported by the WASM module. */
	version(): string {
		return this.bindings.version();
	}

	/** True only for development test builds. */
	devKeys(): boolean {
		return this.bindings.dev_keys();
	}

	/** Computed or supplied `"sha256:<64-hex>"` hash of the `.wasm` binary. */
	engineBundleHash(): string {
		return this.bundleHash;
	}

	/** Verify a signed pack archive under the compiled keyring (and optionally its golden fixture). */
	verifyPack(bundle: Uint8Array | ArrayBuffer, options: { runGolden?: boolean } = {}): PackVerificationResult {
		const raw = this.bindings.verify_pack(toUint8Array(bundle), options.runGolden ?? true);
		const parsed = parseJsonObject(raw, 'verify_pack()');
		return {
			ok: parsed.ok === true,
			report:
				parsed.report && typeof parsed.report === 'object' && !Array.isArray(parsed.report)
					? (parsed.report as Record<string, unknown>)
					: undefined,
			problems: Array.isArray(parsed.problems) ? parsed.problems.map(String) : []
		};
	}

	/** Verify an offline browser license token against the compiled keyring, clock, and hostname. */
	verifyLicense(
		token: string,
		options: { nowUnix?: number; hostname?: string | null } = {}
	): LicenseVerificationResult {
		const nowUnix = options.nowUnix ?? Math.floor(Date.now() / 1000);
		const hostname = options.hostname !== undefined ? options.hostname : defaultHostname();
		const raw = this.bindings.verify_license(token, nowUnix, hostname);
		const parsed = parseJsonObject(raw, 'verify_license()');
		return {
			ok: parsed.ok === true,
			jti: typeof parsed.jti === 'string' ? parsed.jti : undefined,
			tier: typeof parsed.tier === 'string' ? parsed.tier : undefined,
			models: Array.isArray(parsed.models) ? parsed.models.map(String) : undefined,
			watermark: typeof parsed.watermark === 'boolean' ? parsed.watermark : undefined,
			max_clip_sec:
				typeof parsed.max_clip_sec === 'number' || parsed.max_clip_sec === null
					? parsed.max_clip_sec
					: undefined,
			exp: typeof parsed.exp === 'number' ? parsed.exp : undefined,
			terms:
				parsed.terms && typeof parsed.terms === 'object' && !Array.isArray(parsed.terms)
					? (parsed.terms as Record<string, unknown>)
					: undefined,
			problems: Array.isArray(parsed.problems) ? parsed.problems.map(String) : []
		};
	}

	/** Verify and mount a pack archive for zero-upload local analysis. */
	mount(bundle: Uint8Array | ArrayBuffer, options: MountPackOptions = {}): MountedPack {
		const mountPayload = {
			license: options.license ?? null,
			now_unix: options.nowUnix ?? Math.floor(Date.now() / 1000),
			hostname: options.hostname !== undefined ? options.hostname : defaultHostname(),
			delivery_mode: options.deliveryMode ?? 'browser_wasm',
			engine_bundle: options.engineBundle ?? this.bindings.version(),
			engine_bundle_hash: options.engineBundleHash ?? this.bundleHash
		};
		try {
			const instance = new this.bindings.Mounted(toUint8Array(bundle), JSON.stringify(mountPayload));
			return new MountedPack(instance);
		} catch (cause) {
			const detail = cause instanceof Error ? cause.message : String(cause);
			throw new LocalRuntimeError(`Failed to mount pack in WebAssembly runtime: ${detail}`, { cause });
		}
	}
}
