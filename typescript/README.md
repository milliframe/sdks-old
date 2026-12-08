# milliframe

Official `Apache-2.0` JavaScript and TypeScript client for [Milliframe](https://milliframe.com): compact specialist models for video, audio, image, and document analysis behind one API.

- **Zero runtime dependencies** (native `fetch`, `WebAssembly`, `Worker`, and `SubtleCrypto`).
- **Node 18+ (ESM & CommonJS)** with full TypeScript declarations; in a browser, `status()` and `milliframe/browser` (the Cloud calls carry an API key and are for a server).
- **One interface across runtimes:** Hosted Cloud API (**100% Zero Training on Customer Uploads**), self-hosted `--network=none` containers, and zero-upload client-side browser WebAssembly packs.

## Installation

```sh
npm install milliframe
```

## Quickstart

### Check API status (no key required)

```ts
import { status } from 'milliframe';

const state = await status();
console.log(state.status, state.open, state.message);
```

### Hosted Cloud API (presigned upload + batch job)

```ts
import { readFile } from 'node:fs/promises';
import { MilliframeClient } from 'milliframe';

const client = new MilliframeClient({ apiKey: process.env.MILLIFRAME_API_KEY });

const job = await client.analyze({
	data: await readFile('clip.mp4'),
	filename: 'clip.mp4',
	model: 'pii-video@2026.12',
	output: 'both',
	modelOptions: { 'pii-video': { blur_style: 'pixelate' } },
	wait: true
});

// Download output and verify its SHA-256 against job.custody automatically
const redactedBytes = await client.downloadOutput(job);
const receipt = await client.getReceipt(job.job_id);
```

You can also call `createUpload()`, `uploadBytes()`, `createJob()`, `getJob()`, `listJobs()`, and `waitForJob()` directly.

### Self-hosted `--network=none` container

```ts
import { readFile } from 'node:fs/promises';
import { MilliframeClient } from 'milliframe';

const local = MilliframeClient.fromLocalServer('http://127.0.0.1:8080');
const event = await local.analyze({
	data: await readFile('invoice.pdf'),
	filename: 'invoice.pdf',
	model: 'doc-forensics',
	mode: 'enforce'
});
console.log(event.ok, event.fused_verdict, event.reason_codes);
```

### Browser / Edge WebAssembly (zero media upload)

```ts
import { MilliframeClient } from 'milliframe';
import { OpfsModelCache, WasmRuntime, detectBrowserCapabilities } from 'milliframe/browser';

// Probe WebGPU (fp16), WebAssembly SIMD, WebCodecs, and OPFS support
const caps = await detectBrowserCapabilities();

// Cache and SHA-256 verify packs locally in OPFS
const cache = new OpfsModelCache();
const { bytes: packBytes } = await cache.fetchAndCache(
	'doc-forensics-2026.12.0.pack',
	'https://cdn.example.com/doc-forensics.pack',
	'sha256:...'
);

// Mount verified pack in the client-side WebAssembly runtime
const wasm = await WasmRuntime.init(wasmBindings, { wasmBytes });
const mounted = wasm.mount(packBytes);

// Reuse the same MilliframeClient call signature locally
const browserClient = new MilliframeClient({ runtime: 'browser_wasm', localAdapter: mounted });
const event = await browserClient.analyze({ data: pdfBytes, model: 'doc-forensics' });

mounted.dispose();
```

`milliframe/browser` also exports `BrowserRedactorWorker` and `attachRedactorWorkerHost` for typed zero-copy Web Worker RPC ready to host optional caller-supplied browser inference providers without bundling heavy ML runtimes into core `milliframe`.

### Offline custody digest & webhook verification

```ts
import { verifyCustodyDigest, verifyWebhookHeaders } from 'milliframe';

const check = await verifyCustodyDigest(event, { inputBytes: pdfBytes });
if (!check.ok) throw new Error(check.problems.join('; '));

const validWebhook = await verifyWebhookHeaders(rawBody, request.headers, process.env.WEBHOOK_SECRET!);
```

## Error handling

Every error extends `MilliframeError`: `ApiError`, `AuthenticationError` (401), `PaymentRequiredError` (402), `PermissionDeniedError` (403), `NotFoundError` (404), `ConflictError` (409), `ValidationError` (400/422), `RateLimitError` (429), `JobTimeoutError`, and `LocalRuntimeError`.

## Custom training & private fine-tuning

Need custom classes or private fine-tuning on your own data? We train isolated, customer-scoped builds under a separate agreement (your data never touches shared models and is deleted after delivery): [contact us](https://milliframe.com/contact?topic=custom_model&ref=npm_milliframe).

Licensed under the Apache License, Version 2.0.
