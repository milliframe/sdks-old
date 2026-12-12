# milliframe

Official `Apache-2.0` JavaScript and TypeScript client for [Milliframe](https://milliframe.com?ref=npm_milliframe): compact specialist models for video, audio, image, and document analysis behind one API.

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

`mf-server` answers on a Unix socket in a mounted folder: the container keeps no network, and your Node.js process on the host still reaches it. Start it as your own user so that the socket is yours. `MILLIFRAME_IMAGE` is the engine image your Pro trial or licence names; the pack and its licence come with it:

```sh
mkdir -p mf-sock
docker run -d --name mf --network=none --user "$(id -u):$(id -g)" \
  -v "$PWD/packs:/packs:ro" -v "$PWD/mf-sock:/sock" "$MILLIFRAME_IMAGE" \
  mf-server --pack /packs/doc-forensics-2026.12.0.mfpack --license /packs/licence.jwt --unix /sock/mf.sock
```

```ts
import { readFile } from 'node:fs/promises';
import { MilliframeClient } from 'milliframe';

const local = MilliframeClient.fromLocalServer(undefined, { unixSocket: 'mf-sock/mf.sock' });
const pdfBytes = await readFile('invoice.pdf');
const event = await local.analyze({
	data: pdfBytes,
	filename: 'invoice.pdf',
	model: 'doc-forensics',
	mode: 'enforce'
});
console.log(event.ok, event.fused_verdict, event.reason_codes.map((c) => c.code));
```

A doc-forensics finding names the file's own text by its SHA-256: what hidden text says, what an edit changed, a form field's name. Pass `modelOptions: { 'doc-forensics': { evidence_text: true } }` to get the text beside each digest. The pack takes no other option, and `DocForensicsOptions` types that one.

Two packs hand back a file in place of yours. doc-redact gives the redacted PDF, and agent-payload-cdr gives the message with its hidden text taken out. Ask for it with `payload: true`:

```ts
import { writeFile } from 'node:fs/promises';

const contract = await readFile('contract.pdf');
const result = await local.analyze({ data: contract, filename: 'contract.pdf', model: 'doc-redact', payload: true });
console.log(result.event.fused_verdict);
if (result.payload) await writeFile('contract.redacted.pdf', result.payload.bytes);
```

The server sends the file beside the event. Before `analyze` resolves, the client checks the file's SHA-256 against the digest in the event's custody record, the event against its own digests, your input against `input_sha256`, and your request against `params_sha256`. So a PDF made with other options than the ones you sent is refused, a lost options header included. Terms count by their number only, so other terms of the same number can't be told apart. If anything differs it throws `VerificationError` and returns nothing. A pack that answers in JSON alone gives `result.payload === null`. On the Cloud API the file is an output of the job, fetched with `cloud.downloadOutput(job, { artifact: 'redacted_pdf' })`.

With `--listen 127.0.0.1:8080` in place of `--unix`, use `MilliframeClient.fromLocalServer('http://127.0.0.1:8080')` from a container that joins the server's network (`docker run --rm --network=container:mf ...`): a `--network=none` container publishes no port.

### Browser / Edge WebAssembly (zero media upload)

A browser pack comes with what this block takes: the pack's address and SHA-256, the engine's WebAssembly build (its JavaScript bindings and `.wasm` bytes), and a licence token for your site's domain.

```ts
import { MilliframeClient } from 'milliframe';
import { OpfsModelCache, WasmRuntime, detectBrowserCapabilities, type WasmCoreBindings } from 'milliframe/browser';

export async function checkPdfInBrowser(
	file: File,
	pack: { url: string; sha256: string },
	engine: { bindings: WasmCoreBindings; wasmBytes: Uint8Array },
	license: string
) {
	// Probe WebGPU (fp16), WebAssembly SIMD, WebCodecs, and OPFS support
	console.log(await detectBrowserCapabilities());

	// Fetch the pack once, verify its SHA-256, and keep it in OPFS
	const { bytes: packBytes } = await new OpfsModelCache().fetchAndCache('doc-forensics-2026.12.0.mfpack', pack.url, pack.sha256);

	// Mount the verified pack in the client-side WebAssembly runtime
	const wasm = await WasmRuntime.init(engine.bindings, { wasmBytes: engine.wasmBytes });
	const mounted = wasm.mount(packBytes, { license });
	try {
		// The same MilliframeClient call signature, run locally: the file never leaves the page
		const browserClient = new MilliframeClient({ runtime: 'browser_wasm', localAdapter: mounted });
		return await browserClient.analyze({ data: new Uint8Array(await file.arrayBuffer()), filename: file.name, model: 'doc-forensics' });
	} finally {
		mounted.dispose();
	}
}
```

`milliframe/browser` also exports `BrowserRedactorWorker` and `attachRedactorWorkerHost` for typed zero-copy Web Worker RPC ready to host optional caller-supplied browser inference providers without bundling heavy ML runtimes into core `milliframe`.

### Offline custody digest & webhook verification

```ts
import { verifyCustodyDigest, verifyWebhookHeaders } from 'milliframe';

// Continuing from the self-hosted `event` and `pdfBytes` above
const check = await verifyCustodyDigest(event, { inputBytes: pdfBytes });
if (!check.ok) throw new Error(check.problems.join('; '));

// In your webhook handler: the body bytes exactly as received, and the request's headers
// (X-Milliframe-Signature + X-Milliframe-Timestamp are checked, with a 5-minute window)
export async function isFromMilliframe(rawBody: Uint8Array, headers: Headers): Promise<boolean> {
	return verifyWebhookHeaders(rawBody, headers, process.env.MILLIFRAME_WEBHOOK_SECRET ?? '');
}
```

`verifyCustodyDigest` also works out the event's answer again and holds it to `outputs_sha256.result` (`check.checkedFiles.result`). The digest covers floats such as `1.0` exactly as the engine wrote them. An event this SDK read keeps them. One you read with `JSON.parse` has turned `1.0` into `1` and rounded any whole number past 2^53, so read it with `parseJson(text)` or pass the text itself: otherwise a digest it changed is refused, and the problem says why. For a Cloud job, pass a line of its `events.jsonl` as `event` and each file you downloaded under its name in `outputs` (`redacted_pdf` for doc-redact).

It also holds a job's receipt to the job's own request (`check.checkedFiles.request`). For any other receipt, compare its `params_sha256` with `computeParamsSha256({ models, modelOptions, output, mode })` over the request you sent. doc-redact's `deny_terms` count by their number only: your list and a job's `{ count: n }` give the same digest, and no receipt holds a term. A box's sides count the same whether you write `72` or `72.0`. Read a job with `parseJson(text)` as well: if its options hold a float such as `1.0` (a normalized box `[0.0, 0.85, 1.0, 1.0]`, say), the same job read by `JSON.parse` is refused.

## Error handling

Every error extends `MilliframeError`: `ApiError`, `AuthenticationError` (401), `PaymentRequiredError` (402), `PermissionDeniedError` (403), `NotFoundError` (404), `ConflictError` (409), `ValidationError` (400/422), `RateLimitError` (429), `ServiceUnavailableError` (503; `code` `not_open` while the hosted API is not open, thrown at once and never retried), `JobTimeoutError`, `LocalRuntimeError`, and `VerificationError` (an answer that does not match its own custody record, thrown by `analyze({ payload: true })` in place of a result and by `downloadOutput(job)` for bytes that are not the ones the job binds, with each mismatch in `problems`).

## Enterprise licensing & custom rules

Need self-hosted `--network=none` enterprise licensing, additional formats, or custom rules for your environment? [Contact us](https://milliframe.com/contact?ref=npm_milliframe).

Licensed under the Apache License, Version 2.0.
