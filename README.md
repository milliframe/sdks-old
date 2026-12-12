# Milliframe SDKs

Official `Apache-2.0` Python (`milliframe` on PyPI) and JavaScript/TypeScript (`milliframe` on npm) clients for [Milliframe](https://milliframe.com?ref=gh_sdks): compact specialist models for video, audio, image, and document analysis behind one API.

Both packages ship with **zero core runtime dependencies** and share one interface across:

- **Hosted Cloud API** (`https://api.milliframe.com`) — **100% Zero Training on Customer Uploads** (never trains on your files, free or paid), direct-to-storage presigned uploads, async batch jobs, signed webhooks, and verifiable custody receipts.
- **Self-hosted `--network=none` containers** — runs on your own servers with zero outbound internet access via `Client.from_local_server(...)` / `MilliframeClient.fromLocalServer(...)`.
- **Local `Nano` & browser WebAssembly** — pluggable local Python execution (`milliframe[local]` optional extras or local CLI) and zero-upload browser execution (`milliframe/browser` WebAssembly, SHA-256 verified OPFS cache, and Web Worker RPC).

```text
python/        Python package (`milliframe` on PyPI, 0.1.1, zero core deps)
typescript/    JavaScript/TypeScript package (`milliframe` on npm, 0.1.1, ESM + CJS, zero core deps)
integrations/  MCP server, LangChain, LlamaIndex, OpenAI Agents and Vercel AI SDK packages over the SDKs
```

## Python quickstart (`0.1.1`)

```sh
pip install "milliframe>=0.1.1"
# Optional local Nano helpers:
# pip install "milliframe[local]>=0.1.1"
```

```python
import milliframe
from milliframe import Client, verify_custody_digest, verify_webhook_headers

# 1. Check API availability (no key required)
state = milliframe.status()
print(state.status, state.open)

# 2. Hosted Cloud batch job (uploads via presigned PUT -> POST /v1/analyze -> poll)
cloud = Client(api_key="YOUR_API_KEY")  # or set MILLIFRAME_API_KEY
job = cloud.analyze(
    file="clip.mp4",
    model="pii-video@2026.12",
    output="both",
    model_options={"pii-video": {"blur_style": "pixelate"}},
    wait=True,
)
redacted_path = cloud.download_output(job, destination="redacted.mp4")

# 3. Switch in one line to a self-hosted --network=none container (its Unix socket: see below)
local = Client.from_local_server(unix_socket="mf-sock/mf.sock")
event = local.analyze(file="invoice.pdf", model="doc-forensics")

# 4. Verify custody digests offline (pure stdlib SHA-256)
check = verify_custody_digest(event, input_file="invoice.pdf")
assert check.ok
```

## JavaScript / TypeScript quickstart (`0.1.1`)

Works in Node 18+ (ESM and CommonJS) with zero runtime dependencies. In a browser, `status()` and the `milliframe/browser` WebAssembly runtime work; the Cloud calls carry an API key and are for a server:

```sh
npm install milliframe
```

```ts
import { readFile } from 'node:fs/promises';
import { MilliframeClient, status, verifyCustodyDigest, verifyWebhookHeaders } from 'milliframe';

// 1. Check API availability (no key required)
const state = await status();
console.log(state.status, state.open);

// 2. Hosted Cloud batch job
const cloud = new MilliframeClient({ apiKey: process.env.MILLIFRAME_API_KEY });
const videoBytes = await readFile('clip.mp4');
const job = await cloud.analyze({
	data: new Uint8Array(videoBytes),
	filename: 'clip.mp4',
	model: 'pii-video@2026.12',
	output: 'both',
	wait: true
});
const redactedBytes = await cloud.downloadOutput(job);

// 3. Switch in one line to a self-hosted --network=none container (its Unix socket: see below)
const local = MilliframeClient.fromLocalServer(undefined, { unixSocket: 'mf-sock/mf.sock' });
const pdfBytes = await readFile('invoice.pdf');
const event = await local.analyze({
	data: new Uint8Array(pdfBytes),
	filename: 'invoice.pdf',
	model: 'doc-forensics'
});

// 4. Verify custody digests offline (native SubtleCrypto SHA-256)
const check = await verifyCustodyDigest(event, { inputBytes: new Uint8Array(pdfBytes) });
console.log(check.ok);
```

For zero-upload client-side execution in browsers, import `milliframe/browser` (`WasmRuntime`, `OpfsModelCache`, `BrowserRedactorWorker`, `detectBrowserCapabilities`).

## Self-hosted server (`--network=none`)

`mf-server` in the engine image answers on a Unix socket in a folder you mount: the container keeps no network at all, and a process on the host still reaches it. Run it as your own user so that the socket is yours. `MILLIFRAME_IMAGE` is the engine image your Pro trial or licence names; the pack and its licence come with it:

```sh
mkdir -p mf-sock
docker run -d --name mf --network=none --user "$(id -u):$(id -g)" \
  -v "$PWD/packs:/packs:ro" -v "$PWD/mf-sock:/sock" "$MILLIFRAME_IMAGE" \
  mf-server --pack /packs/doc-forensics-2026.12.0.mfpack --license /packs/licence.jwt --unix /sock/mf.sock
```

Then `Client.from_local_server(unix_socket="mf-sock/mf.sock")` (Python) or `MilliframeClient.fromLocalServer(undefined, { unixSocket: 'mf-sock/mf.sock' })` (Node.js). doc-redact and agent-payload-cdr also hand back a file, the redacted PDF or the cleaned message. Pass `payload=True` (`payload: true` in Node.js) and `analyze` returns the event with that file, after checking its SHA-256 against the event's custody record. With `--listen 127.0.0.1:8080` in place of `--unix`, only a container that joins the server's network reaches it (`docker run --network=container:mf ...`): a `--network=none` container publishes no port.

## Key capabilities

- **Single or stacked models & CalVer pinning:** Pass `model="pii-video"` (or pin a release with `model="pii-video@2026.12"`) or stack the models your plan has open in one pass with `models=[...]`. Choose `output="media"|"json"|"both"` for a Cloud job. A self-hosted server answers with the event, and with the file a pack hands back under `payload=True`. It also takes `mode="enforce"|"shadow"` (the Cloud API has no shadow mode, and the client says so).
- **Long transfers and retries:** `timeout` (`timeoutMs`) is how long a request may wait for its answer, never the cap of a whole upload or download. An `idempotency_key` covers one request: with a local file every run uploads anew, so to make a retry safe upload once (`upload_file` / `uploadBytes`) and submit its `source_uri` with the key.
- **Typed error hierarchy:** Dedicated subclasses (`AuthenticationError`, `PaymentRequiredError`, `PermissionDeniedError`, `NotFoundError`, `ConflictError`, `ValidationError`, `RateLimitError`, `ServiceUnavailableError`, `ApiError`, `JobTimeoutError`, `LocalRuntimeError`, `VerificationError`) all inheriting from `MilliframeError`. While the hosted API is not open, every call answers `ServiceUnavailableError` with `code` `not_open` at once, as `status()` says.
- **Chain-of-custody & webhook verification:** Pure-stdlib Python and WebCrypto TypeScript helpers validate canonical SHA-256 custody digests (`verify_custody_digest` / `verifyCustodyDigest`) and `X-Milliframe-Signature` HMAC webhooks (`verify_webhook_signature` / `verifyWebhookSignature`).

## Integrations

[integrations/](integrations) checks documents and tool output before a model reads them, in the tools agents already run: an MCP server (`uvx milliframe-mcp`), LangChain middleware and tools, LlamaIndex postprocessors, OpenAI Agents guardrails and a Vercel AI SDK wrapper. Each runs on the Cloud API or on your own server, the Python ones also through the Milliframe CLI, and `make integrations-test` runs their tests with no network.

## Enterprise licensing & custom rules

Need self-hosted `--network=none` enterprise licensing, additional formats, or custom rules for your environment? [Contact us](https://milliframe.com/contact?ref=gh_sdks).

## Test and verify

Run all verification gates from the repository root:

```sh
make check
```

Or test each package directly:

```sh
cd python
PYTHONPATH=src python3 -m unittest discover -s tests
```

```sh
cd typescript
npm install
npm test
npm pack --dry-run
```

Tests run exclusively against local loopback servers and mock bindings and never call the live internet.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Each package includes an identical copy of the license.
