# milliframe

Official `Apache-2.0` Python client for [Milliframe](https://milliframe.com?ref=pypi_milliframe): compact specialist models for video, audio, image, and document analysis behind one API.

- **Zero core runtime dependencies** (Python 3.9+ standard library only).
- **One interface across runtimes:** Hosted Cloud API (**100% Zero Training on Customer Uploads**), self-hosted `--network=none` containers, and pluggable local `Nano` execution.
- **Built-in offline verification:** Canonical SHA-256 chain-of-custody verification and constant-time HMAC-SHA256 webhook verification.

## Installation

```sh
pip install "milliframe>=0.1.0"
```

For optional local `Nano` inference helpers (never required for Cloud or self-hosted servers):

```sh
pip install "milliframe[local]>=0.1.0"
```

## Quickstart

### Check API status (no key required)

```python
import milliframe

state = milliframe.status()
print(state.status, state.open, state.message)
```

### Hosted Cloud API (presigned upload + batch job)

```python
from milliframe import Client

client = Client(api_key="YOUR_API_KEY")  # or set MILLIFRAME_API_KEY

job = client.analyze(
    file="clip.mp4",
    model="pii-video@2026.12",
    output="both",
    model_options={"pii-video": {"blur_style": "pixelate"}},
    wait=True,
)

# Download finished media and verify its SHA-256 against job.custody automatically
saved_path = client.download_output(job, destination="redacted.mp4")
receipt = client.get_receipt(job.job_id)
```

You can also control each stage explicitly with `client.upload_file(...)`, `client.create_job(...)`, `client.get_job(job_id)`, `client.list_jobs()`, and `client.wait_for_job(job_id)`.

### Self-hosted `--network=none` container

`mf-server` answers on a Unix socket in a mounted folder: the container keeps no network, and your process on the host still reaches it. Start it as your own user so that the socket is yours. `MILLIFRAME_IMAGE` is the engine image your Pro trial or licence names; the pack and its licence come with it:

```sh
mkdir -p mf-sock
docker run -d --name mf --network=none --user "$(id -u):$(id -g)" \
  -v "$PWD/packs:/packs:ro" -v "$PWD/mf-sock:/sock" "$MILLIFRAME_IMAGE" \
  mf-server --pack /packs/doc-forensics-2026.12.0.mfpack --license /packs/licence.jwt --unix /sock/mf.sock
```

```python
from milliframe import Client

local = Client.from_local_server(unix_socket="mf-sock/mf.sock")
event = local.analyze(
    file="invoice.pdf",
    model="doc-forensics",
    mode="enforce",
)
print(event.ok, event.fused_verdict, [c.code for c in event.reason_codes])
```

A doc-forensics finding names the file's own text by its SHA-256: what hidden text says, what an edit changed, a form field's name. Pass `model_options={"doc-forensics": {"evidence_text": True}}` to get the text beside each digest. The pack takes no other option.

Two packs hand back a file in place of yours. doc-redact gives the redacted PDF, and agent-payload-cdr gives the message with its hidden text taken out. Ask for it with `payload=True`:

```python
from pathlib import Path

result = local.analyze(file="contract.pdf", model="doc-redact", payload=True)
print(result.event.fused_verdict)
if result.payload is not None:
    Path("contract.redacted.pdf").write_bytes(result.payload.data)
```

The server sends the file beside the event. Before `analyze` returns, the client checks the file's SHA-256 against the digest in the event's custody record, the event against its own digests, your input against `input_sha256`, and your request against `params_sha256`. So a PDF made with other options than the ones you sent is refused, a lost options header included. Terms count by their number only, so other terms of the same number can't be told apart. If anything differs it raises `VerificationError` and returns nothing. A pack that answers in JSON alone gives `result.payload is None`. `SubprocessMfBackend` does the same with the local CLI, but skips the request check: your options go straight to the CLI on its standard input, so nothing on the way can drop them. On the Cloud API the file is an output of the job, fetched with `cloud.download_output(job, artifact="redacted_pdf")`.

With `--listen 127.0.0.1:8080` in place of `--unix`, use `Client.from_local_server("http://127.0.0.1:8080")` from a container that joins the server's network (`docker run --rm --network=container:mf ...`): a `--network=none` container publishes no port.

### Local `Nano` / CLI execution

```python
from milliframe import Client, OnnxNanoBackend, SubprocessMfBackend

# Option A: Delegate to the local Milliframe CLI with verified pack files
# (Pro packs also require license_path="licence.jwt" or MF_LICENSE_PATH)
cli_client = Client(
    runtime="local_nano",
    local_backend=SubprocessMfBackend(packs=["doc-forensics-2026.12.0.mfpack"]),
)

# Option B: Optional in-process Nano seam (requires pip install "milliframe[local]>=0.1.0"):
# your runner executes the weights; status() is ready once every file exists and a runner is attached
def my_runner(**request):
    raise NotImplementedError("run the Nano weights in request['model_paths'] on request['data'] or request['file_path']")

nano_client = Client(
    runtime="local_nano",
    local_backend=OnnxNanoBackend(model_paths={"pii-video": "nano-weights.bin"}, runner=my_runner),
)
print(nano_client.status().message)
```

`SubprocessMfBackend` runs `mf analyze` once a call and gives it the file and your `model_options` on its standard input, never on its command line: any user of the machine can read a command line (`ps`), and doc-redact's options name what a document is redacted of. With `output_dir`, the CLI writes what `output` asks for and its receipt binds that: `"both"` (the default) writes the file a pack hands on, and `"json"` writes none.

### Offline custody digest & webhook verification

```python
import os

from milliframe import verify_custody_digest, verify_webhook_headers

# Continuing from the self-hosted `event` above: verify its canonical SHA-256 custody digest offline
check = verify_custody_digest(event, input_file="invoice.pdf")
assert check.ok, check.problems


# In your webhook handler: the body bytes exactly as received, and the request's headers
# (X-Milliframe-Signature + X-Milliframe-Timestamp are checked, with a 5-minute window)
def is_from_milliframe(raw_body: bytes, headers: dict) -> bool:
    return verify_webhook_headers(raw_body, headers, secret=os.environ["MILLIFRAME_WEBHOOK_SECRET"], tolerance_sec=300)
```

`verify_custody_digest` also holds a job's receipt to the job's own request (`check.checked_files["request"]`). For any other receipt, compare its `params_sha256` with `compute_params_sha256(models, model_options=..., output=..., mode=...)` over the request you sent. doc-redact's `deny_terms` count by their number only: your list and a job's `{"count": n}` give the same digest, and no receipt holds a term.

## Error handling

Every exception inherits from `milliframe.MilliframeError`:

- `AuthenticationError` (HTTP `401`)
- `PaymentRequiredError` (HTTP `402`)
- `PermissionDeniedError` (HTTP `403`)
- `NotFoundError` (HTTP `404`)
- `ConflictError` (HTTP `409`)
- `ValidationError` (HTTP `400` / `422` and invalid arguments)
- `RateLimitError` (HTTP `429`; `.retry_after` when the server names a wait)
- `ServiceUnavailableError` (HTTP `503`; `.code == "not_open"` while the hosted API is not open, raised at once and never retried)
- `ApiError` (all HTTP errors including `5xx`, with `.status_code`, `.code`, `.reasons`, `.body`)
- `JobTimeoutError` (polling timeout in `wait_for_job`)
- `LocalRuntimeError` (missing local CLI, weights, or optional `milliframe[local]` extras)
- `VerificationError` (an answer that does not match its own custody record, raised by `analyze(..., payload=True)` in place of a result, and by `download_output(job, ...)` for bytes that are not the ones the job binds; `.problems` lists each mismatch)

## Enterprise licensing & custom rules

Need self-hosted `--network=none` enterprise licensing, additional formats, or custom rules for your environment? [Contact us](https://milliframe.com/contact?ref=pypi_milliframe).

Licensed under the Apache License, Version 2.0.
