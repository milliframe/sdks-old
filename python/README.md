# milliframe

Official `Apache-2.0` Python client for [Milliframe](https://milliframe.com): compact specialist models for video, audio, image, and document analysis behind one API.

- **Zero core runtime dependencies** (Python 3.9+ standard library only).
- **One interface across runtimes:** Hosted Cloud API (**100% Zero Training on Customer Uploads**), self-hosted `--network=none` containers, and pluggable local `Nano` execution.
- **Built-in offline verification:** Canonical SHA-256 chain-of-custody verification and constant-time HMAC-SHA256 webhook verification.

## Installation

```sh
pip install milliframe
```

For optional local `Nano` inference helpers (never required for Cloud or self-hosted servers):

```sh
pip install "milliframe[local]"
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

```python
from milliframe import Client

local = Client.from_local_server("http://127.0.0.1:8080")
event = local.analyze(
    file="invoice.pdf",
    model="doc-forensics",
    mode="enforce",
    model_options={"doc-forensics": {"max_pages": 50}},
)
print(event.ok, event.fused_verdict, event.reason_codes)
```

### Local `Nano` / CLI execution

```python
from milliframe import Client, OnnxNanoBackend, SubprocessMfBackend

# Option A: Delegate to the local Milliframe CLI with verified pack files
cli_client = Client(
    runtime="local_nano",
    local_backend=SubprocessMfBackend(packs=["doc-forensics.pack"]),
)

# Option B: Optional in-process Nano seam (requires pip install "milliframe[local]")
nano_client = Client(
    runtime="local_nano",
    local_backend=OnnxNanoBackend(model_paths={"pii-video": "nano-weights.bin"}),
)
```

### Offline custody digest & webhook verification

```python
from milliframe import verify_custody_digest, verify_webhook_headers

# Verify canonical SHA-256 custody digest and input/output file hashes offline
check = verify_custody_digest(event, input_file="invoice.pdf")
assert check.ok, check.problems

# Verify X-Milliframe-Signature + X-Milliframe-Timestamp on incoming webhooks
is_valid = verify_webhook_headers(
    raw_request_body,
    request_headers,
    secret="YOUR_WEBHOOK_SECRET",
    tolerance_sec=300,
)
```

## Error handling

Every exception inherits from `milliframe.MilliframeError`:

- `AuthenticationError` (HTTP `401`)
- `PaymentRequiredError` (HTTP `402`)
- `PermissionDeniedError` (HTTP `403`)
- `NotFoundError` (HTTP `404`)
- `ConflictError` (HTTP `409`)
- `ValidationError` (HTTP `400` / `422` and invalid arguments)
- `RateLimitError` (HTTP `429`; `.retry_after` when the server names a wait)
- `ApiError` (all HTTP errors including `5xx`, with `.status_code`, `.code`, `.reasons`, `.body`)
- `JobTimeoutError` (polling timeout in `wait_for_job`)
- `LocalRuntimeError` (missing local CLI, weights, or optional `milliframe[local]` extras)

## Custom training & private fine-tuning

Need custom classes or private fine-tuning on your own data? We train isolated, customer-scoped builds under a separate agreement (your data never touches shared models and is deleted after delivery): [contact us](https://milliframe.com/contact?topic=custom_model&ref=pypi_milliframe).

Licensed under the Apache License, Version 2.0.
