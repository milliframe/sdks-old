"""Offline chain-of-custody digest and webhook signature verification helpers."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

from .types import BatchJob, CustodyReceipt, CustodyVerification, InferenceEvent

CUSTODY_SCHEMA = "milliframe.custody.v1"
DIGEST_MEMBERS = (
    "input_sha256",
    "output_sha256",
    "outputs_sha256",
    "bundle_sha256s",
    "pipeline_sha256s",
    "params_sha256",
)
MEDIA_OUTPUT_KEY = "output_media"
RESULT_OUTPUT_KEY = "result"
#: The mode a job runs in: its receipt binds its request in this mode.
_JOB_MODE = "enforce"
#: The pack whose options a custody record binds in a form of their own (see ``_bound_options``).
_DOC_REDACT = "doc-redact"

_SHA256_RE = re.compile(r"^sha256:[a-f0-9]{64}$")
_HEX_64_RE = re.compile(r"^[a-f0-9]{64}$")
_KEY_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{6,62}[a-z0-9]$")
_SIGNATURE_B64_RE = re.compile(r"^[A-Za-z0-9+/]{86}==$")
_UTC_SECONDS_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
_RESERVED_KEY_PREFIXES = ("lic-key-", "rcpt-key-", "mfpack-key-")


def _check_canonical_types(value: Any, *, allow_floats: bool) -> None:
    if isinstance(value, float):
        if not allow_floats:
            raise ValueError("Canonical custody JSON must not contain floating-point numbers.")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("Canonical JSON object keys must be strings.")
            _check_canonical_types(item, allow_floats=allow_floats)
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _check_canonical_types(item, allow_floats=allow_floats)
        return
    if value is not None and not isinstance(value, (str, int, bool)):
        raise ValueError(f"Unsupported value type for canonical JSON: {type(value).__name__}")


def canonical_json(value: Any, *, allow_floats: bool = False) -> bytes:
    """Serialize ``value`` in Milliframe's canonical UTF-8 JSON form.

    Keys are sorted by Unicode code point, indented by two spaces, with
    non-ASCII characters preserved and a single trailing newline.
    """
    _check_canonical_types(value, allow_floats=allow_floats)
    text = json.dumps(value, sort_keys=True, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    return text.encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    """Return ``sha256:<64-hex>`` for raw bytes."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    """Stream a file in 64 KiB chunks and return ``sha256:<64-hex>``."""
    hasher = hashlib.sha256()
    with Path(path).open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            hasher.update(chunk)
    return "sha256:" + hasher.hexdigest()


def _hash_bytes_or_path(source: bytes | str | Path) -> str:
    if isinstance(source, (bytes, bytearray, memoryview)):
        return sha256_bytes(bytes(source))
    return sha256_file(source)


def _bound_options(model_id: str, options: Any) -> Any:
    """One pack's options as a custody record binds them, by the engine's own rule.

    Every pack's options are bound as they came, except doc-redact's:

    * the terms it is asked to cut out (``deny_terms``) are bound by their number alone, ``{"count": n}``. A receipt
      proves how many terms were asked for and nothing of what they were;
    * every side of a box (``regions[].bbox_pt``) is bound as a number with a fraction, ``132`` as ``132.0``, so a
      request has one digest whichever way its host wrote a whole number.

    Binding what is bound changes nothing, so a request that lists its terms and a job that states their number bind
    alike.
    """
    if model_id != _DOC_REDACT or not isinstance(options, Mapping):
        return options
    bound = dict(options)
    terms = options.get("deny_terms")
    if isinstance(terms, (list, tuple)):
        bound["deny_terms"] = {"count": len(terms)}
    regions = options.get("regions")
    if isinstance(regions, (list, tuple)):
        bound["regions"] = [_bound_region(region) for region in regions]
    return bound


def _bound_region(region: Any) -> Any:
    sides = region.get("bbox_pt") if isinstance(region, Mapping) else None
    if not isinstance(sides, (list, tuple)):
        return region
    whole = [float(side) if isinstance(side, int) and not isinstance(side, bool) else side for side in sides]
    return {**region, "bbox_pt": whole}


def compute_params_sha256(
    models: Sequence[str],
    *,
    model_options: Mapping[str, Mapping[str, Any]] | None = None,
    output: str = "both",
    mode: str = "enforce",
) -> str:
    """Compute ``params_sha256``: the SHA-256 of the request a custody record binds.

    The request is ``{"models", "model_options", "output", "mode"}`` in canonical JSON: the packs in the order they
    ran, one options object for each of them and for no other (an empty one for a pack given none), the output asked
    for and the mode. Each pack's options are bound as the engine binds them. For doc-redact that means its terms by
    their number alone and the sides of its boxes as numbers with a fraction. Pass the options as you sent them, terms
    listed, or as a job states them, terms counted: both give the digest the engine signed. A self-hosted server binds
    ``output="json"`` for its JSON answer and ``"both"`` for an answer in parts. A job binds its own ``output`` in
    mode ``enforce``.
    """
    model_list = [str(m) for m in models]
    given = model_options if isinstance(model_options, Mapping) else {}
    options: dict[str, Any] = {}
    for model_id in model_list:
        bound = _bound_options(model_id, given.get(model_id))
        options[model_id] = dict(bound) if isinstance(bound, Mapping) else {}
    payload = {
        "models": model_list,
        "model_options": options,
        "output": output,
        "mode": mode,
    }
    return sha256_bytes(canonical_json(payload, allow_floats=True))


def compute_custody_digest(receipt: CustodyReceipt | Mapping[str, Any]) -> str:
    """Compute ``digest_sha256`` from a custody receipt's six bound members."""
    raw = receipt.raw if isinstance(receipt, CustodyReceipt) else dict(receipt)
    payload: dict[str, Any] = {"schema": CUSTODY_SCHEMA}
    for member in DIGEST_MEMBERS:
        payload[member] = raw.get(member)
    return sha256_bytes(canonical_json(payload, allow_floats=False))


def compute_event_result_sha256(event: InferenceEvent | Mapping[str, Any]) -> str:
    """Compute ``outputs_sha256.result`` for an inference event's deterministic result."""
    raw = event.raw if isinstance(event, InferenceEvent) else dict(event)
    deterministic = {
        "fused_verdict": raw.get("fused_verdict"),
        "ok": raw.get("ok"),
        "recommended_action": raw.get("recommended_action", None),
        "reason_codes": raw.get("reason_codes", []),
        "models": raw.get("models", {}),
        "model_versions": raw.get("model_versions", {}),
        "unavailable_modalities": raw.get("unavailable_modalities", []),
    }
    return sha256_bytes(canonical_json(deterministic, allow_floats=True))


def _extract_receipt_and_event(
    receipt_or_doc: CustodyReceipt | InferenceEvent | BatchJob | Mapping[str, Any],
    explicit_event: InferenceEvent | Mapping[str, Any] | None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    if isinstance(receipt_or_doc, CustodyReceipt):
        event_dict = (
            explicit_event.raw
            if isinstance(explicit_event, InferenceEvent)
            else (dict(explicit_event) if isinstance(explicit_event, Mapping) else None)
        )
        return dict(receipt_or_doc.raw), event_dict
    if isinstance(receipt_or_doc, InferenceEvent):
        receipt_dict = dict(receipt_or_doc.custody.raw) if receipt_or_doc.custody is not None else None
        event_dict = (
            explicit_event.raw
            if isinstance(explicit_event, InferenceEvent)
            else (dict(explicit_event) if isinstance(explicit_event, Mapping) else dict(receipt_or_doc.raw))
        )
        return receipt_dict, event_dict
    if isinstance(receipt_or_doc, BatchJob):
        receipt_dict = dict(receipt_or_doc.custody.raw) if receipt_or_doc.custody is not None else None
        event_dict = (
            explicit_event.raw
            if isinstance(explicit_event, InferenceEvent)
            else (dict(explicit_event) if isinstance(explicit_event, Mapping) else None)
        )
        return receipt_dict, event_dict
    if isinstance(receipt_or_doc, Mapping):
        doc = dict(receipt_or_doc)
        if "custody" in doc and "digest_sha256" not in doc:
            custody_obj = doc.get("custody")
            receipt_dict = dict(custody_obj) if isinstance(custody_obj, Mapping) else None
            if explicit_event is not None:
                event_dict = (
                    explicit_event.raw
                    if isinstance(explicit_event, InferenceEvent)
                    else dict(explicit_event)
                )
            elif "fused_verdict" in doc and "reason_codes" in doc:
                event_dict = doc
            else:
                event_dict = None
            return receipt_dict, event_dict
        event_dict = (
            explicit_event.raw
            if isinstance(explicit_event, InferenceEvent)
            else (dict(explicit_event) if isinstance(explicit_event, Mapping) else None)
        )
        return doc, event_dict
    return None, None


def _job_request(document: Any) -> tuple[list[str], Any, str] | None:
    """The request a job states and its receipt binds: its packs, their options, the output asked for. ``None`` for
    any other document. A job is told apart as the engine tells it: a ``job_id`` and a ``status``, no ``session_id``."""
    if isinstance(document, BatchJob):
        raw: Mapping[str, Any] = document.raw or {
            "models": list(document.models),
            "model_options": document.model_options,
            "output": document.output,
        }
    elif (
        isinstance(document, Mapping)
        and "job_id" in document
        and "status" in document
        and "session_id" not in document
        and "digest_sha256" not in document
    ):
        raw = document
    else:
        return None
    models = raw.get("models")
    output = raw.get("output")
    return (
        [model for model in models if isinstance(model, str)] if isinstance(models, (list, tuple)) else [],
        raw.get("model_options"),
        output if isinstance(output, str) else "both",
    )


def verify_custody_digest(
    receipt_or_doc: CustodyReceipt | InferenceEvent | BatchJob | Mapping[str, Any],
    *,
    input_file: str | Path | None = None,
    input_bytes: bytes | None = None,
    output_file: str | Path | None = None,
    output_bytes: bytes | None = None,
    outputs: Mapping[str, bytes | str | Path] | None = None,
    packs: Mapping[str, bytes | str | Path] | None = None,
    event: InferenceEvent | Mapping[str, Any] | None = None,
) -> CustodyVerification:
    """Verify a custody receipt's canonical SHA-256 digest, bindings, and optional files offline.

    Accepts a :class:`CustodyReceipt`, :class:`InferenceEvent`, :class:`BatchJob`,
    or raw dictionary. Recomputes ``digest_sha256`` from canonical JSON, checks
    cross-member bindings and signer structure, and hashes any supplied input,
    output, or pack files to confirm end-to-end integrity. A job's own request
    (its models, model_options and output, in mode ``enforce``) is held to
    ``params_sha256`` as well (``checked_files["request"]``): a receipt of another
    request is refused, whether the job states doc-redact's terms or their number.
    """
    receipt, event_dict = _extract_receipt_and_event(receipt_or_doc, event)
    if receipt is None:
        return CustodyVerification(
            ok=False,
            computed_digest=None,
            expected_digest=None,
            problems=("Document does not contain a custody receipt.",),
        )

    problems: list[str] = []
    checked_files: dict[str, bool] = {}

    expected_digest = receipt.get("digest_sha256")
    if not isinstance(expected_digest, str) or not _SHA256_RE.match(expected_digest):
        problems.append("digest_sha256 is missing or not a valid sha256:<64-hex> digest.")
        expected_digest = None

    for req_hash in ("input_sha256", "params_sha256"):
        val = receipt.get(req_hash)
        if not isinstance(val, str) or not _SHA256_RE.match(val):
            problems.append(f"{req_hash} is missing or not a valid sha256:<64-hex> digest.")

    out_sha = receipt.get("output_sha256")
    if out_sha is not None and (not isinstance(out_sha, str) or not _SHA256_RE.match(out_sha)):
        problems.append("output_sha256 must be null or a valid sha256:<64-hex> digest.")

    bundles = receipt.get("bundle_sha256s")
    pipelines = receipt.get("pipeline_sha256s")
    if not isinstance(bundles, dict) or not bundles:
        problems.append("bundle_sha256s must be a non-empty object.")
    else:
        for model_id, digest_val in bundles.items():
            if not isinstance(digest_val, str) or not _SHA256_RE.match(digest_val):
                problems.append(f"bundle_sha256s[{model_id!r}] is not a valid sha256 digest.")

    if not isinstance(pipelines, dict) or not pipelines:
        problems.append("pipeline_sha256s must be a non-empty object.")
    else:
        for model_id, digest_val in pipelines.items():
            if not isinstance(digest_val, str) or not _SHA256_RE.match(digest_val):
                problems.append(f"pipeline_sha256s[{model_id!r}] is not a valid sha256 digest.")

    if isinstance(bundles, dict) and isinstance(pipelines, dict) and set(bundles) != set(pipelines):
        problems.append("bundle_sha256s and pipeline_sha256s do not name the same packs.")

    outputs_map = receipt.get("outputs_sha256")
    if outputs_map is not None:
        if not isinstance(outputs_map, dict) or not outputs_map:
            problems.append("outputs_sha256 must be null or a non-empty object.")
        else:
            for label, digest_val in outputs_map.items():
                if not isinstance(digest_val, str) or not _SHA256_RE.match(digest_val):
                    problems.append(f"outputs_sha256[{label!r}] is not a valid sha256 digest.")
            if MEDIA_OUTPUT_KEY in outputs_map and outputs_map[MEDIA_OUTPUT_KEY] != out_sha:
                problems.append("outputs_sha256.output_media does not match output_sha256.")

    # Structural signer metadata validation (without embedding private cryptographic algorithm names).
    signer_kind = receipt.get("signer_kind")
    signing_key_id = receipt.get("signing_key_id")
    signature = receipt.get("signature")
    signed_at_utc = receipt.get("signed_at_utc")
    if not isinstance(signer_kind, str) or not signer_kind:
        problems.append("signer_kind is missing or invalid.")
    elif signer_kind == "none":
        if signing_key_id is not None or signature is not None or signed_at_utc is not None:
            problems.append("Unsigned receipt (signer_kind='none') must have null signing_key_id, signature, and signed_at_utc.")
    else:
        if not isinstance(signing_key_id, str) or not _KEY_ID_RE.match(signing_key_id):
            problems.append("Signed receipt has missing or malformed signing_key_id.")
        else:
            if signer_kind.startswith("milliframe_cloud_") and not signing_key_id.startswith("rcpt-key-"):
                problems.append("Cloud-signed receipt must use a key ID with prefix 'rcpt-key-'.")
            if signer_kind.startswith("customer_") and signing_key_id.startswith(_RESERVED_KEY_PREFIXES):
                problems.append("Customer-signed receipt must not use a reserved Milliframe key ID prefix.")
        if not isinstance(signature, str) or not _SIGNATURE_B64_RE.match(signature):
            problems.append("Signed receipt has missing or malformed padded base64 signature.")
        if not isinstance(signed_at_utc, str) or not _UTC_SECONDS_RE.match(signed_at_utc):
            problems.append("Signed receipt has missing or malformed signed_at_utc timestamp.")

    computed_digest: str | None = None
    try:
        computed_digest = compute_custody_digest(receipt)
    except ValueError as err:
        problems.append(f"Could not canonicalize custody payload: {err}")

    if computed_digest is not None and expected_digest is not None:
        if not hmac.compare_digest(computed_digest, expected_digest):
            problems.append(
                f"digest_sha256 mismatch: expected {expected_digest}, computed {computed_digest}."
            )

    request = _job_request(receipt_or_doc)
    stated_params = receipt.get("params_sha256")
    if request is not None and isinstance(stated_params, str) and _SHA256_RE.match(stated_params):
        # As the engine's verifier holds a job: the receipt names the job's packs and binds the job's own request.
        job_models, job_options, job_output = request
        held = True
        for member, stated_packs in (("bundle_sha256s", bundles), ("pipeline_sha256s", pipelines)):
            if isinstance(stated_packs, dict) and set(stated_packs) != set(job_models):
                held = False
                problems.append(f"{member} names {sorted(stated_packs)}, and the job's models are {job_models}.")
        try:
            wanted = compute_params_sha256(job_models, model_options=job_options, output=job_output, mode=_JOB_MODE)
        except (TypeError, ValueError, OverflowError) as err:
            held = False
            problems.append(f"The job's request has no canonical form: {err}")
        else:
            if not hmac.compare_digest(wanted, stated_params):
                # No digest is printed: one taken over a request that states its terms in a shape no rule binds
                # would be a digest of those terms.
                held = False
                problems.append(
                    "params_sha256 is not the hash of the job's own request (its models, model_options, output and "
                    "mode enforce)."
                )
        checked_files["request"] = held

    if input_file is not None and input_bytes is not None:
        problems.append("Provide either input_file or input_bytes, not both.")
    elif input_file is not None or input_bytes is not None:
        actual = _hash_bytes_or_path(input_bytes if input_bytes is not None else input_file)  # type: ignore[arg-type]
        matched = isinstance(receipt.get("input_sha256"), str) and hmac.compare_digest(actual, receipt["input_sha256"])
        checked_files["input"] = matched
        if not matched:
            problems.append(f"Input SHA-256 mismatch: file hashed to {actual}.")

    if output_file is not None and output_bytes is not None:
        problems.append("Provide either output_file or output_bytes, not both.")
    elif output_file is not None or output_bytes is not None:
        actual = _hash_bytes_or_path(output_bytes if output_bytes is not None else output_file)  # type: ignore[arg-type]
        matched = isinstance(out_sha, str) and hmac.compare_digest(actual, out_sha)
        checked_files["output_media"] = matched
        if not matched:
            problems.append(f"Output SHA-256 mismatch: file hashed to {actual}.")

    if outputs:
        for label, source in outputs.items():
            actual = _hash_bytes_or_path(source)
            expected_item = outputs_map.get(label) if isinstance(outputs_map, dict) else None
            matched = isinstance(expected_item, str) and hmac.compare_digest(actual, expected_item)
            checked_files[f"output:{label}"] = matched
            if not matched:
                problems.append(f"Output {label!r} SHA-256 mismatch: hashed to {actual}.")

    if packs:
        for model_id, source in packs.items():
            actual = _hash_bytes_or_path(source)
            expected_pack = bundles.get(model_id) if isinstance(bundles, dict) else None
            matched = isinstance(expected_pack, str) and hmac.compare_digest(actual, expected_pack)
            checked_files[f"pack:{model_id}"] = matched
            if not matched:
                problems.append(f"Pack {model_id!r} SHA-256 mismatch: hashed to {actual}.")

    if event_dict is not None and isinstance(outputs_map, dict) and RESULT_OUTPUT_KEY in outputs_map:
        expected_result = outputs_map[RESULT_OUTPUT_KEY]
        actual_result = compute_event_result_sha256(event_dict)
        matched = isinstance(expected_result, str) and hmac.compare_digest(actual_result, expected_result)
        checked_files["result"] = matched
        if not matched:
            problems.append(
                f"Event deterministic result SHA-256 mismatch: expected {expected_result}, computed {actual_result}."
            )

    return CustodyVerification(
        ok=len(problems) == 0,
        computed_digest=computed_digest,
        expected_digest=expected_digest,
        problems=tuple(problems),
        checked_files=checked_files,
    )


def verify_webhook_signature(
    payload: bytes | str,
    signature: str,
    timestamp: str | int,
    secret: str,
    *,
    tolerance_sec: int | None = 300,
    now: float | None = None,
) -> bool:
    """Verify a Milliframe webhook ``X-Milliframe-Signature`` header in constant time.

    Computes hex HMAC-SHA256 over ``"<timestamp>." + raw_payload_bytes`` using the
    organization's webhook secret and optionally enforces replay-window tolerance.
    """
    if not isinstance(secret, str) or not secret:
        return False
    if not isinstance(signature, str):
        return False
    sig_clean = signature.strip().lower()
    if not _HEX_64_RE.match(sig_clean):
        return False

    if isinstance(timestamp, bool):
        return False
    if isinstance(timestamp, int):
        ts_int = timestamp
        ts_str = str(timestamp)
    elif isinstance(timestamp, str):
        ts_str = timestamp.strip()
        if not ts_str or not ts_str.lstrip("-").isdigit():
            return False
        ts_int = int(ts_str)
    else:
        return False

    if tolerance_sec is not None:
        if tolerance_sec < 0:
            return False
        current = time.time() if now is None else float(now)
        if abs(current - ts_int) > tolerance_sec:
            return False

    raw_bytes = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
    signed_input = ts_str.encode("ascii") + b"." + raw_bytes
    expected = hmac.new(secret.encode("utf-8"), signed_input, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig_clean)


def verify_webhook_headers(
    payload: bytes | str,
    headers: Mapping[str, str],
    secret: str,
    *,
    tolerance_sec: int | None = 300,
    now: float | None = None,
) -> bool:
    """Extract ``X-Milliframe-Signature`` and ``X-Milliframe-Timestamp`` and verify."""
    lowered = {k.lower(): v for k, v in headers.items()}
    sig = lowered.get("x-milliframe-signature")
    ts = lowered.get("x-milliframe-timestamp")
    if sig is None or ts is None:
        return False
    return verify_webhook_signature(
        payload,
        sig,
        ts,
        secret,
        tolerance_sec=tolerance_sec,
        now=now,
    )
