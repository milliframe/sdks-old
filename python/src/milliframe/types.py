"""Typed data models for the Milliframe Python SDK."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from .errors import ValidationError

_MODEL_ID_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
_VERSION_RE = re.compile(r"^(latest-stable|[0-9]{4}\.[0-9]{2}(\.[0-9]+)?)$")
_VALID_MODES = ("enforce", "shadow")
_VALID_OUTPUTS = ("media", "json", "both")
_VALID_MEDIA_KINDS = ("video", "audio", "image", "document")


def _require_dict(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"Expected JSON object for {label}.")
    return value


def _str_or_none(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _int_or_none(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    return value if isinstance(value, int) else None


def _float_or_none(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    return None


def _str_dict_or_none(value: Any) -> dict[str, str] | None:
    if not isinstance(value, dict):
        return None
    return {str(k): str(v) for k, v in value.items()}


def normalize_models(
    *,
    model: str | None = None,
    models: Sequence[str] | None = None,
    model_versions: Mapping[str, str] | None = None,
    default_model: str | None = None,
) -> tuple[list[str], dict[str, str] | None]:
    """Normalize ``model`` / ``models`` and inline ``model@version`` pins.

    Supports both single-model shorthand (``model="pii-video@2027.01"``) and
    stacked models (``models=["pii-video", "pii-audio"]``).
    """
    if model is not None and models is not None:
        raise ValidationError(
            "Pass either 'model' or 'models', not both.",
            code="invalid_request",
        )
    if models is not None:
        if isinstance(models, (str, bytes)):
            raise ValidationError(
                "'models' must be a sequence of model IDs, not a single string; use 'model=' instead.",
                code="invalid_request",
            )
        raw_list = list(models)
    elif model is not None:
        raw_list = [model]
    elif default_model is not None:
        raw_list = [default_model]
    else:
        raise ValidationError("At least one model must be specified.", code="invalid_request")

    if not 1 <= len(raw_list) <= 32:
        raise ValidationError("models must contain between 1 and 32 model IDs.", code="invalid_request")

    versions: dict[str, str] = {}
    if model_versions is not None:
        if not isinstance(model_versions, Mapping):
            raise ValidationError("model_versions must be a mapping of model_id -> version.", code="invalid_request")
        for key, value in model_versions.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise ValidationError("model_versions keys and values must be strings.", code="invalid_request")
            versions[key] = value

    resolved_models: list[str] = []
    seen: set[str] = set()
    for entry in raw_list:
        if not isinstance(entry, str) or not entry.strip():
            raise ValidationError("Each model entry must be a non-empty string.", code="invalid_request")
        model_id, sep, inline_ver = entry.strip().partition("@")
        if not _MODEL_ID_RE.match(model_id) or len(model_id) > 40:
            raise ValidationError(
                f"Invalid model ID {model_id!r}: expected kebab-case lowercase letters and digits.",
                code="invalid_request",
            )
        if model_id in seen:
            raise ValidationError(f"Duplicate model ID {model_id!r} in models.", code="invalid_request")
        seen.add(model_id)
        resolved_models.append(model_id)
        if sep:
            if not inline_ver or not _VERSION_RE.match(inline_ver):
                raise ValidationError(
                    f"Invalid version pin {inline_ver!r} for model {model_id!r} (expected YYYY.MM[.PATCH] or 'latest-stable').",
                    code="invalid_request",
                )
            if model_id in versions and versions[model_id] != inline_ver:
                raise ValidationError(
                    f"Conflicting version pins for {model_id!r}: {inline_ver!r} vs {versions[model_id]!r}.",
                    code="invalid_request",
                )
            versions[model_id] = inline_ver

    for key, value in versions.items():
        if key not in seen:
            raise ValidationError(
                f"model_versions references {key!r}, which is not in models.",
                code="invalid_request",
            )
        if not _VERSION_RE.match(value):
            raise ValidationError(
                f"Invalid version pin {value!r} for model {key!r} (expected YYYY.MM[.PATCH] or 'latest-stable').",
                code="invalid_request",
            )

    return resolved_models, (versions if versions else None)


def validate_mode(mode: str) -> str:
    if mode not in _VALID_MODES:
        raise ValidationError(f"mode must be one of {', '.join(_VALID_MODES)}, got {mode!r}.", code="invalid_request")
    return mode


def validate_output(output: str) -> str:
    if output not in _VALID_OUTPUTS:
        raise ValidationError(
            f"output must be one of {', '.join(_VALID_OUTPUTS)}, got {output!r}.",
            code="invalid_request",
        )
    return output


def validate_media_kind(media_kind: str) -> str:
    if media_kind not in _VALID_MEDIA_KINDS:
        raise ValidationError(
            f"media_kind must be one of {', '.join(_VALID_MEDIA_KINDS)}, got {media_kind!r}.",
            code="invalid_request",
        )
    return media_kind


@dataclass(frozen=True)
class Status:
    """What the Milliframe API or self-hosted server says about itself."""

    #: ``"not_open"`` until the hosted API opens, ``"ok"`` once ready.
    status: str
    #: Human-readable status summary.
    message: str
    #: Mounted models reported by a self-hosted server (``model_id -> version``).
    models: dict[str, str] | None = field(default=None, compare=False)
    #: Execution boundary reported by a self-hosted server (e.g. ``"self_hosted_container"``).
    delivery_mode: str | None = field(default=None, compare=False)
    #: Engine bundle release tag reported by a self-hosted server.
    engine_bundle: str | None = field(default=None, compare=False)
    #: Full SHA-256 digest of the engine bundle reported by a self-hosted server.
    engine_bundle_hash: str | None = field(default=None, compare=False)
    #: Active offline license summary when reported by a self-hosted server.
    license: dict[str, Any] | None = field(default=None, compare=False)
    #: Custody receipt signing mode reported by a self-hosted server.
    receipts: str | None = field(default=None, compare=False)
    #: Whether development test keys are enabled on a self-hosted server.
    dev_keys: bool | None = field(default=None, compare=False)
    #: Original decoded JSON object.
    raw: dict[str, Any] = field(default_factory=dict, compare=False, repr=False)

    @property
    def open(self) -> bool:
        """True once the endpoint can serve analysis requests."""
        return self.status == "ok"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], *, require_message: bool = True) -> Status:
        if not isinstance(data, Mapping) or not isinstance(data.get("status"), str):
            raise ValueError("Missing 'status' string.")
        raw_message = data.get("message")
        if require_message and not isinstance(raw_message, str):
            raise ValueError("Missing 'message' string.")
        message = raw_message if isinstance(raw_message, str) else ""
        return cls(
            status=data["status"],
            message=message,
            models=_str_dict_or_none(data.get("models")),
            delivery_mode=_str_or_none(data.get("delivery_mode")),
            engine_bundle=_str_or_none(data.get("engine_bundle")),
            engine_bundle_hash=_str_or_none(data.get("engine_bundle_hash")),
            license=dict(data["license"]) if isinstance(data.get("license"), dict) else None,
            receipts=_str_or_none(data.get("receipts")),
            dev_keys=data["dev_keys"] if isinstance(data.get("dev_keys"), bool) else None,
            raw=dict(data),
        )


#: Alias for :class:`Status`.
StatusResult = Status


@dataclass(frozen=True)
class ReasonCode:
    """Structured diagnostic or finding code emitted inside an :class:`InferenceEvent`."""

    code: str
    layer: str
    severity: str
    confidence: float
    model_id: str | None = None
    evidence: dict[str, Any] | None = None
    raw: dict[str, Any] = field(default_factory=dict, compare=False, repr=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ReasonCode:
        obj = _require_dict(dict(data), "ReasonCode")
        return cls(
            code=str(obj["code"]),
            layer=str(obj["layer"]),
            severity=str(obj["severity"]),
            confidence=float(obj["confidence"]),
            model_id=_str_or_none(obj.get("model_id")),
            evidence=dict(obj["evidence"]) if isinstance(obj.get("evidence"), dict) else None,
            raw=obj,
        )


@dataclass(frozen=True)
class UsableSpan:
    """Time span with media quality flags reported during video/audio analysis."""

    start_ms: int
    end_ms: int
    usable: bool
    flags: tuple[str, ...] = ()
    raw: dict[str, Any] = field(default_factory=dict, compare=False, repr=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> UsableSpan:
        obj = _require_dict(dict(data), "UsableSpan")
        raw_flags = obj.get("flags") or []
        return cls(
            start_ms=int(obj["start_ms"]),
            end_ms=int(obj["end_ms"]),
            usable=bool(obj["usable"]),
            flags=tuple(str(f) for f in raw_flags),
            raw=obj,
        )


@dataclass(frozen=True)
class EventArtifacts:
    """Artifact URIs attached to an :class:`InferenceEvent`."""

    output_media_url: str | None = None
    output_media_urls: dict[str, str] | None = None
    audit_certificate_url: str | None = None
    raw: dict[str, Any] = field(default_factory=dict, compare=False, repr=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EventArtifacts:
        obj = _require_dict(dict(data), "EventArtifacts")
        return cls(
            output_media_url=_str_or_none(obj.get("output_media_url")),
            output_media_urls=_str_dict_or_none(obj.get("output_media_urls")),
            audit_certificate_url=_str_or_none(obj.get("audit_certificate_url")),
            raw=obj,
        )


@dataclass(frozen=True)
class CustodyReceipt:
    """Chain-of-custody receipt binding input, outputs, packs, pipeline, and request parameters."""

    digest_sha256: str
    input_sha256: str
    output_sha256: str | None
    outputs_sha256: dict[str, str] | None
    bundle_sha256s: dict[str, str]
    pipeline_sha256s: dict[str, str]
    params_sha256: str
    signer_kind: str
    signing_key_id: str | None
    signature: str | None
    signed_at_utc: str | None
    raw: dict[str, Any] = field(default_factory=dict, compare=False, repr=False)

    @property
    def is_signed(self) -> bool:
        """True when the receipt carries a cryptographic signature."""
        return self.signer_kind != "none" and self.signature is not None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CustodyReceipt:
        obj = _require_dict(dict(data), "CustodyReceipt")
        return cls(
            digest_sha256=str(obj["digest_sha256"]),
            input_sha256=str(obj["input_sha256"]),
            output_sha256=_str_or_none(obj.get("output_sha256")),
            outputs_sha256=_str_dict_or_none(obj.get("outputs_sha256")),
            bundle_sha256s=_str_dict_or_none(obj.get("bundle_sha256s")) or {},
            pipeline_sha256s=_str_dict_or_none(obj.get("pipeline_sha256s")) or {},
            params_sha256=str(obj["params_sha256"]),
            signer_kind=str(obj["signer_kind"]),
            signing_key_id=_str_or_none(obj.get("signing_key_id")),
            signature=_str_or_none(obj.get("signature")),
            signed_at_utc=_str_or_none(obj.get("signed_at_utc")),
            raw=obj,
        )


@dataclass(frozen=True)
class InferenceEvent:
    """Canonical deterministic analysis result returned by Milliframe runtimes."""

    schema_version: str
    session_id: str
    delivery_mode: str
    mode: str
    runtime_ms: float
    engine_bundle: str
    engine_bundle_hash: str
    model_versions: dict[str, str]
    models: dict[str, dict[str, Any]]
    ok: bool
    fused_verdict: str
    reason_codes: tuple[ReasonCode, ...]
    job_id: str | None = None
    pts_ms: int | None = None
    unavailable_modalities: tuple[str, ...] = ()
    usable_spans: tuple[UsableSpan, ...] | None = None
    recommended_action: str | None = None
    artifacts: EventArtifacts | None = None
    custody: CustodyReceipt | None = None
    raw: dict[str, Any] = field(default_factory=dict, compare=False, repr=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> InferenceEvent:
        obj = _require_dict(dict(data), "InferenceEvent")
        raw_codes = obj.get("reason_codes") or []
        raw_spans = obj.get("usable_spans")
        raw_models = obj.get("models")
        models_map = (
            {str(k): dict(v) if isinstance(v, Mapping) else {"value": v} for k, v in raw_models.items()}
            if isinstance(raw_models, Mapping)
            else {}
        )
        return cls(
            schema_version=str(obj["schema_version"]),
            session_id=str(obj["session_id"]),
            delivery_mode=str(obj["delivery_mode"]),
            mode=str(obj["mode"]),
            runtime_ms=float(obj["runtime_ms"]),
            engine_bundle=str(obj["engine_bundle"]),
            engine_bundle_hash=str(obj["engine_bundle_hash"]),
            model_versions=_str_dict_or_none(obj.get("model_versions")) or {},
            models=models_map,
            ok=bool(obj["ok"]),
            fused_verdict=str(obj["fused_verdict"]),
            reason_codes=tuple(ReasonCode.from_dict(item) for item in raw_codes),
            job_id=_str_or_none(obj.get("job_id")),
            pts_ms=_int_or_none(obj.get("pts_ms")),
            unavailable_modalities=tuple(str(m) for m in (obj.get("unavailable_modalities") or ())),
            usable_spans=(
                tuple(UsableSpan.from_dict(s) for s in raw_spans)
                if isinstance(raw_spans, list)
                else None
            ),
            recommended_action=_str_or_none(obj.get("recommended_action")),
            artifacts=(
                EventArtifacts.from_dict(obj["artifacts"])
                if isinstance(obj.get("artifacts"), Mapping)
                else None
            ),
            custody=(
                CustodyReceipt.from_dict(obj["custody"])
                if isinstance(obj.get("custody"), Mapping)
                else None
            ),
            raw=obj,
        )


@dataclass(frozen=True)
class Payload:
    """What a pack handed on in place of its input, as a runtime handed it back: doc-redact's redacted PDF,
    agent-payload-cdr's sanitized message. Its SHA-256 was checked against the event's custody record before it got here.
    """

    #: The name its digest goes by under ``custody.outputs_sha256``: ``redacted_pdf``, ``sanitized_payload``.
    name: str
    #: The file name the runtime gave it (``redacted.pdf``, ``sanitized``), where it gave one.
    filename: str | None
    #: Its media type as the runtime stated it (``application/pdf``, ``application/json``, ``text/plain; charset=utf-8``).
    content_type: str
    #: ``sha256:<64 hex>`` of ``data``: the digest the event binds it by.
    sha256: str
    data: bytes = field(repr=False)


@dataclass(frozen=True)
class Analysis:
    """A self-hosted server's answer when asked for the payload as well (``analyze(..., payload=True)``): the event, and
    the payload a pack handed on in place of the input, held to the event's custody record. ``payload`` is ``None``
    exactly when the event binds none: a pack that answers in JSON alone, or a run that handed nothing on.
    """

    event: InferenceEvent
    payload: Payload | None = None


@dataclass(frozen=True)
class UploadTarget:
    """Presigned direct-to-storage upload link returned by ``POST /v1/uploads``."""

    upload_id: str
    upload_url: str
    upload_method: str
    upload_headers: dict[str, str]
    upload_expires_in_sec: int
    source_uri: str
    raw: dict[str, Any] = field(default_factory=dict, compare=False, repr=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> UploadTarget:
        obj = _require_dict(dict(data), "UploadTarget")
        return cls(
            upload_id=str(obj["upload_id"]),
            upload_url=str(obj["upload_url"]),
            upload_method=str(obj.get("upload_method", "PUT")),
            upload_headers=_str_dict_or_none(obj.get("upload_headers")) or {},
            upload_expires_in_sec=int(obj["upload_expires_in_sec"]),
            source_uri=str(obj["source_uri"]),
            raw=obj,
        )


@dataclass(frozen=True)
class JobBilling:
    """Metered Cloud billing summary for a completed batch job."""

    billing_unit: str
    billable_units: float
    media_duration_sec: float | None
    chunks_processed: int | None
    source_fps: float | None
    billed_usd: float
    raw: dict[str, Any] = field(default_factory=dict, compare=False, repr=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> JobBilling:
        obj = _require_dict(dict(data), "JobBilling")
        return cls(
            billing_unit=str(obj["billing_unit"]),
            billable_units=float(obj["billable_units"]),
            media_duration_sec=_float_or_none(obj.get("media_duration_sec")),
            chunks_processed=_int_or_none(obj.get("chunks_processed")),
            source_fps=_float_or_none(obj.get("source_fps")),
            billed_usd=float(obj["billed_usd"]),
            raw=obj,
        )


@dataclass(frozen=True)
class JobArtifacts:
    """Downloadable output artifact URIs for a completed batch job."""

    events_jsonl_url: str | None = None
    output_media_url: str | None = None
    output_media_urls: dict[str, str] | None = None
    structured_urls: dict[str, str] | None = None
    audit_certificate_url: str | None = None
    raw: dict[str, Any] = field(default_factory=dict, compare=False, repr=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> JobArtifacts:
        obj = _require_dict(dict(data), "JobArtifacts")
        return cls(
            events_jsonl_url=_str_or_none(obj.get("events_jsonl_url")),
            output_media_url=_str_or_none(obj.get("output_media_url")),
            output_media_urls=_str_dict_or_none(obj.get("output_media_urls")),
            structured_urls=_str_dict_or_none(obj.get("structured_urls")),
            audit_certificate_url=_str_or_none(obj.get("audit_certificate_url")),
            raw=obj,
        )


@dataclass(frozen=True)
class JobError:
    """Structured failure information on a failed batch job."""

    code: str
    message: str
    retryable: bool = False
    raw: dict[str, Any] = field(default_factory=dict, compare=False, repr=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> JobError:
        obj = _require_dict(dict(data), "JobError")
        return cls(
            code=str(obj["code"]),
            message=str(obj["message"]),
            retryable=bool(obj.get("retryable", False)),
            raw=obj,
        )


@dataclass(frozen=True)
class BatchJob:
    """Async batch job returned by ``POST /v1/analyze`` and ``GET /v1/jobs/{job_id}``."""

    schema_version: str
    job_id: str
    status: str
    delivery_mode: str
    source_uri: str
    media_kind: str
    models: tuple[str, ...]
    chunk_sec: int | None
    output_ttl_sec: int
    created_at_utc: str
    preset: str | None = None
    model_versions: dict[str, str] | None = None
    resolved_model_versions: dict[str, str] | None = None
    output: str = "both"
    model_options: dict[str, Any] | None = None
    webhook_url: str | None = None
    completed_at_utc: str | None = None
    expires_at_utc: str | None = None
    billing: JobBilling | None = None
    artifacts: JobArtifacts | None = None
    custody: CustodyReceipt | None = None
    error: JobError | None = None
    funding: str | None = None
    watermark: bool | None = None
    max_duration_sec: int | None = None
    raw: dict[str, Any] = field(default_factory=dict, compare=False, repr=False)

    @property
    def is_terminal(self) -> bool:
        """True once the job is ``completed``, ``failed``, or ``expired``."""
        return self.status in ("completed", "failed", "expired")

    @property
    def is_succeeded(self) -> bool:
        """True when the job completed successfully."""
        return self.status == "completed"

    @property
    def is_failed(self) -> bool:
        """True when the job ended in failure."""
        return self.status == "failed"

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any],
        *,
        envelope: Mapping[str, Any] | None = None,
    ) -> BatchJob:
        obj = _require_dict(dict(data), "BatchJob")
        env = dict(envelope) if envelope is not None else {}
        return cls(
            schema_version=str(obj["schema_version"]),
            job_id=str(obj["job_id"]),
            status=str(obj["status"]),
            delivery_mode=str(obj["delivery_mode"]),
            source_uri=str(obj["source_uri"]),
            media_kind=str(obj["media_kind"]),
            models=tuple(str(m) for m in obj["models"]),
            chunk_sec=_int_or_none(obj.get("chunk_sec")),
            output_ttl_sec=int(obj["output_ttl_sec"]),
            created_at_utc=str(obj["created_at_utc"]),
            preset=_str_or_none(obj.get("preset")),
            model_versions=_str_dict_or_none(obj.get("model_versions")),
            resolved_model_versions=_str_dict_or_none(obj.get("resolved_model_versions")),
            output=str(obj.get("output", "both")),
            model_options=dict(obj["model_options"]) if isinstance(obj.get("model_options"), Mapping) else None,
            webhook_url=_str_or_none(obj.get("webhook_url")),
            completed_at_utc=_str_or_none(obj.get("completed_at_utc")),
            expires_at_utc=_str_or_none(obj.get("expires_at_utc")),
            billing=JobBilling.from_dict(obj["billing"]) if isinstance(obj.get("billing"), Mapping) else None,
            artifacts=JobArtifacts.from_dict(obj["artifacts"]) if isinstance(obj.get("artifacts"), Mapping) else None,
            custody=CustodyReceipt.from_dict(obj["custody"]) if isinstance(obj.get("custody"), Mapping) else None,
            error=JobError.from_dict(obj["error"]) if isinstance(obj.get("error"), Mapping) else None,
            funding=_str_or_none(env.get("funding")),
            watermark=env["watermark"] if isinstance(env.get("watermark"), bool) else None,
            max_duration_sec=_int_or_none(env.get("max_duration_sec")),
            raw=obj,
        )


@dataclass(frozen=True)
class CustodyVerification:
    """Result of offline custody digest and artifact hash verification."""

    ok: bool
    computed_digest: str | None
    expected_digest: str | None
    problems: tuple[str, ...] = ()
    checked_files: dict[str, bool] = field(default_factory=dict)
