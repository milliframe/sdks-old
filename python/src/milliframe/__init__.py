"""Official Apache-2.0 Python client for Milliframe.

Supports hosted Cloud API batch workflows, self-hosted ``--network=none``
container servers, pluggable local Nano runtimes, webhook HMAC verification,
and offline chain-of-custody SHA-256 verification with zero core runtime
dependencies.
"""

from __future__ import annotations

from ._version import BASE_URL, LOCAL_SERVER_URL, USER_AGENT, __version__
from .client import Client, status
from .errors import (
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
)
from .local import LocalNanoBackend, OnnxNanoBackend, SubprocessMfBackend
from .types import (
    Analysis,
    BatchJob,
    CustodyReceipt,
    CustodyVerification,
    EventArtifacts,
    InferenceEvent,
    JobArtifacts,
    JobBilling,
    JobError,
    Payload,
    ReasonCode,
    Status,
    StatusResult,
    UploadTarget,
    UsableSpan,
)
from .verification import (
    canonical_json,
    compute_custody_digest,
    compute_event_result_sha256,
    compute_params_sha256,
    sha256_bytes,
    sha256_file,
    verify_custody_digest,
    verify_webhook_headers,
    verify_webhook_signature,
)

__all__ = [
    "Analysis",
    "ApiError",
    "AuthenticationError",
    "BASE_URL",
    "BatchJob",
    "Client",
    "ConflictError",
    "CustodyReceipt",
    "CustodyVerification",
    "EventArtifacts",
    "InferenceEvent",
    "JobArtifacts",
    "JobBilling",
    "JobError",
    "JobTimeoutError",
    "LOCAL_SERVER_URL",
    "LocalNanoBackend",
    "LocalRuntimeError",
    "MilliframeError",
    "NotFoundError",
    "OnnxNanoBackend",
    "Payload",
    "PaymentRequiredError",
    "PermissionDeniedError",
    "RateLimitError",
    "ReasonCode",
    "ServiceUnavailableError",
    "Status",
    "StatusResult",
    "SubprocessMfBackend",
    "USER_AGENT",
    "UploadTarget",
    "UsableSpan",
    "ValidationError",
    "VerificationError",
    "__version__",
    "canonical_json",
    "compute_custody_digest",
    "compute_event_result_sha256",
    "compute_params_sha256",
    "sha256_bytes",
    "sha256_file",
    "status",
    "verify_custody_digest",
    "verify_webhook_headers",
    "verify_webhook_signature",
]
