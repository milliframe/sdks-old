"""Typed exception hierarchy for the Milliframe Python SDK."""

from __future__ import annotations

import email.utils
import json
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence


class MilliframeError(Exception):
    """Base error raised by the Milliframe SDK.

    Every network, protocol, API, verification, timeout, or local-runtime error
    raised by this package subclasses :class:`MilliframeError`.
    """


class ApiError(MilliframeError):
    """Structured error returned by the Milliframe Cloud API or a self-hosted server."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        code: str | None = None,
        reasons: Sequence[str] = (),
        extra: Mapping[str, Any] | None = None,
        body: Any = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code
        self.reasons: tuple[str, ...] = tuple(reasons)
        self.extra: dict[str, Any] = dict(extra) if extra else {}
        self.body = body


class AuthenticationError(ApiError):
    """Raised on HTTP 401 when the API key is missing, invalid, or revoked."""


class PaymentRequiredError(ApiError):
    """Raised on HTTP 402 when available credit or billing status blocks a job."""


class PermissionDeniedError(ApiError):
    """Raised on HTTP 403 when the account lacks permission or terms acceptance."""


class NotFoundError(ApiError):
    """Raised on HTTP 404 when the requested job, receipt, or resource does not exist."""


class ConflictError(ApiError):
    """Raised on HTTP 409 on state conflicts (unavailable model, reused idempotency key)."""


class ValidationError(ApiError):
    """Raised on HTTP 400/422 or invalid client arguments."""


class RateLimitError(ApiError):
    """Raised on HTTP 429 when concurrency caps or rate/sandbox quotas are exceeded."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = 429,
        code: str | None = None,
        reasons: Sequence[str] = (),
        extra: Mapping[str, Any] | None = None,
        body: Any = None,
        retry_after: float | None = None,
    ) -> None:
        super().__init__(
            message,
            status_code=status_code,
            code=code,
            reasons=reasons,
            extra=extra,
            body=body,
        )
        self.retry_after = retry_after


class ServiceUnavailableError(ApiError):
    """Raised on HTTP 503. ``code == "not_open"``: the hosted API is not open yet (``status()`` says the
    same), and asking again changes nothing until it opens; any other code is a passing outage."""


class LocalRuntimeError(MilliframeError):
    """Raised when local Nano execution fails or optional local runtime tools are unavailable."""


class JobTimeoutError(MilliframeError):
    """Raised when polling a batch job exceeds the caller's timeout."""


class VerificationError(MilliframeError):
    """Raised when an answer does not hold to its own custody record, and is never returned.

    ``analyze(..., payload=True)`` raises it for a payload whose SHA-256 is not the one the event binds, a payload the
    event binds and the runtime did not hand back, a part the event binds nothing under, an event whose own digests do
    not hold, or an event about other bytes than the input sent. ``problems`` lists every reason.
    """

    def __init__(self, message: str, *, problems: Sequence[str] = ()) -> None:
        super().__init__(message)
        self.message = message
        self.problems: tuple[str, ...] = tuple(problems)


def _parse_retry_after(headers: Mapping[str, str] | None) -> float | None:
    if not headers:
        return None
    raw_value: str | None = None
    for key, value in headers.items():
        if key.lower() == "retry-after":
            raw_value = value.strip()
            break
    if not raw_value:
        return None
    try:
        seconds = float(raw_value)
        return max(0.0, seconds)
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(raw_value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = (dt - datetime.now(timezone.utc)).total_seconds()
        return max(0.0, delta)
    except (TypeError, ValueError):
        return None


def _extract_reasons(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value if item is not None]


def api_error_from_response(
    status_code: int,
    raw_body: bytes,
    *,
    url: str,
    headers: Mapping[str, str] | None = None,
) -> ApiError:
    """Parse an HTTP error response from either Cloud API or self-hosted server."""
    parsed: Any = None
    if raw_body:
        try:
            parsed = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            parsed = None

    code: str | None = None
    detail: str | None = None
    reasons: list[str] = []
    extra: dict[str, Any] = {}

    if isinstance(parsed, dict):
        err_field = parsed.get("error")
        if isinstance(err_field, dict):
            # Self-hosted server format: {"error": {"code": ..., "message": ..., "reasons": [...]}}
            if isinstance(err_field.get("code"), str):
                code = err_field["code"]
            if isinstance(err_field.get("message"), str) and err_field["message"].strip():
                detail = err_field["message"].strip()
            reasons = _extract_reasons(err_field.get("reasons"))
            extra = {k: v for k, v in err_field.items() if k not in {"code", "message", "reasons"}}
        else:
            # Cloud API format: {"error": "<code_str>", "message": "...", ...extra}
            if isinstance(err_field, str):
                code = err_field
            if isinstance(parsed.get("message"), str) and parsed["message"].strip():
                detail = parsed["message"].strip()
            if "problems" in parsed:
                reasons = _extract_reasons(parsed.get("problems"))
            elif "reasons" in parsed:
                reasons = _extract_reasons(parsed.get("reasons"))
            extra = {k: v for k, v in parsed.items() if k not in {"error", "message"}}

    if detail and code:
        message = f"HTTP {status_code} ({code}): {detail}"
    elif detail:
        message = f"HTTP {status_code}: {detail}"
    elif code:
        message = f"HTTP {status_code} ({code}) from {url}."
    else:
        message = f"{url} answered with HTTP {status_code}."

    kwargs: dict[str, Any] = {
        "status_code": status_code,
        "code": code,
        "reasons": reasons,
        "extra": extra,
        "body": parsed if parsed is not None else (raw_body.decode("utf-8", "replace") if raw_body else None),
    }

    if status_code == 401:
        return AuthenticationError(message, **kwargs)
    if status_code == 402:
        return PaymentRequiredError(message, **kwargs)
    if status_code == 403:
        return PermissionDeniedError(message, **kwargs)
    if status_code == 404:
        return NotFoundError(message, **kwargs)
    if status_code == 409:
        return ConflictError(message, **kwargs)
    if status_code in (400, 422):
        return ValidationError(message, **kwargs)
    if status_code == 429:
        return RateLimitError(message, retry_after=_parse_retry_after(headers), **kwargs)
    if status_code == 503:
        return ServiceUnavailableError(message, **kwargs)
    return ApiError(message, **kwargs)
