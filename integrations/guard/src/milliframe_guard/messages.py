"""One plain message for a check that did not run, fit to show a person or a model."""

from __future__ import annotations

from typing import TYPE_CHECKING

from milliframe import (
    AuthenticationError,
    ConflictError,
    LocalRuntimeError,
    MilliframeError,
    PaymentRequiredError,
    PermissionDeniedError,
    RateLimitError,
    ServiceUnavailableError,
    ValidationError,
    VerificationError,
)

from .errors import (
    FlaggedContentError,
    GuardConfigError,
    GuardError,
    InputRefusedError,
    JobFailedError,
    NotWrittenError,
    UnverifiedAnswerError,
)

if TYPE_CHECKING:
    from .core import Guard


def explain(err: BaseException, guard: Guard | None = None) -> str:
    """What went wrong, in a sentence or two, with what to do about it where there is something to do."""
    if isinstance(err, ServiceUnavailableError) and err.code == "not_open":
        return (
            "The Milliframe Cloud API is not open yet, so nothing was checked. Point MILLIFRAME_UNIX_SOCKET at your "
            "own Milliframe server or MILLIFRAME_CLI at the Milliframe CLI instead, or try again once "
            "https://milliframe.com/docs says the API is open."
        )
    if isinstance(err, ServiceUnavailableError):
        return "The Milliframe API is unavailable for now (HTTP 503). Nothing was checked. Try again in a minute."
    if isinstance(err, AuthenticationError):
        return "The Milliframe API key was not accepted, so nothing was checked. Check MILLIFRAME_API_KEY."
    if isinstance(err, PaymentRequiredError):
        return "This Milliframe account has no credit left for this check. Add credit in the Console at https://milliframe.com/console."
    if isinstance(err, (PermissionDeniedError, ConflictError, RateLimitError)):
        return f"Milliframe refused the request: {err.message}"
    if isinstance(err, ValidationError):
        reasons = "; ".join(err.reasons) if err.reasons else err.message
        where = "The Milliframe CLI" if guard is not None and guard.where == "local_cli" else "The server"
        return f"{where} refused the request: {reasons}"
    if isinstance(err, (GuardConfigError, InputRefusedError, JobFailedError, UnverifiedAnswerError, NotWrittenError, FlaggedContentError)):
        return str(err)
    if isinstance(err, GuardError):
        return f"The check did not run: {err}"
    if isinstance(err, VerificationError):
        return f"The answer does not hold to its custody record, so nothing from it was used: {err}"
    if isinstance(err, LocalRuntimeError):
        return f"The Milliframe CLI did not run the check, so nothing was checked: {err}"
    if isinstance(err, MilliframeError):
        if guard is not None and guard.where == "local_cli":
            return f"The Milliframe CLI's answer could not be used, so nothing was checked ({err})."
        if guard is not None and guard.where == "self_hosted":
            return f"Your Milliframe server did not answer, so nothing was checked ({err}). Is it running?"
        return f"The Milliframe API did not answer, so nothing was checked ({err})."
    if isinstance(err, (ValueError, TypeError)):
        return f"The arguments were refused: {err}"
    return f"The check did not run ({type(err).__name__})."
