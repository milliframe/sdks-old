"""Errors of the guard. Each one subclasses ``milliframe.MilliframeError``, as the SDK's own errors do."""

from __future__ import annotations

from typing import Sequence

from milliframe import MilliframeError, VerificationError


class GuardError(MilliframeError):
    """A check could not run, or its answer could not be vouched for."""


class GuardConfigError(GuardError):
    """The environment does not say where files go, or says it two ways."""


class InputRefusedError(GuardError):
    """The input was refused before anything was sent: wrong kind of file, empty, too large or out of bounds."""


class UnverifiedAnswerError(GuardError, VerificationError):
    """The answer's custody record does not hold, so nothing from it is handed on. It is the SDK's
    ``VerificationError`` too: ``problems`` lists every reason."""

    def __init__(self, message: str, problems: Sequence[str] = ()) -> None:
        VerificationError.__init__(self, message, problems=problems)


class NotWrittenError(GuardError):
    """A redaction ran but nothing was written: the pack refused the file, or the server did not hand back the
    redacted PDF. ``redaction`` holds the answer."""

    def __init__(self, message: str, redaction: object) -> None:
        super().__init__(message)
        self.redaction = redaction


class FlaggedContentError(GuardError):
    """Content was flagged and the caller asked for an error rather than a drop or a mark. ``flagged`` lists it."""

    def __init__(self, message: str, flagged: Sequence[object] = ()) -> None:
        super().__init__(message)
        self.flagged: tuple[object, ...] = tuple(flagged)


class JobFailedError(GuardError):
    """A Cloud job ended without an answer (``failed`` or ``expired``)."""

    def __init__(self, message: str, *, job_id: str, code: str, retryable: bool = False) -> None:
        super().__init__(message)
        self.job_id = job_id
        self.code = code
        self.retryable = retryable
