"""Milliframe's document and payload checks, the same on the Cloud API, on your own server and through the CLI.

    from milliframe_guard import Guard

    guard = Guard.from_env()            # MILLIFRAME_UNIX_SOCKET, MILLIFRAME_SERVER_URL, MILLIFRAME_CLI or MILLIFRAME_API_KEY
    check = guard.audit_pdf("invoice.pdf")
    print(check.summary())

Four checks, each run by one Milliframe pack: :meth:`Guard.audit_pdf` (doc-forensics), :meth:`Guard.audit_office`
(office-forensics), :meth:`Guard.sanitize_payload` (agent-payload-cdr) and :meth:`Guard.redact_pdf` (doc-redact).
Every answer's custody record is recomputed here before it is returned.
"""

from __future__ import annotations

from ._version import __version__
from .config import ENV_API_KEY, ENV_CLI, ENV_LICENSE, ENV_PACKS, ENV_SERVER_URL, ENV_UNIX_SOCKET, client_from_env
from .core import (
    AGENT_PAYLOAD_CDR,
    BATCH_SEPARATOR,
    DOC_FORENSICS,
    DOC_REDACT,
    MODELS,
    OFFICE_FORENSICS,
    REDACTION_RULES,
    Guard,
    file_kind,
    rebuild_payload,
)
from .corpus import METADATA_KEYS, CorpusGuard, Guarded, Passage
from .errors import (
    FlaggedContentError,
    GuardConfigError,
    GuardError,
    InputRefusedError,
    JobFailedError,
    NotWrittenError,
    UnverifiedAnswerError,
)
from .files import ENV_ALLOWED_DIRS, FilePolicy, redacted_path, write_new
from .messages import explain
from .results import SEVERITIES, TEXT_EVIDENCE_KEYS, Check, Custody, Finding, Redaction, Removal, Sanitized

__all__ = [
    "AGENT_PAYLOAD_CDR",
    "BATCH_SEPARATOR",
    "Check",
    "CorpusGuard",
    "Custody",
    "DOC_FORENSICS",
    "DOC_REDACT",
    "ENV_ALLOWED_DIRS",
    "ENV_API_KEY",
    "ENV_CLI",
    "ENV_LICENSE",
    "ENV_PACKS",
    "ENV_SERVER_URL",
    "ENV_UNIX_SOCKET",
    "FilePolicy",
    "Finding",
    "FlaggedContentError",
    "Guard",
    "GuardConfigError",
    "Guarded",
    "GuardError",
    "InputRefusedError",
    "JobFailedError",
    "METADATA_KEYS",
    "MODELS",
    "NotWrittenError",
    "OFFICE_FORENSICS",
    "Passage",
    "REDACTION_RULES",
    "Redaction",
    "Removal",
    "SEVERITIES",
    "Sanitized",
    "TEXT_EVIDENCE_KEYS",
    "UnverifiedAnswerError",
    "__version__",
    "client_from_env",
    "explain",
    "file_kind",
    "rebuild_payload",
    "redacted_path",
    "write_new",
]
