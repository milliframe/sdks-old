"""LangChain integration for Milliframe: tools, a tool-result guard for agents, and a document guard for RAG.

    from langchain_milliframe import MilliframeToolkit, MilliframePayloadMiddleware, MilliframeDocumentGuard

All three run on the Cloud API or on your own server, as ``milliframe_guard.Guard.from_env()`` says
(``MILLIFRAME_UNIX_SOCKET``, ``MILLIFRAME_SERVER_URL`` or ``MILLIFRAME_API_KEY``), or on a guard you pass.
``MilliframePayloadMiddleware`` needs ``langchain`` 1.x: ``pip install "langchain-milliframe[agents]"``.
"""

from __future__ import annotations

from typing import Any

from .document_guard import MilliframeDocumentGuard
from .tools import (
    MilliframeAuditOffice,
    MilliframeAuditPDF,
    MilliframeRedactPDF,
    MilliframeSanitizePayload,
    MilliframeToolkit,
)

__version__ = "0.1.0"

__all__ = [
    "MilliframeAuditOffice",
    "MilliframeAuditPDF",
    "MilliframeDocumentGuard",
    "MilliframePayloadMiddleware",
    "MilliframeRedactPDF",
    "MilliframeSanitizePayload",
    "MilliframeToolkit",
    "__version__",
]


def __getattr__(name: str) -> Any:
    # The middleware needs the langchain package, which the tools and the document guard do not.
    if name == "MilliframePayloadMiddleware":
        try:
            from .middleware import MilliframePayloadMiddleware
        except ImportError as err:  # pragma: no cover - said plainly to whoever lacks the extra
            raise ImportError('MilliframePayloadMiddleware needs langchain 1.x: pip install "langchain-milliframe[agents]"') from err
        return MilliframePayloadMiddleware
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
