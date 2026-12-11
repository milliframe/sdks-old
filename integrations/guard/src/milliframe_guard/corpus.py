"""Guard many passages before a model reads them: a corpus at ingestion, the passages a retriever returns.

Two checks, each optional:

- every passage's text goes through agent-payload-cdr, batched (see :meth:`Guard.sanitize_texts`), so that hidden
  Unicode tag characters, HTML comments, terminal escapes and remote image markup do not reach the model;
- every local file a passage came from is checked once with doc-forensics (PDF) or office-forensics (Word, Excel,
  PowerPoint, email). A PDF can hold text in white on white that a text extractor reads like any other line, and only
  a check of the file itself sees how it was drawn.

What is flagged (a source file whose verdict is not ``ok``, a text that is quarantined) is dropped, kept and marked,
or raised, as the caller chooses. A quarantined text is never handed on, whatever the choice.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Mapping, Sequence

from .core import DEFAULT_BATCH_BYTES, Guard, file_kind
from .errors import FlaggedContentError
from .results import Check, Sanitized, _ordered

OnFlagged = Literal["drop", "keep", "raise"]

#: The flat metadata keys a guarded passage carries (vector stores take flat str/int/bool metadata only).
METADATA_KEYS = (
    "milliframe_verdict",
    "milliframe_source_model",
    "milliframe_source_verdict",
    "milliframe_source_findings",
    "milliframe_source_custody",
    "milliframe_text_verdict",
    "milliframe_text_removed",
    "milliframe_text_custody",
)


@dataclass(frozen=True)
class Passage:
    """One text to guard, and the local file it came from when there is one."""

    text: str
    source: str | None = None


@dataclass(frozen=True)
class Guarded:
    """What became of one passage.

    ``verdict`` is ``ok`` (nothing found), ``sanitized`` (stretches were taken out of the text), ``flagged`` (its
    source file was flagged) or ``quarantined`` (its text may not be handed on). ``keep`` says whether the passage
    goes on; ``text`` is what goes on.
    """

    keep: bool
    text: str
    verdict: str
    source_check: Check | None = None
    text_check: Sanitized | None = None
    reason: str | None = None
    extra: Mapping[str, Any] = field(default_factory=dict)

    def metadata(self) -> dict[str, Any]:
        """Flat metadata for the passage (only the keys that apply)."""
        out: dict[str, Any] = {"milliframe_verdict": self.verdict}
        if self.source_check is not None:
            codes: list[str] = []
            for finding in _ordered(self.source_check.findings):
                if finding.code not in codes:
                    codes.append(finding.code)
            out.update(
                milliframe_source_model=self.source_check.model,
                milliframe_source_verdict=self.source_check.verdict,
                milliframe_source_findings=",".join(codes),
                milliframe_source_custody=self.source_check.custody.digest_sha256,
            )
        if self.text_check is not None:
            out.update(
                milliframe_text_verdict=self.text_check.verdict,
                milliframe_text_removed=len(self.text_check.removed),
                milliframe_text_custody=self.text_check.custody.digest_sha256,
            )
        return out


def local_path(source: Any) -> Path | None:
    """The local file a source names (a path or a ``file://`` address), or ``None`` for anything else."""
    if isinstance(source, os.PathLike):
        source = os.fspath(source)
    if not isinstance(source, str) or not source.strip():
        return None
    if source.startswith("file://"):
        source = source[len("file://") :]
    elif "://" in source:
        return None
    return Path(source).expanduser()


class CorpusGuard:
    """Guard passages in bulk. One instance checks each source file once, however many passages it gave."""

    def __init__(
        self,
        guard: Guard,
        *,
        sanitize_text: bool = True,
        audit_sources: bool = True,
        on_flagged: OnFlagged = "drop",
        image_hosts: Sequence[str] | None = None,
        max_batch_bytes: int = DEFAULT_BATCH_BYTES,
    ) -> None:
        if on_flagged not in ("drop", "keep", "raise"):
            raise ValueError('on_flagged is "drop", "keep" or "raise".')
        if not sanitize_text and not audit_sources:
            raise ValueError("Ask for at least one check: sanitize_text or audit_sources.")
        self.guard = guard
        self.sanitize_text = sanitize_text
        self.audit_sources = audit_sources
        self.on_flagged = on_flagged
        self.image_hosts = list(image_hosts) if image_hosts is not None else None
        self.max_batch_bytes = max_batch_bytes
        self._checks: dict[tuple[str, int, int], Check | None] = {}

    def check_source(self, source: Any) -> Check | None:
        """The check of the local file ``source`` names, once a file; ``None`` for a file of no kind checked here."""
        path = local_path(source)
        if path is None:
            return None
        try:
            info = path.stat()
        except OSError:
            return None
        if not stat.S_ISREG(info.st_mode) or info.st_size == 0 or info.st_size > self.guard.max_bytes:
            return None
        key = (str(path.resolve()), info.st_size, info.st_mtime_ns)
        if key not in self._checks:
            with path.open("rb") as handle:
                kind = file_kind(handle.read(65536))
            if kind == "pdf":
                self._checks[key] = self.guard.audit_pdf(path)
            elif kind in ("ooxml", "ole2", "eml"):
                self._checks[key] = self.guard.audit_office(path)
            else:
                self._checks[key] = None
        return self._checks[key]

    def run(self, passages: Sequence[Passage]) -> list[Guarded]:
        """One :class:`Guarded` a passage, in order. Raises :class:`FlaggedContentError` under ``on_flagged="raise"``."""
        sources = [self.check_source(passage.source) if self.audit_sources else None for passage in passages]
        cleaned: list[Sanitized | None] = [None] * len(passages)
        if self.sanitize_text:
            wanted = [index for index, passage in enumerate(passages) if passage.text]
            if wanted:
                results = self.guard.sanitize_texts(
                    [passages[index].text for index in wanted],
                    image_hosts=self.image_hosts,
                    max_batch_bytes=self.max_batch_bytes,
                )
                for index, result in zip(wanted, results):
                    cleaned[index] = result
        out: list[Guarded] = []
        flagged: list[Guarded] = []
        for passage, source, text_check in zip(passages, sources, cleaned):
            text = passage.text if text_check is None else (text_check.text or "")
            if text_check is not None and text_check.blocked:
                verdict, reason = "quarantined", text_check.summary()
            elif source is not None and not source.ok:
                verdict, reason = "flagged", source.summary()
            elif text_check is not None and text_check.removed:
                verdict, reason = "sanitized", None
            else:
                verdict, reason = "ok", None
            withheld = verdict in ("flagged", "quarantined")
            keep = not withheld or self.on_flagged == "keep"
            if verdict == "quarantined":
                text = ""  # never handed on, whatever the caller chose
            guarded = Guarded(keep=keep, text=text, verdict=verdict, source_check=source, text_check=text_check, reason=reason)
            if withheld:
                flagged.append(guarded)
            out.append(guarded)
        if flagged and self.on_flagged == "raise":
            first = flagged[0].reason or "content was flagged"
            raise FlaggedContentError(f"{len(flagged)} of {len(passages)} passages were flagged. The first: {first}", flagged)
        return out
