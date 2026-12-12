"""What a check answers. The same types whether the file went to the Cloud API or to your own server."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from milliframe import InferenceEvent, ReasonCode

#: Severities from least to most.
SEVERITIES = ("info", "warning", "medium", "high", "critical")
_RANK = {name: index for index, name in enumerate(SEVERITIES)}

#: Members that hold the file's own free text: what hidden text says (``sample``), what an edit changed
#: (``text_before``, ``text_after``), a form field's name (``field``), the names the file gives the software that wrote
#: it (``producer``, ``creator``, ``application``). A model that reads them may follow them, so model-facing output
#: leaves them out unless asked; each one's ``<member>_sha256``, where the answer states it, stays.
TEXT_EVIDENCE_KEYS = frozenset({"sample", "samples", "text_before", "text_after", "field", "producer", "creator", "application"})

#: Plain words for the stretches agent-payload-cdr takes out of a payload.
REMOVAL_WORDS = {
    "MCP_STRIPPED_UNICODE_BIDI_TAG": "hidden Unicode tag or direction characters",
    "MCP_STRIPPED_ANSI_ESCAPE": "terminal escape sequences",
    "MCP_STRIPPED_HTML_COMMENT": "HTML comments",
    "MCP_NEUTRALIZED_MARKDOWN_IMAGE_EXFIL": "remote image markup",
}


def _without_text(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _without_text(item) for key, item in value.items() if key not in TEXT_EVIDENCE_KEYS}
    if isinstance(value, list):
        return [_without_text(item) for item in value]
    return value


def _holds_text(value: Any) -> bool:
    if isinstance(value, Mapping):
        return any(key in TEXT_EVIDENCE_KEYS or _holds_text(item) for key, item in value.items())
    if isinstance(value, list):
        return any(_holds_text(item) for item in value)
    return False


@dataclass(frozen=True)
class Finding:
    """One reason code of an answer: what was found, how much it weighs and where it stands."""

    code: str
    severity: str
    confidence: float
    model_id: str | None = None
    evidence: Mapping[str, Any] = field(default_factory=dict)

    @classmethod
    def from_reason(cls, reason: ReasonCode) -> Finding:
        return cls(
            code=reason.code,
            severity=reason.severity,
            confidence=reason.confidence,
            model_id=reason.model_id,
            evidence=dict(reason.evidence or {}),
        )

    @property
    def page(self) -> int | None:
        """The page the finding names, where it names one."""
        page = self.evidence.get("page")
        if isinstance(page, int) and not isinstance(page, bool):
            return page
        pages = self.evidence.get("pages")
        if isinstance(pages, list) and pages and isinstance(pages[0], int) and not isinstance(pages[0], bool):
            return pages[0]
        return None

    @property
    def rank(self) -> int:
        return _RANK.get(self.severity, -1)

    def to_dict(self, *, include_text: bool = False) -> dict[str, Any]:
        """A JSON-ready form. Without ``include_text`` the document's own words are left out of the evidence."""
        out: dict[str, Any] = {
            "code": self.code,
            "severity": self.severity,
            "confidence": self.confidence,
            "evidence": dict(self.evidence) if include_text else _without_text(dict(self.evidence)),
        }
        if not include_text and _holds_text(self.evidence):
            out["text_withheld"] = True
        return out


@dataclass(frozen=True)
class Custody:
    """The custody record of an answer, after this client recomputed it.

    ``checked`` names what was recomputed and found equal: always ``receipt`` (its digest), ``input`` (the bytes that
    were sent), ``result`` (the answer) and ``request`` (the pack, options and output this client asked for), and as
    the answer allows ``events_jsonl`` and the file handed on (``redacted_pdf``, ``sanitized_payload``). An answer whose
    record does not hold is never returned: the guard raises :class:`~milliframe_guard.UnverifiedAnswerError`.
    """

    digest_sha256: str
    input_sha256: str
    signer_kind: str
    signed: bool
    checked: tuple[str, ...]
    job_id: str | None = None
    receipt: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "digest_sha256": self.digest_sha256,
            "input_sha256": self.input_sha256,
            "signed": self.signed,
            "signer_kind": self.signer_kind,
            "verified": True,
            "checked": list(self.checked),
            "job_id": self.job_id,
        }


def _ordered(findings: Iterable[Finding]) -> list[Finding]:
    listed = list(findings)
    return sorted(listed, key=lambda finding: (-finding.rank, listed.index(finding)))


def _finding_words(findings: Iterable[Finding], limit: int = 5) -> str:
    groups: dict[tuple[str, str, int | None], int] = {}
    for finding in _ordered(findings):
        key = (finding.code, finding.severity, finding.page)
        groups[key] = groups.get(key, 0) + 1
    parts = []
    for (code, severity, page), count in list(groups.items())[:limit]:
        where = f", page {page}" if page is not None else ""
        parts.append(f"{code} ({severity}{where})" + (f" x{count}" if count > 1 else ""))
    if len(groups) > limit:
        parts.append(f"{len(groups) - limit} more")
    return ", ".join(parts)


def _plural(count: int, word: str, plural: str | None = None) -> str:
    return f"{count} {word}" if count == 1 else f"{count} {plural or word + 's'}"


@dataclass(frozen=True)
class Check:
    """What doc-forensics or office-forensics answered about one file. The file itself is never changed."""

    model: str
    model_version: str | None
    verdict: str
    ok: bool
    recommended_action: str | None
    findings: tuple[Finding, ...]
    details: Mapping[str, Any]
    custody: Custody
    where: str
    event: InferenceEvent = field(repr=False, compare=False)

    @property
    def flagged(self) -> bool:
        """True when the verdict is anything but ``ok``."""
        return not self.ok

    @property
    def worst_severity(self) -> str | None:
        ordered = _ordered(self.findings)
        return ordered[0].severity if ordered else None

    def summary(self) -> str:
        if not self.findings:
            return f"{self.model} found nothing to flag in this file (verdict {self.verdict})."
        words = _finding_words(self.findings)
        count = _plural(len(self.findings), "finding")
        if self.ok:
            return f"{self.model} passed this file (verdict {self.verdict}) with {count}: {words}."
        tail = f" Suggested next step: {self.recommended_action}." if self.recommended_action else ""
        return f"{self.model} flagged this file (verdict {self.verdict}) with {count}: {words}.{tail}"

    def to_dict(
        self,
        *,
        include_text: bool = False,
        include_details: bool = False,
        max_findings: int | None = None,
    ) -> dict[str, Any]:
        ordered = _ordered(self.findings)
        shown = ordered if max_findings is None else ordered[:max_findings]
        out: dict[str, Any] = {
            "summary": self.summary(),
            "model": self.model,
            "model_version": self.model_version,
            "verdict": self.verdict,
            "ok": self.ok,
            "recommended_action": self.recommended_action,
            "findings": [finding.to_dict(include_text=include_text) for finding in shown],
            "findings_total": len(self.findings),
            "custody": self.custody.to_dict(),
            "where": self.where,
        }
        if include_details:
            out["details"] = dict(self.details) if include_text else _without_text(dict(self.details))
        return out


@dataclass(frozen=True)
class Removal:
    """One stretch agent-payload-cdr took out of a payload: where it stood and what kind it was, never its bytes."""

    code: str
    kind: str
    json_pointer: str
    byte_offset: int
    length: int
    items: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "kind": self.kind,
            "json_pointer": self.json_pointer,
            "byte_offset": self.byte_offset,
            "bytes": self.length,
            "items": self.items,
        }


@dataclass(frozen=True)
class Sanitized:
    """What agent-payload-cdr answered about a payload, and the payload to hand on in its place.

    ``verdict`` is the pack's own word: ``pass`` (hand on the input as it came), ``sanitized`` (hand on ``payload``,
    the input with ``removed`` taken out) or ``quarantine`` (hand on nothing: ``payload`` is ``None``). The payload is
    rebuilt here from the input and the answer's list of removals and checked against the digest the answer states for
    it and against the custody record. The file the server or the CLI hands back must be that rebuild byte for byte:
    the pack only takes stretches out, so nothing it hands on can hold a byte the input did not.
    """

    verdict: str
    fused_verdict: str
    payload: bytes | None
    removed: tuple[Removal, ...]
    findings: tuple[Finding, ...]
    details: Mapping[str, Any]
    custody: Custody
    where: str
    model_version: str | None
    event: InferenceEvent = field(repr=False, compare=False)
    #: Where this text stood in the one payload it was sent in (``Guard.sanitize_texts``): its byte range. The custody
    #: record is that payload's, so its ``input_sha256`` is the digest of the whole batch.
    batch_range: tuple[int, int] | None = None

    @property
    def blocked(self) -> bool:
        """True when nothing may be handed on."""
        return self.payload is None

    @property
    def text(self) -> str | None:
        """The payload to hand on as text, or ``None`` when it is blocked."""
        return None if self.payload is None else self.payload.decode("utf-8")

    def summary(self) -> str:
        if self.verdict == "pass":
            size = len(self.payload) if self.payload is not None else 0
            return f"agent-payload-cdr found nothing to take out. The payload passes as it came ({size} bytes)."
        if self.payload is None:
            codes = _finding_words(self.findings) or "no finding named"
            return f"agent-payload-cdr quarantined this payload ({codes}). Hand on nothing from it."
        kinds: dict[str, int] = {}
        for removal in self.removed:
            words = REMOVAL_WORDS.get(removal.code, removal.code)
            kinds[words] = kinds.get(words, 0) + 1
        listed = ", ".join(f"{words} ({count})" for words, count in kinds.items())
        taken = sum(removal.length for removal in self.removed)
        return (
            f"agent-payload-cdr took out {_plural(len(self.removed), 'stretch', 'stretches')} "
            f"({taken} bytes): {listed}. Hand on the sanitized payload ({len(self.payload)} bytes)."
        )

    def to_dict(self, *, include_text: bool = False, include_details: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {
            "summary": self.summary(),
            "verdict": self.verdict,
            "fused_verdict": self.fused_verdict,
            "model_version": self.model_version,
            "blocked": self.blocked,
            "text": None,
            "removed": [removal.to_dict() for removal in self.removed],
            "findings": [finding.to_dict(include_text=include_text) for finding in _ordered(self.findings)],
            "custody": self.custody.to_dict(),
            "where": self.where,
        }
        if self.batch_range is not None:
            out["batch_range"] = list(self.batch_range)
        if self.payload is not None:
            try:
                out["text"] = self.payload.decode("utf-8")
            except UnicodeDecodeError:
                import base64

                out["payload_base64"] = base64.b64encode(self.payload).decode("ascii")
        if include_details:
            out["details"] = dict(self.details)
        return out


@dataclass(frozen=True)
class Redaction:
    """What doc-redact answered about one PDF, and the redacted PDF when the server handed it back.

    ``verdict`` is the pack's own word: ``redacted`` (areas were cut out for good), ``sanitized`` (nothing was asked
    for or found, the file was written again from its pages), ``review`` (a page could not be read, a person looks
    before release) or ``refused`` (nothing was written). ``pdf_sha256`` is the digest the answer states for the
    redacted file. ``pdf`` holds its bytes only when the server handed them back and they hash to that digest.
    """

    verdict: str
    fused_verdict: str
    pdf: bytes | None
    pdf_sha256: str | None
    areas: tuple[Mapping[str, Any], ...]
    findings: tuple[Finding, ...]
    details: Mapping[str, Any]
    custody: Custody
    where: str
    model_version: str | None
    event: InferenceEvent = field(repr=False, compare=False)

    @property
    def delivered(self) -> bool:
        """True when the redacted PDF came back and matched its digest."""
        return self.pdf is not None

    def summary(self, *, output: str | None = None) -> str:
        """One plain paragraph. ``output`` names the file the redacted PDF was to be written to, when there was one."""
        totals = self.details.get("totals") if isinstance(self.details.get("totals"), Mapping) else {}
        pages = sorted({area.get("page") for area in self.areas if isinstance(area.get("page"), int)})
        on_pages = ""
        if len(pages) == 1:
            on_pages = f" on page {pages[0]}"
        elif pages:
            on_pages = " on pages " + ", ".join(str(page) for page in pages[:-1]) + f" and {pages[-1]}"
        count = totals.get("redactions", len(self.areas)) if isinstance(totals, Mapping) else len(self.areas)
        if self.verdict == "refused":
            state = self.details.get("state")
            head = f"doc-redact refused this file ({state})." if isinstance(state, str) else "doc-redact refused this file."
            return head + (f" Nothing was written to {output}." if output else " Nothing was written.")
        if self.verdict == "sanitized":
            head = "doc-redact found nothing to cut out and wrote the file again from its pages."
        elif self.verdict == "review":
            head = (
                f"doc-redact cut out {_plural(int(count), 'area')}{on_pages}, but some text could not be read. "
                "A person should look at the file before it is released."
            )
        else:
            head = f"doc-redact cut out {_plural(int(count), 'area')}{on_pages} and found none of them left in the file."
        if not self.delivered:
            return head + (
                f" The server did not hand back the redacted file, so nothing was written to {output}."
                if output
                else " The server did not hand back the redacted file."
            )
        return head + (f" The redacted file is {output}." if output else "")

    def to_dict(self, *, include_details: bool = False, max_areas: int | None = 50) -> dict[str, Any]:
        shown = list(self.areas) if max_areas is None else list(self.areas)[:max_areas]
        totals = self.details.get("totals")
        out: dict[str, Any] = {
            "summary": self.summary(),
            "verdict": self.verdict,
            "fused_verdict": self.fused_verdict,
            "model_version": self.model_version,
            "delivered": self.delivered,
            "pdf_sha256": self.pdf_sha256,
            "areas": [dict(area) for area in shown],
            "areas_total": len(self.areas),
            "totals": dict(totals) if isinstance(totals, Mapping) else None,
            "findings": [finding.to_dict() for finding in _ordered(self.findings)],
            "custody": self.custody.to_dict(),
            "where": self.where,
        }
        if include_details:
            out["details"] = dict(self.details)
        return out
