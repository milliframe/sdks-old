"""The four tools: audit_pdf, audit_office, sanitize_agent_payload and redact_pdf.

Each reads its input, runs one Milliframe pack through :class:`milliframe_guard.Guard` and answers with a JSON object
and the same object as text. What reaches the model is the verdict, the findings and where they stand, and a custody
digest. A document's hidden text is not repeated back: a model that read it could follow it.

File access: a tool reads a file only of the kind it checks (a PDF by its ``%PDF-`` header, an Office file or email
by its first bytes), so a call cannot send a key file or a config file anywhere. ``MILLIFRAME_ALLOWED_DIRS`` (folders
separated by ``os.pathsep``) further limits reading and writing to those folders.
"""

from __future__ import annotations

import base64
import binascii
import json
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from milliframe import MilliframeError
from milliframe_guard import (
    AGENT_PAYLOAD_CDR,
    DOC_FORENSICS,
    DOC_REDACT,
    OFFICE_FORENSICS,
    REDACTION_RULES,
    FilePolicy,
    Guard,
    GuardConfigError,
    InputRefusedError,
    NotWrittenError,
    explain,
    redacted_path,
)

from .protocol import Tool, ToolResult

MAX_FINDINGS = 50
MAX_TERMS = 200
MAX_REGIONS = 500

# --- output schemas ----------------------------------------------------------------------------------------------

_CUSTODY = {
    "type": "object",
    "description": "The custody record, recomputed by this server before it answered.",
    "properties": {
        "digest_sha256": {"type": "string"},
        "input_sha256": {"type": "string"},
        "signed": {"type": "boolean"},
        "signer_kind": {"type": "string"},
        "verified": {"type": "boolean"},
        "checked": {"type": "array", "items": {"type": "string"}},
        "job_id": {"type": ["string", "null"]},
    },
    "required": ["digest_sha256", "input_sha256", "signed", "signer_kind", "verified", "checked", "job_id"],
}
_FINDING = {
    "type": "object",
    "properties": {
        "code": {"type": "string"},
        "severity": {"type": "string", "enum": ["info", "warning", "medium", "high", "critical"]},
        "confidence": {"type": "number"},
        "evidence": {"type": "object"},
        "text_withheld": {"type": "boolean"},
    },
    "required": ["code", "severity", "confidence", "evidence"],
}
_WHERE = {"type": "string", "enum": ["cloud", "self_hosted", "local_cli"]}

AUDIT_OUTPUT = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "model": {"type": "string"},
        "model_version": {"type": ["string", "null"]},
        "verdict": {"type": "string", "description": "ok, or review when a finding weighs high or more"},
        "ok": {"type": "boolean"},
        "recommended_action": {"type": ["string", "null"]},
        "findings": {"type": "array", "items": _FINDING},
        "findings_total": {"type": "integer"},
        "custody": _CUSTODY,
        "where": _WHERE,
        "details": {"type": "object"},
    },
    "required": ["summary", "model", "verdict", "ok", "findings", "findings_total", "custody", "where"],
}
SANITIZE_OUTPUT = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "verdict": {"type": "string", "enum": ["pass", "sanitized", "quarantine"]},
        "fused_verdict": {"type": "string"},
        "model_version": {"type": ["string", "null"]},
        "blocked": {"type": "boolean"},
        "text": {"type": ["string", "null"], "description": "What to hand on in place of the input; null when blocked."},
        "payload_base64": {"type": "string"},
        "removed": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "code": {"type": "string"},
                    "kind": {"type": "string"},
                    "json_pointer": {"type": "string"},
                    "byte_offset": {"type": "integer"},
                    "bytes": {"type": "integer"},
                    "items": {"type": "integer"},
                },
                "required": ["code", "kind", "byte_offset", "bytes"],
            },
        },
        "findings": {"type": "array", "items": _FINDING},
        "custody": _CUSTODY,
        "where": _WHERE,
    },
    "required": ["summary", "verdict", "blocked", "text", "removed", "findings", "custody", "where"],
}
REDACT_OUTPUT = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "verdict": {"type": "string", "enum": ["redacted", "sanitized", "review", "refused"]},
        "fused_verdict": {"type": "string"},
        "model_version": {"type": ["string", "null"]},
        "delivered": {"type": "boolean"},
        "written": {"type": "boolean"},
        "output_path": {"type": ["string", "null"]},
        "pdf_sha256": {"type": ["string", "null"]},
        "areas": {"type": "array", "items": {"type": "object"}},
        "areas_total": {"type": "integer"},
        "totals": {"type": ["object", "null"]},
        "findings": {"type": "array", "items": _FINDING},
        "custody": _CUSTODY,
        "where": _WHERE,
    },
    "required": ["summary", "verdict", "delivered", "written", "output_path", "pdf_sha256", "areas", "custody", "where"],
}

# --- input schemas -----------------------------------------------------------------------------------------------

_FILE_INPUT = {
    "path": {"type": "string", "description": "Path of the file on this computer."},
    "data_base64": {"type": "string", "description": "The file's bytes in base64, when there is no path to give."},
}
_DETAILS = {
    "include_details": {
        "type": "boolean",
        "default": False,
        "description": "Also return the pack's full report (larger). Hidden text stays out of it.",
    }
}


def _schema(properties: Mapping[str, Any], required: Sequence[str] = ()) -> dict[str, Any]:
    out: dict[str, Any] = {"type": "object", "properties": dict(properties), "additionalProperties": False}
    if required:
        out["required"] = list(required)
    return out


# --- arguments ---------------------------------------------------------------------------------------------------


def _file_argument(arguments: Mapping[str, Any], policy: FilePolicy) -> tuple[Any, str | None, Path | None]:
    path = arguments.get("path")
    data = arguments.get("data_base64")
    if (path is None) == (data is None):
        raise InputRefusedError("Give the file as path or as data_base64: one of the two.")
    if path is not None:
        if not isinstance(path, str) or not path.strip():
            raise InputRefusedError("path must be a file path.")
        resolved = policy.readable(path)
        return resolved, resolved.name, resolved
    if not isinstance(data, str):
        raise InputRefusedError("data_base64 must be a base64 string.")
    try:
        raw = base64.b64decode(data, validate=True)
    except (binascii.Error, ValueError) as err:
        raise InputRefusedError("data_base64 is not valid base64.") from err
    return raw, None, None


def _flag(arguments: Mapping[str, Any], name: str) -> bool:
    value = arguments.get(name, False)
    if not isinstance(value, bool):
        raise InputRefusedError(f"{name} must be true or false.")
    return value


def _strings(arguments: Mapping[str, Any], name: str, limit: int) -> list[str] | None:
    value = arguments.get(name)
    if value is None:
        return None
    if not isinstance(value, list) or not all(isinstance(item, str) and item.strip() for item in value):
        raise InputRefusedError(f"{name} must be a list of non-empty strings.")
    if len(value) > limit:
        raise InputRefusedError(f"{name} takes at most {limit} items.")
    return list(value)


def _no_extra(arguments: Mapping[str, Any], schema: Mapping[str, Any]) -> None:
    extra = sorted(set(arguments) - set(schema["properties"]))
    if extra:
        raise InputRefusedError(f"This tool takes no argument named {extra[0]!r}.")


class Toolbox:
    """The four tools over one guard (or over the reason there is none)."""

    def __init__(
        self,
        guard: Guard | None,
        *,
        policy: FilePolicy | None = None,
        config_error: GuardConfigError | None = None,
    ) -> None:
        if guard is None and config_error is None:
            raise ValueError("A toolbox needs a guard or the reason there is none.")
        self.guard = guard
        self.policy = policy or FilePolicy()
        self.config_error = config_error
        self._all = self._build()

    def destination(self) -> str:
        if self.guard is None:
            return "No destination is set yet: every call explains how to set one."
        return self.guard.destination()

    def find(self, name: str) -> Tool | None:
        """The tool called ``name``, whether or not it is listed now: a call never waits on a status request."""
        return next((tool for tool in self._all.values() if tool.name == name), None)

    def tools(self) -> list[Tool]:
        """The tools to list: on your own server only those whose pack it runs, when it says."""
        mounted = self.guard.mounted_models() if self.guard is not None else None
        if not mounted:
            return list(self._all.values())
        listed = [tool for model, tool in self._all.items() if model in mounted]
        return listed or list(self._all.values())

    def _guarded(self, run: Callable[[Guard, Mapping[str, Any]], ToolResult], schema: Mapping[str, Any]) -> Callable[[Mapping[str, Any]], ToolResult]:
        def call(arguments: Mapping[str, Any]) -> ToolResult:
            if self.guard is None:
                return ToolResult.error(str(self.config_error))
            try:
                _no_extra(arguments, schema)
                return run(self.guard, arguments)
            except (MilliframeError, ValueError, TypeError) as err:
                return ToolResult.error(explain(err, self.guard))

        return call

    def _build(self) -> dict[str, Tool]:
        where = self.destination()
        cloud = self.guard is not None and self.guard.where == "cloud"
        reading = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": cloud}

        audit_pdf_schema = _schema({**_FILE_INPUT, **_DETAILS})
        audit_office_schema = _schema({**_FILE_INPUT, **_DETAILS})
        sanitize_schema = _schema(
            {
                "text": {"type": "string", "description": "The payload: a tool result, a fetched page, or an MCP JSON-RPC message."},
                "as_text": {"type": "boolean", "default": False, "description": "Read it as plain text even if it begins like JSON."},
                "plain": {"type": "boolean", "default": False, "description": "The text is not Markdown or HTML."},
                "image_hosts": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Hosts whose images may stay, such as docs.example.org or *.example.org.",
                },
                "tool_pin": {
                    "type": "object",
                    "description": "A pin of an earlier tools/list result. A tool that changed since makes the listing quarantined.",
                },
            },
            ["text"],
        )
        redact_schema = _schema(
            {
                **_FILE_INPUT,
                "output_path": {
                    "type": "string",
                    "description": "Where to write the redacted PDF. Default: beside the input, ending in .redacted.pdf.",
                },
                "overwrite": {"type": "boolean", "default": False, "description": "Replace a PDF already at output_path. A file of another kind is never replaced."},
                "rules": {
                    "type": "array",
                    "items": {"type": "string", "enum": list(REDACTION_RULES)},
                    "description": "Rules to run. With no rules, terms or regions, every rule runs.",
                },
                "terms": {
                    "type": "array",
                    "items": {"type": "string"},
                    "maxItems": MAX_TERMS,
                    "description": "Words or phrases to cut wherever they stand (case and spacing ignored, 3 to 200 characters).",
                },
                "regions": {
                    "type": "array",
                    "maxItems": MAX_REGIONS,
                    "items": {
                        "type": "object",
                        "properties": {
                            "page": {"type": "integer", "minimum": 1},
                            "bbox_pt": {"type": "array", "items": {"type": "number"}, "minItems": 4, "maxItems": 4},
                        },
                        "required": ["page", "bbox_pt"],
                        "additionalProperties": False,
                    },
                    "description": "Boxes to cut, as [x0, y0, x1, y1] in PDF points with the origin at the bottom left.",
                },
                "exemption": {"type": "string", "description": "A label stamped on each area, such as (b)(6) or PII."},
                "fill": {"type": "string", "enum": ["black", "white"], "default": "black"},
            }
        )

        def audit(model: str) -> Callable[[Guard, Mapping[str, Any]], ToolResult]:
            def run(guard: Guard, arguments: Mapping[str, Any]) -> ToolResult:
                file, name, _ = _file_argument(arguments, self.policy)
                details = _flag(arguments, "include_details")
                check = guard.audit_pdf(file, filename=name) if model == DOC_FORENSICS else guard.audit_office(file, filename=name)
                structured = check.to_dict(include_details=details, max_findings=MAX_FINDINGS)
                return _answer(structured)

            return run

        def sanitize(guard: Guard, arguments: Mapping[str, Any]) -> ToolResult:
            text = arguments.get("text")
            if not isinstance(text, str) or not text:
                raise InputRefusedError("text must be the payload, as a non-empty string.")
            pin = arguments.get("tool_pin")
            if pin is not None and not isinstance(pin, dict):
                raise InputRefusedError("tool_pin must be an object.")
            result = guard.sanitize_payload(
                text,
                as_text=_flag(arguments, "as_text"),
                plain=_flag(arguments, "plain") or None,
                image_hosts=_strings(arguments, "image_hosts", 1024),
                tool_pin=pin,
            )
            return _answer(result.to_dict())

        def redact(guard: Guard, arguments: Mapping[str, Any]) -> ToolResult:
            file, name, source = _file_argument(arguments, self.policy)
            raw_output = arguments.get("output_path")
            if raw_output is not None and (not isinstance(raw_output, str) or not raw_output.strip()):
                raise InputRefusedError("output_path must be a file path.")
            if raw_output is None and source is None:
                raise InputRefusedError("Give output_path: the PDF came as data_base64, so there is no file to write beside.")
            output = self.policy.writable(raw_output if raw_output is not None else redacted_path(source))  # type: ignore[arg-type]
            regions = arguments.get("regions")
            if regions is not None and (not isinstance(regions, list) or len(regions) > MAX_REGIONS):
                raise InputRefusedError(f"regions must be a list of at most {MAX_REGIONS} boxes.")
            exemption = arguments.get("exemption")
            if exemption is not None and not isinstance(exemption, str):
                raise InputRefusedError("exemption must be a string.")
            fill = arguments.get("fill")
            try:
                result = guard.redact_pdf_to(
                    file,
                    output,
                    overwrite=_flag(arguments, "overwrite"),
                    filename=name,
                    rules=_strings(arguments, "rules", len(REDACTION_RULES)),
                    terms=_strings(arguments, "terms", MAX_TERMS),
                    regions=regions,
                    exemption=exemption,
                    fill=fill if isinstance(fill, str) else None,
                )
            except NotWrittenError as err:
                return ToolResult.error(str(err))
            except OSError as err:
                return ToolResult.error(f"The redacted PDF could not be written to {output.name} ({err.strerror or err}).")
            structured = result.to_dict()
            structured.update(summary=result.summary(output=output.name), written=True, output_path=str(output))
            return _answer(structured)

        tools = {
            DOC_FORENSICS: Tool(
                name="audit_pdf",
                title="Check a PDF for hidden text and edits",
                description=(
                    "Checks a PDF with doc-forensics, Milliframe's PDF checker. It finds text a reader cannot see "
                    "(white on white, tiny, off the page, under a shape), instructions in that text written for an "
                    "AI model, black boxes that cover text still in the file, and edits made after the file was first "
                    "saved. Returns a verdict (ok or review), each finding with its page, and a custody digest tied to "
                    "the exact bytes checked. The file is not changed, and its hidden text is not repeated in the "
                    f"answer. {where}"
                ),
                input_schema=audit_pdf_schema,
                output_schema=AUDIT_OUTPUT,
                annotations={"title": "Check a PDF", **reading},
                run=self._guarded(audit(DOC_FORENSICS), audit_pdf_schema),
            ),
            OFFICE_FORENSICS: Tool(
                name="audit_office",
                title="Check an Office file or email for hidden content",
                description=(
                    "Checks a Word, Excel or PowerPoint file (.docx, .xlsx, .pptx, or the older .doc, .xls, .ppt) or "
                    "an email (.eml) with office-forensics. It finds hidden or white text, very hidden sheets, "
                    "comments and speaker notes, tracked changes that still hold deleted text, macros, external "
                    "templates, and HTML in an email that its plain text does not show. Returns a verdict, each "
                    "finding with where it stands in the file, and a custody digest. The file is not changed. "
                    f"{where}"
                ),
                input_schema=audit_office_schema,
                output_schema=AUDIT_OUTPUT,
                annotations={"title": "Check an Office file", **reading},
                run=self._guarded(audit(OFFICE_FORENSICS), audit_office_schema),
            ),
            AGENT_PAYLOAD_CDR: Tool(
                name="sanitize_agent_payload",
                title="Take hidden content out of an agent payload",
                description=(
                    "Takes out of a payload what a model reads and a person does not see, with agent-payload-cdr. "
                    "Give it a tool result, a fetched page or an MCP JSON-RPC message as text. It removes hidden "
                    "Unicode tag and direction characters, terminal escape sequences, HTML comments, and image markup "
                    "that would send data to another host, and adds no text of its own. Returns the text to hand on "
                    "(null when the payload is quarantined), each removal with its byte offset, and a custody digest. "
                    f"{where}"
                ),
                input_schema=sanitize_schema,
                output_schema=SANITIZE_OUTPUT,
                annotations={"title": "Sanitize a payload", **reading},
                run=self._guarded(sanitize, sanitize_schema),
            ),
            DOC_REDACT: Tool(
                name="redact_pdf",
                title="Redact a PDF for good",
                description=(
                    "Redacts a PDF with doc-redact. The text, images and shapes under each area are taken out of the "
                    "file, not covered, and the result is checked for anything left behind. Areas come from rules "
                    "(us_ssn, us_ein, iban_mod97, luhn_pan, aba_routing, email, phone, dob, mrn, case_number), from "
                    "terms you list, or from boxes you give by page. With none of the three, every rule runs. The "
                    "redacted PDF is written to output_path. A file already there is kept unless overwrite is true, "
                    f"and only a PDF is ever replaced. Terms are not written to any answer or log. {where}"
                ),
                input_schema=redact_schema,
                output_schema=REDACT_OUTPUT,
                annotations={
                    "title": "Redact a PDF",
                    "readOnlyHint": False,
                    # overwrite replaces a PDF that is already there: not only additive.
                    "destructiveHint": True,
                    "idempotentHint": False,
                    "openWorldHint": cloud,
                },
                run=self._guarded(redact, redact_schema),
            ),
        }
        return tools


def _answer(structured: Mapping[str, Any]) -> ToolResult:
    return ToolResult(structured=structured, text=json.dumps(structured, ensure_ascii=False, sort_keys=False))
