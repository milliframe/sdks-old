"""Four LangChain tools over Milliframe's packs, and a toolkit that holds them.

Each tool answers the model with JSON (the verdict, the findings and where they stand, a custody digest) and keeps
the full result as the tool message's artifact. A document's hidden text is never put in front of the model.
"""

from __future__ import annotations

import json
from typing import Literal, Optional

from langchain_core.callbacks import CallbackManagerForToolRun
from langchain_core.tools import BaseTool, BaseToolkit, ToolException
from milliframe import MilliframeError
from milliframe_guard import (
    REDACTION_RULES,
    Check,
    FilePolicy,
    Guard,
    NotWrittenError,
    Redaction,
    Sanitized,
    explain,
    redacted_path,
)
from pydantic import BaseModel, ConfigDict, Field

_MAX_FINDINGS = 50


def _default_guard() -> Guard:
    return Guard.from_env()


class _FileArgs(BaseModel):
    path: str = Field(description="Path of the file on this computer.")
    include_details: bool = Field(default=False, description="Also return the pack's full report (larger).")


class _PayloadArgs(BaseModel):
    text: str = Field(description="The payload: a tool result, a fetched page, or an MCP JSON-RPC message.")
    as_text: bool = Field(default=False, description="Read it as plain text even if it begins like JSON.")


class _RedactArgs(BaseModel):
    path: str = Field(description="Path of the PDF on this computer.")
    output_path: Optional[str] = Field(default=None, description="Where to write the redacted PDF. Default: beside the input, ending in .redacted.pdf.")
    rules: Optional[list[Literal[REDACTION_RULES]]] = Field(  # type: ignore[valid-type]
        default=None, description="Rules to run. With no rules and no terms, every rule runs."
    )
    terms: Optional[list[str]] = Field(default=None, description="Words or phrases to cut wherever they stand.")
    overwrite: bool = Field(default=False, description="Replace a file already at output_path.")


class _MilliframeTool(BaseTool):
    """What the four tools share: the guard, the folders they may touch, and how a failure is told."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    guard: Guard = Field(default_factory=_default_guard, exclude=True)
    file_policy: FilePolicy = Field(default_factory=FilePolicy.from_env, exclude=True)
    response_format: Literal["content", "content_and_artifact"] = "content_and_artifact"
    handle_tool_error: bool = True

    def _fail(self, err: BaseException) -> ToolException:
        return ToolException(explain(err, self.guard))


class MilliframeAuditPDF(_MilliframeTool):
    """doc-forensics on a PDF: hidden text, instructions written for an AI, fake redactions, later edits."""

    name: str = "milliframe_audit_pdf"
    description: str = (
        "Checks a PDF with doc-forensics, Milliframe's PDF checker, before you read it or act on it. It finds text a "
        "reader cannot see, instructions in that text written for an AI model, black boxes that cover text still in "
        "the file, and edits made after the file was first saved. Returns a verdict (ok or review) and each finding "
        "with its page. The hidden text itself is not repeated."
    )
    args_schema: type[BaseModel] = _FileArgs

    def _run(self, path: str, include_details: bool = False, run_manager: Optional[CallbackManagerForToolRun] = None) -> tuple[str, Check]:
        try:
            check = self.guard.audit_pdf(self.file_policy.readable(path))
        except (MilliframeError, ValueError, TypeError) as err:
            raise self._fail(err) from err
        return json.dumps(check.to_dict(include_details=include_details, max_findings=_MAX_FINDINGS)), check


class MilliframeAuditOffice(_MilliframeTool):
    """office-forensics on a Word, Excel or PowerPoint file or an email."""

    name: str = "milliframe_audit_office"
    description: str = (
        "Checks a Word, Excel or PowerPoint file (.docx, .xlsx, .pptx, or the older .doc, .xls, .ppt) or an email "
        "(.eml) with office-forensics. It finds hidden or white text, very hidden sheets, comments and speaker notes, "
        "tracked changes that still hold deleted text, macros, and HTML in an email that its plain text does not "
        "show. Returns a verdict and each finding with where it stands in the file."
    )
    args_schema: type[BaseModel] = _FileArgs

    def _run(self, path: str, include_details: bool = False, run_manager: Optional[CallbackManagerForToolRun] = None) -> tuple[str, Check]:
        try:
            check = self.guard.audit_office(self.file_policy.readable(path))
        except (MilliframeError, ValueError, TypeError) as err:
            raise self._fail(err) from err
        return json.dumps(check.to_dict(include_details=include_details, max_findings=_MAX_FINDINGS)), check


class MilliframeSanitizePayload(_MilliframeTool):
    """agent-payload-cdr on a payload: what a model reads and a person does not see is taken out."""

    name: str = "milliframe_sanitize_payload"
    description: str = (
        "Takes out of a payload what a model reads and a person does not see: hidden Unicode tag and direction "
        "characters, terminal escape sequences, HTML comments, and image markup that would send data to another "
        "host. Give it a tool result, a fetched page or an MCP message as text. Returns the text to hand on (null "
        "when the payload is quarantined) and each removal with its byte offset."
    )
    args_schema: type[BaseModel] = _PayloadArgs

    def _run(self, text: str, as_text: bool = False, run_manager: Optional[CallbackManagerForToolRun] = None) -> tuple[str, Sanitized]:
        try:
            result = self.guard.sanitize_payload(text, as_text=as_text)
        except (MilliframeError, ValueError, TypeError) as err:
            raise self._fail(err) from err
        return json.dumps(result.to_dict()), result


class MilliframeRedactPDF(_MilliframeTool):
    """doc-redact on a PDF: areas taken out of the file for good, the result checked, the redacted PDF written."""

    name: str = "milliframe_redact_pdf"
    description: str = (
        "Redacts a PDF with doc-redact. The text, images and shapes under each area are taken out of the file, not "
        "covered, and the result is checked for anything left. Areas come from rules (us_ssn, us_ein, iban_mod97, "
        "luhn_pan, aba_routing, email, phone, dob, mrn, case_number) or from terms you list; with neither, every rule "
        "runs. Writes the redacted PDF and keeps a file already there unless overwrite is true."
    )
    args_schema: type[BaseModel] = _RedactArgs

    def _run(
        self,
        path: str,
        output_path: Optional[str] = None,
        rules: Optional[list[str]] = None,
        terms: Optional[list[str]] = None,
        overwrite: bool = False,
        run_manager: Optional[CallbackManagerForToolRun] = None,
    ) -> tuple[str, Redaction]:
        try:
            source = self.file_policy.readable(path)
            output = self.file_policy.writable(output_path if output_path else redacted_path(source))
            result = self.guard.redact_pdf_to(source, output, overwrite=overwrite, rules=rules, terms=terms)
        except NotWrittenError as err:
            raise ToolException(str(err)) from err
        except (MilliframeError, ValueError, TypeError) as err:
            raise self._fail(err) from err
        except OSError as err:
            raise ToolException(f"The redacted PDF could not be written ({err.strerror or err}).") from err
        shown = result.to_dict()
        shown.update(summary=result.summary(output=output.name), written=True, output_path=str(output))
        return json.dumps(shown), result


class MilliframeToolkit(BaseToolkit):
    """The four Milliframe tools over one guard.

    ``guard`` defaults to :meth:`milliframe_guard.Guard.from_env` (``MILLIFRAME_UNIX_SOCKET``,
    ``MILLIFRAME_SERVER_URL`` or ``MILLIFRAME_API_KEY``). ``include`` keeps only the tools named.
    """

    model_config = ConfigDict(arbitrary_types_allowed=True)

    guard: Guard = Field(default_factory=_default_guard)
    file_policy: FilePolicy = Field(default_factory=FilePolicy.from_env)
    include: Optional[list[str]] = None

    def get_tools(self) -> list[BaseTool]:
        tools: list[BaseTool] = [
            kind(guard=self.guard, file_policy=self.file_policy)
            for kind in (MilliframeAuditPDF, MilliframeAuditOffice, MilliframeSanitizePayload, MilliframeRedactPDF)
        ]
        if self.include is None:
            return tools
        return [tool for tool in tools if tool.name in self.include]
