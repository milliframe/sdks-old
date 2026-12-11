"""milliframe-mcp held to another implementation of the protocol and to its own declared schemas.

The official MCP Python client connects to the server as a subprocess, once probing ``server/discover``
(2026-07-28) and once with the ``initialize`` handshake, and calls every tool. Every answer the tools give is
then validated against the ``outputSchema`` the tool declares, with a JSON Schema validator.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

import jsonschema
from mcp import Client, StdioServerParameters

from milliframe_guard.testing import FakeMilliframe, Scripted, reason, redaction, removals

PDF = b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n"
EML = b"From: a@example.org\r\nTo: b@example.org\r\nSubject: order\r\n\r\nPlease see the attachment.\r\n"
ROOT = Path(__file__).resolve().parents[3]
PYTHONPATH = os.pathsep.join(str(ROOT / part) for part in ("python/src", "integrations/guard/src", "integrations/mcp/src"))


def _parameters(fake: FakeMilliframe) -> StdioServerParameters:
    return StdioServerParameters(command=sys.executable, args=["-m", "milliframe_mcp"], env={"PYTHONPATH": PYTHONPATH, **fake.env()})


def _script(fake: FakeMilliframe) -> None:
    fake.script("doc-forensics", Scripted(verdict="review", reasons=[reason("HIDDEN_WHITE_ON_WHITE", "high", page=1)]))
    fake.script("office-forensics", Scripted(verdict="ok", reasons=[reason("BENIGN_OFFICE_RESAVE_SIGNATURE", "info")]))
    fake.script("agent-payload-cdr", lambda data, options: removals(data, [(0, 4, "MCP_STRIPPED_ANSI_ESCAPE", "ansi_csi")]))
    fake.script("doc-redact", lambda data, options: redaction(b"%PDF-1.7 redacted", [{"page": 1, "bbox_pt": [1, 2, 3, 4], "rule": "email"}]))


async def _session(fake: FakeMilliframe, mode: str, folder: Path) -> dict[str, Any]:
    async with Client(_parameters(fake), mode=mode, read_timeout_seconds=30) as client:
        tools = await client.list_tools()
        listed = {tool.name: tool for tool in tools.tools}
        calls = {
            "audit_pdf": {"data_base64": base64.b64encode(PDF).decode()},
            "audit_office": {"data_base64": base64.b64encode(EML).decode()},
            "sanitize_agent_payload": {"text": "\x1b[8mok"},
            "redact_pdf": {"data_base64": base64.b64encode(PDF).decode(), "output_path": str(folder / f"{mode}.pdf")},
        }
        answers = {}
        for name, arguments in calls.items():
            result = await client.call_tool(name, arguments)
            answers[name] = (result.is_error, result.structured_content, result.content[0].text)
        return {"version": client.protocol_version, "tools": listed, "answers": answers}


class OfficialClientTest(unittest.TestCase):
    def test_both_eras_with_the_official_client(self) -> None:
        for mode, version in (("auto", "2026-07-28"), ("legacy", "2025-11-25")):
            with tempfile.TemporaryDirectory() as folder, FakeMilliframe("cloud", deliver_payloads=True) as fake:
                _script(fake)
                seen = asyncio.run(_session(fake, mode, Path(folder)))
                self.assertEqual(seen["version"], version, mode)
                self.assertEqual(sorted(seen["tools"]), ["audit_office", "audit_pdf", "redact_pdf", "sanitize_agent_payload"])
                for name, (is_error, structured, text) in seen["answers"].items():
                    self.assertFalse(is_error, (mode, name, text))
                    self.assertEqual(json.loads(text), structured)
                    jsonschema.validate(structured, seen["tools"][name].output_schema)
                self.assertEqual(seen["answers"]["sanitize_agent_payload"][1]["text"], "ok")
                self.assertEqual((Path(folder) / f"{mode}.pdf").read_bytes(), b"%PDF-1.7 redacted")


class DeclaredSchemaTest(unittest.TestCase):
    """Every tool's answer fits its outputSchema, and every input schema is itself valid JSON Schema."""

    def test_schemas(self) -> None:
        from milliframe_mcp.tools import AUDIT_OUTPUT, REDACT_OUTPUT, SANITIZE_OUTPUT, Toolbox

        for schema in (AUDIT_OUTPUT, SANITIZE_OUTPUT, REDACT_OUTPUT):
            jsonschema.Draft202012Validator.check_schema(schema)
        with tempfile.TemporaryDirectory() as folder:
            for mode in ("self_hosted", "cloud"):
                with FakeMilliframe(mode, unix_socket=(mode == "self_hosted"), deliver_payloads=True) as fake:
                    _script(fake)
                    toolbox = Toolbox(fake.guard())
                    tools = {tool.name: tool for tool in toolbox.tools()}
                    for tool in tools.values():
                        jsonschema.Draft202012Validator.check_schema(dict(tool.input_schema))
                    cases = {
                        "audit_pdf": {"data_base64": base64.b64encode(PDF).decode(), "include_details": True},
                        "audit_office": {"data_base64": base64.b64encode(EML).decode()},
                        "sanitize_agent_payload": {"text": "\x1b[8mok", "as_text": True},
                        "redact_pdf": {"data_base64": base64.b64encode(PDF).decode(), "output_path": str(Path(folder) / f"{mode}.pdf")},
                    }
                    for name, arguments in cases.items():
                        jsonschema.validate(arguments, dict(tools[name].input_schema))
                        result = tools[name].run(arguments)
                        if name == "redact_pdf" and mode == "self_hosted":
                            self.assertTrue(result.is_error)  # a self-hosted server hands back no file today
                            continue
                        self.assertFalse(result.is_error, (mode, name, result.text))
                        jsonschema.validate(dict(result.structured or {}), dict(tools[name].output_schema or {}))


if __name__ == "__main__":
    unittest.main()
