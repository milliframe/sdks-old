"""Guardrails for the OpenAI Agents SDK. Needs ``openai-agents``: ``pip install "milliframe-guard[openai-agents]"``.

    from agents import Agent, function_tool
    from agents.mcp import MCPServerStdio
    from milliframe_guard.openai_agents import payload_input_guardrail, payload_output_guardrail

    guard_output = payload_output_guardrail()             # Guard.from_env(): your server or the Cloud API
    fetch = MCPServerStdio(params={"command": "uvx", "args": ["mcp-server-fetch"]}, tool_output_guardrails=[guard_output])
    agent = Agent(name="Researcher", mcp_servers=[fetch], input_guardrails=[payload_input_guardrail()])
"""

from __future__ import annotations

import asyncio
import json
from typing import Any, Literal, Sequence

from agents import (
    GuardrailFunctionOutput,
    InputGuardrail,
    ToolGuardrailFunctionOutput,
    ToolOutputGuardrail,
    ToolOutputGuardrailData,
    input_guardrail,
    tool_output_guardrail,
)
from milliframe import MilliframeError, VerificationError

from .core import Guard
from .messages import explain

__all__ = ["payload_input_guardrail", "payload_output_guardrail"]


def _as_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, default=str)


def payload_output_guardrail(
    guard: Guard | None = None,
    *,
    on_quarantine: Literal["reject", "raise"] = "reject",
    fail_open: bool = False,
    image_hosts: Sequence[str] | None = None,
    name: str = "milliframe_payload_guard",
) -> ToolOutputGuardrail[Any]:
    """A tool output guardrail that runs each tool result through agent-payload-cdr before the model reads it.

    Attach it to a function tool (``function_tool(..., tool_output_guardrails=[...])``) or to every tool of an MCP
    server (``MCPServerStdio(..., tool_output_guardrails=[...])``). A clean result is allowed as it is. A result with
    stretches taken out reaches the model as the sanitized text, in place of the original (the SDK's
    ``reject_content`` with that text as the message). A quarantined result is replaced by a short note, or stops the
    run (``on_quarantine="raise"``). When the check cannot run, the result is withheld unless ``fail_open``. An answer
    that does not hold to its custody record is withheld whatever ``fail_open`` says.
    """
    if on_quarantine not in ("reject", "raise"):
        raise ValueError('on_quarantine is "reject" or "raise".')
    checker = guard if guard is not None else Guard.from_env()
    hosts = list(image_hosts) if image_hosts is not None else None

    async def check(data: ToolOutputGuardrailData) -> ToolGuardrailFunctionOutput:
        text = _as_text(data.output)
        if not text:
            return ToolGuardrailFunctionOutput.allow()
        try:
            result = await asyncio.to_thread(checker.sanitize_payload, text, image_hosts=hosts)
        except (MilliframeError, ValueError) as err:
            if isinstance(err, VerificationError):
                return ToolGuardrailFunctionOutput.reject_content(
                    f"The tool result was withheld: Milliframe's answer about it does not hold. {explain(err, checker)}",
                    output_info={"milliframe": "withheld"},
                )
            if fail_open:
                return ToolGuardrailFunctionOutput.allow(output_info={"milliframe": "unchecked"})
            return ToolGuardrailFunctionOutput.reject_content(
                f"The tool result was withheld: Milliframe could not check it. {explain(err, checker)}",
                output_info={"milliframe": "withheld"},
            )
        info = {"milliframe": {"verdict": result.verdict, "removed": len(result.removed), "custody": result.custody.digest_sha256}}
        if result.blocked:
            if on_quarantine == "raise":
                return ToolGuardrailFunctionOutput.raise_exception(output_info=info)
            return ToolGuardrailFunctionOutput.reject_content(f"The tool result was withheld. {result.summary()}", output_info=info)
        if result.removed:
            return ToolGuardrailFunctionOutput.reject_content(result.text or "", output_info=info)
        return ToolGuardrailFunctionOutput.allow(output_info=info)

    return tool_output_guardrail(check, name=name)


def _input_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    parts: list[str] = []
    for item in value or []:
        content = item.get("content") if isinstance(item, dict) else getattr(item, "content", None)
        if isinstance(content, str):
            parts.append(content)
        elif isinstance(content, list):
            for part in content:
                text = part.get("text") if isinstance(part, dict) else getattr(part, "text", None)
                if isinstance(text, str):
                    parts.append(text)
    return "\n".join(parts)


def payload_input_guardrail(
    guard: Guard | None = None,
    *,
    fail_open: bool = False,
    run_in_parallel: bool = False,
    name: str = "milliframe_input_guard",
) -> InputGuardrail[Any]:
    """An input guardrail that trips when the user's input holds what a model reads and a person does not see.

    The input's text goes through agent-payload-cdr. The tripwire is triggered when anything had to be taken out
    (Unicode tag characters that spell an instruction, an HTML comment, a terminal escape, remote image markup) or
    when the input was quarantined: the run then stops with ``InputGuardrailTripwireTriggered``, and ``output_info``
    holds what was found. When the check cannot run, the tripwire is triggered unless ``fail_open``, and an answer
    that does not hold to its custody record triggers it whatever ``fail_open`` says. The check runs
    before the model sees the input; ``run_in_parallel=True`` runs them side by side, as the SDK does by default.
    """
    checker = guard if guard is not None else Guard.from_env()

    @input_guardrail(name=name, run_in_parallel=run_in_parallel)
    async def check(ctx: Any, agent: Any, user_input: Any) -> GuardrailFunctionOutput:
        text = _input_text(user_input)
        if not text:
            return GuardrailFunctionOutput(output_info={"milliframe": "empty"}, tripwire_triggered=False)
        try:
            result = await asyncio.to_thread(checker.sanitize_payload, text, as_text=True)
        except (MilliframeError, ValueError) as err:
            unchecked = fail_open and not isinstance(err, VerificationError)
            return GuardrailFunctionOutput(output_info={"milliframe": explain(err, checker)}, tripwire_triggered=not unchecked)
        info = result.to_dict()
        info.pop("text", None)  # what the user typed stays out of the record
        return GuardrailFunctionOutput(output_info=info, tripwire_triggered=result.blocked or bool(result.removed))

    return check
