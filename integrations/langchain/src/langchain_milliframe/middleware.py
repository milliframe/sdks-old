"""Agent middleware that sanitizes every tool result before the model reads it (needs ``langchain`` 1.x)."""

from __future__ import annotations

import asyncio
import json
from typing import Any, Awaitable, Callable, Literal, Optional, Sequence

from langchain.agents.middleware import AgentMiddleware, ToolCallRequest
from langchain_core.messages import ToolMessage
from milliframe import MilliframeError, VerificationError
from milliframe_guard import Guard, GuardError, explain

OnQuarantine = Literal["withhold", "raise"]


class MilliframePayloadMiddleware(AgentMiddleware):
    """Runs every tool result through agent-payload-cdr before the model sees it.

    A tool that reads a web page, a file or another MCP server hands its result to the model as it came, and the model
    reads what a person would not see: Unicode tag characters that spell an instruction, an HTML comment, a terminal
    escape, an image whose address carries data out. This middleware takes those stretches out of each text block of
    the result (all of a result's blocks in one call) and passes on the rest. The pack writes no text of its own.

    A quarantined result is withheld: the model gets a short note in its place (``on_quarantine="withhold"``), or the
    run stops with :class:`milliframe_guard.GuardError` (``"raise"``). When the check itself cannot run (the server is
    down, the API is not open), the result is withheld too, unless ``fail_open`` is set. An answer that does not hold
    to its custody record is no check that could not run: its result is withheld whatever ``fail_open`` says. ``tools`` limits the guard to
    the tools named. What was done is kept in the tool message's ``response_metadata["milliframe"]``, which the model
    does not read.
    """

    def __init__(
        self,
        guard: Optional[Guard] = None,
        *,
        tools: Optional[Sequence[str]] = None,
        on_quarantine: OnQuarantine = "withhold",
        fail_open: bool = False,
        image_hosts: Optional[Sequence[str]] = None,
    ) -> None:
        super().__init__()
        if on_quarantine not in ("withhold", "raise"):
            raise ValueError('on_quarantine is "withhold" or "raise".')
        self.guard = guard if guard is not None else Guard.from_env()
        self.only = frozenset(tools) if tools is not None else None
        self.on_quarantine = on_quarantine
        self.fail_open = fail_open
        self.image_hosts = list(image_hosts) if image_hosts is not None else None

    def wrap_tool_call(
        self,
        request: ToolCallRequest,
        handler: Callable[[ToolCallRequest], Any],
    ) -> Any:
        return self._clean(handler(request))

    async def awrap_tool_call(
        self,
        request: ToolCallRequest,
        handler: Callable[[ToolCallRequest], Awaitable[Any]],
    ) -> Any:
        result = await handler(request)
        return await asyncio.to_thread(self._clean, result)

    def _clean(self, result: Any) -> Any:
        if not isinstance(result, ToolMessage) or (self.only is not None and result.name not in self.only):
            return result  # a Command, or a tool this guard was not asked to watch
        content = result.content
        blocks: list[Any] = [content] if isinstance(content, str) else list(content)
        places = [index for index, block in enumerate(blocks) if _text_of(block)]
        if not places:
            return result
        # A block that is JSON goes alone as a payload, so that the pack reads its strings as JSON reads them (an
        # escaped terminal escape is an escape there). The other blocks go together as text, in one call.
        as_json = [index for index in places if _is_json(_text_of(blocks[index]) or "")]
        as_text = [index for index in places if index not in as_json]
        try:
            found: dict[int, Any] = {}
            for index in as_json:
                found[index] = self.guard.sanitize_payload(_text_of(blocks[index]) or "", image_hosts=self.image_hosts)
            if as_text:
                texts = self.guard.sanitize_texts([_text_of(blocks[index]) or "" for index in as_text], image_hosts=self.image_hosts)
                found.update(zip(as_text, texts))
            cleaned = [found[index] for index in places]
        except (MilliframeError, ValueError) as err:
            if isinstance(err, VerificationError):
                return _withheld(result, f"The tool result was withheld: Milliframe's answer about it does not hold. {explain(err, self.guard)}")
            if self.fail_open:
                return result
            return _withheld(result, f"The tool result was withheld: Milliframe could not check it. {explain(err, self.guard)}")
        blocked = [check for check in cleaned if check.blocked]
        if blocked:
            if self.on_quarantine == "raise":
                raise GuardError(f"A result of {result.name} was quarantined: {blocked[0].summary()}")
            return _withheld(result, f"The tool result was withheld. {blocked[0].summary()}")
        for index, check in zip(places, cleaned):
            blocks[index] = _with_text(blocks[index], check.text or "")
        removed = sum(len(check.removed) for check in cleaned)
        record = {
            "verdict": "sanitized" if removed else "pass",
            "removed": removed,
            "custody": sorted({check.custody.digest_sha256 for check in cleaned}),
        }
        metadata = {**result.response_metadata, "milliframe": record}
        new_content: Any = blocks[0] if isinstance(content, str) else blocks
        return result.model_copy(update={"content": new_content, "response_metadata": metadata})


def _is_json(text: str) -> bool:
    if text.lstrip()[:1] not in ("{", "["):
        return False
    try:
        json.loads(text)
    except ValueError:
        return False
    return True


def _text_of(block: Any) -> Optional[str]:
    if isinstance(block, str):
        return block
    if isinstance(block, dict) and block.get("type") == "text" and isinstance(block.get("text"), str):
        return block["text"]
    return None


def _with_text(block: Any, text: str) -> Any:
    return text if isinstance(block, str) else {**block, "text": text}


def _withheld(result: ToolMessage, note: str) -> ToolMessage:
    metadata = {**result.response_metadata, "milliframe": {"verdict": "withheld"}}
    return result.model_copy(update={"content": note, "status": "error", "response_metadata": metadata, "artifact": None})
