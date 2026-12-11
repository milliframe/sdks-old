"""A Model Context Protocol server over stdio, for tools only, in the standard library.

The client starts the server as a subprocess and speaks JSON-RPC 2.0 to it: one message a line on stdin, one a line
on stdout, UTF-8, no newline inside a message. stdout carries nothing else, and logs go to stderr. Tool calls run on
threads of their own, so a ``ping`` or a cancellation is answered while a check is under way.

Both eras of the protocol are served. A request whose ``params._meta`` names a protocol version is a 2026-07-28
request: it is answered statelessly, ``server/discover`` says what the server is, and every result carries
``resultType``. Anything else follows the ``initialize`` handshake of 2024-11-05 to 2025-11-25.
"""

from __future__ import annotations

import json
import sys
import threading
from dataclasses import dataclass, field
from typing import IO, Any, Callable, Mapping, Sequence

#: The stateless versions this server speaks (each request names its version in ``params._meta``).
MODERN_VERSIONS = ("2026-07-28",)
#: The handshake versions it speaks, newest first. An ``initialize`` that asks for another is answered with the first.
LEGACY_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
PROTOCOL_VERSIONS = MODERN_VERSIONS + LEGACY_VERSIONS

META_VERSION = "io.modelcontextprotocol/protocolVersion"
META_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
META_SERVER_INFO = "io.modelcontextprotocol/serverInfo"
#: How long a client may keep ``server/discover`` and ``tools/list`` answers. They name where files go, so they are
#: this user's (``private``).
CACHE_TTL_MS = 300_000

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
UNSUPPORTED_PROTOCOL_VERSION = -32022


@dataclass(frozen=True)
class ToolResult:
    """What a tool answers: a JSON object for programs, and the same as text for clients that read only text."""

    structured: Mapping[str, Any] | None
    text: str
    is_error: bool = False

    @classmethod
    def error(cls, message: str) -> ToolResult:
        return cls(structured=None, text=message, is_error=True)

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {"content": [{"type": "text", "text": self.text}], "isError": self.is_error}
        if self.structured is not None and not self.is_error:
            out["structuredContent"] = dict(self.structured)
        return out


@dataclass(frozen=True)
class Tool:
    """One tool: how the client lists it and what runs when it is called."""

    name: str
    title: str
    description: str
    input_schema: Mapping[str, Any]
    run: Callable[[Mapping[str, Any]], ToolResult]
    output_schema: Mapping[str, Any] | None = None
    annotations: Mapping[str, Any] = field(default_factory=dict)

    def listing(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "inputSchema": dict(self.input_schema),
        }
        if self.output_schema is not None:
            out["outputSchema"] = dict(self.output_schema)
        if self.annotations:
            out["annotations"] = dict(self.annotations)
        return out


def _error(request_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": error}


def _result(request_id: Any, result: Mapping[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": dict(result)}


class StdioServer:
    """Serve ``tools`` until stdin closes. ``tools`` is called for each ``tools/list`` and ``tools/call``."""

    def __init__(
        self,
        *,
        name: str,
        version: str,
        tools: Callable[[], Sequence[Tool]],
        title: str | None = None,
        instructions: str | None = None,
        stdin: IO[bytes] | None = None,
        stdout: IO[bytes] | None = None,
        on_call: Callable[[str, ToolResult, float], None] | None = None,
        on_crash: Callable[[str, BaseException], None] | None = None,
        find: Callable[[str], Tool | None] | None = None,
    ) -> None:
        self.name = name
        self.version = version
        self.title = title
        self.instructions = instructions
        self._tools = tools
        self._stdin = stdin if stdin is not None else sys.stdin.buffer
        self._stdout = stdout if stdout is not None else sys.stdout.buffer
        self._on_call = on_call
        self._on_crash = on_crash
        # What a call is looked up in: by default the listing, or a lookup of its own that does not ask the server.
        self._find = find if find is not None else (lambda name: next((tool for tool in self._tools() if tool.name == name), None))
        self._write_lock = threading.Lock()
        self._calls_lock = threading.Lock()
        self._calls: dict[Any, threading.Thread] = {}
        self._cancelled: set[Any] = set()
        self.protocol_version: str | None = None

    # --- the loop --------------------------------------------------------------------------------------------

    def serve(self) -> int:
        for raw in self._stdin:
            line = raw.strip()
            if line:
                self._handle_line(line)
        with self._calls_lock:
            running = list(self._calls.values())
        for thread in running:
            thread.join()
        return 0

    def _send(self, message: Any) -> None:
        data = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
        with self._write_lock:
            self._stdout.write(data)
            self._stdout.flush()

    def _handle_line(self, line: bytes) -> None:
        try:
            message = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            self._send(_error(None, PARSE_ERROR, "Parse error: a line that is not JSON."))
            return
        if isinstance(message, list):
            # A batch: earlier protocol versions allow one. Its calls run in turn and answer together.
            if not message:
                self._send(_error(None, INVALID_REQUEST, "An empty batch."))
                return
            answers = [answer for answer in (self._handle(item, batch=True) for item in message) if answer is not None]
            if answers:
                self._send(answers)
            return
        answer = self._handle(message)
        if answer is not None:
            self._send(answer)

    def _handle(self, message: Any, *, batch: bool = False) -> dict[str, Any] | None:
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            request_id = message.get("id") if isinstance(message, dict) else None
            return _error(request_id, INVALID_REQUEST, "Not a JSON-RPC 2.0 message.")
        method = message.get("method")
        if method is None:
            return None  # a response to a request of ours: this server sends none
        if not isinstance(method, str):
            return _error(message.get("id"), INVALID_REQUEST, "method must be a string.")
        if "id" not in message:
            self._notification(method, message.get("params"))
            return None
        request_id = message["id"]
        if isinstance(request_id, bool) or not isinstance(request_id, (str, int)):
            return _error(None, INVALID_REQUEST, "id must be a string or an integer.")
        params = message.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return _error(request_id, INVALID_PARAMS, "params must be an object.")
        meta = params.get("_meta")
        if isinstance(meta, dict) and META_VERSION in meta:
            return self._handle_modern(request_id, method, params, meta)
        if method == "server/discover":
            return _error(request_id, INVALID_PARAMS, f"server/discover needs params._meta with {META_VERSION} and {META_CAPABILITIES}.")
        if method == "initialize":
            return _result(request_id, self._initialize(params))
        if method == "ping":
            return _result(request_id, {})
        if method == "tools/list":
            return _result(request_id, {"tools": [tool.listing() for tool in self._tools()]})
        if method == "tools/call":
            if batch:
                return self._call(request_id, params)
            self._start_call(request_id, params)
            return None
        return _error(request_id, METHOD_NOT_FOUND, f"Method not found: {method}")

    def _handle_modern(self, request_id: Any, method: str, params: Mapping[str, Any], meta: Mapping[str, Any]) -> dict[str, Any] | None:
        """A 2026-07-28 request: no handshake, its version and the client's capabilities in its own ``_meta``."""
        asked = meta.get(META_VERSION)
        if asked not in MODERN_VERSIONS:
            return _error(
                request_id,
                UNSUPPORTED_PROTOCOL_VERSION,
                "Unsupported protocol version",
                {"supported": list(PROTOCOL_VERSIONS), "requested": asked if isinstance(asked, str) else str(asked)},
            )
        if not isinstance(meta.get(META_CAPABILITIES), dict):
            return _error(request_id, INVALID_PARAMS, f"params._meta needs {META_CAPABILITIES} (an object).")
        if method == "server/discover":
            out: dict[str, Any] = {
                "supportedVersions": list(MODERN_VERSIONS),
                "capabilities": {"tools": {"listChanged": False}},
                "ttlMs": CACHE_TTL_MS,
                "cacheScope": "private",
            }
            if self.instructions:
                out["instructions"] = self.instructions
            return self._modern(request_id, out)
        if method == "tools/list":
            if params.get("cursor") is not None:
                return _error(request_id, INVALID_PARAMS, "This server lists every tool at once: there is no next page.")
            tools = [tool.listing() for tool in self._tools()]
            return self._modern(request_id, {"tools": tools, "ttlMs": CACHE_TTL_MS, "cacheScope": "private"})
        if method == "tools/call":
            self._start_call(request_id, params, modern=True)
            return None
        return _error(request_id, METHOD_NOT_FOUND, f"Method not found: {method}")

    def _server_info(self) -> dict[str, Any]:
        info: dict[str, Any] = {"name": self.name, "version": self.version}
        if self.title:
            info["title"] = self.title
        return info

    def _modern(self, request_id: Any, result: Mapping[str, Any]) -> dict[str, Any]:
        out = dict(result)
        out["resultType"] = "complete"
        out["_meta"] = {META_SERVER_INFO: self._server_info()}
        return _result(request_id, out)

    def _notification(self, method: str, params: Any) -> None:
        if method == "notifications/cancelled" and isinstance(params, dict) and "requestId" in params:
            with self._calls_lock:
                if params["requestId"] in self._calls:
                    self._cancelled.add(params["requestId"])

    def _initialize(self, params: Mapping[str, Any]) -> dict[str, Any]:
        asked = params.get("protocolVersion")
        self.protocol_version = asked if asked in LEGACY_VERSIONS else LEGACY_VERSIONS[0]
        out: dict[str, Any] = {
            "protocolVersion": self.protocol_version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": self._server_info(),
        }
        if self.instructions:
            out["instructions"] = self.instructions
        return out

    # --- tool calls ------------------------------------------------------------------------------------------

    def _start_call(self, request_id: Any, params: Mapping[str, Any], *, modern: bool = False) -> None:
        def run() -> None:
            try:
                answer = self._call(request_id, params)
                if modern and "result" in answer:
                    answer = self._modern(request_id, answer["result"])
            finally:
                with self._calls_lock:
                    self._calls.pop(request_id, None)
                    cancelled = request_id in self._cancelled
                    self._cancelled.discard(request_id)
            if not cancelled:  # a cancelled request is answered by nothing
                self._send(answer)

        thread = threading.Thread(target=run, name=f"tool-call-{request_id}", daemon=True)
        with self._calls_lock:
            if request_id in self._calls:
                self._send(_error(request_id, INVALID_REQUEST, "A call with this id is already running."))
                return
            self._calls[request_id] = thread
        thread.start()

    def _call(self, request_id: Any, params: Mapping[str, Any]) -> dict[str, Any]:
        import time

        name = params.get("name")
        arguments = params.get("arguments")
        tool = self._find(name) if isinstance(name, str) else None
        if tool is None:
            return _error(request_id, INVALID_PARAMS, f"Unknown tool: {name}")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return _result(request_id, ToolResult.error("arguments must be an object.").to_json())
        began = time.monotonic()
        try:
            result = tool.run(arguments)
        except Exception as err:  # noqa: BLE001 - a tool's failure is answered, and the server goes on
            if self._on_crash is not None:
                self._on_crash(tool.name, err)
            result = ToolResult.error(f"{tool.name} failed with an unexpected error ({type(err).__name__}).")
        if self._on_call is not None:
            self._on_call(tool.name, result, time.monotonic() - began)
        return _result(request_id, result.to_json())
