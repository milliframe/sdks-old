"""A stand-in Milliframe server for tests that must not reach a network.

It speaks the routes of the Cloud API (uploads, jobs, receipts) and of a self-hosted server (``/v1/status``,
``POST /v1/analyze``, over TCP or a Unix socket), with their status codes, job envelopes and custody records, and
answers with what you script. It inspects nothing: what it says about a file is what you told it to say.

    from milliframe_guard.testing import FakeMilliframe, Scripted, reason

    with FakeMilliframe("self_hosted") as fake:
        fake.script("doc-forensics", Scripted(verdict="review", reasons=[reason("HIDDEN_WHITE_ON_WHITE", page=1)]))
        check = fake.guard().audit_pdf(b"%PDF-1.7 ...")
        assert check.flagged
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import socketserver
import tempfile
import threading
import urllib.parse
import uuid
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Iterable, Mapping, Sequence, Union

from milliframe import Client, compute_custody_digest, compute_event_result_sha256, compute_params_sha256, sha256_bytes

from .core import AGENT_PAYLOAD_CDR, DOC_REDACT, MODELS, PAYLOAD_OUTPUTS, Guard

__all__ = ["FakeMilliframe", "Refusal", "Scripted", "Seen", "main", "reason", "redaction", "removals"]


@dataclass(frozen=True)
class Scripted:
    """What the fake answers for one call.

    ``verdict`` is the event's fused verdict (``ok``, ``review``, ``flag_segment``, ``block``); ``details`` what the
    pack states under ``models[<pack>]``; ``reasons`` its reason codes (see :func:`reason`); ``payload`` what a
    pack that hands something on (doc-redact, agent-payload-cdr) hands on, whose digest goes in the custody record.
    """

    verdict: str = "ok"
    details: Mapping[str, Any] = field(default_factory=dict)
    reasons: Sequence[Mapping[str, Any]] = ()
    recommended_action: str | None = None
    payload: bytes | None = None


@dataclass(frozen=True)
class Refusal:
    """A refusal: ``400 request_refused`` from a self-hosted server, a ``failed`` job on the Cloud API."""

    code: str = "request_refused"
    message: str = "the request was refused"
    retryable: bool = False


Answer = Union[Scripted, Refusal]
Answerer = Callable[[bytes, Mapping[str, Any]], Answer]


def reason(code: str, severity: str = "high", *, layer: str = "layer_c_symbolic", **evidence: Any) -> dict[str, Any]:
    """A reason code for :class:`Scripted`: ``reason("HIDDEN_WHITE_ON_WHITE", "critical", page=1)``."""
    return {"code": code, "severity": severity, "layer": layer, "confidence": 1.0, "evidence": evidence}


def removals(data: bytes, stretches: Sequence[tuple[int, int, str, str]]) -> Scripted:
    """An agent-payload-cdr answer taking ``(byte_offset, length, code, kind)`` stretches out of ``data``.

    With no stretch it is a ``pass``. Its sanitized digest and handed-on payload are those of ``data`` without the
    stretches, as the pack's own answers are.
    """
    out = bytearray()
    position = 0
    actions = []
    for offset, length, code, kind in sorted(stretches):
        out += data[position:offset]
        actions.append(
            {
                "byte_offset": offset,
                "bytes": length,
                "code": code,
                "in_member_name": False,
                "items": 1,
                "json_pointer": "",
                "kind": kind,
                "removed_sha256": sha256_bytes(data[offset : offset + length]),
            }
        )
        position = offset + length
    out += data[position:]
    sanitized = bytes(out)
    verdict = "sanitized" if actions else "pass"
    codes: dict[str, int] = {}
    for action in actions:
        codes[action["code"]] = codes.get(action["code"], 0) + 1
    severities = {"MCP_NEUTRALIZED_MARKDOWN_IMAGE_EXFIL": "warning"}
    details = {
        "schema": "milliframe.agent_payload_cdr.cdr.v1",
        "kind": "payload",
        "payload": "text",
        "message": None,
        "state": "analyzed",
        "verdict": verdict,
        "actions": actions,
        "actions_total": len(actions),
        "input": {"bytes": len(data)},
        "sanitized": {"bytes": len(sanitized), "sha256": sha256_bytes(sanitized)},
        "strings": {"read": 1, "total": 1},
        "tools": None,
    }
    return Scripted(
        verdict="flag_segment" if actions else "ok",
        details=details,
        reasons=[reason(code, severities.get(code, "high"), changes=count) for code, count in codes.items()],
        recommended_action="forward_sanitized_payload" if actions else None,
        payload=sanitized if actions else None,
    )


def redaction(redacted: bytes, areas: Sequence[Mapping[str, Any]] = (), *, verdict: str | None = None) -> Scripted:
    """A doc-redact answer handing on ``redacted`` with ``areas`` (``{"page": 1, "bbox_pt": [...], ...}``) cut out."""
    word = verdict or ("redacted" if areas else "sanitized")
    fused = {"redacted": "flag_segment", "sanitized": "ok", "review": "review", "refused": "block"}[word]
    refused = word == "refused"
    details = {
        "schema": "milliframe.doc_redact.answer.v1",
        "state": "rejected_request" if refused else "analyzed",
        "verdict": word,
        "post_redact_verified": not refused,
        "output": None if refused else {"bytes": len(redacted), "sha256": sha256_bytes(redacted), "size_ratio": 1.0},
        "redactions": [dict(area) for area in areas],
        "totals": {"redactions": len(areas), "scanned_pages_unread": 1 if word == "review" else 0},
    }
    return Scripted(
        verdict=fused,
        details=details,
        reasons=[reason("REDACTION_APPLIED", "info", redactions=len(areas))] if areas else [],
        recommended_action="release_redacted_document" if word == "redacted" else None,
        payload=None if refused else redacted,
    )


def _default_answer(model: str) -> Answerer:
    if model == AGENT_PAYLOAD_CDR:
        return lambda data, options: removals(data, [])
    if model == DOC_REDACT:
        return lambda data, options: redaction(data)
    details = {"state": "analyzed", "human_review_required": False}
    return lambda data, options: Scripted(details=details)


@dataclass(frozen=True)
class Seen:
    """One request the fake was sent. ``authorization`` is whether one came, never its value."""

    method: str
    path: str
    query: dict[str, str]
    headers: dict[str, str]
    authorization: bool
    body: bytes
    model_options: Any = None


class _UnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class FakeMilliframe:
    """A fake Milliframe server in this process, for tests.

    ``mode`` is ``"self_hosted"`` (on a Unix socket when ``unix_socket`` is a path or ``True``, else on TCP) or
    ``"cloud"`` (on TCP, with an API key). ``models`` are the packs it runs (default: the four this guard knows).
    ``closed`` makes the Cloud API answer ``503 not_open`` as it does before it opens. ``deliver_payloads`` lists what
    doc-redact and agent-payload-cdr hand on among a Cloud job's artifacts. ``scans_left`` counts down free scans
    (``429 sandbox_quota_exceeded`` at zero). ``polls_before_done`` keeps a Cloud job ``processing`` for that many reads.
    """

    def __init__(
        self,
        mode: str = "self_hosted",
        *,
        unix_socket: str | bool | None = None,
        api_key: str = "mf_test_fake_key",
        models: Iterable[str] = MODELS,
        version: str = "2026.12.0",
        closed: bool = False,
        deliver_payloads: bool = False,
        scans_left: int | None = None,
        polls_before_done: int = 0,
    ) -> None:
        if mode not in ("self_hosted", "cloud"):
            raise ValueError('mode is "self_hosted" or "cloud".')
        if mode == "cloud" and unix_socket:
            raise ValueError("The Cloud API is reached over HTTPS, not a Unix socket.")
        self.mode = mode
        self.api_key = api_key
        self.models = tuple(models)
        self.version = version
        self.closed = closed
        self.deliver_payloads = deliver_payloads
        self.scans_left = scans_left
        self.polls_before_done = polls_before_done
        self.requests: list[Seen] = []
        self._answers: dict[str, Answerer] = {model: _default_answer(model) for model in MODELS}
        self._uploads: dict[str, dict[str, Any]] = {}
        self._jobs: dict[str, dict[str, Any]] = {}
        self._files: dict[tuple[str, str], bytes] = {}
        self._lock = threading.Lock()
        self._folder: str | None = None
        self._socket_wanted = unix_socket
        self.unix_socket: str | None = None
        self.base_url = ""
        self._server: Any = None
        self._thread: threading.Thread | None = None

    # --- scripting -------------------------------------------------------------------------------------------

    def script(self, model: str, answer: Answer | Answerer) -> None:
        """Answer every later call to ``model`` with ``answer``, or with what ``answer(data, options)`` returns."""
        self._answers[model] = answer if callable(answer) else (lambda data, options, fixed=answer: fixed)

    # --- life ------------------------------------------------------------------------------------------------

    def start(self) -> FakeMilliframe:
        fake = self

        class Handler(_Handler):
            owner = fake

        if self.mode == "self_hosted" and self._socket_wanted:
            if isinstance(self._socket_wanted, str):
                path = self._socket_wanted
            else:
                # A socket path is limited to about 100 bytes: a short folder of its own.
                self._folder = tempfile.mkdtemp(prefix="mff")
                path = os.path.join(self._folder, "mf.sock")
            self._server = _UnixHTTPServer(path, Handler)
            self.unix_socket = path
            self.base_url = "http://localhost"
        else:
            self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            self._server.daemon_threads = True
            self.base_url = f"http://127.0.0.1:{self._server.server_address[1]}"
        server = self._server
        # A short poll: stop() waits for the loop to notice, and tests start and stop many of these.
        self._thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=0.02), name="fake-milliframe", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(5)
            self._thread = None
        if self._folder is not None:
            shutil.rmtree(self._folder, ignore_errors=True)
            self._folder = None

    def __enter__(self) -> FakeMilliframe:
        return self.start()

    def __exit__(self, *_exc: object) -> None:
        self.stop()

    # --- clients ---------------------------------------------------------------------------------------------

    def client(self, **options: Any) -> Client:
        """A ``milliframe.Client`` pointed at this fake."""
        if self.mode == "cloud":
            return Client(api_key=self.api_key, base_url=self.base_url, max_retries=0, **options)
        if self.unix_socket:
            return Client.from_local_server(unix_socket=self.unix_socket, max_retries=0, **options)
        return Client.from_local_server(self.base_url, max_retries=0, **options)

    def guard(self, **options: Any) -> Guard:
        """A :class:`~milliframe_guard.Guard` pointed at this fake (Cloud jobs polled every 10 ms)."""
        options.setdefault("poll_interval", 0.01)
        return Guard(self.client(), **options)

    def env(self) -> dict[str, str]:
        """The environment variables that point :meth:`Guard.from_env` (or a server started by one) at this fake."""
        if self.mode == "cloud":
            return {"MILLIFRAME_API_KEY": self.api_key, "MILLIFRAME_BASE_URL": self.base_url}
        if self.unix_socket:
            return {"MILLIFRAME_UNIX_SOCKET": self.unix_socket}
        return {"MILLIFRAME_SERVER_URL": self.base_url}

    # --- what the server does --------------------------------------------------------------------------------

    def _answer(self, model: str, data: bytes, options: Mapping[str, Any]) -> Answer:
        answer = self._answers.get(model) or _default_answer(model)
        return answer(data, options)

    def _event(
        self,
        model: str,
        data: bytes,
        scripted: Scripted,
        options: Mapping[str, Any] | None,
        *,
        delivery_mode: str,
        output: str,
        job_id: str | None = None,
    ) -> dict[str, Any]:
        reasons = [
            {
                "code": str(item["code"]),
                "layer": item.get("layer", "layer_c_symbolic"),
                "severity": item.get("severity", "high"),
                "confidence": float(item.get("confidence", 1.0)),
                "model_id": model,
                "evidence": dict(item.get("evidence") or {}),
            }
            for item in scripted.reasons
        ]
        event: dict[str, Any] = {
            "schema_version": "1.0.0",
            "session_id": f"sess_{uuid.uuid4().hex[:16]}",
            "job_id": job_id,
            "delivery_mode": delivery_mode,
            "pts_ms": None,
            "mode": "enforce",
            "runtime_ms": 1.0,
            "engine_bundle": "milliframe-engine 0.0.0-fake",
            "engine_bundle_hash": "sha256:" + "0" * 64,
            "model_versions": {model: self.version},
            "unavailable_modalities": [],
            "usable_spans": None,
            "models": {model: dict(scripted.details)},
            "ok": scripted.verdict == "ok",
            "fused_verdict": scripted.verdict,
            "recommended_action": scripted.recommended_action,
            "reason_codes": reasons,
            "artifacts": None,
        }
        outputs = {"result": compute_event_result_sha256(event)}
        if scripted.payload is not None and model in PAYLOAD_OUTPUTS:
            outputs[PAYLOAD_OUTPUTS[model]] = sha256_bytes(scripted.payload)
        custody: dict[str, Any] = {
            "input_sha256": sha256_bytes(data),
            "output_sha256": None,
            "outputs_sha256": outputs,
            "bundle_sha256s": {model: "sha256:" + hashlib.sha256(f"bundle {model}".encode()).hexdigest()},
            "pipeline_sha256s": {model: "sha256:" + hashlib.sha256(f"pipeline {model}".encode()).hexdigest()},
            "params_sha256": compute_params_sha256([model], model_options={model: dict(options or {})}, output=output, mode="enforce"),
            "signer_kind": "none",
            "signing_key_id": None,
            "signature": None,
            "signed_at_utc": None,
        }
        custody["digest_sha256"] = compute_custody_digest(custody)
        event["custody"] = custody
        return event

    def _status(self) -> dict[str, Any]:
        if self.mode == "cloud":
            if self.closed:
                return {"status": "not_open", "message": "The API is not open yet. Models, prices and docs: https://milliframe.com"}
            return {"status": "ok", "message": "The API is open. Docs: https://milliframe.com/docs"}
        return {
            "status": "ok",
            "delivery_mode": "self_hosted_container",
            "engine_bundle": "milliframe-engine 0.0.0-fake",
            "engine_bundle_hash": "sha256:" + "0" * 64,
            "models": {model: self.version for model in self.models},
            "license": None,
            "receipts": "none",
            "dev_keys": False,
        }

    def _create_job(self, body: Mapping[str, Any]) -> tuple[int, dict[str, Any]]:
        models = body.get("models")
        if not isinstance(models, list) or len(models) != 1 or not isinstance(models[0], str):
            return 422, {"error": "invalid_request", "message": "The fake runs one model a job.", "member": "models"}
        model = models[0]
        if model not in self.models:
            return 409, {"error": "model_not_available", "message": f"{model} is not open on the hosted API yet.", "model": model}
        source = body.get("source_uri")
        upload = next((item for item in self._uploads.values() if item["source_uri"] == source), None)
        if upload is None or upload.get("data") is None:
            return 422, {"error": "invalid_source_uri", "message": "source_uri must be an upload made through POST /v1/uploads."}
        if self.scans_left is not None:
            if self.scans_left <= 0:
                return 429, {"error": "sandbox_quota_exceeded", "message": "This month's 200 free scans are used.", "resets_on": "2027-01-01"}
            self.scans_left -= 1
        options = (body.get("model_options") or {}).get(model) or {}
        output = str(body.get("output", "both"))
        data = upload["data"]
        job_id = f"job_{uuid.uuid4().hex[:20]}"
        answer = self._answer(model, data, options)
        job: dict[str, Any] = {
            "schema_version": "1.0.0",
            "job_id": job_id,
            "status": "processing",
            "delivery_mode": "cloud_batch",
            "source_uri": source,
            "media_kind": body.get("media_kind", "document"),
            "preset": None,
            "models": [model],
            "model_versions": None,
            "resolved_model_versions": None,
            "output": output,
            "model_options": body.get("model_options"),
            "chunk_sec": None,
            "output_ttl_sec": 3600,
            "webhook_url": None,
            "created_at_utc": "2026-12-11T00:00:00Z",
            "completed_at_utc": None,
            "expires_at_utc": None,
            "billing": None,
            "artifacts": None,
            "custody": None,
            "error": None,
        }
        if isinstance(answer, Refusal):
            job.update(status="failed", error={"code": answer.code, "message": answer.message, "retryable": answer.retryable})
        else:
            event = self._event(model, data, answer, options, delivery_mode="cloud_batch", output=output, job_id=job_id)
            events = (json.dumps(event, separators=(",", ":")) + "\n").encode("utf-8")
            outputs = dict(event["custody"]["outputs_sha256"])
            outputs["events_jsonl"] = sha256_bytes(events)
            receipt: dict[str, Any] = {
                "input_sha256": sha256_bytes(data),
                "output_sha256": None,
                "outputs_sha256": outputs,
                "bundle_sha256s": event["custody"]["bundle_sha256s"],
                "pipeline_sha256s": event["custody"]["pipeline_sha256s"],
                "params_sha256": event["custody"]["params_sha256"],
                "signer_kind": "milliframe_cloud_test",
                "signing_key_id": "rcpt-key-test-0001",
                "signed_at_utc": "2026-12-11T00:00:01Z",
            }
            receipt["signature"] = base64.b64encode(hashlib.sha512(json.dumps(outputs, sort_keys=True).encode()).digest()).decode()
            receipt["digest_sha256"] = compute_custody_digest(receipt)
            self._files[(job_id, "events.jsonl")] = events
            self._files[(job_id, "receipt.json")] = json.dumps(receipt, sort_keys=True).encode()
            artifacts: dict[str, Any] = {
                "events_jsonl_url": f"{self.base_url}/_out/{job_id}/events.jsonl",
                "audit_certificate_url": f"{self.base_url}/_out/{job_id}/receipt.json",
            }
            name = PAYLOAD_OUTPUTS.get(model)
            if self.deliver_payloads and name is not None and answer.payload is not None:
                self._files[(job_id, name)] = answer.payload
                artifacts["structured_urls"] = {name: f"{self.base_url}/_out/{job_id}/{name}"}
            job.update(
                status="completed",
                resolved_model_versions={model: self.version},
                completed_at_utc="2026-12-11T00:00:01Z",
                expires_at_utc="2026-12-11T01:00:01Z",
                billing={
                    "billing_unit": "scan",
                    "billable_units": 1.0,
                    "media_duration_sec": None,
                    "chunks_processed": None,
                    "source_fps": None,
                    "billed_usd": 0.0,
                },
                artifacts=artifacts,
                custody=receipt,
            )
        self._jobs[job_id] = {"job": job, "polls": self.polls_before_done}
        shown = dict(job, status="queued", artifacts=None, custody=None, error=None, completed_at_utc=None, billing=None) if self.polls_before_done else job
        return 202, {"job": shown, "funding": "sandbox", "watermark": False}


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    owner: FakeMilliframe

    def address_string(self) -> str:  # a Unix peer has no address
        return "fake"

    def log_message(self, *_args: Any) -> None:  # a test's output stays its own
        return None

    def _body(self) -> bytes:
        if (self.headers.get("transfer-encoding") or "").lower() == "chunked":
            parts = []
            while True:
                size = int(self.rfile.readline().strip() or b"0", 16)
                if size == 0:
                    self.rfile.readline()
                    return b"".join(parts)
                parts.append(self.rfile.read(size))
                self.rfile.readline()
        length = int(self.headers.get("content-length") or 0)
        return self.rfile.read(length) if length else b""

    def _send(self, status: int, document: Any = None, *, raw: bytes | None = None, content_type: str = "application/json") -> None:
        body = raw if raw is not None else (json.dumps(document) + "\n").encode("utf-8")
        self.send_response(status)
        self.send_header("content-type", content_type)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _record(self, body: bytes, model_options: Any = None) -> tuple[str, dict[str, str]]:
        split = urllib.parse.urlsplit(self.path)
        query = dict(urllib.parse.parse_qsl(split.query, keep_blank_values=True))
        headers = {name.lower(): value for name, value in self.headers.items() if name.lower() != "authorization"}
        seen = Seen(
            method=self.command,
            path=split.path,
            query=query,
            headers=headers,
            authorization="authorization" in {name.lower() for name in self.headers.keys()},
            body=body,
            model_options=model_options,
        )
        with self.owner._lock:
            self.owner.requests.append(seen)
        return split.path, query

    def _authorized(self) -> bool:
        if self.headers.get("authorization") == f"Bearer {self.owner.api_key}":
            return True
        self._send(401, {"error": "unauthorized", "message": "The API key was not accepted."})
        return False

    def do_GET(self) -> None:  # noqa: N802
        path, _ = self._record(b"")
        owner = self.owner
        if path == "/health":
            self._send(200, {"status": "ok"})
            return
        if path == "/v1/status":
            self._send(200, owner._status())
            return
        if owner.mode == "cloud":
            if path.startswith("/_out/"):
                _, _, job_id, name = path.split("/", 3)
                data = owner._files.get((job_id, name))
                self._send(200 if data is not None else 404, raw=data or b"", content_type="application/octet-stream")
                return
            if not self._authorized():
                return
            if owner.closed:
                self._send(503, {"error": "not_open", "message": "The API is not open yet. Models, prices and docs: https://milliframe.com"})
                return
            parts = path.split("/")
            if len(parts) >= 4 and parts[1:3] == ["v1", "jobs"]:
                with owner._lock:
                    held = owner._jobs.get(parts[3])
                    if held is None:
                        self._send(404, {"error": "not_found", "message": "There is no such job."})
                        return
                    job = held["job"]
                    if held["polls"] > 0:
                        held["polls"] -= 1
                        job = dict(job, status="processing", artifacts=None, custody=None, error=None, completed_at_utc=None, billing=None)
                if len(parts) == 5 and parts[4] == "receipt":
                    self._send(200 if job.get("custody") else 404, job.get("custody") or {"error": "not_found", "message": "No receipt yet."})
                else:
                    self._send(200, job)
                return
        self._send(404, {"error": {"code": "not_found", "message": "nothing here"}} if owner.mode == "self_hosted" else {"error": "not_found", "message": "nothing here"})

    def do_PUT(self) -> None:  # noqa: N802
        body = self._body()
        path, _ = self._record(body)
        owner = self.owner
        if owner.mode == "cloud" and path.startswith("/_put/"):
            with owner._lock:
                upload = owner._uploads.get(path.rsplit("/", 1)[-1])
                if upload is None or upload["size_bytes"] != len(body):
                    self._send(400, raw=b"", content_type="text/plain")
                    return
                upload["data"] = body
            self._send(200, raw=b"", content_type="text/plain")
            return
        self._send(404, {"error": "not_found", "message": "nothing here"})

    def do_POST(self) -> None:  # noqa: N802
        body = self._body()
        owner = self.owner
        if owner.mode == "cloud":
            path, _ = self._record(body, self._json_options(body))
            if not self._authorized():
                return
            if owner.closed:
                self._send(503, {"error": "not_open", "message": "The API is not open yet. Models, prices and docs: https://milliframe.com"})
                return
            try:
                document = json.loads(body or b"{}")
            except ValueError:
                self._send(400, {"error": "invalid_json", "message": "The body is not JSON."})
                return
            with owner._lock:
                if path == "/v1/uploads":
                    upload_id = f"upl_{uuid.uuid4().hex[:20]}"
                    filename = str(document.get("filename") or "file")
                    headers = {"Content-Type": document["content_type"]} if document.get("content_type") else {}
                    upload = {
                        "upload_id": upload_id,
                        "upload_url": f"{owner.base_url}/_put/{upload_id}",
                        "upload_method": "PUT",
                        "upload_headers": headers,
                        "upload_expires_in_sec": 900,
                        "source_uri": f"r2://scratch/org_fake/uploads/{upload_id}/{urllib.parse.quote(filename)}",
                    }
                    owner._uploads[upload_id] = dict(upload, size_bytes=int(document.get("size_bytes") or 0), data=None)
                    self._send(201, upload)
                    return
                if path == "/v1/analyze":
                    status, answer = owner._create_job(document)
                    self._send(status, answer)
                    return
            self._send(404, {"error": "not_found", "message": "nothing here"})
            return
        # A self-hosted server: the document is the body, the request is in the query and the headers.
        options_text = self.headers.get("x-mf-model-options")
        try:
            options = json.loads(options_text) if options_text else None
        except ValueError:
            options = None
        path, query = self._record(body, options)
        if path != "/v1/analyze":
            self._send(404, {"error": {"code": "not_found", "message": "nothing here"}})
            return
        models = [model for model in (query.get("models") or "").split(",") if model]
        if len(models) != 1:
            self._refuse("the fake runs one model a request")
            return
        model = models[0]
        if model not in owner.models:
            self._refuse(f"no pack {model} is mounted on this server")
            return
        if options_text and options is None:
            self._refuse("model_options is not strict JSON")
            return
        model_options = (options or {}).get(model) or {}
        answer = owner._answer(model, body, model_options)
        if isinstance(answer, Refusal):
            self._refuse(answer.message, code=answer.code)
            return
        self._send(200, owner._event(model, body, answer, model_options, delivery_mode="self_hosted_container", output="both"))

    def _refuse(self, message: str, *, code: str = "request_refused") -> None:
        self._send(400, {"error": {"code": code, "message": message, "reasons": [message]}})

    @staticmethod
    def _json_options(body: bytes) -> Any:
        try:
            document = json.loads(body or b"{}")
        except ValueError:
            return None
        return document.get("model_options") if isinstance(document, dict) else None


def _strip_comments(data: bytes, options: Mapping[str, Any]) -> Scripted:
    """agent-payload-cdr as the command line's fake answers it: every HTML comment taken out, nothing else."""
    stretches = []
    start = 0
    while True:
        opened = data.find(b"<!--", start)
        if opened == -1:
            break
        closed = data.find(b"-->", opened)
        end = len(data) if closed == -1 else closed + 3
        stretches.append((opened, end - opened, "MCP_STRIPPED_HTML_COMMENT", "html_comment"))
        start = end
    return removals(data, stretches)


def main(argv: Sequence[str] | None = None) -> int:
    """Run a fake server until stdin closes, for tests in another language.

    The first line written to stdout is ``{"env": {...}}``: the environment variables that point a client at it.
    Its agent-payload-cdr takes HTML comments out, and quarantines a payload that holds ``--quarantine WORD``.
    """
    import argparse
    import sys

    parser = argparse.ArgumentParser(prog="python -m milliframe_guard.testing")
    parser.add_argument("--mode", choices=("self_hosted", "cloud"), default="self_hosted")
    parser.add_argument("--unix", action="store_true", help="serve a self-hosted fake on a Unix socket")
    parser.add_argument("--closed", action="store_true", help="the Cloud API answers 503 not_open")
    parser.add_argument("--quarantine", default=None, help="quarantine a payload that holds this word")
    args = parser.parse_args(argv)
    word = args.quarantine.encode() if args.quarantine else None

    def answer(data: bytes, options: Mapping[str, Any]) -> Scripted:
        if word is not None and word in data:
            details = dict(removals(data, []).details, verdict="quarantine", state="rejected_corrupt", sanitized=None)
            return Scripted(verdict="block", details=details, reasons=[reason("REJECTED_CORRUPT", "high")])
        return _strip_comments(data, options)

    with FakeMilliframe(args.mode, unix_socket=args.unix or None, closed=args.closed) as fake:
        fake.script(AGENT_PAYLOAD_CDR, answer)
        print(json.dumps({"env": fake.env()}), flush=True)
        sys.stdin.read()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
