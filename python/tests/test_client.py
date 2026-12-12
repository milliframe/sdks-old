"""Comprehensive HTTP client tests against local loopback servers (Cloud API & self-hosted)."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Callable
from unittest.mock import patch

import milliframe
from milliframe import (
    ApiError,
    AuthenticationError,
    BatchJob,
    Client,
    ConflictError,
    CustodyReceipt,
    InferenceEvent,
    JobTimeoutError,
    MilliframeError,
    NotFoundError,
    PaymentRequiredError,
    PermissionDeniedError,
    RateLimitError,
    ValidationError,
    VerificationError,
    compute_custody_digest,
    sha256_bytes,
)


def _sample_custody(input_bytes: bytes, output_bytes: bytes | None = None) -> dict[str, Any]:
    out_sha = sha256_bytes(output_bytes) if output_bytes is not None else None
    outputs: dict[str, str] = {}
    if out_sha is not None:
        outputs["output_media"] = out_sha
    outputs["events_jsonl"] = sha256_bytes(b'{"ok":true}\n')
    base: dict[str, Any] = {
        "input_sha256": sha256_bytes(input_bytes),
        "output_sha256": out_sha,
        "outputs_sha256": outputs,
        "bundle_sha256s": {"pii-video": "sha256:" + "a" * 64},
        "pipeline_sha256s": {"pii-video": "sha256:" + "b" * 64},
        "params_sha256": "sha256:" + "c" * 64,
        "signer_kind": "none",
        "signing_key_id": None,
        "signature": None,
        "signed_at_utc": None,
    }
    base["digest_sha256"] = compute_custody_digest(base)
    return base


def _sample_job(
    job_id: str = "job_01TESTJOB0001",
    *,
    status: str = "queued",
    media_kind: str = "video",
    models: list[str] | None = None,
    artifacts: dict[str, Any] | None = None,
    custody: dict[str, Any] | None = None,
    error: dict[str, Any] | None = None,
) -> dict[str, Any]:
    is_done = status == "completed"
    return {
        "schema_version": "1.0.0",
        "job_id": job_id,
        "status": status,
        "delivery_mode": "cloud_batch",
        "source_uri": "r2://scratch/org/uploads/clip.mp4",
        "media_kind": media_kind,
        "preset": None,
        "models": models or ["pii-video"],
        "model_versions": {"pii-video": "2027.01"},
        "resolved_model_versions": {"pii-video": "2027.01"} if is_done else None,
        "output": "both",
        "model_options": None,
        "chunk_sec": 60 if media_kind in ("video", "audio") else None,
        "output_ttl_sec": 3600,
        "webhook_url": None,
        "created_at_utc": "2026-12-04T00:00:00Z",
        "completed_at_utc": "2026-12-04T00:01:00Z" if is_done else None,
        "expires_at_utc": "2026-12-04T01:01:00Z" if is_done else None,
        "billing": (
            {
                "billing_unit": "minute",
                "billable_units": 1.0,
                "media_duration_sec": 60.0,
                "chunks_processed": 1,
                "source_fps": 30.0,
                "billed_usd": 0.035,
            }
            if is_done
            else None
        ),
        "artifacts": artifacts,
        "custody": custody,
        "error": error,
    }


def _sample_event() -> dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "session_id": "sess_test_0001",
        "job_id": None,
        "delivery_mode": "self_hosted_container",
        "pts_ms": None,
        "mode": "shadow",
        "runtime_ms": 4.2,
        "engine_bundle": "milliframe-engine 0.1.0",
        "engine_bundle_hash": "sha256:" + "1" * 64,
        "model_versions": {"doc-forensics": "2026.12.0"},
        "unavailable_modalities": [],
        "usable_spans": [{"start_ms": 0, "end_ms": 1000, "usable": True, "flags": []}],
        "models": {"doc-forensics": {"revisions": 2}},
        "ok": False,
        "fused_verdict": "review",
        "recommended_action": "manual_review",
        "reason_codes": [
            {
                "code": "PDF_XREF_INCREMENTAL_EDIT",
                "layer": "layer_c_symbolic",
                "severity": "critical",
                "confidence": 0.99,
                "model_id": "doc-forensics",
                "evidence": {"page": 1},
            }
        ],
        "artifacts": None,
        "custody": _sample_custody(b"%PDF-1.7 sample"),
    }


class _RouterHandler(BaseHTTPRequestHandler):
    def _dispatch(self, method: str) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length) if length > 0 else b""
        req = {
            "method": method,
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "body": body,
        }
        self.server.requests.append(req)  # type: ignore[attr-defined]
        responder: Callable[[dict[str, Any]], tuple[int, dict[str, str], bytes]] = self.server.responder  # type: ignore[attr-defined]
        code, headers, out = responder(req)
        self.send_response(code)
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(out)

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._dispatch("PUT")

    def log_message(self, *args: object) -> None:
        return None


def _json_resp(code: int, payload: Any, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    return code, hdrs, json.dumps(payload).encode("utf-8")


class _LoopbackMixin:
    server: HTTPServer
    thread: threading.Thread
    base_url: str

    def start_server(self, responder: Callable[[dict[str, Any]], tuple[int, dict[str, str], bytes]]) -> None:
        self.server = HTTPServer(("127.0.0.1", 0), _RouterHandler)
        self.server.requests = []  # type: ignore[attr-defined]
        self.server.responder = responder  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"

    def stop_server(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    @property
    def recorded(self) -> list[dict[str, Any]]:
        return self.server.requests  # type: ignore[attr-defined]


class CloudClientTest(_LoopbackMixin, unittest.TestCase):
    def setUp(self) -> None:
        self.responder: Callable[[dict[str, Any]], tuple[int, dict[str, str], bytes]] = lambda _req: _json_resp(
            200, {"status": "ok", "message": "The API is open."}
        )
        self.start_server(lambda req: self.responder(req))
        # Second loopback server simulates a separate object storage origin for presigned PUT/GET.
        self.storage_server = HTTPServer(("127.0.0.1", 0), _RouterHandler)
        self.storage_server.requests = []  # type: ignore[attr-defined]
        self.storage_responder: Callable[[dict[str, Any]], tuple[int, dict[str, str], bytes]] = lambda _req: (
            200,
            {},
            b"",
        )
        self.storage_server.responder = lambda req: self.storage_responder(req)  # type: ignore[attr-defined]
        self.storage_thread = threading.Thread(
            target=self.storage_server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )
        self.storage_thread.start()
        self.storage_url = f"http://127.0.0.1:{self.storage_server.server_port}"

    def tearDown(self) -> None:
        self.stop_server()
        self.storage_server.shutdown()
        self.storage_server.server_close()
        self.storage_thread.join(timeout=5)

    def test_env_var_configuration_and_missing_key(self) -> None:
        with patch.dict(
            os.environ,
            {"MILLIFRAME_API_KEY": "test-key-from-env", "MILLIFRAME_BASE_URL": self.base_url},
            clear=False,
        ):
            client = Client(max_retries=0)
            self.assertEqual(client.base_url, self.base_url)
            st = client.status()
            self.assertTrue(st.open)
            self.assertEqual(client.health(), {"status": "ok", "message": "The API is open."})

        with patch.dict(os.environ, {}, clear=True):
            anon = Client(base_url=self.base_url, max_retries=0)
            with self.assertRaises(AuthenticationError) as ctx:
                anon.get_job("job_01TESTJOB0001")
            self.assertEqual(ctx.exception.code, "missing_api_key")

    def test_presigned_upload_and_analyze_cloud_batch_flow(self) -> None:
        video_bytes = b"\x00\x00\x00\x18ftypmp42sample-video-data"
        output_bytes = b"\x00\x00\x00\x18ftypmp42redacted-video"
        custody = _sample_custody(video_bytes, output_bytes)
        poll_calls = {"count": 0}

        def api_handler(req: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
            if req["method"] == "POST" and req["path"] == "/v1/uploads":
                body = json.loads(req["body"])
                return _json_resp(
                    201,
                    {
                        "upload_id": "upl_01TESTUPLOAD1",
                        "upload_url": f"{self.storage_url}/bucket/clip.mp4?sig=abc",
                        "upload_method": "PUT",
                        "upload_headers": {
                            "Content-Length": str(body["size_bytes"]),
                            "Content-Type": body["content_type"],
                        },
                        "upload_expires_in_sec": 900,
                        "source_uri": "r2://scratch/org/uploads/clip.mp4",
                    },
                )
            if req["method"] == "POST" and req["path"] == "/v1/analyze":
                body = json.loads(req["body"])
                job = _sample_job(
                    status="queued",
                    media_kind=body["media_kind"],
                    models=body["models"],
                )
                return _json_resp(
                    202,
                    {"job": job, "funding": "credits", "watermark": False, "max_duration_sec": 300},
                )
            if req["method"] == "GET" and req["path"] == "/v1/jobs/job_01TESTJOB0001":
                poll_calls["count"] += 1
                if poll_calls["count"] == 1:
                    return _json_resp(200, _sample_job(status="processing"))
                return _json_resp(
                    200,
                    _sample_job(
                        status="completed",
                        artifacts={
                            "output_media_url": f"{self.storage_url}/bucket/out.mp4?sig=def",
                            "events_jsonl_url": f"{self.storage_url}/bucket/events.jsonl?sig=ghi",
                            "audit_certificate_url": f"{self.base_url}/v1/jobs/job_01TESTJOB0001/receipt",
                        },
                        custody=custody,
                    ),
                )
            if req["method"] == "GET" and req["path"] == "/v1/jobs/job_01TESTJOB0001/receipt":
                return _json_resp(200, custody)
            return _json_resp(404, {"error": "not_found", "message": "No such route."})

        def storage_handler(req: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
            if req["method"] == "PUT":
                return 200, {}, b""
            if req["method"] == "GET" and "out.mp4" in req["path"]:
                return 200, {"Content-Type": "video/mp4"}, output_bytes
            return 404, {}, b""

        self.responder = api_handler
        self.storage_responder = storage_handler

        with tempfile.TemporaryDirectory() as tmpdir:
            src_path = Path(tmpdir) / "clip.mp4"
            src_path.write_bytes(video_bytes)
            dst_path = Path(tmpdir) / "redacted.mp4"

            with Client(api_key="test-cloud-token", base_url=self.base_url, max_retries=0) as client:
                job = client.analyze(
                    file=src_path,
                    models=["pii-video@2027.01", "pii-audio"],
                    output="both",
                    model_options={"pii-video": {"blur_style": "pixelate"}},
                    idempotency_key="idem-00000001",
                    wait=True,
                    poll_interval=0.01,
                    wait_timeout=5.0,
                )
                assert isinstance(job, BatchJob)
                self.assertEqual(job.status, "completed")
                self.assertTrue(job.is_succeeded)
                self.assertEqual(job.job_id, "job_01TESTJOB0001")
                self.assertIsNotNone(job.billing)
                self.assertEqual(job.billing.billed_usd, 0.035)  # type: ignore[union-attr]
                self.assertIsInstance(job.custody, CustodyReceipt)

                # Verify upload PUT carried exact Content-Length & NO Authorization header.
                put_reqs = [r for r in self.storage_server.requests if r["method"] == "PUT"]  # type: ignore[attr-defined]
                self.assertEqual(len(put_reqs), 1)
                self.assertEqual(put_reqs[0]["headers"]["content-length"], str(len(video_bytes)))
                self.assertEqual(put_reqs[0]["headers"]["content-type"], "video/mp4")
                self.assertNotIn("authorization", put_reqs[0]["headers"])
                self.assertEqual(put_reqs[0]["body"], video_bytes)

                # Verify POST /v1/analyze request body & headers.
                analyze_req = next(r for r in self.recorded if r["path"] == "/v1/analyze")
                self.assertEqual(analyze_req["headers"]["authorization"], "Bearer test-cloud-token")
                self.assertEqual(analyze_req["headers"]["idempotency-key"], "idem-00000001")
                self.assertEqual(analyze_req["headers"]["user-agent"], f"milliframe-python/{milliframe.__version__}")
                sent_body = json.loads(analyze_req["body"])
                self.assertEqual(sent_body["models"], ["pii-video", "pii-audio"])
                self.assertEqual(sent_body["model_versions"], {"pii-video": "2027.01"})
                self.assertEqual(sent_body["media_kind"], "video")
                self.assertEqual(sent_body["source_uri"], "r2://scratch/org/uploads/clip.mp4")

                # Download output to disk with SHA-256 verification and verify no auth leaked to bucket.
                saved = client.download_output(job, destination=dst_path)
                self.assertEqual(saved, dst_path)
                self.assertEqual(dst_path.read_bytes(), output_bytes)
                get_storage = [r for r in self.storage_server.requests if r["method"] == "GET"]  # type: ignore[attr-defined]
                self.assertEqual(len(get_storage), 1)
                self.assertNotIn("authorization", get_storage[0]["headers"])

                # Download receipt via same-origin API URL forwards Bearer token.
                cert_bytes = client.download_output(job, artifact="audit_certificate")
                assert isinstance(cert_bytes, bytes)
                self.assertEqual(json.loads(cert_bytes)["digest_sha256"], custody["digest_sha256"])
                receipt_req = next(r for r in self.recorded if r["path"].endswith("/receipt"))
                self.assertEqual(receipt_req["headers"]["authorization"], "Bearer test-cloud-token")

                # Standalone get_receipt()
                receipt = client.get_receipt("job_01TESTJOB0001")
                self.assertEqual(receipt.digest_sha256, custody["digest_sha256"])

    def test_download_output_rejects_tampered_bytes(self) -> None:
        video_bytes = b"input"
        good_output = b"clean-redacted"
        custody = _sample_custody(video_bytes, good_output)
        job = BatchJob.from_dict(
            _sample_job(
                status="completed",
                artifacts={"output_media_url": f"{self.storage_url}/bucket/tampered.mp4"},
                custody=custody,
            )
        )
        self.storage_responder = lambda _req: (200, {}, b"tampered-bytes")
        client = Client(api_key="test-token", base_url=self.base_url, max_retries=0)
        with self.assertRaisesRegex(VerificationError, "SHA-256 verification") as caught:
            client.download_output(job, verify_digest=True)
        self.assertIsInstance(caught.exception, MilliframeError)
        self.assertEqual(caught.exception.problems, ("output_media is not the file the job's custody record binds",))
        # Opting out of digest check returns raw bytes.
        self.assertEqual(client.download_output(job, verify_digest=False), b"tampered-bytes")

    def test_list_jobs_and_wait_timeout_and_failure(self) -> None:
        self.responder = lambda req: (
            _json_resp(200, {"jobs": [_sample_job("job_01LIST00001")]})
            if req["path"].startswith("/v1/jobs?")
            else _json_resp(200, _sample_job("job_01SLOW00001", status="processing"))
        )
        client = Client(api_key="test-token", base_url=self.base_url, max_retries=0)
        jobs = client.list_jobs(limit=5)
        self.assertEqual(len(jobs), 1)
        self.assertEqual(jobs[0].job_id, "job_01LIST00001")

        with self.assertRaises(JobTimeoutError):
            client.wait_for_job("job_01SLOW00001", poll_interval=0.01, timeout=0.03)

        failed_job = _sample_job(
            "job_01FAIL00001",
            status="failed",
            error={"code": "rejected_corrupt", "message": "Stream is unreadable.", "retryable": False},
        )
        self.responder = lambda _req: _json_resp(200, failed_job)
        returned = client.wait_for_job("job_01FAIL00001", poll_interval=0.01, raise_on_failure=False)
        self.assertTrue(returned.is_failed)
        self.assertEqual(returned.error.code, "rejected_corrupt")  # type: ignore[union-attr]
        with self.assertRaises(ApiError) as err_ctx:
            client.wait_for_job("job_01FAIL00001", poll_interval=0.01, raise_on_failure=True)
        self.assertEqual(err_ctx.exception.code, "rejected_corrupt")

    def test_http_error_status_mapping(self) -> None:
        cases: list[tuple[int, type[ApiError], dict[str, Any]]] = [
            (400, ValidationError, {"error": "bad_request", "message": "Malformed input."}),
            (401, AuthenticationError, {"error": "unauthorized", "message": "Invalid API key."}),
            (402, PaymentRequiredError, {"error": "insufficient_credits", "message": "Top up required."}),
            (403, PermissionDeniedError, {"error": "cloud_terms_required", "message": "Accept terms."}),
            (404, NotFoundError, {"error": "not_found", "message": "No such job."}),
            (409, ConflictError, {"error": "model_not_available", "message": "Model closed."}),
            (422, ValidationError, {"error": "invalid_model_options", "message": "Bad options.", "problems": ["blur_style invalid"]}),
            (429, RateLimitError, {"error": "concurrency_limit", "message": "Too many jobs."}),
            (500, ApiError, {"error": "internal", "message": "Server error."}),
            (503, ApiError, {"error": "not_open", "message": "Service unavailable."}),
        ]
        client = Client(api_key="test-token", base_url=self.base_url, max_retries=0)
        for status_code, exc_cls, payload in cases:
            headers = {"Retry-After": "3"} if status_code == 429 else {}
            self.responder = lambda _req, sc=status_code, pl=payload, h=headers: _json_resp(sc, pl, h)
            with self.assertRaises(exc_cls) as ctx:
                client.get_job("job_01ERR00001")
            err = ctx.exception
            self.assertIsInstance(err, MilliframeError)
            self.assertEqual(err.status_code, status_code)
            self.assertEqual(err.code, payload["error"])
            if status_code == 422:
                self.assertEqual(err.reasons, ("blur_style invalid",))
            if status_code == 429:
                assert isinstance(err, RateLimitError)
                self.assertEqual(err.retry_after, 3.0)

    def test_retries_transient_503_on_get_but_not_non_idempotent_post(self) -> None:
        attempts = {"get": 0, "post": 0}

        def flaky(req: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
            if req["method"] == "GET":
                attempts["get"] += 1
                if attempts["get"] == 1:
                    return _json_resp(503, {"error": "busy", "message": "Retry shortly."})
                return _json_resp(200, _sample_job("job_01RETRY0001"))
            attempts["post"] += 1
            return _json_resp(503, {"error": "busy", "message": "Retry shortly."})

        self.responder = flaky
        client = Client(api_key="test-token", base_url=self.base_url, max_retries=2, retry_backoff_sec=0.005)
        job = client.get_job("job_01RETRY0001")
        self.assertEqual(job.job_id, "job_01RETRY0001")
        self.assertEqual(attempts["get"], 2)

        with self.assertRaises(ApiError):
            client.create_job(source_uri="https://example.com/clip.mp4", media_kind="video")
        self.assertEqual(attempts["post"], 1)

        # With an Idempotency-Key, transient 503 on POST /v1/analyze IS retried safely.
        idem_attempts = {"n": 0}

        def flaky_idem(_req: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
            idem_attempts["n"] += 1
            if idem_attempts["n"] == 1:
                return _json_resp(503, {"error": "busy", "message": "Try again."})
            return _json_resp(
                200,
                {"job": _sample_job("job_01IDEM00001"), "funding": "sandbox", "watermark": True, "max_duration_sec": 120},
            )

        self.responder = flaky_idem
        replayed = client.create_job(
            source_uri="https://example.com/clip.mp4",
            media_kind="video",
            idempotency_key="idem-safe-retry-0001",
        )
        self.assertEqual(idem_attempts["n"], 2)
        self.assertEqual(replayed.job_id, "job_01IDEM00001")
        self.assertEqual(replayed.funding, "sandbox")
        self.assertTrue(replayed.watermark)
        self.assertEqual(replayed.max_duration_sec, 120)

    def test_download_named_artifact_and_direct_url(self) -> None:
        sheet_bytes = b"tracks-summary-json"
        custody = _sample_custody(b"raw")
        custody["outputs_sha256"]["tracks_summary"] = sha256_bytes(sheet_bytes)
        custody["digest_sha256"] = compute_custody_digest(custody)
        job = BatchJob.from_dict(
            _sample_job(
                status="completed",
                artifacts={"structured_urls": {"tracks_summary": f"{self.storage_url}/bucket/summary.json"}},
                custody=custody,
            )
        )
        self.storage_responder = lambda _req: (200, {"Content-Type": "application/json"}, sheet_bytes)
        client = Client(api_key="test-token", base_url=self.base_url, max_retries=0)
        self.assertEqual(client.download_output(job, artifact="tracks_summary"), sheet_bytes)
        self.assertEqual(client.download_output(f"{self.storage_url}/bucket/summary.json"), sheet_bytes)

    def test_client_validation_errors(self) -> None:
        client = Client(api_key="test-token", base_url=self.base_url, max_retries=0)
        with self.assertRaises(ValidationError):
            client.create_job(source_uri="https://example.com/a.mp4", model="pii-video", models=["pii-video"])
        with self.assertRaises(ValidationError):
            client.create_job(source_uri="https://example.com/a.mp4", models=["pii-video", "pii-video"])
        with self.assertRaises(ValidationError):
            client.create_job(
                source_uri="https://example.com/a.mp4",
                model="pii-video@2027.01",
                model_versions={"pii-video": "2027.02"},
            )
        with self.assertRaises(ValidationError):
            client.create_job(
                source_uri="https://example.com/a.mp4",
                model="pii-video",
                model_options={"doc-forensics": {}},
            )
        with self.assertRaises(ValidationError):
            client.create_job(source_uri="https://example.com/noext")
        with self.assertRaises(ValidationError):
            Client(runtime="invalid_mode")


class SelfHostedClientTest(_LoopbackMixin, unittest.TestCase):
    def setUp(self) -> None:
        self.responder: Callable[[dict[str, Any]], tuple[int, dict[str, str], bytes]] = lambda _req: _json_resp(
            200, {"status": "ok"}
        )
        self.start_server(lambda req: self.responder(req))

    def tearDown(self) -> None:
        self.stop_server()

    def test_self_hosted_status_health_and_direct_analyze(self) -> None:
        pdf_bytes = b"%PDF-1.7 test document bytes"

        def local_server(req: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
            if req["method"] == "GET" and req["path"] == "/health":
                return _json_resp(200, {"status": "ok"})
            if req["method"] == "GET" and req["path"] == "/v1/status":
                return _json_resp(
                    200,
                    {
                        "status": "ok",
                        "engine_bundle": "milliframe-engine 0.1.0",
                        "engine_bundle_hash": "sha256:" + "1" * 64,
                        "delivery_mode": "self_hosted_container",
                        "models": {"doc-forensics": "2026.12.0"},
                        "graphs": {},
                        "license": None,
                        "receipts": "none",
                        "dev_keys": False,
                    },
                )
            if req["method"] == "POST" and req["path"].startswith("/v1/analyze"):
                return _json_resp(200, _sample_event())
            return _json_resp(404, {"error": {"code": "not_found", "message": "No route", "reasons": []}})

        self.responder = local_server
        client = Client.from_local_server(self.base_url)

        self.assertEqual(client.health(), {"status": "ok"})
        st = client.status()
        self.assertTrue(st.open)
        self.assertEqual(st.delivery_mode, "self_hosted_container")
        self.assertEqual(st.models, {"doc-forensics": "2026.12.0"})
        self.assertFalse(st.dev_keys)

        event = client.analyze(
            pdf_bytes,
            filename="invoice.pdf",
            model="doc-forensics",
            mode="shadow",
            model_options={"doc-forensics": {"evidence_text": True}},
            session_id="sess_test_0001",
        )
        assert isinstance(event, InferenceEvent)
        self.assertFalse(event.ok)
        self.assertEqual(event.fused_verdict, "review")
        self.assertEqual(event.reason_codes[0].code, "PDF_XREF_INCREMENTAL_EDIT")
        self.assertEqual(event.raw["models"]["doc-forensics"]["revisions"], 2)

        post_req = next(r for r in self.recorded if r["method"] == "POST")
        self.assertEqual(post_req["path"], "/v1/analyze?models=doc-forensics&mode=shadow")
        self.assertEqual(post_req["body"], pdf_bytes)
        self.assertEqual(post_req["headers"]["content-type"], "application/pdf")
        self.assertEqual(post_req["headers"]["x-mf-session-id"], "sess_test_0001")
        self.assertEqual(
            json.loads(post_req["headers"]["x-mf-model-options"]),
            {"doc-forensics": {"evidence_text": True}},
        )
        self.assertNotIn("authorization", post_req["headers"])

    def test_self_hosted_refusal_parses_nested_error_reasons(self) -> None:
        self.responder = lambda _req: _json_resp(
            400,
            {
                "error": {
                    "code": "request_refused",
                    "message": "unknown option 'foo'",
                    "reasons": ["unknown option 'foo'", "mode invalid"],
                }
            },
        )
        client = Client.from_local_server(self.base_url)
        with self.assertRaises(ValidationError) as ctx:
            client.analyze(b"%PDF-1.7", model="doc-forensics")
        self.assertEqual(ctx.exception.status_code, 400)
        self.assertEqual(ctx.exception.code, "request_refused")
        self.assertEqual(ctx.exception.reasons, ("unknown option 'foo'", "mode invalid"))


if __name__ == "__main__":
    unittest.main()
