"""A self-hosted server reached over a Unix socket (``mf-server --unix PATH``), and a closed Cloud answered at once.

Real sockets only: a stand-in server listens on a socket file in a fresh temporary folder.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import socketserver
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any

from milliframe import Client, InferenceEvent, MilliframeError, ServiceUnavailableError, ValidationError
from milliframe.errors import api_error_from_response

EVENT = {
    "schema_version": "1.0.0",
    "session_id": "sess_unix_socket",
    "delivery_mode": "self_hosted_container",
    "mode": "enforce",
    "runtime_ms": 1.25,
    "engine_bundle": "milliframe-engine 0.1.0",
    "engine_bundle_hash": "sha256:" + "5" * 64,
    "model_versions": {"doc-forensics": "2026.12.0"},
    "unavailable_modalities": [],
    "models": {"doc-forensics": {"verdict": "review"}},
    "ok": False,
    "fused_verdict": "review",
    "reason_codes": [],
}


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen: list[dict[str, Any]] = []

    def address_string(self) -> str:  # a Unix peer has no address
        return "unix"

    def log_message(self, *_args: Any) -> None:
        return None

    def _send(self, status: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        self.seen.append({"method": "GET", "path": self.path, "host": self.headers.get("host")})
        if self.path == "/v1/status":
            self._send(200, {"status": "ok", "delivery_mode": "self_hosted_container", "models": ["doc-forensics@2026.12.0"]})
        elif self.path == "/health":
            self._send(200, {"status": "ok"})
        else:
            self._send(404, {"error": {"code": "not_found", "message": "nothing here"}})

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(length)
        self.seen.append(
            {
                "method": "POST",
                "path": self.path,
                "host": self.headers.get("host"),
                "content_type": self.headers.get("content-type"),
                "body": body,
            }
        )
        if self.path.startswith("/v1/analyze?models=refuse"):
            self._send(400, {"error": {"code": "request_refused", "message": "the plugin takes no model_options"}})
        else:
            self._send(200, EVENT)


class _UnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class UnixSocketServerTest(unittest.TestCase):
    def setUp(self) -> None:
        # A short folder name: a socket path is limited to about 100 bytes.
        self.folder = Path(tempfile.mkdtemp(prefix="mfs"))
        self.addCleanup(shutil.rmtree, self.folder, True)
        self.socket_path = str(self.folder / "mf.sock")
        _Handler.seen = []
        self.server = _UnixHTTPServer(self.socket_path, _Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.thread.join, 5)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def test_status_health_and_analyze_go_over_the_socket(self) -> None:
        client = Client.from_local_server(unix_socket=self.socket_path)
        self.assertEqual(client.unix_socket, self.socket_path)
        self.assertEqual(client.base_url, "http://localhost")
        self.assertEqual(client.runtime, "self_hosted")

        st = client.status()
        self.assertTrue(st.open)
        self.assertEqual(client.health(), {"status": "ok"})

        pdf = b"%PDF-1.7\n" + bytes(range(256)) * 64
        event = client.analyze(pdf, filename="invoice.pdf", model="doc-forensics")
        assert isinstance(event, InferenceEvent)
        self.assertEqual(event.fused_verdict, "review")

        post = [seen for seen in _Handler.seen if seen["method"] == "POST"][0]
        self.assertEqual(post["path"], "/v1/analyze?models=doc-forensics")
        self.assertEqual(post["content_type"], "application/pdf")
        self.assertEqual(post["body"], pdf)
        self.assertEqual(post["host"], "localhost")

    def test_a_path_like_socket_and_a_named_host(self) -> None:
        client = Client.from_local_server("http://mf.internal", unix_socket=Path(self.socket_path))
        self.assertEqual(client.status().status, "ok")
        self.assertEqual(_Handler.seen[-1]["host"], "mf.internal")

    def test_a_server_refusal_keeps_its_type_and_code(self) -> None:
        client = Client.from_local_server(unix_socket=self.socket_path)
        with self.assertRaises(ValidationError) as caught:
            client.analyze(b"%PDF-1.7\n", filename="a.pdf", model="refuse")
        self.assertEqual(caught.exception.status_code, 400)
        self.assertEqual(caught.exception.code, "request_refused")

    def test_a_proxy_in_the_environment_is_not_asked(self) -> None:
        saved = {name: os.environ.get(name) for name in ("http_proxy", "HTTP_PROXY", "no_proxy", "NO_PROXY")}
        self.addCleanup(lambda: [os.environ.pop(n, None) if v is None else os.environ.__setitem__(n, v) for n, v in saved.items()])
        for name in ("no_proxy", "NO_PROXY"):
            os.environ.pop(name, None)
        # Nothing listens on port 9 of loopback: a request sent to this proxy would fail.
        os.environ["http_proxy"] = os.environ["HTTP_PROXY"] = "http://127.0.0.1:9"
        client = Client.from_local_server(unix_socket=self.socket_path)
        self.assertTrue(client.status().open)

    def test_a_missing_socket_is_named_in_the_error(self) -> None:
        missing = str(self.folder / "absent.sock")
        client = Client.from_local_server(unix_socket=missing, max_retries=0)
        with self.assertRaisesRegex(MilliframeError, "over the Unix socket .*absent.sock"):
            client.status()

    def test_another_origin_is_not_sent_into_the_socket(self) -> None:
        # A plain TCP listener stands for any other address: the request must reach it, not the socket.
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        self.addCleanup(listener.close)
        port = listener.getsockname()[1]
        got: list[bytes] = []

        def answer() -> None:
            connection, _ = listener.accept()
            with connection:
                data = b""
                while b"\r\n\r\n" not in data:
                    data += connection.recv(4096)
                got.append(data.split(b"\r\n")[0])
                connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")

        thread = threading.Thread(target=answer, daemon=True)
        thread.start()
        client = Client.from_local_server(unix_socket=self.socket_path)
        data = client.download_output(f"http://127.0.0.1:{port}/file.bin")
        thread.join(timeout=5)
        self.assertEqual(data, b"ok")
        self.assertEqual(got, [b"GET /file.bin HTTP/1.1"])
        self.assertFalse(any(seen["path"] == "/file.bin" for seen in _Handler.seen))

    def test_a_socket_is_only_for_a_self_hosted_server(self) -> None:
        with self.assertRaisesRegex(ValidationError, "self-hosted"):
            Client(api_key="mf_test", unix_socket=self.socket_path)
        with self.assertRaisesRegex(ValidationError, "socket file"):
            Client(runtime="self_hosted", unix_socket="")


class NotOpenTest(unittest.TestCase):
    """The hosted API answers 503 ``not_open`` on every call while it is closed: raised at once, never retried."""

    def test_not_open_is_typed_and_not_retried(self) -> None:
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        self.addCleanup(listener.close)
        url = f"http://127.0.0.1:{listener.getsockname()[1]}"
        asked: list[bytes] = []
        body = json.dumps({"error": "not_open", "message": "The API is not open yet. Models, prices and docs: https://milliframe.com"}).encode()

        def serve() -> None:
            while True:
                try:
                    connection, _ = listener.accept()
                except OSError:
                    return
                with connection:
                    data = b""
                    while b"\r\n\r\n" not in data:
                        data += connection.recv(65536)
                    asked.append(data.split(b"\r\n")[0])
                    head = f"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                    connection.sendall(head.encode() + body)

        threading.Thread(target=serve, daemon=True).start()
        client = Client(api_key="mf_test_key", base_url=url, max_retries=3, retry_backoff_sec=5.0)
        with self.assertRaises(ServiceUnavailableError) as caught:
            client.list_jobs()
        self.assertEqual(caught.exception.status_code, 503)
        self.assertEqual(caught.exception.code, "not_open")
        self.assertIn("not open yet", str(caught.exception))
        self.assertEqual(asked, [b"GET /v1/jobs?limit=20 HTTP/1.1"])

    def test_another_503_is_still_a_passing_outage(self) -> None:
        error = api_error_from_response(503, b'{"error": "service_unavailable", "message": "The API origin did not answer."}', url="u")
        self.assertIsInstance(error, ServiceUnavailableError)
        self.assertEqual(error.code, "service_unavailable")


if __name__ == "__main__":
    unittest.main()
