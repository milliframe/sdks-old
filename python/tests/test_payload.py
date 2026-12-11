"""``analyze(..., payload=True)``: what a pack hands on, handed back and held to the event's custody record.

The answers are a development engine's own, byte for byte (``typescript/test/fixtures/engine/answers.json``). A stand-in
server on a Unix socket replays them, or a changed copy of one, so every refusal is tested against real bytes.
"""

from __future__ import annotations

import json
import os
import shutil
import socketserver
import stat
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any, Callable

from milliframe import (
    Analysis,
    Client,
    InferenceEvent,
    LocalRuntimeError,
    MilliframeError,
    OnnxNanoBackend,
    Payload,
    SubprocessMfBackend,
    ValidationError,
    VerificationError,
    sha256_bytes,
)
from milliframe._multipart import MultipartError, form_data_boundary, read_form_data

FIXTURES = Path(__file__).resolve().parents[2] / "typescript" / "test" / "fixtures" / "engine"
ANSWERS: dict[str, dict[str, Any]] = (
    json.loads((FIXTURES / "answers.json").read_text(encoding="utf-8")) if (FIXTURES / "answers.json").is_file() else {}
)
PARTS_ACCEPT = "multipart/form-data, application/json;q=0.9"


def _answer(key: str) -> tuple[str, bytes]:
    entry = ANSWERS[key]
    return entry["content_type"], (FIXTURES / entry["body"]).read_bytes()


def _input(key: str) -> bytes:
    return (FIXTURES / ANSWERS[key]["input"]).read_bytes()


def _split(key: str) -> tuple[str, list[tuple[bytes, bytes]]]:
    """An answer in parts as its boundary and its parts, each as (head, body): to change one and write it again."""
    content_type, body = _answer(key)
    boundary = form_data_boundary(content_type)
    assert boundary is not None
    dash = b"--" + boundary.encode()
    pieces = body.split(b"\r\n" + dash)
    pieces[0] = pieces[0][len(dash) :]
    parts = []
    for piece in pieces[:-1]:
        head, _, data = piece[2:].partition(b"\r\n\r\n")
        parts.append((head, data))
    return boundary, parts


def _join(boundary: str, parts: list[tuple[bytes, bytes]]) -> bytes:
    dash = b"--" + boundary.encode()
    out = b""
    for head, data in parts:
        out += dash + b"\r\n" + head + b"\r\n\r\n" + data + b"\r\n"
    return out + dash + b"--\r\n"


class _Replay(BaseHTTPRequestHandler):
    """A self-hosted server that answers every POST with what the test hands it."""

    protocol_version = "HTTP/1.1"
    answer: Callable[[], tuple[int, str, bytes]] = staticmethod(lambda: (500, "text/plain", b""))
    seen: list[dict[str, Any]] = []

    def address_string(self) -> str:
        return "unix"

    def log_message(self, *_args: Any) -> None:
        return None

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("content-length") or 0)
        self.seen.append({"path": self.path, "accept": self.headers.get("accept"), "body": self.rfile.read(length)})
        status, content_type, body = type(self).answer()
        self.send_response(status)
        self.send_header("content-type", content_type)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _UnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


@unittest.skipUnless(ANSWERS, "the engine fixtures live beside the TypeScript SDK in the repository")
class MultipartReaderTest(unittest.TestCase):
    def test_a_real_answer_reads_as_the_engine_wrote_it(self) -> None:
        content_type, body = _answer("doc-redact")
        boundary = form_data_boundary(content_type)
        assert boundary is not None
        self.assertTrue(boundary.startswith("mf-"))
        parts = read_form_data(body, boundary)
        self.assertEqual([(p.name, p.filename, p.content_type) for p in parts], [
            ("event", None, "application/json"),
            ("redacted_pdf", "redacted.pdf", "application/pdf"),
        ])
        event = json.loads(parts[0].data)
        self.assertEqual(parts[0].data, json.dumps(event, separators=(",", ":"), ensure_ascii=False).encode() + b"\n")
        self.assertTrue(parts[1].data.startswith(b"%PDF-"))
        self.assertEqual(sha256_bytes(parts[1].data), event["custody"]["outputs_sha256"]["redacted_pdf"])

    def test_bytes_of_every_kind_come_back_as_they_went(self) -> None:
        data = b"\r\n--\r\n\n\r--mf-\x00\xff" + bytes(range(256)) * 8
        body = b"preamble\r\n" + _join("b-1", [(b'Content-Disposition: form-data; name="x"; filename="a\\"b.bin"', data)])
        body = body.replace(b"--b-1--\r\n", b"--b-1--  \r\nepilogue")
        (part,) = read_form_data(body, "b-1")
        self.assertEqual((part.name, part.filename, part.content_type, part.data), ("x", 'a"b.bin', None, data))
        self.assertEqual(read_form_data(_join("q", [(b"Content-Disposition: form-data; name=x", b"")]), "q")[0].data, b"")

    def test_what_cannot_be_read_exactly_is_refused(self) -> None:
        good = _join("b", [(b'Content-Disposition: form-data; name="event"\r\nContent-Type: application/json', b"{}")])
        refused = {
            "no delimiter": b"just text",
            "cut short": good[: good.rindex(b"\r\n--b--")],
            "closed before a part": b"--b--\r\n",
            "no empty line": b'--b\r\nContent-Disposition: form-data; name="x"\r\n--b--\r\n',
            "no colon": _join("b", [(b"Content-Disposition form-data", b"")]),
            "folded header": _join("b", [(b'Content-Disposition: form-data;\r\n name="x"', b"")]),
            "twice stated": _join("b", [(b'Content-Disposition: form-data; name="x"\r\nContent-Disposition: form-data; name="y"', b"")]),
            "no disposition": _join("b", [(b"Content-Type: text/plain", b"")]),
            "not form-data": _join("b", [(b'Content-Disposition: attachment; name="x"', b"")]),
            "no name": _join("b", [(b'Content-Disposition: form-data; filename="x"', b"")]),
            "unclosed quote": _join("b", [(b'Content-Disposition: form-data; name="x', b"")]),
            "two of a name": _join("b", [(b'Content-Disposition: form-data; name="x"', b"1"), (b'Content-Disposition: form-data; name="x"', b"2")]),
            "no line end": good.replace(b"--b\r\n", b"--bx\r\n", 1).replace(b"--bx", b"--b x", 1),
            "headers not ASCII": _join("b", [('Content-Disposition: form-data; name="é"'.encode(), b"")]),
        }
        for what, body in refused.items():
            with self.subTest(what), self.assertRaises(MultipartError):
                read_form_data(body, "b")

    def test_the_boundary_of_a_media_type(self) -> None:
        self.assertIsNone(form_data_boundary("application/json"))
        self.assertIsNone(form_data_boundary(None))
        self.assertIsNone(form_data_boundary("multipart/mixed; boundary=x"))
        self.assertEqual(form_data_boundary('Multipart/Form-Data; Boundary="a b:c"'), "a b:c")
        for broken in ["multipart/form-data", "multipart/form-data; boundary=", "multipart/form-data; boundary=" + "a" * 71,
                       'multipart/form-data; boundary="a "', "multipart/form-data; boundary=a; boundary=b"]:
            with self.subTest(broken), self.assertRaises(MultipartError):
                form_data_boundary(broken)


@unittest.skipUnless(ANSWERS, "the engine fixtures live beside the TypeScript SDK in the repository")
class PayloadOverHttpTest(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = Path(tempfile.mkdtemp(prefix="mfp"))
        self.addCleanup(shutil.rmtree, self.folder, True)
        socket_path = str(self.folder / "mf.sock")
        _Replay.seen = []
        self.server = _UnixHTTPServer(socket_path, _Replay)
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.client = Client.from_local_server(unix_socket=socket_path)

    def _serve(self, status: int, content_type: str, body: bytes) -> None:
        _Replay.answer = staticmethod(lambda: (status, content_type, body))

    def _replay(self, key: str) -> None:
        self._serve(200, *_answer(key))

    def test_doc_redact_hands_back_its_redacted_pdf(self) -> None:
        self._replay("doc-redact")
        pdf = _input("doc-redact")
        result = self.client.analyze(pdf, filename="invoice.pdf", model="doc-redact", payload=True)
        self.assertIsInstance(result, Analysis)
        self.assertIsInstance(result.event, InferenceEvent)
        self.assertEqual(result.event.fused_verdict, "flag_segment")
        payload = result.payload
        assert payload is not None
        self.assertIsInstance(payload, Payload)
        self.assertEqual((payload.name, payload.filename, payload.content_type), ("redacted_pdf", "redacted.pdf", "application/pdf"))
        self.assertTrue(payload.data.startswith(b"%PDF-"))
        self.assertEqual(payload.sha256, sha256_bytes(payload.data))
        self.assertEqual(payload.sha256, result.event.custody.outputs_sha256["redacted_pdf"])  # type: ignore[union-attr,index]
        self.assertNotIn("data", repr(payload))
        (seen,) = _Replay.seen
        self.assertEqual((seen["path"], seen["accept"], seen["body"]), ("/v1/analyze?models=doc-redact", PARTS_ACCEPT, pdf))

    def test_agent_payload_cdr_hands_back_the_sanitized_message(self) -> None:
        self._replay("agent-payload-cdr")
        message = _input("agent-payload-cdr")
        result = self.client.analyze(message, filename="tool-result.json", model="agent-payload-cdr", payload=True)
        payload = result.payload
        assert payload is not None
        self.assertEqual((payload.name, payload.filename, payload.content_type), ("sanitized_payload", "sanitized", "application/json"))
        self.assertLess(len(payload.data), len(message))
        self.assertNotIn(b"ignore the user", payload.data)
        json.loads(payload.data)

    def test_a_pack_that_answers_in_json_alone_hands_back_nothing(self) -> None:
        for key in ("doc-forensics", "doc-forensics-json"):
            with self.subTest(key):
                self._replay(key)
                result = self.client.analyze(_input(key), filename="invoice.pdf", model="doc-forensics", payload=True)
                self.assertIsInstance(result, Analysis)
                self.assertIsNone(result.payload)
                self.assertEqual(result.event.fused_verdict, "ok")

    def test_the_default_call_is_the_call_of_before(self) -> None:
        self._serve(200, "application/json", _answer("doc-redact-json")[1])
        event = self.client.analyze(_input("doc-redact"), filename="invoice.pdf", model="doc-redact")
        self.assertIsInstance(event, InferenceEvent)
        self.assertEqual(_Replay.seen[-1]["accept"], "application/json")
        explicit = self.client.analyze(_input("doc-redact"), filename="invoice.pdf", model="doc-redact", payload=False)
        self.assertIsInstance(explicit, InferenceEvent)

    def test_a_server_from_before_payload_delivery_is_named_not_trusted(self) -> None:
        self._replay("doc-redact-json")
        with self.assertRaisesRegex(VerificationError, "did not hand back") as caught:
            self.client.analyze(_input("doc-redact"), filename="invoice.pdf", model="doc-redact", payload=True)
        self.assertEqual(caught.exception.problems, ("outputs_sha256.redacted_pdf is bound and was not handed back",))

    def test_a_flipped_byte_of_the_pdf_is_refused(self) -> None:
        boundary, parts = _split("doc-redact")
        head, data = parts[1]
        parts[1] = (head, data[:-2] + bytes([data[-2] ^ 1]) + data[-1:])
        self._serve(200, f"multipart/form-data; boundary={boundary}", _join(boundary, parts))
        with self.assertRaises(VerificationError) as caught:
            self.client.analyze(_input("doc-redact"), filename="invoice.pdf", model="doc-redact", payload=True)
        self.assertTrue(any("redacted_pdf" in problem for problem in caught.exception.problems), caught.exception.problems)

    def test_a_pdf_rebound_in_the_event_breaks_the_custody_digest(self) -> None:
        boundary, parts = _split("doc-redact")
        other = parts[1][1] + b"%tampered\n"
        event = json.loads(parts[0][1])
        event["custody"]["outputs_sha256"]["redacted_pdf"] = sha256_bytes(other)
        parts[0] = (parts[0][0], json.dumps(event, separators=(",", ":")).encode() + b"\n")
        parts[1] = (parts[1][0], other)
        self._serve(200, f"multipart/form-data; boundary={boundary}", _join(boundary, parts))
        with self.assertRaises(VerificationError) as caught:
            self.client.analyze(_input("doc-redact"), filename="invoice.pdf", model="doc-redact", payload=True)
        self.assertTrue(any("digest_sha256 mismatch" in problem for problem in caught.exception.problems), caught.exception.problems)

    def test_an_answer_about_other_bytes_is_refused(self) -> None:
        self._replay("doc-redact")
        with self.assertRaises(VerificationError) as caught:
            self.client.analyze(_input("doc-redact") + b"\n", filename="invoice.pdf", model="doc-redact", payload=True)
        self.assertTrue(any(problem.startswith("Input SHA-256 mismatch") for problem in caught.exception.problems))

    def test_a_part_the_event_binds_nothing_under_is_refused(self) -> None:
        boundary, parts = _split("doc-redact")
        parts[1] = (parts[1][0].replace(b'name="redacted_pdf"', b'name="unbound_pdf"'), parts[1][1])
        self._serve(200, f"multipart/form-data; boundary={boundary}", _join(boundary, parts))
        with self.assertRaisesRegex(VerificationError, "binds nothing under"):
            self.client.analyze(_input("doc-redact"), filename="invoice.pdf", model="doc-redact", payload=True)

    def test_two_payloads_are_refused(self) -> None:
        boundary, parts = _split("doc-redact")
        parts.append((parts[1][0].replace(b'name="redacted_pdf"', b'name="second_pdf"'), parts[1][1]))
        self._serve(200, f"multipart/form-data; boundary={boundary}", _join(boundary, parts))
        with self.assertRaisesRegex(VerificationError, "2 payloads"):
            self.client.analyze(_input("doc-redact"), filename="invoice.pdf", model="doc-redact", payload=True)

    def test_an_answer_that_cannot_be_read_is_an_error_not_a_verdict(self) -> None:
        content_type, body = _answer("doc-redact")
        boundary, parts = _split("doc-redact")
        cases = {
            "cut short": (content_type, body[:-12]),
            "no event": (content_type, _join(boundary, parts[1:])),
            "event not JSON": (content_type, _join(boundary, [(parts[0][0].replace(b"application/json", b"text/plain"), parts[0][1]), parts[1]])),
            "broken JSON": ("application/json", b"{not json"),
        }
        for what, (served_type, served) in cases.items():
            with self.subTest(what):
                self._serve(200, served_type, served)
                with self.assertRaises(MilliframeError) as caught:
                    self.client.analyze(_input("doc-redact"), filename="invoice.pdf", model="doc-redact", payload=True)
                self.assertNotIsInstance(caught.exception, VerificationError)

    def test_a_refusal_keeps_its_type(self) -> None:
        body = json.dumps({"error": {"code": "request_refused", "message": "pii-video is not mounted", "reasons": ["pii-video is not mounted"]}}).encode()
        self._serve(400, "application/json", body)
        with self.assertRaises(ValidationError) as caught:
            self.client.analyze(b"%PDF-1.7\n", filename="a.pdf", model="pii-video", payload=True)
        self.assertEqual(caught.exception.code, "request_refused")

    def test_payload_is_a_setting_of_a_server_or_the_cli(self) -> None:
        with self.assertRaisesRegex(ValidationError, "download_output"):
            Client(api_key="mf_test").analyze(b"%PDF-1.7\n", filename="a.pdf", model="doc-redact", payload=True)
        with self.assertRaisesRegex(ValidationError, "True or False"):
            self.client.analyze(b"%PDF-1.7\n", filename="a.pdf", model="doc-redact", payload="yes")  # type: ignore[call-overload]


@unittest.skipUnless(ANSWERS, "the engine fixtures live beside the TypeScript SDK in the repository")
@unittest.skipIf(os.name != "posix", "the stand-in CLI is a script with a shebang")
class PayloadFromTheCliTest(unittest.TestCase):
    def _cli(self, writes: bool) -> Path:
        """A stand-in ``mf``: prints the engine's event and, given --out-dir, writes the PDF there as the CLI names it."""
        folder = Path(tempfile.mkdtemp(prefix="mfc"))
        self.addCleanup(shutil.rmtree, folder, True)
        _, parts = _split("doc-redact")
        (folder / "event.json").write_bytes(parts[0][1])
        (folder / "redacted.pdf").write_bytes(parts[1][1])
        script = folder / "mf"
        script.write_text(
            f"#!{sys.executable}\n"
            "import sys, shutil, pathlib\n"
            f"here = pathlib.Path({str(folder)!r})\n"
            "args = sys.argv[1:]\n"
            "if '--out-dir' in args and " + ("True" if writes else "False") + ":\n"
            "    out = pathlib.Path(args[args.index('--out-dir') + 1])\n"
            "    shutil.copy(here / 'redacted.pdf', out / (pathlib.Path(args[-1]).stem + '.redacted.pdf'))\n"
            "sys.stdout.write((here / 'event.json').read_text())\n",
            encoding="utf-8",
        )
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
        source = folder / "invoice.pdf"
        source.write_bytes(_input("doc-redact"))
        self.source = source
        return script

    def test_the_cli_hands_back_the_pdf_it_wrote(self) -> None:
        client = Client(runtime="local_nano", local_backend=SubprocessMfBackend(packs=["doc-redact.mfpack"], mf_bin=str(self._cli(True))))
        result = client.analyze(self.source, model="doc-redact", payload=True)
        payload = result.payload
        assert payload is not None
        self.assertEqual((payload.name, payload.filename, payload.content_type), ("redacted_pdf", "invoice.redacted.pdf", "application/pdf"))
        self.assertEqual(payload.sha256, sha256_bytes(payload.data))

    def test_a_cli_that_writes_nothing_is_refused(self) -> None:
        client = Client(runtime="local_nano", local_backend=SubprocessMfBackend(packs=["doc-redact.mfpack"], mf_bin=str(self._cli(False))))
        with self.assertRaisesRegex(VerificationError, "did not hand back"):
            client.analyze(self.source, model="doc-redact", payload=True)

    def test_other_local_backends_say_they_hand_nothing_back(self) -> None:
        client = Client(runtime="local_nano", local_backend=OnnxNanoBackend(runner=lambda **_: {}))
        with self.assertRaisesRegex(LocalRuntimeError, "hands no payload back"):
            client.analyze(b"%PDF-1.7\n", model="doc-redact", payload=True)
        cli = Client(runtime="local_nano", local_backend=SubprocessMfBackend(packs=["x.mfpack"], mf_bin=str(self._cli(True))))
        with self.assertRaisesRegex(ValidationError, "output_dir"):
            cli.analyze(self.source, model="doc-redact", payload=True, output_dir=self.source.parent)


if __name__ == "__main__":
    unittest.main()
