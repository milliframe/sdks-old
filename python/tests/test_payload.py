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
    compute_params_sha256,
    sha256_bytes,
    verify_custody_digest,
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
        self.seen.append(
            {
                "path": self.path,
                "accept": self.headers.get("accept"),
                "options": self.headers.get("x-mf-model-options"),
                "body": self.rfile.read(length),
            }
        )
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
class RequestHeldTest(unittest.TestCase):
    """The request a call sent, held to the receipt of the answer: the engine's answers to options naming terms in four
    scripts, a box of whole numbers and two rules (``doc-redact-terms``), and the same options to a server that ran two
    packs nobody named (``doc-redact-unnamed``)."""

    OPTIONS: dict[str, Any] = ANSWERS.get("doc-redact-terms", {}).get("model_options", {})
    TERMS: list[str] = OPTIONS.get("doc-redact", {}).get("deny_terms", [])

    setUp = PayloadOverHttpTest.setUp
    _serve = PayloadOverHttpTest._serve
    _replay = PayloadOverHttpTest._replay

    def _analyze(self, key: str, **kwargs: Any) -> Analysis:
        self._replay(key)
        kwargs.setdefault("model_options", self.OPTIONS)
        return self.client.analyze(_input(key), filename="invoice.pdf", payload=True, **kwargs)

    def test_terms_in_any_script_reach_the_server_as_written_in_a_header_of_ascii(self) -> None:
        self._analyze("doc-redact-terms", model="doc-redact")
        sent = _Replay.seen[-1]["options"]
        self.assertTrue(sent.isascii() and sent.isprintable(), sent)
        self.assertEqual(json.loads(sent), self.OPTIONS)
        self.assertIn("\\u738b", sent)

    def test_a_request_that_names_terms_is_held_to_the_receipt_without_them(self) -> None:
        result = self._analyze("doc-redact-terms", model="doc-redact")
        self.assertIsInstance(result, Analysis)
        assert result.payload is not None
        self.assertEqual(result.payload.name, "redacted_pdf")
        self.assertEqual(result.event.models["doc-redact"]["verdict"], "redacted")
        self.assertNotIn(b"Jane Roe", result.payload.data)
        _, body = _answer("doc-redact-terms")
        for term in self.TERMS:
            self.assertNotIn(term.encode(), body)
            self.assertNotIn(json.dumps(term).encode(), body)

    def test_a_document_made_from_other_options_than_the_ones_sent_is_refused(self) -> None:
        asked = self.OPTIONS["doc-redact"]
        others = {
            "the header lost on the way": ("doc-redact", {}),
            "one term more": ("doc-redact-terms", {"model_options": {"doc-redact": {**asked, "deny_terms": self.TERMS + ["Ola Brenn"]}}}),
            "a term fewer": ("doc-redact-terms", {"model_options": {"doc-redact": {**asked, "deny_terms": self.TERMS[1:]}}}),
            "a box moved": ("doc-redact-terms", {"model_options": {"doc-redact": {**asked, "regions": [{"page": 1, "bbox_pt": [72, 596, 260, 613]}]}}}),
            "a rule fewer": ("doc-redact-terms", {"model_options": {"doc-redact": {**asked, "rules": ["email"]}}}),
            "no options sent": ("doc-redact-terms", {"model_options": None}),
            "another mode": ("doc-redact-terms", {"mode": "shadow"}),
        }
        for label, (key, kwargs) in others.items():
            with self.subTest(label):
                with self.assertRaises(VerificationError) as caught:
                    self._analyze(key, model="doc-redact", **kwargs)
                problems = caught.exception.problems
                self.assertTrue(any(p.startswith("params_sha256 is not the hash of the request that was sent") for p in problems), problems)
                for term in self.TERMS + ["Ola Brenn"]:
                    self.assertNotIn(term, " ".join(problems))

    def test_options_for_a_pack_that_did_not_run_never_reached_the_server(self) -> None:
        # A server refuses options for a pack it does not run, so an answer from a run without that pack is the answer
        # to a request without the options: here doc-forensics ran alone, and the options named doc-redact.
        for key in ("doc-forensics", "doc-forensics-json"):
            for named in ({}, {"model": "doc-forensics"}):
                with self.subTest(key, **named):
                    with self.assertRaises(VerificationError) as caught:
                        self._analyze(key, **named)
                    self.assertEqual(
                        list(caught.exception.problems),
                        [
                            "model_options names doc-redact, which did not run: the options did not reach the server (a "
                            "proxy may have dropped the x-mf-model-options header), so the answer is to another request"
                        ],
                    )
        with self.assertRaises(VerificationError) as caught:
            self._analyze("doc-redact-terms", model="doc-redact", model_options={"doc-redact": ["a b c"]})
        self.assertIn("model_options.doc-redact was sent as no object", " ".join(caught.exception.problems))

    def test_a_receipt_verifies_from_the_request_you_sent(self) -> None:
        # The default call answers in JSON, which binds output json: the request as sent, terms listed, is the one signed.
        self._replay("doc-redact-terms-json")
        pdf = _input("doc-redact-terms-json")
        event = self.client.analyze(pdf, filename="invoice.pdf", model="doc-redact", model_options=self.OPTIONS)
        assert isinstance(event, InferenceEvent) and event.custody is not None
        self.assertEqual(compute_params_sha256(["doc-redact"], model_options=self.OPTIONS, output="json"), event.custody.params_sha256)
        check = verify_custody_digest(event, input_bytes=pdf)
        self.assertTrue(check.ok, check.problems)

    def test_a_receipt_proves_how_many_terms_and_never_which(self) -> None:
        # The terms are bound by their number alone: other terms of the same number are the same request to a receipt.
        others = ["Ced Marlow", "Ina Vosk", "Ola Brenn", "Pim Arden"]
        result = self._analyze("doc-redact-terms", model="doc-redact", model_options={"doc-redact": {**self.OPTIONS["doc-redact"], "deny_terms": others}})
        self.assertIsInstance(result, Analysis)

    def test_packs_nobody_named_are_held_in_the_order_they_ran(self) -> None:
        # The server mounted doc-redact, then doc-forensics, and ran both; the event lists them the other way round.
        _, body = _answer("doc-redact-unnamed")
        self.assertIn(b'"models":{"doc-forensics":', body)
        result = self._analyze("doc-redact-unnamed")
        assert result.payload is not None
        self.assertEqual(sorted(result.event.models), ["doc-forensics", "doc-redact"])
        self.assertEqual(_Replay.seen[-1]["path"], "/v1/analyze")
        with self.assertRaises(VerificationError):
            self._analyze("doc-redact-unnamed", model_options={"doc-redact": {**self.OPTIONS["doc-redact"], "rules": ["email"]}})
        # Named in an order other than the one they ran in, the packs are another request.
        with self.assertRaises(VerificationError):
            self._analyze("doc-redact-unnamed", models=["doc-forensics", "doc-redact"])

    def test_the_header_holds_visible_ascii_alone(self) -> None:
        from milliframe.client import _options_header

        sent = _options_header({"doc-redact": {"deny_terms": ["a\x7fb c", "Zo\u00eb"]}})
        self.assertEqual(sent, '{"doc-redact":{"deny_terms":["a\\u007fb c","Zo\\u00eb"]}}')

    def test_more_packs_than_can_be_ordered_must_be_named(self) -> None:
        from milliframe.client import _request_problems, _SentRequest

        event = {"custody": {"params_sha256": "sha256:" + "0" * 64}, "models": {f"pack-{n}": {} for n in range(7)}}
        problems = _request_problems(event, _SentRequest((), None, "enforce"), "both")
        self.assertEqual(len(problems), 1)
        self.assertIn("7 packs ran that the call did not name", problems[0])
        self.assertIn("name them", problems[0])


@unittest.skipUnless(ANSWERS, "the engine fixtures live beside the TypeScript SDK in the repository")
@unittest.skipIf(os.name != "posix", "the stand-in CLI is a script with a shebang")
class PayloadFromTheCliTest(unittest.TestCase):
    def _cli(self, writes: bool) -> Path:
        """A stand-in ``mf``: prints the engine's event and, given --out-dir, writes the PDF there as the CLI names it
        (the file's whole name, each character outside letters, digits and ``-._`` made ``_``, then ``.redacted.pdf``).
        It reads the file as the CLI does: on standard input under ``--files-from -``, as one line that opens with a
        brace, or else from its last argument. It writes down how it was asked in ``asked.json``."""
        folder = Path(tempfile.mkdtemp(prefix="mfc"))
        self.addCleanup(shutil.rmtree, folder, True)
        _, parts = _split("doc-redact")
        (folder / "event.json").write_bytes(parts[0][1])
        (folder / "redacted.pdf").write_bytes(parts[1][1])
        script = folder / "mf"
        script.write_text(
            f"#!{sys.executable}\n"
            "import json, pathlib, shutil, sys\n"
            f"here, writes = pathlib.Path({str(folder)!r}), {writes!r}\n"
            "args = sys.argv[1:]\n"
            "on_stdin = '--files-from' in args and args[args.index('--files-from') + 1] == '-'\n"
            "line = sys.stdin.readline().strip() if on_stdin else args[-1]\n"
            "asked = json.loads(line) if line.startswith('{') else {'file': line}\n"
            "(here / 'asked.json').write_text(json.dumps({'on_stdin': on_stdin, **asked}))\n"
            "if '--out-dir' in args and writes:\n"
            "    out = pathlib.Path(args[args.index('--out-dir') + 1])\n"
            "    name = pathlib.Path(asked['file']).name\n"
            "    name = ''.join(c if c.isascii() and (c.isalnum() or c in '-._') else '_' for c in name)\n"
            "    shutil.copy(here / 'redacted.pdf', out / (name + '.redacted.pdf'))\n"
            "sys.stdout.write((here / 'event.json').read_text())\n",
            encoding="utf-8",
        )
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
        source = folder / "invoice.pdf"
        source.write_bytes(_input("doc-redact"))
        self.source = source
        return script

    def test_the_cli_hands_back_the_pdf_it_wrote(self) -> None:
        cli = self._cli(True)
        client = Client(runtime="local_nano", local_backend=SubprocessMfBackend(packs=["doc-redact.mfpack"], mf_bin=str(cli)))
        result = client.analyze(self.source, model="doc-redact", payload=True)
        payload = result.payload
        assert payload is not None
        self.assertEqual((payload.name, payload.filename, payload.content_type), ("redacted_pdf", "invoice.pdf.redacted.pdf", "application/pdf"))
        self.assertEqual(payload.sha256, sha256_bytes(payload.data))
        # The CLI was told the file on its standard input, as an object even with no options.
        asked = json.loads((cli.parent / "asked.json").read_text(encoding="utf-8"))
        self.assertEqual(asked, {"on_stdin": True, "file": str(self.source)})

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
