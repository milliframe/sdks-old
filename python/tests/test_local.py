"""Tests for local Nano backends (optional ONNX provider seam and local CLI subprocess)."""

from __future__ import annotations

import json
import os
import shutil
import stat
import sys
import tempfile
import traceback
import unittest
from pathlib import Path
from typing import Any

from milliframe import (
    Client,
    InferenceEvent,
    LocalRuntimeError,
    OnnxNanoBackend,
    SubprocessMfBackend,
    ValidationError,
    sha256_bytes,
)


#: The body of a stand-in ``mf``. It reads its arguments and standard input as ``mf analyze`` does: ``--name value`` or
#: ``--name=value``, a file's name for every other argument and none beside ``--files-from -``; one file a line of
#: standard input, trimmed of white space as Unicode counts it; a line that opens with a brace a JSON object of ``file``
#: and ``model_options``, read as strictly as the CLI reads JSON (no NaN or infinity, an integer of at most 20
#: characters within 2^63 - 1 either way, no lone surrogate, no repeated key, at most 64 levels). It writes down all it
#: was given (its command line, its environment, the bytes on its standard input) and then does what ``BEHAVIOUR``
#: says: ``event`` prints ``EVENT``; ``repeat`` and ``repeat-quoted`` refuse as a CLI from before a line could carry
#: options does, the whole line taken for a file's name; ``dash`` refuses as a CLI from before ``--files-from -`` does,
#: looking for a file named ``-``; ``refuse-unread`` refuses before it reads its standard input.
_STAND_IN_BODY = r'''
import json, math, os, sys

WHITE = "".join(map(chr, [*range(0x09, 0x0E), 0x20, 0x85, 0xA0, 0x1680, *range(0x2000, 0x200B), 0x2028, 0x2029, 0x202F, 0x205F, 0x3000]))

def refuse(problem, code=2):
    sys.stderr.write("mf: " + problem + "\n")
    sys.exit(code)

def note(**more):
    with open(RECORD, "w", encoding="utf-8") as out:
        json.dump({"argv": sys.argv, "environ": dict(os.environ), **more}, out)

def integer(text):
    if len(text) > 20 or abs(int(text)) >= 1 << 63:
        refuse("the integer is larger than any count or size", 1)
    return int(text)

def number(text):
    if not math.isfinite(float(text)):
        refuse("the number is too large for a float", 1)
    return float(text)

def members(pairs):
    if len({key for key, _ in pairs}) != len(pairs):
        refuse("duplicate key", 1)
    return dict(pairs)

def levels(value):
    inner = value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()
    return (1 if isinstance(value, (dict, list)) else 0) + max(map(levels, inner), default=0)

def lone(value):
    if isinstance(value, str):
        return any(0xD800 <= ord(character) <= 0xDFFF for character in value)
    if isinstance(value, dict):
        return any(lone(key) or lone(inner) for key, inner in value.items())
    return isinstance(value, list) and any(map(lone, value))

def strict(text):
    value = json.loads(text, parse_int=integer, parse_float=number, parse_constant=lambda name: refuse("not JSON", 1), object_pairs_hook=members)
    if levels(value) > 64:
        refuse("nested deeper than 64 levels", 1)
    if lone(value):
        refuse("a lone surrogate escape has no character", 1)
    return value

if BEHAVIOUR == "refuse-unread":
    note()
    refuse("the licence has expired")
if sys.argv[1:2] != ["analyze"]:
    refuse("no command")
valued = ("pack", "license", "models", "model-options", "mode", "delivery-mode", "out", "files-from", "out-dir", "output")
args, values, names, index = sys.argv[2:], {}, [], 0
while index < len(args):
    argument = args[index]
    index += 1
    if not argument.startswith("--"):
        names.append(argument)
        continue
    if argument == "--":
        names.extend(args[index:])
        break
    name, given, inline = argument[2:].partition("=")
    if name not in valued:
        refuse("no option --" + name)
    if not given:
        if index == len(args):
            refuse("--" + name + " needs a value")
        inline = args[index]
        index += 1
    values.setdefault(name, []).append(inline)
streamed = values.get("files-from") == ["-"]
if streamed and BEHAVIOUR == "dash":
    note()
    refuse("-: No such file or directory (os error 2)", 1)
if streamed and names:
    refuse("--files-from - takes every file name from standard input")
raw = sys.stdin.buffer.read() if streamed else b""
lines = [line.removesuffix("\r").strip(WHITE) for line in raw.decode("utf-8").split("\n")] if streamed else names
lines = [line for line in lines if line]
asked = []
for line in lines:
    if BEHAVIOUR == "repeat":
        refuse(line + ": No such file or directory (os error 2)", 1)
    if BEHAVIOUR == "repeat-quoted":
        refuse("cannot read " + json.dumps(line), 1)
    if not line.startswith("{"):
        asked.append({"file": line, "model_options": None})
        continue
    own = strict(line)
    if not isinstance(own, dict) or not isinstance(own.get("file"), str) or set(own) - {"file", "model_options"}:
        refuse("a JSON line of --files-from has \"file\" and \"model_options\"")
    asked.append({"file": own["file"], "model_options": own.get("model_options")})
note(stdin=raw.decode("latin-1"), values=values, asked=asked)
if values.get("mode") == ["shadow"]:
    refuse("refused in test", 1)
for _ in asked:
    print(json.dumps(EVENT))
'''


def _stand_in(folder: Path, behaviour: str = "event", event: dict[str, Any] | None = None) -> tuple[Path, Path]:
    """A stand-in ``mf`` in ``folder`` (see ``_STAND_IN_BODY``), and the file it writes down what it was given in."""
    script = folder / f"mf-{behaviour}"
    record = folder / f"mf-{behaviour}.json"
    script.write_text(
        f"#!{sys.executable}\n"
        f"RECORD, BEHAVIOUR, EVENT = {str(record)!r}, {behaviour!r}, {(event or _fake_local_event('doc-redact'))!r}\n"
        + _STAND_IN_BODY,
        encoding="utf-8",
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return script, record


def _seen(record: Path) -> dict[str, Any]:
    seen: dict[str, Any] = json.loads(record.read_text(encoding="utf-8"))
    return seen


def _fake_local_event(model_id: str = "pii-video") -> dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "session_id": "sess_local_001",
        "delivery_mode": "local_nano",
        "mode": "enforce",
        "runtime_ms": 12.5,
        "engine_bundle": "milliframe-nano 0.1.0",
        "engine_bundle_hash": "sha256:" + "4" * 64,
        "model_versions": {model_id: "2027.01"},
        "unavailable_modalities": [],
        "models": {model_id: {"detections": 2}},
        "ok": True,
        "fused_verdict": "ok",
        "reason_codes": [],
    }


class LocalNanoTest(unittest.TestCase):
    def test_an_event_the_sdk_cannot_read_is_a_local_runtime_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            stub, _ = _stand_in(tmp, event={"schema_version": "1.0.0"})
            pack_file = tmp / "doc-forensics.pack"
            pack_file.write_bytes(b"pack")
            client = Client(runtime="local_nano", local_backend=SubprocessMfBackend(packs=[pack_file], mf_bin=str(stub)))
            with self.assertRaisesRegex(LocalRuntimeError, "printed an event this SDK cannot read"):
                client.analyze(b"%PDF-1.7", model="doc-forensics")

    def test_onnx_nano_missing_extras_guidance(self) -> None:
        def fail_import(name: str) -> Any:
            raise ImportError(f"No module named {name}")

        backend = OnnxNanoBackend(_importer=fail_import)
        client = Client(runtime="local_nano", local_backend=backend)
        st = client.status()
        self.assertFalse(st.open)
        self.assertIn("milliframe[local]", st.message)

        with self.assertRaisesRegex(LocalRuntimeError, r"milliframe\[local\]"):
            client.analyze(b"sample-frame", model="pii-video")

    def test_onnx_nano_weight_hash_verification_and_runner(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            weight_path = Path(tmpdir) / "nano_weights.bin"
            weight_bytes = b"mock-nano-weights-payload"
            weight_path.write_bytes(weight_bytes)
            good_hash = sha256_bytes(weight_bytes)

            captured: dict[str, Any] = {}

            def runner(**kwargs: Any) -> dict[str, Any]:
                captured.update(kwargs)
                return _fake_local_event("pii-video")

            backend = OnnxNanoBackend(
                model_paths={"pii-video": weight_path},
                expected_sha256={"pii-video": good_hash},
                runner=runner,
                _importer=lambda _name: object(),
            )
            client = Client(runtime="local_nano", local_backend=backend)
            self.assertTrue(client.status().open)

            event = client.analyze(b"frame-bytes", model="pii-video@2027.01", mode="shadow")
            assert isinstance(event, InferenceEvent)
            self.assertEqual(event.delivery_mode, "local_nano")
            self.assertTrue(event.ok)
            self.assertEqual(captured["models"], ["pii-video"])
            self.assertEqual(captured["model_versions"], {"pii-video": "2027.01"})
            self.assertEqual(captured["mode"], "shadow")

            # Hash mismatch must fail closed.
            bad_backend = OnnxNanoBackend(
                model_paths={"pii-video": weight_path},
                expected_sha256={"pii-video": "sha256:" + "0" * 64},
                runner=runner,
                _importer=lambda _name: object(),
            )
            bad_client = Client(runtime="local_nano", local_backend=bad_backend)
            with self.assertRaisesRegex(LocalRuntimeError, "SHA-256 mismatch"):
                bad_client.analyze(b"frame-bytes", model="pii-video")
            # ...and status() says so before analyze() is ever tried.
            bad_status = bad_client.status()
            self.assertFalse(bad_status.open)
            self.assertIn("expected_sha256", bad_status.message)

    def test_onnx_nano_status_is_ready_only_when_analyze_could_run(self) -> None:
        """status() said "ready" for a weights file that did not exist, and for weights no runner executes."""
        extras = {"_importer": lambda _name: object()}
        with tempfile.TemporaryDirectory() as tmpdir:
            missing = Path(tmpdir) / "nano-weights.bin"
            st = OnnxNanoBackend(model_paths={"pii-video": missing}, runner=lambda **_: _fake_local_event(), **extras).status()
            self.assertFalse(st.open)
            self.assertEqual(st.status, "unavailable")
            self.assertIn("does not exist", st.message)
            self.assertIn(str(missing), st.message)
            self.assertEqual(st.raw["weight_problems"], [f"pii-video: {missing} does not exist"])

            missing.write_bytes(b"weights")
            no_runner = OnnxNanoBackend(model_paths={"pii-video": missing}, **extras).status()
            self.assertFalse(no_runner.open)
            self.assertIn("no runner is attached", no_runner.message)
            with self.assertRaisesRegex(LocalRuntimeError, "no model execution runner"):
                Client(runtime="local_nano", local_backend=OnnxNanoBackend(model_paths={"pii-video": missing}, **extras)).analyze(
                    b"frame", model="pii-video"
                )

            ready = OnnxNanoBackend(
                model_paths={"pii-video": missing},
                expected_sha256={"pii-video": sha256_bytes(b"weights")},
                runner=lambda **_: _fake_local_event(),
                **extras,
            ).status()
            self.assertTrue(ready.open)
            self.assertEqual(ready.raw["configured_models"], ["pii-video"])

            # A runner alone (no weights of the SDK's to check) is ready: analyze() runs it.
            self.assertTrue(OnnxNanoBackend(runner=lambda **_: _fake_local_event(), **extras).status().open)

    def test_subprocess_mf_backend_missing_binary_and_execution(self) -> None:
        missing = SubprocessMfBackend(mf_bin="definitely-missing-milliframe-cli-binary")
        client_missing = Client(runtime="local_nano", local_backend=missing)
        self.assertFalse(client_missing.status().open)
        with self.assertRaisesRegex(LocalRuntimeError, "was not found"):
            client_missing.analyze(b"data", model="doc-forensics")

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            stub, record = _stand_in(tmp, event=_fake_local_event("doc-forensics"))
            pack_file = tmp / "doc-forensics.pack"
            pack_file.write_bytes(b"pack")

            backend = SubprocessMfBackend(packs=[pack_file], mf_bin=str(stub))
            client = Client(runtime="local_nano", local_backend=backend)
            self.assertTrue(client.status().open)

            event = client.analyze(
                b"%PDF-1.7 raw bytes",
                model="doc-forensics",
                model_options={"doc-forensics": {"evidence_text": True}},
            )
            assert isinstance(event, InferenceEvent)
            self.assertEqual(event.model_versions["doc-forensics"], "2027.01")

            seen = _seen(record)
            self.assertEqual(
                seen["argv"][1:],
                ["analyze", "--pack", str(pack_file), "--models", "doc-forensics", "--mode", "enforce", "--files-from", "-"],
            )
            self.assertEqual(len(seen["asked"]), 1)
            self.assertEqual(seen["asked"][0]["model_options"], {"doc-forensics": {"evidence_text": True}})
            # Temp file created for raw bytes should have been cleaned up.
            self.assertTrue(Path(seen["asked"][0]["file"]).name.startswith("milliframe_"))
            self.assertFalse(Path(seen["asked"][0]["file"]).exists())

            # Non-zero CLI exit raises LocalRuntimeError with stderr.
            with self.assertRaisesRegex(LocalRuntimeError, "refused in test"):
                client.analyze(b"%PDF-1.7", model="doc-forensics", mode="shadow")

    def test_a_timed_out_cli_leaves_the_call_out_of_the_error(self) -> None:
        # The options go on standard input, never the command line; the error keeps nothing of the call all the same (no
        # cause, no context), so no traceback of it shows a term.
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            stub = tmp / "slow_mf.py"
            stub.write_text(f"#!{sys.executable}\nimport time\ntime.sleep(5)\n", encoding="utf-8")
            stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
            pack_file = tmp / "doc-redact.pack"
            pack_file.write_bytes(b"pack")
            client = Client(runtime="local_nano", local_backend=SubprocessMfBackend(packs=[pack_file], mf_bin=str(stub), timeout=0.3))
            with self.assertRaisesRegex(LocalRuntimeError, "timed out") as caught:
                client.analyze(b"%PDF-1.7", model="doc-redact", model_options={"doc-redact": {"deny_terms": ["Jane Roe"]}})
            error = caught.exception
            self.assertIsNone(error.__cause__)
            self.assertIsNone(error.__context__)
            self.assertNotIn("Jane Roe", "".join(traceback.format_exception(type(error), error, error.__traceback__)))

    def test_local_nano_rejects_remote_uri(self) -> None:
        client = Client(runtime="local_nano")
        with self.assertRaises(LocalRuntimeError):
            client.analyze(source_uri="https://example.com/clip.mp4", model="pii-video")


@unittest.skipIf(os.name != "posix", "the stand-in CLI is a script with a shebang")
class OptionsOnStandardInputTest(unittest.TestCase):
    """doc-redact's options name what a document is redacted of, and every user of the machine can read the CLI's
    command line (``ps``). The options reach the CLI on its standard input, and nowhere else."""

    TERMS = (
        "Jane Roe",
        "Zoë Ångström",
        "王小明",
        "Ναταλία Παπαδοπούλου",
        "Kel \"Ox\" O'Brien-Umlin \\ Co",
        "Line One\nLine Two",
        "Ina" + chr(0x7F) + "Vosk Smiles " + chr(0x1F642),
    )

    def setUp(self) -> None:
        self.folder = Path(tempfile.mkdtemp(prefix="mfs"))
        self.addCleanup(shutil.rmtree, self.folder, True)
        self.pack = self.folder / "doc-redact.mfpack"
        self.pack.write_bytes(b"pack")
        self.licence = self.folder / "licence.jwt"
        self.licence.write_bytes(b"licence")
        self.options: dict[str, Any] = {
            "doc-redact": {
                "deny_terms": list(self.TERMS),
                "regions": [{"page": 1, "bbox_pt": [72, 700, 200, 712], "exemption": None}],
                "rules": ["us_ssn"],
                "allow_undecodable_text": False,
            }
        }

    def _pieces(self) -> set[str]:
        """Every term and every word of five characters or more in one, each as it is and as JSON writes it."""
        pieces: set[str] = set()
        for term in self.TERMS:
            for piece in [term, *(word for word in term.split() if len(word) >= 5)]:
                pieces |= {piece, json.dumps(piece)[1:-1], json.dumps(piece, ensure_ascii=False)[1:-1]}
        return pieces

    def _backend(self, behaviour: str = "event", **settings: Any) -> tuple[SubprocessMfBackend, Path, Path]:
        script, record = _stand_in(self.folder, behaviour)
        return SubprocessMfBackend(packs=[self.pack], mf_bin=str(script), **settings), script, record

    def test_terms_reach_the_cli_on_its_standard_input_and_never_its_command_line(self) -> None:
        source = self.folder / "invoice.pdf"
        source.write_bytes(b"%PDF-1.7\n")
        backend, script, record = self._backend(license_path=self.licence)
        client = Client(runtime="local_nano", local_backend=backend)
        out_dir = self.folder / "out"
        for file, folder in ((source, None), (source.read_bytes(), out_dir)):
            with self.subTest(file=type(file).__name__, out_dir=folder is not None):
                client.analyze(file, model="doc-redact", model_options=self.options, output_dir=folder)
                seen = _seen(record)
                expected = [str(script), "analyze", "--pack", str(self.pack), "--license", str(self.licence)]
                expected += ["--models", "doc-redact", "--mode", "enforce"]
                expected += ["--out-dir", str(out_dir), "--output", "both"] if folder is not None else []
                self.assertEqual(seen["argv"], expected + ["--files-from", "-"])
                command_line = " ".join(seen["argv"])
                for piece in self._pieces():
                    self.assertNotIn(piece, command_line)
                    for name, value in seen["environ"].items():
                        self.assertNotIn(piece, f"{name}={value}")
                # One line in ASCII, whatever the terms hold (a line break, a quote, a delete, a face).
                self.assertTrue(seen["stdin"].isascii())
                self.assertEqual(seen["stdin"].count("\n"), 1)
                self.assertTrue(seen["stdin"].endswith("\n"))
                self.assertEqual(len(seen["asked"]), 1)
                self.assertEqual(seen["asked"][0]["model_options"], self.options)
                if isinstance(file, Path):
                    self.assertEqual(seen["asked"][0]["file"], str(source))

    def test_a_file_name_reaches_the_cli_as_it_is(self) -> None:
        # Each would reach the CLI as another name on a bare line: trimmed, read as an object, split in two.
        names = [" space at both ends.pdf ", '{"file": "other.pdf"}', "two\nlines.pdf", "tab\tinside.pdf", "--pack", "-"]
        backend, _, record = self._backend()
        for name in names:
            for options in (None, self.options):
                with self.subTest(name=name, options=options is not None):
                    backend.analyze(
                        data=None,
                        file_path=Path(name),
                        models=["doc-redact"],
                        model_versions=None,
                        model_options=options,
                        mode="enforce",
                        output="both",
                        output_dir=None,
                        session_id=None,
                    )
                    seen = _seen(record)
                    self.assertEqual(seen["asked"], [{"file": name, "model_options": options}])
                    self.assertEqual(
                        seen["argv"][1:],
                        ["analyze", "--pack", str(self.pack), "--models", "doc-redact", "--mode", "enforce", "--files-from", "-"],
                    )

    def test_a_cli_that_repeats_its_line_never_has_it_repeated(self) -> None:
        # A CLI from before a line could carry options takes the line for a file's name, and names it when it refuses.
        for behaviour in ("repeat", "repeat-quoted"):
            with self.subTest(behaviour=behaviour):
                backend, _, _ = self._backend(behaviour)
                client = Client(runtime="local_nano", local_backend=backend)
                with self.assertRaises(LocalRuntimeError) as caught:
                    client.analyze(b"%PDF-1.7\n", model="doc-redact", model_options=self.options)
                error = caught.exception
                said = "".join(traceback.format_exception(type(error), error, error.__traceback__))
                for piece in self._pieces():
                    self.assertNotIn(piece, said)
                self.assertNotIn("deny_terms", said)
                self.assertIn("<the line sent on standard input>", str(error))
                self.assertIn("Update the Milliframe CLI", str(error))
                self.assertIn("No such file or directory" if behaviour == "repeat" else "cannot read", str(error))

    def test_a_cli_that_refuses_before_reading_its_input_is_heard(self) -> None:
        backend, _, record = self._backend("refuse-unread")
        client = Client(runtime="local_nano", local_backend=backend)
        # More than a pipe holds, so the write meets a reader that has gone: the CLI's own words, never a broken pipe.
        many = {"doc-redact": {"deny_terms": [f"Term {n:06d} " + "x" * 200 for n in range(2000)]}}
        with self.assertRaisesRegex(LocalRuntimeError, "the licence has expired"):
            client.analyze(b"%PDF-1.7\n", model="doc-redact", model_options=many)
        self.assertNotIn("stdin", _seen(record))

    def test_options_the_cli_would_repeat_never_start_it(self) -> None:
        # The CLI names an options key that is no pack the call runs, and quotes an integer too large for it: a term put
        # in either place would come back in its refusal. The SDK refuses both first, naming neither.
        backend, _, record = self._backend()
        client = Client(runtime="local_nano", local_backend=backend)
        repeated = (
            {"Jane Roe": {}},
            {"doc-redact": {}, "Kel-Umlin": {"deny_terms": ["Jane Roe"]}},
            {"doc-redact": {"deny_terms": [4111111111111111111111]}},
            {"doc-redact": {"regions": [{"page": 1 << 63, "bbox_pt": [0, 0, 9, 9]}]}},
            {"doc-redact": {"deny_terms": [-(1 << 63)]}},
        )
        for options in repeated:
            with self.subTest(options=sorted(options)):
                with self.assertRaisesRegex(ValidationError, "model_options") as caught:
                    client.analyze(b"%PDF-1.7\n", model="doc-redact", model_options=options)
                said = str(caught.exception)
                for piece in ("Jane", "Kel", "4111", "9223"):
                    self.assertNotIn(piece, said)
        self.assertFalse(record.exists())
        # The largest integers the CLI reads, either way, reach it as they are.
        largest = {"doc-redact": {"deny_terms": ["Jane Roe"], "regions": [{"page": (1 << 63) - 1}, {"page": 1 - (1 << 63)}]}}
        client.analyze(b"%PDF-1.7\n", model="doc-redact", model_options=largest)
        self.assertEqual(_seen(record)["asked"][0]["model_options"], largest)

    def test_a_cli_from_before_files_from_says_to_update(self) -> None:
        # A CLI from before --files-from - looks for a file named - and refuses: the error says what that means.
        backend, _, _ = self._backend("dash")
        client = Client(runtime="local_nano", local_backend=backend)
        with self.assertRaisesRegex(LocalRuntimeError, r"-: No such file or directory .*Update the Milliframe CLI"):
            client.analyze(b"%PDF-1.7\n", model="doc-redact", model_options=self.options)

    def test_a_wrapper_that_drops_standard_input_is_named(self) -> None:
        # A CLI that reads no line answers nothing: the error says where the file was to come from.
        _, real, record = self._backend()
        wrapper = self.folder / "mf-wrapper"
        wrapper.write_text(f'#!/bin/sh\nexec "{real}" "$@" < /dev/null\n', encoding="utf-8")
        wrapper.chmod(wrapper.stat().st_mode | stat.S_IEXEC)
        client = Client(runtime="local_nano", local_backend=SubprocessMfBackend(packs=[self.pack], mf_bin=str(wrapper)))
        with self.assertRaisesRegex(LocalRuntimeError, "emitted no JSON event.*standard input.*docker run -i"):
            client.analyze(b"%PDF-1.7\n", model="doc-redact", model_options=self.options)
        self.assertEqual(_seen(record)["asked"], [])

    def test_options_with_no_json_form_never_start_the_cli(self) -> None:
        backend, _, record = self._backend()
        client = Client(runtime="local_nano", local_backend=backend)
        unwritable = (
            {"doc-redact": {"deny_terms": ["Jane Roe"], "pad_pt": float("nan")}},
            {"doc-redact": {"deny_terms": {"Jane Roe"}}},
        )
        for options in unwritable:
            with self.subTest(options=sorted(options["doc-redact"])):
                with self.assertRaisesRegex(ValidationError, "must be JSON") as caught:
                    client.analyze(b"%PDF-1.7\n", model="doc-redact", model_options=options)
                self.assertNotIn("Jane", str(caught.exception))
        self.assertFalse(record.exists())

    def test_a_name_that_is_no_utf8_never_starts_the_cli(self) -> None:
        backend, _, record = self._backend()
        with self.assertRaisesRegex(LocalRuntimeError, "pass the file's bytes"):
            backend.analyze(
                data=None,
                file_path=Path("caf" + chr(0xDCE9) + ".pdf"),
                models=["doc-redact"],
                model_versions=None,
                model_options=None,
                mode="enforce",
                output="both",
                output_dir=None,
                session_id=None,
            )
        self.assertFalse(record.exists())


if __name__ == "__main__":
    unittest.main()
