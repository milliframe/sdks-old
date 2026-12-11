"""Offline custody digest, canonical JSON, and webhook HMAC verification tests."""

from __future__ import annotations

import hashlib
import hmac
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from milliframe import (
    CustodyReceipt,
    InferenceEvent,
    canonical_json,
    compute_custody_digest,
    compute_event_result_sha256,
    compute_params_sha256,
    sha256_bytes,
    sha256_file,
    verify_custody_digest,
    verify_webhook_headers,
    verify_webhook_signature,
)

# Known-answer unsigned custody receipt vector.
UNSIGNED_VECTOR: dict[str, Any] = {
    "bundle_sha256s": {
        "doc-forensics": "sha256:d798e8118926e702a9dc4d5b3931fe584464bcace3fd49682f552086a289b09d",
    },
    "digest_sha256": "sha256:de5a4318485c007cfd29d6b81f16d7e9e2509c8411b4484393967ebd9d440982",
    "input_sha256": "sha256:aaeab4d2ca0d19227106d365c5bd7449a794ec2547cbd243fa2a3b5adcce0b58",
    "output_sha256": None,
    "outputs_sha256": {
        "events_jsonl": "sha256:585dd29b5d6ddff40ed261c46e2dc90cf748dbda52b7996d7c08fe63b3c9f9ba",
        "result": "sha256:720f755946a04f46685c4f74288c878055e4c59518726f0a6e4814a620fe9518",
    },
    "params_sha256": "sha256:d7c453abfe01db78c47d8ed1bd3d867b81e1b18c8075fdf30f9a6bacab7b10dc",
    "pipeline_sha256s": {
        "doc-forensics": "sha256:d92a69882265000e2ee842be0ba0edf65478b9f396c6b9c198cf35e042ac8c5f",
    },
    "signature": None,
    "signed_at_utc": None,
    "signer_kind": "none",
    "signing_key_id": None,
}


class VerificationTest(unittest.TestCase):
    def test_params_sha256_known_vectors(self) -> None:
        self.assertEqual(
            compute_params_sha256(["doc-forensics"], output="json", mode="enforce"),
            "sha256:d7c453abfe01db78c47d8ed1bd3d867b81e1b18c8075fdf30f9a6bacab7b10dc",
        )
        self.assertEqual(
            compute_params_sha256(
                ["pii-audio", "pii-audio-live", "pii-video"],
                model_options={
                    "pii-video": {
                        "blur_style": "pixelate",
                        "classes": ["face", "plate"],
                        "exclude_track_ids": [1, 7],
                    }
                },
                output="both",
                mode="enforce",
            ),
            "sha256:715aed6bd089b2220acc8b6308cebd193b22d52dc7664e0ba38e783d049014d6",
        )

    def test_canonical_json_rejects_floats_by_default(self) -> None:
        with self.assertRaises(ValueError):
            canonical_json({"score": 0.5})
        self.assertEqual(canonical_json({"b": 1, "a": None}), b'{\n  "a": null,\n  "b": 1\n}\n')

    def test_unsigned_custody_vector_verifies(self) -> None:
        self.assertEqual(compute_custody_digest(UNSIGNED_VECTOR), UNSIGNED_VECTOR["digest_sha256"])
        receipt = CustodyReceipt.from_dict(UNSIGNED_VECTOR)
        self.assertFalse(receipt.is_signed)
        result = verify_custody_digest(receipt)
        self.assertTrue(result.ok)
        self.assertEqual(result.problems, ())
        self.assertEqual(result.computed_digest, UNSIGNED_VECTOR["digest_sha256"])

    def test_tampered_receipt_and_binding_checks(self) -> None:
        bad_digest = dict(UNSIGNED_VECTOR, digest_sha256="sha256:" + "0" * 64)
        res = verify_custody_digest(bad_digest)
        self.assertFalse(res.ok)
        self.assertTrue(any("digest_sha256 mismatch" in p for p in res.problems))

        mismatched_packs = dict(
            UNSIGNED_VECTOR,
            pipeline_sha256s={"pii-video": "sha256:" + "1" * 64},
        )
        mismatched_packs["digest_sha256"] = compute_custody_digest(mismatched_packs)
        res_packs = verify_custody_digest(mismatched_packs)
        self.assertFalse(res_packs.ok)
        self.assertTrue(any("same packs" in p for p in res_packs.problems))

        mismatched_media = dict(
            UNSIGNED_VECTOR,
            output_sha256="sha256:" + "2" * 64,
            outputs_sha256={"output_media": "sha256:" + "3" * 64},
        )
        mismatched_media["digest_sha256"] = compute_custody_digest(mismatched_media)
        res_media = verify_custody_digest(mismatched_media)
        self.assertFalse(res_media.ok)
        self.assertTrue(any("output_media" in p for p in res_media.problems))

        unsigned_with_key = dict(UNSIGNED_VECTOR, signing_key_id="rcpt-key-selftest")
        res_key = verify_custody_digest(unsigned_with_key)
        self.assertFalse(res_key.ok)
        self.assertTrue(any("signer_kind='none'" in p for p in res_key.problems))

        bad_cloud_key = dict(
            UNSIGNED_VECTOR,
            signer_kind="milliframe_cloud_sig",
            signing_key_id="custom-key-01",
            signature="A" * 86 + "==",
            signed_at_utc="2026-12-01T12:00:00Z",
        )
        res_cloud = verify_custody_digest(bad_cloud_key)
        self.assertFalse(res_cloud.ok)
        self.assertTrue(any("rcpt-key-" in p for p in res_cloud.problems))

        bad_customer_key = dict(
            UNSIGNED_VECTOR,
            signer_kind="customer_sig",
            signing_key_id="rcpt-key-forbidden",
            signature="A" * 86 + "==",
            signed_at_utc="2026-12-01T12:00:00Z",
        )
        res_cust = verify_custody_digest(bad_customer_key)
        self.assertFalse(res_cust.ok)
        self.assertTrue(any("reserved Milliframe key ID prefix" in p for p in res_cust.problems))

    def test_verify_files_packs_and_event_result(self) -> None:
        raw_input = b"raw input document bytes"
        raw_output = b"redacted output bytes"
        raw_pack = b"packed-model-archive-bytes"

        event_dict: dict[str, Any] = {
            "schema_version": "1.0.0",
            "session_id": "sess_verify_01",
            "delivery_mode": "self_hosted_container",
            "mode": "enforce",
            "runtime_ms": 1.25,
            "engine_bundle": "milliframe-engine 0.1.0",
            "engine_bundle_hash": "sha256:" + "9" * 64,
            "model_versions": {"pii-video": "2027.01"},
            "unavailable_modalities": [],
            "models": {"pii-video": {"faces_redacted": 3}},
            "ok": True,
            "fused_verdict": "ok",
            "recommended_action": None,
            "reason_codes": [],
        }
        result_hash = compute_event_result_sha256(event_dict)
        custody: dict[str, Any] = {
            "input_sha256": sha256_bytes(raw_input),
            "output_sha256": sha256_bytes(raw_output),
            "outputs_sha256": {
                "output_media": sha256_bytes(raw_output),
                "result": result_hash,
            },
            "bundle_sha256s": {"pii-video": sha256_bytes(raw_pack)},
            "pipeline_sha256s": {"pii-video": sha256_bytes(b'{"version":1}\n')},
            "params_sha256": compute_params_sha256(["pii-video"], output="both", mode="enforce"),
            "signer_kind": "none",
            "signing_key_id": None,
            "signature": None,
            "signed_at_utc": None,
        }
        custody["digest_sha256"] = compute_custody_digest(custody)
        event_dict["custody"] = custody
        event = InferenceEvent.from_dict(event_dict)

        with tempfile.TemporaryDirectory() as tmpdir:
            in_path = Path(tmpdir) / "in.mp4"
            out_path = Path(tmpdir) / "out.mp4"
            pack_path = Path(tmpdir) / "pack.bin"
            in_path.write_bytes(raw_input)
            out_path.write_bytes(raw_output)
            pack_path.write_bytes(raw_pack)
            self.assertEqual(sha256_file(in_path), sha256_bytes(raw_input))

            ok_check = verify_custody_digest(
                event,
                input_file=in_path,
                output_file=out_path,
                outputs={"output_media": out_path},
                packs={"pii-video": pack_path},
            )
            self.assertTrue(ok_check.ok)
            self.assertEqual(
                ok_check.checked_files,
                {"input": True, "output_media": True, "output:output_media": True, "pack:pii-video": True, "result": True},
            )

            # Mutating input bytes fails check.
            bad_check = verify_custody_digest(event, input_bytes=b"other bytes")
            self.assertFalse(bad_check.ok)
            self.assertFalse(bad_check.checked_files["input"])

            # Mutating event verdict fails result binding check.
            tampered_event = dict(event_dict, fused_verdict="block", ok=False)
            tampered_check = verify_custody_digest(tampered_event)
            self.assertFalse(tampered_check.ok)
            self.assertFalse(tampered_check.checked_files["result"])

    def test_webhook_hmac_verification(self) -> None:
        secret = "test_webhook_secret_value"
        payload = b'{"job_id":"job_01WH00001","status":"completed"}'
        ts = 1796086800
        sig = hmac.new(secret.encode("utf-8"), f"{ts}.".encode("ascii") + payload, hashlib.sha256).hexdigest()

        self.assertTrue(verify_webhook_signature(payload, sig, ts, secret, tolerance_sec=300, now=ts + 60))
        self.assertTrue(verify_webhook_signature(payload.decode("utf-8"), sig.upper(), str(ts), secret, tolerance_sec=300, now=ts))
        self.assertTrue(
            verify_webhook_headers(
                payload,
                {"X-Milliframe-Signature": sig, "X-Milliframe-Timestamp": str(ts)},
                secret,
                tolerance_sec=300,
                now=ts + 10,
            )
        )

        # Replay window expired
        self.assertFalse(verify_webhook_signature(payload, sig, ts, secret, tolerance_sec=300, now=ts + 301))
        # Disable clock check
        self.assertTrue(verify_webhook_signature(payload, sig, ts, secret, tolerance_sec=None))
        # Tampered body / secret / signature
        self.assertFalse(verify_webhook_signature(payload + b" ", sig, ts, secret, tolerance_sec=None))
        self.assertFalse(verify_webhook_signature(payload, sig, ts, "wrong-secret", tolerance_sec=None))
        self.assertFalse(verify_webhook_signature(payload, "not-hex", ts, secret, tolerance_sec=None))
        self.assertFalse(verify_webhook_headers(payload, {}, secret, tolerance_sec=None))

    def test_engine_events_of_each_shipped_pack_and_a_doc_redact_job(self) -> None:
        # The engine's own output, shared with the TypeScript SDK's tests so that both are held to the same bytes.
        folder = Path(__file__).resolve().parents[2] / "typescript" / "test" / "fixtures" / "engine"
        if not folder.is_dir():
            self.skipTest("the engine fixtures live beside the TypeScript SDK in the repository")
        for pack in ("doc-forensics", "office-forensics", "agent-payload-cdr", "doc-redact"):
            with self.subTest(pack):
                event = json.loads((folder / f"{pack}.event.json").read_bytes())
                check = verify_custody_digest(event)
                self.assertTrue(check.ok, check.problems)
                self.assertTrue(check.checked_files["result"])
                self.assertEqual(compute_event_result_sha256(event), event["custody"]["outputs_sha256"]["result"])
                # The confidence of a finding written 1 where the engine wrote 1.0 is another answer.
                respelled = json.loads((folder / f"{pack}.event.json").read_text(encoding="utf-8").replace('"confidence":1.0', '"confidence":1', 1))
                self.assertFalse(verify_custody_digest(respelled).checked_files["result"])
        job = json.loads((folder / "doc-redact.job.json").read_bytes())
        events = (folder / "doc-redact.job.events.jsonl").read_bytes()
        pdf = (folder / "doc-redact.job.redacted.pdf").read_bytes()
        check = verify_custody_digest(job, event=json.loads(events.splitlines()[0]), outputs={"redacted_pdf": pdf, "events_jsonl": events})
        self.assertTrue(check.ok, check.problems)
        self.assertEqual(
            check.checked_files,
            {"output:redacted_pdf": True, "output:events_jsonl": True, "result": True, "request": True},
        )
        self.assertEqual(job["custody"]["params_sha256"], compute_params_sha256(["doc-redact"], output="both", mode="enforce"))
        self.assertFalse(verify_custody_digest(job, outputs={"redacted_pdf": pdf[:-1]}).ok)


if __name__ == "__main__":
    unittest.main()
