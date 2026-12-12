"""``params_sha256`` as the engine binds a request, and a job held to the request it states.

The digests are the engine's own (``typescript/test/fixtures/params-vectors.json``): written by a self-hosted server in
the events it answered with, or accepted by its own receipt verifier for a job stating the request. The TypeScript
SDK's tests read the same file, so both SDKs are held to the same digests.
"""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path
from typing import Any

from milliframe import (
    BatchJob,
    CustodyReceipt,
    InferenceEvent,
    compute_custody_digest,
    compute_params_sha256,
    sha256_bytes,
    verify_custody_digest,
)

FIXTURES = Path(__file__).resolve().parents[2] / "typescript" / "test" / "fixtures"
VECTORS: dict[str, Any] = (
    json.loads((FIXTURES / "params-vectors.json").read_text(encoding="utf-8"))
    if (FIXTURES / "params-vectors.json").is_file()
    else {}
)
BY_NAME = {vector["name"]: vector for vector in VECTORS.get("vectors", [])}
TERMS = ["Jane Roe", "Zoë Ångström", "王小明"]


def _params(vector: dict[str, Any], options: Any = None) -> str:
    return compute_params_sha256(
        vector["models"],
        model_options=vector["model_options"] if options is None else options,
        output=vector["output"],
        mode=vector["mode"],
    )


def _job(model_options: Any, *, params: str, models: tuple[str, ...] = ("doc-redact",), output: str = "json") -> dict[str, Any]:
    """The engine's finished doc-redact job, stating ``model_options`` and a receipt that binds ``params``."""
    job = json.loads((FIXTURES / "engine" / "doc-redact.job.json").read_text(encoding="utf-8"))
    job["models"] = list(models)
    job["output"] = output
    job["model_options"] = model_options
    custody = job["custody"]
    custody["bundle_sha256s"] = {model: custody["bundle_sha256s"]["doc-redact"] for model in models}
    custody["pipeline_sha256s"] = {model: custody["pipeline_sha256s"]["doc-redact"] for model in models}
    custody["params_sha256"] = params
    custody["digest_sha256"] = compute_custody_digest(custody)
    return job


@unittest.skipUnless(VECTORS, "the vectors live beside the TypeScript SDK in the repository")
class EngineVectorsTest(unittest.TestCase):
    def test_every_request_hashes_to_the_digest_the_engine_wrote(self) -> None:
        self.assertEqual(len(BY_NAME), 29)
        for vector in VECTORS["vectors"]:
            with self.subTest(vector["name"]):
                self.assertEqual(_params(vector), vector["params_sha256"])

    def test_a_request_as_a_job_states_it_hashes_alike(self) -> None:
        # Terms by their number, sides with or without their fraction: the request the caller sent, the same digest.
        restated = [vector for vector in VECTORS["vectors"] if "restated" in vector]
        self.assertEqual((len(restated), sum(len(vector["restated"]) for vector in restated)), (21, 35))
        for vector in restated:
            for form, options in vector["restated"].items():
                with self.subTest(vector["name"], form=form):
                    self.assertEqual(_params(vector, options), vector["params_sha256"])

    def test_terms_and_spellings_are_one_request_and_anything_else_is_another(self) -> None:
        for left, right in VECTORS["same"]:
            with self.subTest(same=(left, right)):
                self.assertEqual(BY_NAME[left]["params_sha256"], BY_NAME[right]["params_sha256"])
                self.assertEqual(_params(BY_NAME[left]), _params(BY_NAME[right]))
        for left, right in VECTORS["other"]:
            with self.subTest(other=(left, right)):
                self.assertNotEqual(_params(BY_NAME[left]), _params(BY_NAME[right]))


class BindingTest(unittest.TestCase):
    def test_the_bytes_hashed_are_the_engines(self) -> None:
        # The engine's own bound request: terms by their number, every side of a box with a fraction, sorted keys.
        asked = {"doc-redact": {"regions": [{"page": 1, "bbox_pt": [72, 700, 200.5, 712]}], "deny_terms": ["Bra Coran", "Del Umwick"], "rules": ["email"]}}
        canonical = (
            '{\n  "mode": "enforce",\n  "model_options": {\n    "doc-redact": {\n      "deny_terms": {\n        "count": 2\n'
            '      },\n      "regions": [\n        {\n          "bbox_pt": [\n            72.0,\n            700.0,\n'
            '            200.5,\n            712.0\n          ],\n          "page": 1\n        }\n      ],\n      "rules": [\n'
            '        "email"\n      ]\n    }\n  },\n  "models": [\n    "doc-redact"\n  ],\n  "output": "json"\n}\n'
        )
        self.assertEqual(compute_params_sha256(["doc-redact"], model_options=asked, output="json"), sha256_bytes(canonical.encode()))

    def test_the_contracts_own_doc_redact_job(self) -> None:
        # A job stating its terms by their number and its sides as a JavaScript host writes them, as the request was sent,
        # and as it is bound: one digest, the one its receipt binds.
        stated = {"regions": [{"page": 1, "bbox_pt": [72, 700, 200, 712]}], "rules": ["us_ssn", "email"], "deny_terms": {"count": 2}, "exemption": "PII"}
        for terms in ({"count": 2}, ["Ced Marlow", "Ina Vosk"]):
            for sides in ([72, 700, 200, 712], [72.0, 700.0, 200.0, 712.0]):
                options = {"doc-redact": {**stated, "deny_terms": terms, "regions": [{"page": 1, "bbox_pt": sides}]}}
                self.assertEqual(
                    compute_params_sha256(["doc-redact"], model_options=options, output="json"),
                    "sha256:5cfedef9a6fe5572a034e3f8940583916820697d4bc96b55bc31fcb65d756b43",
                )

    def test_the_engines_own_doc_redact_events(self) -> None:
        # Three events the engine wrote for the contract, each with the request it was run with (output json, enforce).
        for options, digest in (
            ({"exemption": "PII", "rules": "all"}, "sha256:f3b629018cdbcc863e28f37dd06cc3831f44b644e44277b8ee5d966b08e88339"),
            ({}, "sha256:c00298322841a3081354e026664520c848b9a4476b88ba14b808d51ae868e750"),
            ({"regions": [{"page": 1, "bbox_pt": [80, 520, 120, 560]}]}, "sha256:a0b6217579004e268dce7c65760ad1b6cc1be298f1b27bf54831bfb4350688df"),
        ):
            with self.subTest(options=options):
                self.assertEqual(compute_params_sha256(["doc-redact"], model_options={"doc-redact": options}, output="json"), digest)

    def test_every_other_pack_is_bound_as_it_came(self) -> None:
        # A member of another pack named as doc-redact's are is that pack's own, and so is a whole number.
        given = {"regions": [{"bbox_pt": [1, 2, 3, 4]}], "deny_terms": ["kept"], "max_pages": 200}
        same_shape = {"regions": [{"bbox_pt": [1.0, 2.0, 3.0, 4.0]}], "deny_terms": {"count": 1}, "max_pages": 200}
        self.assertNotEqual(
            compute_params_sha256(["office-forensics"], model_options={"office-forensics": given}),
            compute_params_sha256(["office-forensics"], model_options={"office-forensics": same_shape}),
        )

    def test_a_pack_given_no_options_object_is_given_none(self) -> None:
        # As the engine reads them: a pack's options that are not an object, and model_options that are not one.
        nothing = compute_params_sha256(["doc-redact"], output="json")
        for model_options in ({"doc-redact": None}, {"doc-redact": ["a b c"]}, {"doc-redact": "all"}, ["doc-redact"], None, {}):
            with self.subTest(model_options=model_options):
                self.assertEqual(compute_params_sha256(["doc-redact"], model_options=model_options, output="json"), nothing)  # type: ignore[arg-type]
        # Options for a pack that did not run are no part of the request it ran.
        self.assertEqual(compute_params_sha256(["doc-redact"], model_options={"doc-forensics": {"evidence_text": True}}, output="json"), nothing)

    def test_tuples_are_lists_as_json_writes_them(self) -> None:
        listed = {"doc-redact": {"deny_terms": TERMS, "regions": [{"page": 1, "bbox_pt": [1, 2, 3, 4]}]}}
        tupled = {"doc-redact": {"deny_terms": tuple(TERMS), "regions": ({"page": 1, "bbox_pt": (1, 2, 3, 4)},)}}
        self.assertEqual(compute_params_sha256(["doc-redact"], model_options=listed), compute_params_sha256(["doc-redact"], model_options=tupled))

    def test_the_callers_options_are_left_as_they_were(self) -> None:
        options = {"doc-redact": {"deny_terms": list(TERMS), "regions": [{"page": 1, "bbox_pt": [72, 700, 200, 712]}]}}
        before = copy.deepcopy(options)
        compute_params_sha256(["doc-redact"], model_options=options)
        self.assertEqual(options, before)
        self.assertEqual([type(side) for side in options["doc-redact"]["regions"][0]["bbox_pt"]], [int] * 4)

    def test_a_request_with_no_json_form_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            compute_params_sha256(["doc-redact"], model_options={"doc-redact": {"regions": [{"page": 1, "bbox_pt": [float("nan"), 0, 1, 1]}]}})
        with self.assertRaises(OverflowError):
            compute_params_sha256(["doc-redact"], model_options={"doc-redact": {"regions": [{"page": 1, "bbox_pt": [10**400, 0, 1, 1]}]}})


class JobRequestTest(unittest.TestCase):
    """A job states its request; ``verify_custody_digest`` holds its receipt to it, as the engine's verifier does."""

    REQUEST = {"doc-redact": {"regions": [{"page": 1, "bbox_pt": [72, 700, 200, 712]}], "rules": ["us_ssn", "email"], "deny_terms": TERMS}}

    def setUp(self) -> None:
        self.params = compute_params_sha256(["doc-redact"], model_options=self.REQUEST, output="json")

    def test_a_job_is_held_to_its_own_request_whichever_way_it_states_it(self) -> None:
        bound = {"doc-redact": {**self.REQUEST["doc-redact"], "deny_terms": {"count": 3}, "regions": [{"page": 1, "bbox_pt": [72.0, 700.0, 200.0, 712.0]}]}}
        counted = {"doc-redact": {**self.REQUEST["doc-redact"], "deny_terms": {"count": 3}}}
        for options in (self.REQUEST, counted, bound):
            job = _job(options, params=self.params)
            for document in (job, BatchJob.from_dict(job), json.loads(json.dumps(job))):
                with self.subTest(options=options, kind=type(document).__name__):
                    check = verify_custody_digest(document)
                    self.assertTrue(check.ok, check.problems)
                    self.assertIs(check.checked_files["request"], True)

    def test_a_receipt_of_another_request_is_refused(self) -> None:
        others = {
            "one term more": ({"doc-redact": {**self.REQUEST["doc-redact"], "deny_terms": TERMS + ["Ola Brenn"]}}, "json", ("doc-redact",)),
            "a box moved": ({"doc-redact": {**self.REQUEST["doc-redact"], "regions": [{"page": 1, "bbox_pt": [72, 700, 200, 713]}]}}, "json", ("doc-redact",)),
            "a rule fewer": ({"doc-redact": {**self.REQUEST["doc-redact"], "rules": ["email"]}}, "json", ("doc-redact",)),
            "another output": (self.REQUEST, "both", ("doc-redact",)),
            "another pack beside it": (self.REQUEST, "json", ("doc-redact", "doc-forensics")),
        }
        for label, (options, output, models) in others.items():
            with self.subTest(label):
                check = verify_custody_digest(_job(options, params=self.params, models=models, output=output))
                self.assertFalse(check.ok)
                self.assertIs(check.checked_files["request"], False)
                self.assertTrue(any(p.startswith("params_sha256 is not the hash of the job's own request") for p in check.problems))
                for term in TERMS + ["Ola Brenn"]:
                    self.assertNotIn(term, " ".join(check.problems))

    def test_a_refusal_prints_no_digest_of_the_request(self) -> None:
        # Terms stated in a shape no rule binds are hashed as given, as the engine does: a digest of that request is a
        # digest of the terms, and no refusal prints it.
        check = verify_custody_digest(_job({"doc-redact": {"deny_terms": "Jane Roe"}}, params=self.params))
        self.assertFalse(check.ok)
        refusal = next(p for p in check.problems if p.startswith("params_sha256 is not the hash"))
        self.assertNotIn("sha256:", refusal)
        self.assertNotIn("Jane Roe", " ".join(check.problems))

    def test_a_receipt_of_other_packs_is_refused(self) -> None:
        # The receipt binds the job's request, but names another pack than the job's: the engine refuses it too.
        job = _job(self.REQUEST, params=self.params)
        custody = job["custody"]
        for member in ("bundle_sha256s", "pipeline_sha256s"):
            custody[member] = {"doc-forensics": custody[member]["doc-redact"]}
        custody["digest_sha256"] = compute_custody_digest(custody)
        check = verify_custody_digest(job)
        self.assertFalse(check.ok)
        self.assertIs(check.checked_files["request"], False)
        self.assertIn("bundle_sha256s names ['doc-forensics'], and the job's models are ['doc-redact'].", check.problems)
        self.assertIn("pipeline_sha256s names ['doc-forensics'], and the job's models are ['doc-redact'].", check.problems)

    def test_a_digest_taken_over_the_terms_themselves_is_refused(self) -> None:
        # The SDKs' former rule hashed doc-redact's options as given: a receipt that binds that digest binds the terms.
        payload = {"models": ["doc-redact"], "model_options": self.REQUEST, "output": "json", "mode": "enforce"}
        over_terms = sha256_bytes((json.dumps(payload, sort_keys=True, ensure_ascii=False, indent=2) + "\n").encode())
        self.assertNotEqual(over_terms, self.params)
        check = verify_custody_digest(_job(self.REQUEST, params=over_terms))
        self.assertFalse(check.ok)
        self.assertIs(check.checked_files["request"], False)

    def test_a_job_that_states_no_output_asked_for_both(self) -> None:
        job = _job(self.REQUEST, params=compute_params_sha256(["doc-redact"], model_options=self.REQUEST, output="both"))
        del job["output"]
        self.assertTrue(verify_custody_digest(job).ok)

    def test_only_a_job_states_a_request(self) -> None:
        job = _job(self.REQUEST, params="sha256:" + "0" * 64)
        receipt = job["custody"]
        for document in (receipt, CustodyReceipt.from_dict(receipt), {**job, "session_id": "ses_0123"}):
            with self.subTest(kind=type(document).__name__):
                check = verify_custody_digest(document)
                self.assertTrue(check.ok, check.problems)
                self.assertNotIn("request", check.checked_files)
        event = json.loads((FIXTURES / "engine" / "doc-redact.event.json").read_bytes())
        self.assertNotIn("request", verify_custody_digest(InferenceEvent.from_dict(event)).checked_files)

    def test_a_job_whose_request_has_no_json_form(self) -> None:
        options = {"doc-redact": {"regions": [{"page": 1, "bbox_pt": [float("inf"), 0, 1, 1]}]}}
        check = verify_custody_digest(_job(options, params=self.params))
        self.assertFalse(check.ok)
        self.assertIs(check.checked_files["request"], False)
        self.assertTrue(any(p.startswith("The job's request has no canonical form") for p in check.problems), check.problems)


if __name__ == "__main__":
    unittest.main()
