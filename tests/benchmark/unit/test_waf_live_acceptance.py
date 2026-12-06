"""Offline regression for the narrowly scoped corrected acceptance receipt."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from evidence_manifest import seal, verify_seal
from gateway_candidate import candidate_receipt
from safety_guards import SafetyError
from test_waf_live_contract import EPOCH, PIN, fixture, jsonl
from waf_live_acceptance import (
    BATCH_ID, BUILD_MANIFEST_SHA, FAILURE_REPORT, ORIGINAL_EVALUATOR_SHA, RUN_ID,
    corrected_receipt, create_acceptance, receipt_directory, verify_corrected_acceptance,
)


def write(path, data):
    path.write_text(json.dumps(data) + "\n", encoding="utf-8")


def exact_controls(folder):
    _, access, _ = fixture(folder)
    for record in access:
        if record["status"] == 403:
            record["upstream_time_seconds"] = ""
    jsonl(folder / "security.v2.json.log", access)
    path = folder / "metrics-after.prom"
    path.write_text(path.read_text(encoding="utf-8").replace(
        'route="main"} 7', 'route="main"} 5').replace(
        'status_class="2xx"} 4', 'status_class="2xx"} 2'), encoding="utf-8")


class CorrectedReceiptChecks(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.batch = self.root / BATCH_ID
        self.arm = self.batch / "B"
        self.arm.mkdir(parents=True)
        self.candidate = candidate_receipt(BUILD_MANIFEST_SHA)
        for mock in (
            patch("waf_live_acceptance.SERVER_SHA", PIN),
            patch("waf_live_acceptance.REDIS_EPOCH", EPOCH),
            patch("waf_live_acceptance.verify_build_evidence", return_value=self.candidate),
        ):
            mock.start()
            self.addCleanup(mock.stop)
        self.summary = {
            "kind": "waf_live_integration", "batch_id": BATCH_ID, "B": RUN_ID,
            "integration_status": "FAIL", "development_restoration": "PASS",
            "workload_authorized": False,
        }
        self.preflight = {
            "kind": "waf_live_integration_preflight", "workload_authorized": False,
            "gateway_candidate": self.candidate, "tls": {"server_sha256": PIN},
            "harness_sha256": {"waf_live_contract.py": ORIGINAL_EVALUATOR_SHA},
        }
        self.runtime = {
            "arm": "B", "run_id": RUN_ID, "workload_authorized": False,
            "redis_before_app": {"run_id": EPOCH}, "redis_after_app": {"run_id": EPOCH},
            "services": {"gateway": {"image_id": self.candidate["image_id"],
                                     "image_ref": self.candidate["image_ref"]}},
        }
        write(self.batch / "summary.json", self.summary)
        write(self.batch / "preflight.json", self.preflight)
        write(self.arm / "runtime-acceptance.json", self.runtime)
        write(self.arm / "live-report.json", FAILURE_REPORT)
        exact_controls(self.arm)
        seal(self.arm)
        seal(self.batch)

    def reseal(self):
        (self.arm / "SHA256SUMS").unlink()
        seal(self.arm)
        (self.batch / "SHA256SUMS").unlink()
        seal(self.batch)

    def test_create_verify_preserves_original(self):
        before = (self.batch / "SHA256SUMS").read_bytes()
        report = create_acceptance(self.root, BATCH_ID)
        self.assertEqual(report, verify_corrected_acceptance(self.root, BATCH_ID))
        self.assertTrue(report["report"]["accepted"])
        self.assertFalse(report["workload_authorized"])
        self.assertEqual(report["original_status"], "FAIL")
        self.assertEqual(before, (self.batch / "SHA256SUMS").read_bytes())
        verify_seal(self.batch)
        verify_seal(self.arm)

    def test_other_batch_denied(self):
        with self.assertRaisesRegex(SafetyError, "live_predecessor_acceptance"):
            corrected_receipt(self.root, "20261204T134336Z-0000000000000000")

    def test_missing_receipt_denied(self):
        with self.assertRaisesRegex(SafetyError, "corrected_acceptance_missing"):
            verify_corrected_acceptance(self.root, BATCH_ID)

    def test_no_overwrite(self):
        create_acceptance(self.root, BATCH_ID)
        with self.assertRaisesRegex(SafetyError, "corrected_acceptance_exists"):
            create_acceptance(self.root, BATCH_ID)

    def test_lock_denied(self):
        (self.root / ".asg-benchmark.lock").touch()
        with self.assertRaisesRegex(SafetyError, "pilot_lock_or_stop_exists"):
            create_acceptance(self.root, BATCH_ID)
        self.assertFalse(receipt_directory(self.root).exists())

    def test_other_failure_denied_even_if_resealed(self):
        write(self.arm / "live-report.json", {**FAILURE_REPORT, "reason": "live_metric_delta"})
        self.reseal()
        with self.assertRaisesRegex(SafetyError, "corrected_original_failure"):
            corrected_receipt(self.root, BATCH_ID)

    def test_failure_file_denied(self):
        (self.batch / "failure.json").touch()
        self.reseal()
        with self.assertRaisesRegex(SafetyError, "corrected_batch_shape"):
            corrected_receipt(self.root, BATCH_ID)

    def test_wrong_image_denied_even_if_resealed(self):
        self.runtime["services"]["gateway"]["image_id"] = "sha256:" + "0" * 64
        write(self.arm / "runtime-acceptance.json", self.runtime)
        self.reseal()
        with self.assertRaisesRegex(SafetyError, "corrected_runtime_identity"):
            corrected_receipt(self.root, BATCH_ID)

    def test_original_evaluator_identity_denied(self):
        self.preflight["harness_sha256"]["waf_live_contract.py"] = "0" * 64
        write(self.batch / "preflight.json", self.preflight)
        self.reseal()
        with self.assertRaisesRegex(SafetyError, "corrected_original_evaluator"):
            corrected_receipt(self.root, BATCH_ID)

    def test_corrected_evaluator_identity_denied(self):
        with patch("waf_live_acceptance.CORRECTED_EVALUATOR_SHA", "0" * 64):
            with self.assertRaisesRegex(SafetyError, "corrected_evaluator_identity"):
                corrected_receipt(self.root, BATCH_ID)

    def test_source_evidence_tamper_denied(self):
        create_acceptance(self.root, BATCH_ID)
        (self.arm / "metrics-after.prom").write_text("changed\n", encoding="utf-8")
        with self.assertRaisesRegex(SafetyError, "evidence_checksum_mismatch"):
            verify_corrected_acceptance(self.root, BATCH_ID)

    def test_source_reseal_cannot_reuse_receipt(self):
        create_acceptance(self.root, BATCH_ID)
        path = self.arm / "metrics-after.prom"
        path.write_text(path.read_text(encoding="utf-8") + "# changed\n", encoding="utf-8")
        self.reseal()
        with self.assertRaisesRegex(SafetyError, "corrected_receipt_mismatch"):
            verify_corrected_acceptance(self.root, BATCH_ID)

    def test_receipt_reseal_cannot_forge_acceptance(self):
        create_acceptance(self.root, BATCH_ID)
        folder = receipt_directory(self.root)
        path = folder / "acceptance.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["workload_authorized"] = True
        write(path, data)
        (folder / "SHA256SUMS").unlink()
        seal(folder)
        with self.assertRaisesRegex(SafetyError, "corrected_receipt_mismatch"):
            verify_corrected_acceptance(self.root, BATCH_ID)

    def test_replay_denies_bad_terminal_even_with_valid_seals(self):
        path = self.arm / "security.v2.json.log"
        path.write_text(path.read_text(encoding="utf-8").replace(
            '"reason": "waf_sqli"', '"reason": "risk_block"'), encoding="utf-8")
        self.reseal()
        with self.assertRaisesRegex(SafetyError, "live_terminal_contract"):
            corrected_receipt(self.root, BATCH_ID)

    def test_original_failure_must_be_reproduced(self):
        path = self.arm / "security.v2.json.log"
        path.write_text(path.read_text(encoding="utf-8").replace(
            '"upstream_time_seconds": ""', '"upstream_time_seconds": "-"'), encoding="utf-8")
        self.reseal()
        with self.assertRaisesRegex(SafetyError, "corrected_failure_not_reproduced"):
            corrected_receipt(self.root, BATCH_ID)

    def test_build_evidence_drift_denied(self):
        with patch("waf_live_acceptance.verify_build_evidence", return_value={}):
            with self.assertRaisesRegex(SafetyError, "corrected_candidate_identity"):
                corrected_receipt(self.root, BATCH_ID)


if __name__ == "__main__":
    unittest.main()
