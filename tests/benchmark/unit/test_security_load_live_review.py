"""Offline integration tests using synthetic archives and mocked runtime readers."""

import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from safety_guards import SafetyError
import security_load_live_review as wp
from security_load_qualification import volume_contract
from test_security_load_e2_first import fixture, RUN, ORIGIN


def tar_bytes(content, name=wp.AUDIT_NAME, kind=tarfile.REGTYPE):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:") as archive:
        entry = tarfile.TarInfo(name)
        entry.type = kind
        entry.size = len(content)
        archive.addfile(entry, io.BytesIO(content))
    return buffer.getvalue()


class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.arm = Path(self.temp.name)
        self.plan, self.rows, self.terminals, self.points = fixture()
        self.timeline = {"launch_ms": ORIGIN - 100, "exit_ms": ORIGIN + 199094, "exit_code": 0}
        self.capture = {"start_ms": ORIGIN - 1000, "end_ms": ORIGIN + 210000}
        self.before = "# empty baseline\n"
        self.after = 'nginx_behavior_arrivals_total{route="main"} 150\n'

    def review(self):
        for name, rows in (("request-outcomes.jsonl", self.rows),
                           ("security.v2.json.log", self.terminals), ("k6-raw.jsonl", self.points)):
            (self.arm / name).write_text("".join(json.dumps(row) + "\n" for row in rows),
                                         encoding="utf-8")
        for name, text in (("before", self.before), ("after", self.after)):
            (self.arm / f"metrics-{name}.prom").write_text(text, encoding="utf-8")
        return wp.review_bundle(self.arm, self.plan, RUN, self.timeline, self.capture)

    def test_clock_drift_does_not_discard_accounting(self):
        for row in self.rows:
            if row.get("phase") == "recovery":
                row["scenario_start_ms"] += 1
                row["start_ms"] += 1
        result = self.review()
        self.assertFalse(result["clock"]["exact_origin_mapping"])
        self.assertEqual(result["clock"]["phases"]["recovery"]["origin_delta_ms"], 1)
        self.assertTrue(result["clock"]["original_exit_clause_pass"])
        self.assertFalse(result["clock"]["temporal_recovery_verified"])
        self.assertEqual(sum(g["contract_success"] for g in result["accounting"]["groups"]), 150)
        self.assertTrue(result["native_counts_consistent"])
        self.assertFalse(result["workload_authorized"])

    def test_metric_absent_not_delta(self):
        row = self.review()["metrics"]["counters"]["arrivals"]
        self.assertEqual(row["before"]["state"], "ABSENT")
        self.assertEqual(row["after"]["value"], 150)
        self.assertIsNone(row["delta"])

    def test_invalid_metrics_do_not_discard_accounting(self):
        self.after = self.after * 2
        result = self.review()
        self.assertEqual(result["metrics"]["error"], "review_metric_duplicate")
        self.assertTrue(result["accounting"]["slot_accounting_complete"])

    def test_native_count_mismatch(self):
        self.points.pop()
        self.assertFalse(self.review()["native_counts_consistent"])

    def test_wrong_route_denied(self):
        self.rows[0]["route_id"] = "R00"
        with self.assertRaisesRegex(SafetyError, "wp2_slot_identity"):
            self.review()

    def test_missing_completion_not_success(self):
        del self.rows[1]
        result = self.review()
        self.assertEqual(sum(g["contract_success"] for g in result["accounting"]["groups"]), 149)
        self.assertFalse(result["native_counts_consistent"])

    def test_archive_audit_remains_absent(self):
        self.assertEqual(self.review()["archived_audit"]["state"], "ABSENT")
        self.assertFalse((self.arm / wp.AUDIT_NAME).exists())


class AuditTests(unittest.TestCase):
    def test_empty_tar(self):
        row = wp.audit_tar_metadata(tar_bytes(b""))
        self.assertEqual(row["state"], "EMPTY")
        self.assertEqual(row["sha256"], hashlib.sha256(b"").hexdigest())

    def test_present_tar_exports_digest_only(self):
        payload = b"private audit fixture\n"
        row = wp.audit_tar_metadata(tar_bytes(payload))
        self.assertEqual(row["bytes"], len(payload))
        self.assertEqual(row["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertFalse(row["raw_exported"])
        self.assertNotIn("private audit fixture", json.dumps(row))

    def test_wrong_tar_member(self):
        with self.assertRaisesRegex(SafetyError, "wp2_audit_tar_shape"):
            wp.audit_tar_metadata(tar_bytes(b"x", "../" + wp.AUDIT_NAME))

    def test_symlink_tar_member(self):
        with self.assertRaisesRegex(SafetyError, "wp2_audit_tar_shape"):
            wp.audit_tar_metadata(tar_bytes(b"", kind=tarfile.SYMTYPE))

    def test_tar_budget(self):
        with self.assertRaisesRegex(SafetyError, "wp2_audit_tar_budget"):
            wp.audit_tar_metadata(b"x" * (wp.TAR_LIMIT + 1))

    def test_failed_source_not_empty(self):
        owner = {"container_ids": {"gateway": "a" * 64}, "run_id": RUN}
        runtime = {"volumes": {"gateway_audit": {"Name": "synthetic"}}}
        def unavailable(_):
            raise SafetyError("wp2_audit_source_unavailable")
        with patch.object(wp, "current_owner", return_value={"same": True}):
            row = wp.audit_receipt(None, owner, runtime, {}, {}, reader=unavailable)
        self.assertEqual(row["state"], "UNAVAILABLE")
        self.assertIsNone(row["bytes"])
        self.assertFalse(row["audit_verified"])

    def test_owner_change_rejected(self):
        owner = {"container_ids": {"gateway": "a" * 64}, "run_id": RUN}
        runtime = {"volumes": {"gateway_audit": {"Name": "synthetic"}}}
        with patch.object(wp, "current_owner", side_effect=[{"a": 1}, {"a": 2}]):
            with self.assertRaisesRegex(SafetyError, "wp2_owner_changed"):
                wp.audit_receipt(None, owner, runtime, {}, {}, reader=lambda _: tar_bytes(b""))

    def test_unapproved_container_id(self):
        with self.assertRaisesRegex(SafetyError, "wp2_audit_container_id"):
            wp.read_audit_tar("not-an-id")


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.plan, _, _, _ = fixture()
        self.summary = {"kind": "e2_first_candidate_result", "batch_id": wp.BATCH,
                        "run_id": wp.RUN, "cell": "E2-L", "repetition": 1,
                        "design_sha256": wp.DESIGN, "result": "INCOMPLETE",
                        "reason": "e2_phase_clock_mapping", "development_restoration": "PASS",
                        "workload_authorized": False}
        self.dev = {"app": "dev-app"}
        self.pf = {"runner_sha256": wp.RUNNER_SHA, "script_sha256": wp.historical.SCRIPT_SHA,
                   "adapter_sha256": wp.historical.ADAPTER_SHA, "design_sha256": wp.DESIGN,
                   "predecessor_batch": wp.historical.MEMORY_BATCH,
                   "predecessor_seal": wp.historical.MEMORY_SEAL,
                   "predecessor": {"run_id": wp.historical.MEMORY_RUN}, "workload_authorized": False,
                   "previous_epochs": [wp.historical.MEMORY_EPOCH], "development_ids": self.dev}
        ids = {"app": "a" * 64, "db": wp.REFERENCE_DB, "gateway": "b" * 64, "redis": "c" * 64}
        self.images = {key: "sha256:" + cid for key, cid in ids.items()}
        self.owner = {"run_id": wp.RUN, "container_ids": ids, "images": self.images,
                      "started_at": dict.fromkeys(ids, "synthetic"),
                      "owners": {"gateway": wp.RUN, "redis": wp.RUN}}
        self.fixture = {"sha256": "fixture"}
        self.epoch = "e" * 40
        self.runtime = {"arm": "B", "run_id": wp.RUN, "workload_authorized": False,
                        "started_at": self.owner["started_at"], "fixture": self.fixture,
                        "services": {key: {"container_id": cid, "image_id": self.images[key]}
                                     for key, cid in ids.items()},
                        "redis_before_app": {"run_id": self.epoch},
                        "redis_after_app": {"run_id": self.epoch}, "volumes": {}}
        for key, spec in volume_contract(self.plan, wp.RUN)["volumes"].items():
            self.runtime["volumes"][key] = {
                "Name": spec["name"], "Driver": "local", "Scope": "local", "Options": None,
                "Labels": {**spec["labels"], "com.docker.compose.project": "asg-benchmark",
                           "com.docker.compose.volume": key},
            }
        self.restored = {"restored": True, "scheduler": {"state": "Ready"}, "container_ids": self.dev}

    def verify(self):
        return wp.identity(self.summary, self.pf, self.owner, self.runtime, self.restored,
                           {"container_ids": self.dev}, self.plan, self.fixture, self.images)

    def test_exact_closed_owner(self):
        self.assertEqual(self.verify(), self.epoch)

    def test_wrong_predecessor(self):
        self.pf["predecessor_seal"] = "0" * 64
        with self.assertRaisesRegex(SafetyError, "wp2_predecessor_link"):
            self.verify()

    def test_epoch_reuse(self):
        self.pf["previous_epochs"].append(self.epoch)
        with self.assertRaisesRegex(SafetyError, "wp2_redis_epoch"):
            self.verify()

    def test_fixture_mismatch(self):
        self.fixture = {"sha256": "different"}
        with self.assertRaisesRegex(SafetyError, "wp2_runtime_identity"):
            self.verify()

    def test_runtime_container_mismatch(self):
        self.runtime["services"]["gateway"]["container_id"] = "wrong"
        with self.assertRaisesRegex(SafetyError, "wp2_service_identity"):
            self.verify()

    def test_wrong_summary_disposition(self):
        self.summary["result"] = "PASS"
        with self.assertRaisesRegex(SafetyError, "wp2_summary_identity"):
            self.verify()

    def test_unrestored_development(self):
        self.restored["restored"] = False
        with self.assertRaisesRegex(SafetyError, "wp2_development_receipt"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
