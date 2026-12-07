"""Offline tests for read-only handoff checks; no Docker or network operations."""

import copy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from evidence_manifest import seal
from main_plan import digest
from safety_guards import SafetyError
import security_load_handoff as handoff


class HandoffTests(unittest.TestCase):
    def setUp(self):
        self.ids = {name: name for name in ("app", "db", "redis", "gateway")}
        self.started = dict.fromkeys(self.ids, "epoch")
        self.images = dict.fromkeys(self.ids, "image")
        self.rows = []
        for name in (*self.ids, "prometheus"):
            self.rows.append({"Id": self.ids.get(name, handoff.PROM_ID), "Image": "image",
                              "Config": {"Labels": {"com.docker.compose.project": handoff.PROJECT,
                                                    "com.docker.compose.service": name}},
                              "RestartCount": 0, "State": {"Status": "exited", "Running": False,
                                  "ExitCode": 0, "OOMKilled": False, "StartedAt": "epoch"}})

    def test_exact_stopped_identity(self):
        result = handoff.verify_stopped_rows(self.rows, self.ids, self.started, self.images)
        self.assertEqual(set(result), set(self.ids) | {"prometheus"})

    def test_changed_epoch(self):
        self.rows[0]["State"]["StartedAt"] = "different"
        with self.assertRaisesRegex(SafetyError, "handoff_epoch_or_image"):
            handoff.verify_stopped_rows(self.rows, self.ids, self.started, self.images)

    def test_running_container(self):
        self.rows[0]["State"]["Running"] = True
        with self.assertRaisesRegex(SafetyError, "handoff_stopped_identity"):
            handoff.verify_stopped_rows(self.rows, self.ids, self.started, self.images)

    def test_wrong_image(self):
        self.rows[0]["Image"] = "different"
        with self.assertRaisesRegex(SafetyError, "handoff_epoch_or_image"):
            handoff.verify_stopped_rows(self.rows, self.ids, self.started, self.images)

    def test_duplicate_service(self):
        with self.assertRaisesRegex(SafetyError, "handoff_duplicate_service"):
            handoff.verify_stopped_rows(self.rows + self.rows[:1], self.ids, self.started, self.images)

    def test_archive_tampering(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root / "record.json").write_text("{}\n", encoding="utf-8")
            seal(root)
            expected = handoff.sha256((root / "SHA256SUMS").read_bytes())
            handoff.verify_archive(root, expected)
            (root / "record.json").write_text('{"changed":true}\n', encoding="utf-8")
            with self.assertRaisesRegex(SafetyError, "handoff_seal_contents"):
                handoff.verify_archive(root, expected)

    def test_archive_wrong_seal(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root / "record.json").write_text("{}\n", encoding="utf-8")
            seal(root)
            with self.assertRaisesRegex(SafetyError, "handoff_seal_identity"):
                handoff.verify_archive(root, "0" * 64)

    def test_summary_and_no_authorization(self):
        freeze = {"segment": {"sequence": [["L2-P3", "B"], ["L2-P3", "A"]]}}
        sha = digest(freeze)
        summary = {"kind": "main_pair_segment_candidate", "batch_id": handoff.BATCH,
                   "freeze_sha256": sha, "new_runs": 2, "comparison_runs": 18,
                   "remaining_runs": 0, "accounting_complete": True, "intended_load_delivered": True,
                   "validity": "pending_review", "development_restoration": "PASS",
                   "workload_authorized": False}
        preflight = {"freeze_sha256": sha, "freeze": freeze, "workload_authorized": False}
        with patch.object(handoff, "FREEZE", sha):
            handoff.verify_summary(summary, preflight)
            for key, value in (("remaining_runs", 2), ("workload_authorized", True)):
                tampered = dict(summary, **{key: value})
                with self.assertRaisesRegex(SafetyError, "handoff_summary"):
                    handoff.verify_summary(tampered, preflight)
            edited = copy.deepcopy(preflight)
            edited["freeze"]["segment"]["sequence"].reverse()
            with self.assertRaisesRegex(SafetyError, "handoff_freeze"):
                handoff.verify_summary(summary, edited)

    def test_sources_and_extra_modules(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            directory = root / "tests/benchmark/harness"
            directory.mkdir(parents=True)
            (root / "original.py").write_bytes(b"original\n")
            (directory / "new.py").write_bytes(b"new\n")
            frozen = {"original.py": handoff.sha256(b"original\n")}
            with patch.object(handoff, "NEW_SOURCES", {"new.py": handoff.sha256(b"new\n")}):
                handoff.verify_sources(root, frozen)
                (directory / "new.py").write_bytes(b"changed\n")
                with self.assertRaisesRegex(SafetyError, "handoff_security_load_source_changed"):
                    handoff.verify_sources(root, frozen)
                (root / "original.py").write_bytes(b"changed\n")
                with self.assertRaisesRegex(SafetyError, "handoff_historical_source_changed"):
                    handoff.verify_sources(root, frozen)


if __name__ == "__main__":
    unittest.main()
