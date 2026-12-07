"""Targeted prospective benign integration tests; no Docker or HTTP execution."""

import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from safety_guards import SafetyError
from security_load_plan import candidate, validate_candidate
import security_load_e2_repeat as repeat
from test_security_load_e2_first import fixture, options_fixture, RUN, ORIGIN


class RepeatTests(unittest.TestCase):
    def test_fixed_scripts(self):
        for rep in (2, 3):
            plan = candidate("E2-L", rep)
            path = repeat.script(rep)
            text = path.read_text(encoding="utf-8")
            self.assertEqual(repeat.source_digest(path), repeat.SCRIPTS[rep])
            self.assertEqual(validate_candidate(plan), repeat.DESIGNS[rep])
            for phase in ("before", "event", "recovery"):
                content = re.search(rf"{phase}: Object.freeze\(\[(.*?)\]\)", text, re.S)[1]
                self.assertEqual(re.findall(r"'R0[123]'", content), [repr(s["route_id"])
                                 for s in plan["slots"] if s["phase"] == phase])
            self.assertEqual(text.count("http.get("), 1)
            self.assertIn("https://127.0.0.1:18443", text)
            self.assertEqual(plan["planned_attempts"], 150)
            self.assertTrue(all(s["label"] == "benign" for s in plan["slots"]))

    def test_no_other_repetition(self):
        for value in (1, 4, True, "2"):
            with self.assertRaises(SafetyError):
                repeat.script(value)

    def test_native_options(self):
        for rep in (2, 3):
            options = options_fixture()
            options["tags"]["design_sha256"] = repeat.DESIGNS[rep]
            original = json.dumps(options, sort_keys=True)
            repeat.check_options(options, rep, RUN)
            self.assertEqual(json.dumps(options, sort_keys=True), original)

    def test_native_wrong_design(self):
        with self.assertRaisesRegex(SafetyError, "repeat_native_tags"):
            repeat.check_options(options_fixture(), 2, RUN)

    def test_native_missing_option(self):
        options = options_fixture()
        options["tags"]["design_sha256"] = repeat.DESIGNS[2]
        options["noCookiesReset"] = None
        with self.assertRaisesRegex(SafetyError, "e2_native_option:noCookiesReset"):
            repeat.check_options(options, 2, RUN)

    def test_p2_pinned(self):
        self.assertEqual(repeat.select_predecessor(2, None, None), (repeat.wp.BATCH, repeat.wp.SEAL))
        with self.assertRaises(SafetyError):
            repeat.select_predecessor(2, RUN, "a" * 64)

    def test_p3_explicit_receipt(self):
        self.assertEqual(repeat.select_predecessor(3, RUN, "a" * 64), (RUN, "a" * 64))
        for batch, digest in ((None, None), (RUN, None), ("../bad", "a" * 64),
                              (repeat.wp.BATCH, repeat.wp.SEAL), (RUN, "bad")):
            with self.subTest(batch=batch), self.assertRaises(SafetyError):
                repeat.select_predecessor(3, batch, digest)

    def replay(self, rep, *, drift=0, missing=False, count_mismatch=False):
        _, rows, terminals, points = fixture()
        plan = candidate("E2-L", rep)
        for row in rows:
            if row["event"] == "attempt_start":
                row["route_id"] = plan["slots"][row["slot_id"]]["route_id"]
                if row["phase"] == "recovery":
                    row["scenario_start_ms"] += drift
                    row["start_ms"] += drift
        for point in points:
            point["data"]["tags"]["design_sha256"] = repeat.DESIGNS[rep]
        if missing:
            del rows[1]
        if count_mismatch:
            points.pop()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            arm = root / "B"
            arm.mkdir()
            options = options_fixture()
            options["tags"]["design_sha256"] = repeat.DESIGNS[rep]
            for path, data in ((arm / "design.json", plan), (arm / "native-inspect.json", options),
                               (arm / "timeline.json", {"launch_ms": ORIGIN - 100,
                                "exit_ms": ORIGIN + 199094, "exit_code": 0}),
                               (root / "capture-bounds.json", {"start_ms": ORIGIN - 1000,
                                "end_ms": ORIGIN + 210000})):
                path.write_text(json.dumps(data), encoding="utf-8")
            for name, data in (("request-outcomes.jsonl", rows), ("security.v2.json.log", terminals),
                               ("k6-raw.jsonl", points)):
                (arm / name).write_text("".join(json.dumps(r) + "\n" for r in data), encoding="utf-8")
            (arm / "metrics-before.prom").write_text("# empty\n", encoding="utf-8")
            (arm / "metrics-after.prom").write_text(
                'nginx_behavior_arrivals_total{route="main"} 150\n', encoding="utf-8")
            return repeat.closure_report(root, RUN, rep)

    def test_p2_p3_replay(self):
        for rep in (2, 3):
            report = self.replay(rep, drift=1)
            self.assertTrue(repeat.accounting_complete(report))
            self.assertFalse(report["clock"]["exact_origin_mapping"])
            self.assertFalse(report["clock"]["temporal_recovery_verified"])
            self.assertEqual(report["clock"]["phases"]["recovery"]["origin_delta_ms"], 1)
            self.assertIsNone(report["metrics"]["counters"]["arrivals"]["delta"])

    def test_missing_completion(self):
        self.assertFalse(repeat.accounting_complete(self.replay(2, missing=True)))

    def test_native_counter_mismatch(self):
        self.assertFalse(repeat.accounting_complete(self.replay(3, count_mismatch=True)))

    def test_unmatched_terminal_not_complete(self):
        report = self.replay(2)
        report["accounting"]["unmatched_terminal_records"] = 1
        self.assertFalse(repeat.accounting_complete(report))

    def test_nonzero_generator_not_complete(self):
        report = self.replay(2)
        report["generator_exit_code"] = 1
        self.assertFalse(repeat.accounting_complete(report))

    def test_predecessor_not_runtime_authority(self):
        # A malformed P3 predecessor must fail before any Docker access.
        with patch.object(repeat.os, "name", "nt"), patch.object(repeat, "Docker") as docker:
            with self.assertRaises(SafetyError):
                repeat.run(3)
            docker.assert_not_called()


class P2IdentityTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(RUN)
        self.own_sha = "f" * 64
        self.images = {n: "sha256:" + c * 64 for n, c in zip(
            ("app", "db", "gateway", "redis"), "abcd")}
        ids = {"app": "a" * 64, "db": repeat.REFERENCE_DB,
               "gateway": "c" * 64, "redis": "d" * 64}
        self.owner = {"run_id": RUN, "container_ids": ids, "images": self.images,
                      "started_at": dict.fromkeys(ids, "synthetic"),
                      "owners": {"redis": RUN, "gateway": RUN}}
        self.epoch = "e" * 40
        self.runtime = {"run_id": RUN, "arm": "B", "workload_authorized": False,
                        "started_at": self.owner["started_at"], "fixture": {"id": "fixture"},
                        "services": {n: {"container_id": cid, "image_id": self.images[n]}
                                     for n, cid in ids.items()},
                        "redis_before_app": {"run_id": self.epoch},
                        "redis_after_app": {"run_id": self.epoch},
                        "volumes": {"gateway_audit": {"Name": "audit-volume"}}}
        self.restored = {"restored": True, "scheduler": {"state": "Ready"},
                         "container_ids": {"app": "dev-app"}}
        self.pf = {"predecessor_batch": repeat.wp.BATCH, "predecessor_seal": repeat.wp.SEAL,
                   "predecessor": {"run_id": repeat.wp.RUN}, "runner_sha256": self.own_sha,
                   "script_sha256": repeat.SCRIPTS[2], "review_adapter_sha256": repeat.WP_SHA,
                   "design_sha256": repeat.DESIGNS[2], "workload_authorized": False,
                   "development_ids": self.restored["container_ids"], "previous_epochs": ["a" * 40]}
        self.summary = {"kind": repeat.KIND, "batch_id": RUN, "run_id": RUN, "cell": "E2-L",
                        "repetition": 2, "design_sha256": repeat.DESIGNS[2],
                        "result": "ACCOUNTING_COMPLETE", "development_restoration": "PASS",
                        "workload_authorized": False, "audit_source_state": "EMPTY"}
        self.audit = {"run_id": RUN, "container_id": ids["gateway"], "volume": "audit-volume",
                      "source_path": repeat.wp.AUDIT_PATH, "raw_exported": False, "state": "EMPTY"}
        self.report = {"accounting": "synthetic"}

    def verify(self):
        docs = {"summary.json": self.summary, "fixture-after.json": self.runtime["fixture"],
                "development-before.json": {"container_ids": self.restored["container_ids"]},
                "audit-source-receipt.json": self.audit, "replay-v2.json": self.report}
        with patch.object(repeat, "read_json", side_effect=lambda p: docs[p.name]), \
                patch.object(repeat, "validate_created"), \
                patch.object(repeat, "closure_report", return_value=self.report), \
                patch.object(repeat, "accounting_complete", return_value=True):
            return repeat.p2_identity(self.folder, self.pf, self.owner, self.runtime,
                                      self.restored, self.images, self.own_sha)

    def test_p2_identity(self):
        self.assertEqual(self.verify(), self.epoch)

    def test_p2_incomplete(self):
        self.summary["result"] = "INCOMPLETE"
        with self.assertRaisesRegex(SafetyError, "repeat_p2_summary"):
            self.verify()

    def test_p2_epoch_reuse(self):
        self.pf["previous_epochs"].append(self.epoch)
        with self.assertRaisesRegex(SafetyError, "repeat_p2_epoch"):
            self.verify()

    def test_p2_audit_link(self):
        self.audit["container_id"] = "f" * 64
        with self.assertRaisesRegex(SafetyError, "repeat_p2_audit_link"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
