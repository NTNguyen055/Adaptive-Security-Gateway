"""Synthetic integration tests, never launch a generator or Docker."""

import json
import unittest

from safety_guards import SafetyError
from security_load_plan import validate_candidate
from security_load_replay import replay
from test_security_load_windows import fixture, ORIGIN, RUN


class ReplayTests(unittest.TestCase):
    def setUp(self):
        self.plan, self.bounds, self.events, self.terminals = fixture()
        self.design_sha = validate_candidate(self.plan)
        self.points = []
        for slot in self.plan["slots"]:
            for name in ("iterations", "http_reqs"):
                self.points.append(self.point(slot["phase"], name))

    def point(self, phase, metric):
        return {"type": "Point", "metric": metric, "data": {"value": 1, "tags": {
            "scenario": phase, "arm": "B", "run_id": RUN,
            "design_sha256": self.design_sha,
        }}}

    def report(self, exit_code=0):
        return replay(self.plan, RUN, iter(self.events), iter(self.terminals), iter(self.points),
                      phase_bounds_ms=self.bounds, capture_start_ms=ORIGIN - 1000,
                      capture_end_ms=ORIGIN + self.plan["planned_duration_s"] * 1000 + 15_000,
                      generator_exit_code=exit_code)

    def test_complete_replay_not_authorization(self):
        result = self.report()
        self.assertTrue(result["native_count_consistency"])
        self.assertTrue(result["full_load_candidate"])
        for name in ("native_source_verified", "clock_mapping_verified", "topology_verified",
                     "runtime_ownership_verified", "workload_authorized"):
            self.assertFalse(result[name])
        self.assertEqual(result["experimental_validity"], "pending_review")

    def test_missing_native_point(self):
        self.points.pop()
        self.assertFalse(self.report()["native_count_consistency"])

    def test_duplicate_native_point(self):
        self.points.append(self.points[0])
        self.assertFalse(self.report()["full_load_candidate"])

    def test_wrong_identity(self):
        for key, value in (("run_id", "wrong"), ("arm", "A"), ("design_sha256", "wrong"),
                           ("scenario", "warmup")):
            with self.subTest(key=key):
                tags = self.points[0]["data"]["tags"]
                old = tags[key]
                tags[key] = value
                with self.assertRaisesRegex(SafetyError, "load_native_identity"):
                    self.report()
                tags[key] = old

    def test_wrong_increment(self):
        self.points[0]["data"]["value"] = True
        with self.assertRaisesRegex(SafetyError, "load_native_increment"):
            self.report()

    def test_drop_without_attribution(self):
        self.points.append(self.point("before", "dropped_iterations"))
        result = self.report()
        self.assertIn("drop_count_or_slot_attribution_unverified",
                      result["native_comparison"]["before"]["issues"])
        self.assertFalse(result["full_load_candidate"])

    def test_accounted_drop_not_full_load(self):
        self.events[:2] = [{"event": "dropped", "run_id": RUN, "slot_id": 0}]
        del self.terminals[0]
        self.points[:2] = [self.point("before", "dropped_iterations")]
        result = self.report()
        self.assertTrue(result["native_count_consistency"])
        self.assertFalse(result["full_load_candidate"])

    def test_adverse_http_is_not_missing_load(self):
        self.events[1].update(status=429, html=False, marker_present=False)
        self.terminals[0].update(status=429, action="limit", reason="redis_rate_exceeded",
                                 upstream_time_seconds="-")
        result = self.report()
        self.assertTrue(result["full_load_candidate"])
        self.assertEqual(result["accounting"]["groups"][0]["limit"], 1)

    def test_missing_terminal_is_not_validity(self):
        del self.terminals[0]
        result = self.report()
        self.assertTrue(result["full_load_candidate"])
        self.assertFalse(result["decision_coverage_complete"])

    def test_generator_failure(self):
        self.assertFalse(self.report(exit_code=1)["full_load_candidate"])

    def test_export_omits_request_ids(self):
        output = json.dumps(self.report())
        self.assertNotIn(self.terminals[0]["request_id"], output)
        self.assertNotIn('"request_id"', output)


if __name__ == "__main__":
    unittest.main()
