"""Synthetic window tests; no network, Docker or traffic generation."""

from datetime import datetime, timezone
import json
import unittest

from safety_guards import SafetyError
from security_load_plan import candidate
from security_load_windows import evaluate


RUN = "20261206T120000Z-0123456789abcdef"
ORIGIN = 1796558400000


def fixture(cell="E3-M-S"):
    plan = candidate(cell, 1)
    bounds = {phase: {key: ORIGIN + value for key, value in row.items()}
              for phase, row in plan["phase_bounds_ms"].items()}
    events, terminals = [], []
    for slot, timing in zip(plan["slots"], plan["timing"]):
        key = slot["slot_id"]
        start = ORIGIN + timing["offset_ms"]
        rid = f"{key + 1:032x}"
        common = {"run_id": RUN, "slot_id": key}
        events.extend([{**common, "event": "attempt_start", "start_ms": start},
                       {**common, "event": "attempt_end", "end_ms": start + 20,
                        "outcome": "http", "status": 200, "request_id": rid,
                        "html": True, "marker_present": True, "duration_ms": 20}])
        terminals.append({"schema_version": 3, "timestamp": datetime.fromtimestamp(
            (start + 20) / 1000, timezone.utc).isoformat(timespec="seconds"),
            "request_id": rid, "method": "GET", "route_class": "main", "status": 200,
            "action": "pass", "reason": "none", "risk_score": 0, "risk_state": "final",
            "decision_source": "security_policy", "request_time_seconds": .02,
            "upstream_time_seconds": ".01", "ua_class": "browser"})
    return plan, bounds, events, terminals


class WindowTests(unittest.TestCase):
    def setUp(self):
        self.plan, self.bounds, self.events, self.terminals = fixture()

    def report(self):
        return evaluate(self.plan, RUN, self.events, self.terminals, phase_bounds_ms=self.bounds,
                        capture_start_ms=ORIGIN - 1000,
                        capture_end_ms=ORIGIN + self.plan["planned_duration_s"] * 1000 + 15_000)

    def keys(self, phase, cohort=None):
        return [s["slot_id"] for s in self.plan["slots"] if s["phase"] == phase
                and (cohort is None or s["cohort"] == cohort)]

    def deny(self, key, *, source="security_policy"):
        self.events[2 * key + 1].update(status=429, html=False, marker_present=False)
        self.terminals[key].update(status=429, action="limit", reason="redis_rate_exceeded",
                                   decision_source=source, upstream_time_seconds="-")

    def test_recovery_and_no_mitigation(self):
        r = self.report()
        self.assertTrue(r["before_reference_eligible"])
        self.assertEqual(r["recovery_latency_limit_ms"], 100)
        self.assertEqual(r["recovery"]["status"], "observed")
        self.assertEqual(r["recovery"]["confirmation_ms"], 40_000)
        self.assertEqual(r["first_mitigation"]["status"], "right_censored")
        self.assertEqual(r["sustained_mitigation"]["status"], "right_censored")
        self.assertEqual(len(r["recovery_windows"]), 6)
        self.assertTrue(r["recovery_windows"][0]["success_latency"]["p95_low_resolution"])

    def test_all_candidates(self):
        for cell in ("E2-L", "E3-F", "E3-M-S", "E3-M-D"):
            with self.subTest(cell=cell):
                self.plan, self.bounds, self.events, self.terminals = fixture(cell)
                r = self.report()
                self.assertEqual(r["recovery"]["status"], "observed")
                self.assertFalse(r["workload_authorized"])
                self.assertFalse(r["topology_verified"])
                self.assertFalse(r["clock_mapping_verified"])
                self.assertFalse(r["native_counters_verified"])
                if cell == "E2-L":
                    self.assertEqual(r["first_mitigation"]["status"], "not_applicable")
                    self.assertEqual(r["event_windows"], [])

    def test_confirmed_mitigation_and_sustained(self):
        for key in self.keys("event", "abnormal"):
            self.deny(key)
        r = self.report()
        self.assertEqual(r["first_mitigation"]["delay_ms"], 20)
        self.assertEqual(r["sustained_mitigation"]["confirmation_ms"], 40_000)
        self.assertEqual(r["event_windows"][0]["policy_mitigation_ratio"], 1)

    def test_benign_denial_not_mitigation(self):
        for key in self.keys("event", "legitimate"):
            self.deny(key)
        self.assertEqual(self.report()["first_mitigation"]["status"], "right_censored")

    def test_fault_denial_not_mitigation(self):
        self.deny(self.keys("event", "abnormal")[0], source="fault_guard")
        r = self.report()
        self.assertEqual(r["first_mitigation"]["status"], "not_evaluable")
        self.assertEqual(r["sustained_mitigation"]["status"], "not_evaluable")

    def test_recovery_streak_resets(self):
        self.deny(self.keys("recovery")[10])
        self.assertEqual(self.report()["recovery"]["confirmation_ms"], 80_000)

    def test_recovery_right_censored(self):
        for key in self.keys("recovery")[::10]:
            self.deny(key)
        r = self.report()["recovery"]
        self.assertEqual(r["status"], "right_censored")
        self.assertIsNone(r["confirmation_ms"])
        self.assertEqual(r["observation_ms"], 120_000)

    def test_bad_before_reference(self):
        self.deny(self.keys("before")[0])
        r = self.report()
        self.assertFalse(r["before_reference_eligible"])
        self.assertIsNone(r["recovery_latency_limit_ms"])
        self.assertEqual(r["recovery"]["status"], "not_evaluable")

    def test_latency_threshold(self):
        for key in self.keys("before"):
            self.events[2 * key + 1]["duration_ms"] = 80
        for key in self.keys("recovery")[::10]:
            self.events[2 * key + 1]["duration_ms"] = 161
        r = self.report()
        self.assertEqual(r["recovery_latency_limit_ms"], 160)
        self.assertEqual(r["recovery"]["status"], "right_censored")

    def test_missing_latency_is_not_censoring(self):
        for key in self.keys("recovery")[::10]:
            self.events[2 * key + 1]["duration_ms"] = None
        self.assertEqual(self.report()["recovery"]["status"], "not_evaluable")

    def test_missing_terminal_is_not_censoring(self):
        for key in reversed(self.keys("recovery")[::10]):
            del self.terminals[key]
        self.assertEqual(self.report()["recovery"]["status"], "not_evaluable")

    def test_unaccounted_and_explicit_drop(self):
        key = self.keys("recovery")[0]
        self.events[2 * key:2 * key + 2] = [{"run_id": RUN, "slot_id": key, "event": "dropped"}]
        r = self.report()
        self.assertEqual(r["recovery_windows"][0]["dropped"], 1)
        self.assertFalse(r["recovery_windows"][0]["eligible"])
        self.assertEqual(r["recovery"]["confirmation_ms"], 60_000)
        del self.events[2 * key]
        self.assertEqual(self.report()["recovery_windows"][0]["unaccounted"], 1)

    def test_cross_boundary_and_jitter_visible(self):
        key = self.keys("recovery")[0]
        self.events[2 * key]["start_ms"] += 20_000
        self.events[2 * key + 1]["end_ms"] += 20_000
        r = self.report()
        self.assertEqual(r["max_absolute_start_jitter_ms"], 20_000)
        self.assertEqual(r["recovery_windows"][0]["start_outside_window"], 1)
        self.assertEqual(r["recovery_windows"][1]["unexpected_start_in_window"], 1)
        self.assertEqual(r["recovery"]["confirmation_ms"], 80_000)

    def test_confirmation_includes_late_completion(self):
        key = self.keys("recovery")[19]
        self.events[2 * key + 1]["end_ms"] = self.bounds["recovery"]["start_ms"] + 41_000
        r = self.report()
        self.assertEqual(r["recovery"]["confirmation_ms"], 41_000)

    def test_after_horizon_is_incomplete(self):
        key = self.keys("recovery")[-1]
        self.events[2 * key + 1]["end_ms"] = self.bounds["recovery"]["end_ms"] + 1
        r = self.report()
        self.assertEqual(r["recovery_windows"][-1]["completion_after_horizon"], 1)
        self.assertFalse(r["recovery_windows"][-1]["eligible"])

    def test_phase_boundary_tamper(self):
        self.bounds["event"]["end_ms"] += 1
        with self.assertRaisesRegex(SafetyError, "window_phase_duration"):
            self.report()

    def test_plan_tamper_and_minimized_export(self):
        r = json.dumps(self.report())
        self.assertNotIn("request_id", r)
        self.assertNotIn(self.terminals[0]["request_id"], r)
        self.plan["timing"][0]["offset_ms"] += 1
        with self.assertRaisesRegex(SafetyError, "load_plan_changed"):
            self.report()


if __name__ == "__main__":
    unittest.main()
