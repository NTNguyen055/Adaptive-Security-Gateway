"""Regression tests for offline evidence interpretation, never live traffic."""

import tempfile
import unittest
from pathlib import Path

from safety_guards import SafetyError
from security_load_plan import candidate
from security_load_review_contract import audit_inventory, clock_review, compare_metrics


ARRIVAL = 'nginx_behavior_arrivals_total{route="main"} '
ERROR = 'nginx_behavior_observation_errors_total{reason="sample"} '


class ReviewContractTests(unittest.TestCase):
    def test_absent_is_not_zero(self):
        row = compare_metrics("", ARRIVAL + "150")["counters"]["arrivals"]
        self.assertEqual(row["before"]["state"], "ABSENT")
        self.assertIsNone(row["delta"])

    def test_explicit_zero(self):
        row = compare_metrics(ARRIVAL + "0", ARRIVAL + "150")["counters"]["arrivals"]
        self.assertEqual(row["before"]["state"], "PRESENT_ZERO")
        self.assertEqual(row["delta"], 150)

    def test_counter_decrease(self):
        row = compare_metrics(ARRIVAL + "150", ARRIVAL + "0")["counters"]["arrivals"]
        self.assertEqual(row["reason"], "COUNTER_DECREASE")
        self.assertIsNone(row["delta"])

    def test_duplicate_series(self):
        with self.assertRaises(SafetyError):
            compare_metrics("", ARRIVAL + "1\n" + ARRIVAL + "2")

    def test_label_identity(self):
        row = compare_metrics("", ARRIVAL.replace('"main"', '"health"') + "150")
        self.assertEqual(row["counters"]["arrivals"]["after"]["state"], "ABSENT")

    def test_malformed_counter(self):
        with self.assertRaises(SafetyError):
            compare_metrics("", ARRIVAL + "NaN")

    def test_error_family_label_change(self):
        row = compare_metrics(ERROR + "0", ERROR.replace("sample", "other") + "0")
        self.assertIsNone(row["counters"]["errors"]["delta"])

    def test_audit_states(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "security.events.json.log"
            self.assertEqual(audit_inventory(tmp)["state"], "ABSENT")
            path.touch()
            self.assertEqual(audit_inventory(tmp)["state"], "EMPTY")
            path.write_text("restricted\n", encoding="utf-8")
            result = audit_inventory(tmp)
            self.assertEqual(result["state"], "PRESENT")
            self.assertFalse(result["audit_verified"])
            self.assertNotIn("restricted", str(result))

    def clock(self, *, shift=0, change=None, missing=False):
        plan = candidate("E2-L", 1)
        base = 1000000
        origins = {p: base + v["start_ms"] for p, v in plan["phase_bounds_ms"].items()}
        origins["recovery"] += shift
        starts = {r["slot_id"]: base + r["offset_ms"] for r in plan["timing"]}
        if change is not None:
            starts[90] = change
        if missing:
            starts.pop(90)
        return clock_review(plan, origins, starts, capture_start_ms=base - 100,
                            capture_end_ms=base + 201000)

    def test_exact_clock(self):
        self.assertTrue(self.clock()["exact_origin_mapping"])

    def test_observed_drift_retained(self):
        result = self.clock(shift=1)
        self.assertEqual(result["phases"]["recovery"]["origin_delta_ms"], 1)
        self.assertFalse(result["exact_origin_mapping"])
        self.assertFalse(result["temporal_recovery_verified"])

    def test_cross_phase_start(self):
        result = self.clock(change=1079999)
        self.assertEqual(result["phases"]["event"]["unexpected_starts_inside_nominal_phase"], 1)
        self.assertEqual(result["phases"]["recovery"]["started_outside_nominal_phase"], 1)

    def test_missing_start_not_success(self):
        self.assertFalse(self.clock(missing=True)["all_slots_started"])

    def test_no_authority(self):
        self.assertFalse(self.clock()["workload_authorized"])
        self.assertFalse(compare_metrics("", "")["workload_authorized"])


if __name__ == "__main__":
    unittest.main()
