"""Offline scenario design tests; no HTTP, Docker or generator invocation."""

from collections import Counter, defaultdict
from copy import deepcopy
import unittest

from safety_guards import SafetyError
from security_load_evidence import slot_index
from security_load_plan import CELLS, REPETITIONS, candidate, digest, inventory, validate_candidate


class SecurityLoadPlanTests(unittest.TestCase):
    def test_all_candidates_fit_evidence_contract(self):
        for cell in CELLS:
            for rep in REPETITIONS:
                with self.subTest(cell=cell, repetition=rep):
                    plan = candidate(cell, rep)
                    self.assertEqual(len(slot_index(cell, plan["slots"])), plan["planned_attempts"])
                    self.assertEqual(plan["slot_sha256"], digest(plan["slots"]))

    def test_counts_and_duration(self):
        for cell in CELLS:
            plan = candidate(cell, 1)
            counts = Counter((s["phase"], s["cohort"]) for s in plan["slots"])
            self.assertEqual(counts["before", "legitimate"], 30)
            self.assertEqual(counts["recovery", "legitimate"], 60)
            expected = {"E2-L": (60, 0, 150, 200), "E3-F": (0, 180, 270, 240),
                        "E3-M-S": (30, 150, 270, 240), "E3-M-D": (30, 150, 270, 240)}[cell]
            self.assertEqual((counts["event", "legitimate"], counts["event", "abnormal"],
                              plan["planned_attempts"], plan["planned_duration_s"]), expected)

    def test_timing_bounds_and_order(self):
        for cell in CELLS:
            plan = candidate(cell, 1)
            previous = -1
            for slot, timing in zip(plan["slots"], plan["timing"]):
                offset = timing["offset_ms"]
                phase = plan["phase_bounds_ms"][slot["phase"]]
                self.assertEqual(slot["slot_id"], timing["slot_id"])
                self.assertLess(previous, offset)
                self.assertLessEqual(phase["start_ms"], offset)
                self.assertLess(offset, phase["end_ms"])
                previous = offset

    def test_route_mix_for_each_phase_cohort(self):
        for cell in CELLS:
            for rep in REPETITIONS:
                counts = defaultdict(Counter)
                for slot in candidate(cell, rep)["slots"]:
                    counts[slot["phase"], slot["cohort"]][slot["route_id"]] += 1
                for group in counts.values():
                    n = sum(group.values())
                    self.assertEqual(group, {"R01": n * 5 // 10, "R02": n * 3 // 10,
                                             "R03": n * 2 // 10})

    def test_mixed_comparison_changes_peer_only(self):
        for rep in REPETITIONS:
            shared, distinct = candidate("E3-M-S", rep), candidate("E3-M-D", rep)
            self.assertEqual(shared["timing"], distinct["timing"])
            self.assertEqual(shared["phase_bounds_ms"], distinct["phase_bounds_ms"])
            for a, b in zip(shared["slots"], distinct["slots"]):
                self.assertEqual({**b, "peer_group": "P1"}, a)
                self.assertEqual(b["peer_group"], "P2" if b["cohort"] == "abnormal" else "P1")

    def test_repeatability(self):
        self.assertEqual(candidate("E2-L", 1), candidate("E2-L", 1))
        self.assertNotEqual(candidate("E2-L", 1)["slot_sha256"], candidate("E2-L", 2)["slot_sha256"])

    def test_invalid_cell(self):
        with self.assertRaisesRegex(SafetyError, "load_plan_cell"):
            candidate("E1", 1)

    def test_invalid_repetition(self):
        for rep in (True, 0, 4, "1"):
            with self.assertRaisesRegex(SafetyError, "load_plan_repetition"):
                candidate("E2-L", rep)

    def test_tampered_candidate(self):
        plan = candidate("E3-M-S", 1)
        for mutation in ({"workload_authorized": True}, {"topology_verified": True},
                         {"planned_attempts": 1}, {"timing": []}):
            with self.assertRaisesRegex(SafetyError, "load_plan_changed"):
                validate_candidate({**plan, **mutation})
        changed = deepcopy(plan)
        changed["slots"][0]["label"] = "abnormal"
        changed["slot_sha256"] = digest(changed["slots"])
        with self.assertRaisesRegex(SafetyError, "load_plan_changed"):
            validate_candidate(changed)

    def test_inventory_no_authorization(self):
        result = inventory()
        self.assertEqual(len(result["candidates"]), 12)
        self.assertEqual(result["planned_attempts"], 2880)
        self.assertFalse(result["workload_authorized"])
        self.assertTrue(result["distinct_peer_conditional"])
        self.assertEqual(len({r["design_sha256"] for r in result["candidates"]}), 12)


if __name__ == "__main__":
    unittest.main()
