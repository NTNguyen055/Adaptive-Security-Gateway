"""Main candidate design and offline accounting, with no native workload."""

from collections import Counter
from copy import deepcopy
import unittest

from e1_evidence import FIXTURE_SHA, TIMINGS, reconcile_main
from main_plan import VERSION, build_design, digest, selected_pair, verify_design
from safety_guards import E1Plan, SafetyError, validate_plan


RUN = "20261205T000000Z-0123456789abcdef"


def synthetic(pair_id, arm="A"):
    schedule = selected_pair(pair_id)["schedule"]
    events = [{"event": "schedule", "run_id": RUN, "arm": arm, "trace": deepcopy(schedule),
               "fixture_id": "asg-synthetic-v1", "fixture_sha256": FIXTURE_SHA,
               "label": "benign", "schema": 1}]
    points = []
    for phase in ("warmup", "measurement"):
        for index, route in enumerate(schedule[phase]):
            start = 1000 + index * 1000 * schedule["time_unit_s"] // schedule["rate"]
            common = {"schema": 1, "run_id": RUN, "arm": arm, "scenario": "E1", "cohort": phase,
                      "trace_version": VERSION, "seed": schedule["seed"],
                      "fixture_id": "asg-synthetic-v1", "label": "benign", "started_index": index,
                      "planned_slot_id": None, "route_id": route, "method": "GET",
                      "expected_status": 200, "marker_contract": route + "-v1", "start_ms": start}
            events.append({**common, "event": "attempt_start", "scenario_start_ms": 1000})
            events.append({**common, "event": "attempt_end", "http_start_ms": start,
                           "end_ms": start + 10, "wall_ms": 10, "outcome": "http", "status": 200,
                           "observed_status": 200, "error_code": None, "html": True,
                           "marker_present": True, "contract_success": True, "protocol": "HTTP/1.1",
                           "tls_version": "tls1.3" if arm == "B" else None,
                           "timings_ms": {key: 5 for key in TIMINGS}})
            for metric in ("http_reqs", "iterations", "checks"):
                tags = {"arm": arm, "run_id": RUN, "trace": VERSION, "scenario": phase}
                if metric == "checks":
                    tags["check"] = "route_contract"
                points.append({"type": "Point", "metric": metric,
                               "data": {"tags": tags, "value": 1}})
    return events, points


class MainDesignTests(unittest.TestCase):
    def test_design_budget_and_order(self):
        design = build_design()
        self.assertEqual(design["runs"], 18)
        self.assertEqual(design["scheduled"], {"warmup": 1260, "measurement": 2520})
        self.assertEqual([p["pair_id"] for p in design["pairs"]], [
            "L1-P1", "L2-P1", "L3-P1", "L2-P2", "L3-P2", "L1-P2", "L3-P3", "L1-P3", "L2-P3"])
        self.assertEqual(Counter(p["order"] for p in design["pairs"]), {"AB": 5, "BA": 4})
        self.assertFalse(design["workload_authorized"])
        verify_design(design)
        self.assertEqual(digest(design),
                         "d2c190461bfbe26c2cadf76ad0ef1f20d6485a7f95866dc9d6b14afe2957915d")

    def test_seed_mix_and_stable_digest(self):
        pairs = build_design()["pairs"]
        self.assertEqual(len({p["schedule"]["seed"] for p in pairs}), 9)
        for pair in pairs:
            schedule = pair["schedule"]
            self.assertEqual(pair, selected_pair(pair["pair_id"]))
            self.assertEqual(digest(schedule), pair["schedule_sha256"])
            for phase in ("warmup", "measurement"):
                for index in range(0, len(schedule[phase]), 10):
                    self.assertEqual(Counter(schedule[phase][index:index+10]),
                                     {"R01": 5, "R02": 3, "R03": 2})

    def test_design_mutation_denied(self):
        for field, value in (("runs", 19), ("workload_authorized", True),
                             ("freeze_status", "frozen")):
            design = build_design()
            design[field] = value
            with self.assertRaises(SafetyError):
                verify_design(design)
        design = build_design()
        design["pairs"][0]["schedule"]["seed"] += 1
        with self.assertRaises(SafetyError):
            verify_design(design)

    def test_invalid_pair_denied(self):
        for invalid in ("L4-P1", "L1-P4", "L2-P0", "../L2-P1"):
            with self.assertRaises(SafetyError):
                selected_pair(invalid)

    def test_pilot_safety_policy_stays_closed(self):
        for arm in ("A", "B"):
            for level in ("L1", "L2", "L3"):
                with self.assertRaises(SafetyError):
                    validate_plan(E1Plan(arm, level, purpose="main"))
            self.assertEqual(validate_plan(E1Plan(arm, "L2")), 180)


class MainAccountingTests(unittest.TestCase):
    def test_full_all_levels_both_arms(self):
        for level, rate in (("L1", .5), ("L2", 1), ("L3", 2)):
            for arm in ("A", "B"):
                pair = level + "-P1"
                result = reconcile_main(*synthetic(pair, arm), arm, RUN, pair_id=pair, exit_code=0)
                self.assertTrue(result["client_accounting_complete"])
                self.assertTrue(result["intended_load_delivered"])
                self.assertFalse(result["workload_authorized"])
                for phase, seconds in (("warmup", 60), ("measurement", 120)):
                    self.assertEqual(result["phases"][phase]["scheduled"], rate * seconds)
                    self.assertEqual(result["phases"][phase]["goodput_rps"], rate)

    def test_wrong_pair_seed_or_metric_tag_denied(self):
        pair = "L3-P1"
        for mutation in ("pair", "seed", "metric"):
            events, points = synthetic(pair)
            expected = pair
            if mutation == "pair":
                expected = "L3-P2"
            elif mutation == "seed":
                events[-1]["seed"] += 1
            else:
                points[-1]["data"]["tags"]["trace"] = "E1-MAIN-v1"
            with self.assertRaises(SafetyError):
                reconcile_main(events, points, "A", RUN, pair_id=expected, exit_code=0)

    def test_drop_is_adverse_not_success(self):
        pair = "L1-P1"
        events, points = synthetic(pair)
        drop = deepcopy(points[-3])
        drop["metric"] = "dropped_iterations"
        result = reconcile_main(events[:-2], points[:-3] + [drop], "A", RUN,
                                pair_id=pair, exit_code=0)
        self.assertTrue(result["client_accounting_complete"])
        self.assertFalse(result["intended_load_delivered"])
        self.assertEqual(result["phases"]["measurement"]["goodput_rps"], 59 / 120)

    def test_missing_slot_and_nonzero_exit_denied_as_complete(self):
        pair = "L3-P1"
        events, points = synthetic(pair)
        for rows, metrics, exit_code in ((events[:-2], points[:-3], 0), (events, points, 1)):
            result = reconcile_main(rows, metrics, "A", RUN, pair_id=pair, exit_code=exit_code)
            self.assertFalse(result["client_accounting_complete"])
            self.assertFalse(result["intended_load_delivered"])

    def test_out_of_range_index_denied(self):
        pair = "L1-P1"
        events, points = synthetic(pair)
        events[-1]["started_index"] = 60
        with self.assertRaises(SafetyError):
            reconcile_main(events, points, "A", RUN, pair_id=pair, exit_code=0)

    def test_http_error_retained(self):
        pair = "L2-P1"
        events, points = synthetic(pair)
        events[-1].update(status=429, observed_status=429, contract_success=False)
        points[-1]["data"]["value"] = 0
        result = reconcile_main(events, points, "A", RUN, pair_id=pair, exit_code=0)
        self.assertTrue(result["client_accounting_complete"])
        self.assertEqual(result["phases"]["measurement"]["nonconforming_http"], 1)
        self.assertEqual(result["phases"]["measurement"]["successful"], 119)


if __name__ == "__main__":
    unittest.main()
