"""Synthetic-only unit tests for E2/E3 offline evidence accounting."""

import json
import unittest

from safety_guards import SafetyError
from security_load_evidence import reconcile


RUN = "20261206T120000Z-0123456789abcdef"
START = 1796558400000
END = START + 10000


class SecurityLoadEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.slots = []
        self.events = []
        self.terminals = []
        for i, (phase, cohort, status, action, reason, source) in enumerate((
            ("before", "legitimate", 200, "pass", "none", "security_policy"),
            ("event", "legitimate", 429, "limit", "redis_rate_exceeded", "security_policy"),
            ("event", "abnormal", 429, "limit", "redis_rate_exceeded", "security_policy"),
            ("event", "abnormal", 503, "unavailable", "gateway_unavailable", "fault_guard"),
            ("recovery", "legitimate", 200, "pass", "none", "security_policy"),
        )):
            self.slots.append({"slot_id": i, "phase": phase, "cohort": cohort,
                               "label": "benign" if cohort == "legitimate" else "abnormal",
                               "route_id": "R01", "peer_group": "P1"})
            rid = f"{i + 1:032x}"
            common = {"run_id": RUN, "slot_id": i}
            self.events.extend([{**common, "event": "attempt_start", "start_ms": START + i * 1000},
                                {**common, "event": "attempt_end", "end_ms": START + i * 1000 + 20,
                                 "outcome": "http", "status": status, "request_id": rid,
                                 "html": status == 200, "marker_present": status == 200,
                                 "duration_ms": 20}])
            self.terminals.append({"schema_version": 3, "timestamp": f"2026-12-06T12:00:0{i}+00:00",
                                   "request_id": rid, "method": "GET", "route_class": "main",
                                   "status": status, "action": action, "reason": reason,
                                   "risk_score": 0 if status != 503 else None,
                                   "risk_state": "final" if status != 503 else "unavailable",
                                   "decision_source": source, "request_time_seconds": .02,
                                   "upstream_time_seconds": ".01" if status == 200 else "-",
                                   "ua_class": "browser"})

    def report(self, cell="E3-M-S"):
        return reconcile(cell, RUN, self.slots, self.events, self.terminals,
                         capture_start_ms=START, capture_end_ms=END)

    def group(self, phase="event", cohort="abnormal"):
        return next(row for row in self.report()["groups"]
                    if row["phase"] == phase and row["cohort"] == cohort)

    def test_policy_and_fault_separate(self):
        row = self.group()
        self.assertEqual(row["abnormal_mitigation_ratio"], .5)
        self.assertEqual(row["unavailable"], 1)
        self.assertEqual(self.group(cohort="legitimate")["legitimate_policy_rejection_ratio"], 1)
        self.assertTrue(self.report()["http_correlation_complete"])
        self.assertFalse(self.report()["workload_authorized"])
        self.assertFalse(self.report()["topology_verified"])

    def test_403_with_gateway_pass_is_not_block(self):
        self.events[5]["status"] = 403
        self.terminals[2].update(status=403, action="pass", reason="none", upstream_time_seconds=".01")
        self.assertEqual(self.group()["abnormal_mitigation_ratio"], 0)
        self.assertEqual(self.group()["pass"], 1)

    def test_confirmed_403_policy_block(self):
        self.events[5]["status"] = 403
        self.terminals[2].update(status=403, action="block", reason="risk_block")
        self.assertEqual(self.group()["block"], 1)

    def test_missing_terminal(self):
        del self.terminals[2]
        self.assertEqual(self.group()["unknown"], 1)
        self.assertFalse(self.report()["http_correlation_complete"])

    def test_duplicate_terminal(self):
        self.terminals.append(self.terminals[2].copy())
        self.assertEqual(self.group()["unknown"], 1)
        self.assertEqual(self.report()["duplicate_terminal_ids"], 1)

    def test_duplicate_response(self):
        self.events[3]["request_id"] = self.events[5]["request_id"]
        self.assertEqual(self.group()["unknown"], 1)
        self.assertEqual(self.group(cohort="legitimate")["unknown"], 1)

    def test_missing_response_id(self):
        self.events[5]["request_id"] = None
        self.assertEqual(self.group()["unknown"], 1)

    def test_status_mismatch(self):
        self.terminals[2]["status"] = 403
        self.assertEqual(self.group()["unknown"], 1)

    def test_denial_with_upstream_timing(self):
        self.terminals[2]["upstream_time_seconds"] = "0.010"
        self.assertEqual(self.group()["unknown"], 1)

    def test_fault_guard_429_not_mitigation(self):
        self.terminals[2]["decision_source"] = "fault_guard"
        self.assertEqual(self.group()["abnormal_mitigation_ratio"], 0)
        self.assertEqual(self.group()["unknown"], 1)
        self.assertTrue(self.report()["http_correlation_complete"])
        self.assertFalse(self.report()["http_decision_coverage_complete"])

    def test_missing_not_drop(self):
        del self.events[4:6]
        self.assertEqual(self.group()["unaccounted_slots"], 1)
        self.assertEqual(self.group()["dropped_observed"], 0)
        self.assertFalse(self.report()["slot_accounting_complete"])

    def test_explicit_drop(self):
        self.events[4:6] = [{"run_id": RUN, "slot_id": 2, "event": "dropped"}]
        self.assertEqual(self.group()["dropped_observed"], 1)
        self.assertTrue(self.report()["slot_accounting_complete"])
        self.assertFalse(self.report()["full_offered_load"])

    def test_unresolved_start(self):
        del self.events[5]
        self.assertEqual(self.group()["unresolved"], 1)
        self.assertFalse(self.report()["slot_accounting_complete"])

    def test_transport_error(self):
        self.events[5].update(outcome="transport", status=None, request_id=None)
        self.assertEqual(self.group()["transport"], 1)
        self.assertEqual(self.group()["abnormal_mitigation_ratio"], 0)

    def test_wrong_run(self):
        self.events[0]["run_id"] = "different"
        with self.assertRaisesRegex(SafetyError, "load_event_identity"):
            self.report()

    def test_duplicate_attempt(self):
        self.events.append(self.events[0].copy())
        with self.assertRaisesRegex(SafetyError, "load_duplicate_start"):
            self.report()

    def test_label_tampering(self):
        self.slots[2]["label"] = "benign"
        with self.assertRaisesRegex(SafetyError, "load_label_route"):
            self.report()

    def test_distinct_peer_is_plan_not_proof(self):
        self.slots[2]["peer_group"] = "P2"
        self.slots[3]["peer_group"] = "P2"
        self.assertFalse(self.report("E3-M-D")["topology_verified"])
        with self.assertRaisesRegex(SafetyError, "load_shared_peer_plan"):
            self.report()

    def test_unknown_terminal_fields_rejected(self):
        self.terminals[0]["source_ip"] = "private"
        with self.assertRaisesRegex(SafetyError, "load_terminal_schema"):
            self.report()

    def test_outside_capture_rejected(self):
        self.terminals[0]["timestamp"] = "2026-12-05T12:00:00+00:00"
        with self.assertRaisesRegex(SafetyError, "load_terminal_outside_capture"):
            self.report()

    def test_export_no_request_ids(self):
        report = json.dumps(self.report())
        for row in self.terminals:
            self.assertNotIn(row["request_id"], report)
        self.assertNotIn("source_ip", report)

    def test_missing_latency_visible(self):
        self.events[1]["duration_ms"] = None
        self.assertEqual(self.group("before", "legitimate")["missing_success_latency"], 1)
        self.assertEqual(self.group("before", "legitimate")["success_latency"]["n"], 0)


if __name__ == "__main__":
    unittest.main()
