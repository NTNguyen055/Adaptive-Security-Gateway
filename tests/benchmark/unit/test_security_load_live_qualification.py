"""Offline contract checks; no Docker, subprocess or HTTP execution."""

import unittest
from unittest.mock import Mock

from safety_guards import SafetyError
from security_load_live_qualification import (
    LiveQualification, MARKERS, Preparation, QualificationCollector, VM_TOTAL, evaluate_controls,
    request_control,
)
from security_load_plan import candidate


RUN_ID = "20261206T073852Z-14c3a6be23e94fe8"


def controls():
    responses, terminals = [], []
    for index, route in enumerate(MARKERS, 1):
        rid = f"{index:032x}"
        responses.append({"route": route, "status": 200, "request_id": rid,
                          "contract_success": True})
        terminals.append({"schema_version": 3, "timestamp": "2026-12-06T07:00:00+00:00",
                          "request_id": rid, "method": "GET", "route_class": "main",
                          "status": 200, "action": "pass", "reason": "none", "risk_score": 15,
                          "risk_state": "final", "decision_source": "security_policy",
                          "request_time_seconds": 0.01, "upstream_time_seconds": "0.01",
                          "ua_class": "browser"})
    return responses, terminals


class LiveQualificationTests(unittest.TestCase):
    def test_complete_controls_not_authorization(self):
        report = evaluate_controls(*controls())
        self.assertEqual(report["terminal_joined"], 3)
        self.assertTrue(report["correlation_verified"])
        self.assertFalse(report["workload_authorized"])
        self.assertFalse(report["topology_verified"])
        self.assertFalse(report["http_429_verified"])

    def test_missing_terminal(self):
        responses, terminals = controls()
        with self.assertRaisesRegex(SafetyError, "control_outcome_or_coverage"):
            evaluate_controls(responses, terminals[:-1])

    def test_duplicate_terminal(self):
        responses, terminals = controls()
        with self.assertRaisesRegex(SafetyError, "control_outcome_or_coverage"):
            evaluate_controls(responses, terminals + [terminals[0]])

    def test_duplicate_response_id(self):
        responses, terminals = controls()
        responses[1]["request_id"] = responses[0]["request_id"]
        with self.assertRaisesRegex(SafetyError, "control_response_ids"):
            evaluate_controls(responses, terminals)

    def test_wrong_provenance(self):
        responses, terminals = controls()
        terminals[1]["action"] = "not_evaluated"
        with self.assertRaisesRegex(SafetyError, "control_terminal_provenance"):
            evaluate_controls(responses, terminals)

    def test_wrong_upstream_time(self):
        responses, terminals = controls()
        terminals[1]["upstream_time_seconds"] = "-"
        with self.assertRaisesRegex(SafetyError, "control_terminal_provenance"):
            evaluate_controls(responses, terminals)

    def test_missing_body_marker(self):
        responses, terminals = controls()
        responses[1]["contract_success"] = False
        with self.assertRaisesRegex(SafetyError, "control_outcome_or_coverage"):
            evaluate_controls(responses, terminals)

    def test_noncanonical_target_rejected(self):
        with self.assertRaisesRegex(SafetyError, "qualification_route"):
            request_control("unapproved", {})

    def test_b_only(self):
        with self.assertRaisesRegex(SafetyError, "qualification_b_only"):
            LiveQualification.make_plan(Mock(), "A")

    def test_volume_contract_without_e1_plan(self):
        plan = Preparation(candidate("E2-L", 1))
        override = LiveQualification.run_override(Mock(), plan, RUN_ID)
        self.assertEqual(set(override["volumes"]), {"redis_data", "gateway_logs", "gateway_audit"})
        self.assertNotIn("mysql_data", override["volumes"])
        self.assertNotIn("ports", override["services"]["app"])

    def test_capacity_exact(self):
        adapter = Mock()
        adapter.docker.call.side_effect = [str(VM_TOTAL), "2"]
        collector = QualificationCollector(adapter, None, RUN_ID, {}, {}, "epoch", None)
        self.assertEqual(collector.total_memory, VM_TOTAL)
        adapter.docker.call.side_effect = [str(VM_TOTAL + 4096), "2"]
        with self.assertRaisesRegex(SafetyError, "qualification_capacity"):
            QualificationCollector(adapter, None, RUN_ID, {}, {}, "epoch", None)


if __name__ == "__main__":
    unittest.main()
