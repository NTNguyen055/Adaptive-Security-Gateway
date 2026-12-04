"""Offline regression of the terminal lab evidence verifier."""
import unittest

from run_terminal_telemetry_lab import cases, verify_metrics, verify_row


class TerminalLabTests(unittest.TestCase):
    def row(self):
        return {
            "schema_version": 3, "timestamp": "2026-12-01T00:00:00+07:00", "request_id": "a" * 32,
            "method": "POST", "route_class": "profile", "status": 400, "action": "reject",
            "reason": "inspection_invalid", "risk_score": None, "risk_state": "not_evaluated",
            "decision_source": "waf_inspection", "request_time_seconds": 0.001,
            "upstream_time_seconds": "", "ua_class": "browser",
        }

    def samples(self):
        return '\n'.join((
            'nginx_security_risk_score_count{action="pass"} 1',
            'nginx_security_risk_score_count{action="block"} 1',
            'nginx_security_decisions_total{action="block",reason="jwt_missing"} 1',
            'nginx_security_decisions_total{action="reject",reason="inspection_invalid"} 2',
            'nginx_security_decisions_total{action="reject",reason="inspection_unsupported"} 1',
            'nginx_security_decisions_total{action="reject",reason="inspection_limit"} 3',
        ))

    def test_valid_inspection(self):
        verify_row(self.row(), cases()[2])

    def test_zero_is_not_missing(self):
        row = self.row()
        row["risk_score"] = 0
        with self.assertRaises(RuntimeError):
            verify_row(row, cases()[2])

    def test_reject_wrong_provenance(self):
        row = self.row()
        row["decision_source"] = "security_policy"
        with self.assertRaises(RuntimeError):
            verify_row(row, cases()[2])

    def test_reject_legacy_schema(self):
        row = self.row()
        row["schema_version"] = 2
        with self.assertRaises(RuntimeError):
            verify_row(row, cases()[2])

    def test_metrics_valid(self):
        verify_metrics("", self.samples())

    def test_metrics_missing_risk_pollution(self):
        with self.assertRaises(RuntimeError):
            verify_metrics("", self.samples() + '\nnginx_security_risk_score_count{action="reject"} 1')

    def test_metrics_duplicate_decision(self):
        with self.assertRaises(RuntimeError):
            verify_metrics("", self.samples().replace('reason="inspection_invalid"} 2',
                                                      'reason="inspection_invalid"} 3'))


if __name__ == "__main__":
    unittest.main()
