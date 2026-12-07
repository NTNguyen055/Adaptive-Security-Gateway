"""Offline live-control evidence and transport policy regression tests."""

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from safety_guards import SafetyError
from waf_live_contract import CASES, PRIVACY_MARKER, evaluate
from waf_live_enforcement import LiveIntegration, main, reputation, request_control


PIN = "a" * 64
EPOCH = "b" * 40


def jsonl(path, rows):
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")


def fixture(folder):
    responses, access, audit = [], [], []
    for i, (case, source, status, reason) in enumerate(CASES, 1):
        rid = f"{i:032x}"
        responses.append({"case_id": case, "source_id": source, "status": status,
                          "request_id": rid, "server_sha256": PIN, "tls_version": "TLSv1.3"})
        access.append({"schema_version": 3, "timestamp": "time", "request_id": rid, "method": "GET",
                       "route_class": "main", "status": status, "action": "pass" if status == 200 else "block",
                       "reason": reason, "risk_score": 0 if status == 200 else 100, "risk_state": "final",
                       "decision_source": "security_policy", "request_time_seconds": 0.01,
                       "upstream_time_seconds": "0.01" if status == 200 else "-", "ua_class": "browser"})
        if status == 403:
            audit.append({"schema_version": 1, "timestamp": "time", "request_id": rid,
                          "source_ip": "127.0.0.1", "event": reason, "route_class": "main", "method": "GET",
                          "action": "request_blocked", "status": 403, "risk_score": 100,
                          "ban_issued_by_event": False})
    for name, rows in (("live-responses.jsonl", responses), ("security.v2.json.log", access),
                       ("security.events.json.log", audit)):
        jsonl(folder / name, rows)
    (folder / "metrics-before.prom").write_text("# HELP fixture\n", encoding="utf-8")
    (folder / "metrics-after.prom").write_text(
        'nginx_security_decisions_total{action="block",reason="waf_sqli"} 2\n'
        'nginx_security_decisions_total{action="block",reason="waf_xss"} 1\n'
        'nginx_behavior_arrivals_total{route="main"} 7\n'
        'nginx_behavior_completions_total{route="main",status_class="2xx"} 4\n'
        'nginx_behavior_completions_total{route="main",status_class="4xx"} 3\n'
        'nginx_behavior_size_samples_total{route="main"} 7\n', encoding="utf-8")
    for phase in ("before", "after"):
        (folder / f"reputation-{phase}.json").write_text(json.dumps({"redis_epoch": EPOCH,
            "counts": {"risk": 0, "legacy_ban": 0, "authorized_ban": 0, "manual_ban": 0}}), encoding="utf-8")
    return responses, access, audit


class EvidenceChecks(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.responses, self.access, self.audit = fixture(self.folder)

    def check(self):
        return evaluate(self.folder, PIN, EPOCH)

    def test_closed_report(self):
        self.assertEqual(self.check()["terminal_joined"], 5)
        self.assertEqual(self.check()["behavior_metric_delta"]["2xx"], 4)
        self.assertFalse(self.check()["workload_authorized"])

    def test_wrong_reason_same_403(self):
        self.access[1]["reason"] = "risk_block"
        jsonl(self.folder / "security.v2.json.log", self.access)
        with self.assertRaisesRegex(SafetyError, "live_terminal_contract"):
            self.check()

    def test_upstream_reached_denied(self):
        self.access[1]["upstream_time_seconds"] = "0.01"
        jsonl(self.folder / "security.v2.json.log", self.access)
        with self.assertRaisesRegex(SafetyError, "live_block_reached_upstream"):
            self.check()
            
    def test_json_empty_upstream_for_blocked_requests(self):
        for record in self.access:
            if record["status"] == 403:
                record["upstream_time_seconds"] = ""

        jsonl(self.folder / "security.v2.json.log", self.access)

        self.assertTrue(self.check()["accepted"])

    def test_invalid_blocked_upstream_denied(self):
        for value in ("0.000", "0.058", "invalid", None, 0):
            with self.subTest(value=value):
                self.access[1]["upstream_time_seconds"] = value

                jsonl(self.folder / "security.v2.json.log", self.access)

                with self.assertRaisesRegex(
                    SafetyError,
                    "live_block_reached_upstream",
                ):
                    self.check()

    def test_invalid_benign_upstream_denied(self):
        for value in ("", "-", "invalid", None, 0, "-0.01"):
            with self.subTest(value=value):
                self.access[0]["upstream_time_seconds"] = value

                jsonl(self.folder / "security.v2.json.log", self.access)

                with self.assertRaisesRegex(
                    SafetyError,
                    "live_benign_upstream_unverified",
                ):
                    self.check()

    def test_missing_and_duplicate_terminal(self):
        for rows in (self.access[:-1], self.access + [self.access[0]]):
            jsonl(self.folder / "security.v2.json.log", rows)
            with self.assertRaisesRegex(SafetyError, "live_terminal_accounting"):
                self.check()

    def test_audit_missing(self):
        jsonl(self.folder / "security.events.json.log", self.audit[:-1])
        with self.assertRaisesRegex(SafetyError, "live_audit_accounting"):
            self.check()

    def test_privacy_field_and_marker_denied(self):
        self.access[0]["raw_query"] = "raw"
        jsonl(self.folder / "security.v2.json.log", self.access)
        with self.assertRaisesRegex(SafetyError, "live_access_schema"):
            self.check()
        self.access[0].pop("raw_query")
        self.access[0]["ua_class"] = PRIVACY_MARKER
        jsonl(self.folder / "security.v2.json.log", self.access)
        with self.assertRaisesRegex(SafetyError, "live_privacy_marker_exposed"):
            self.check()

    def test_metrics_mismatch(self):
        p = self.folder / "metrics-after.prom"
        p.write_text(p.read_text().replace('reason="waf_xss"} 1', 'reason="waf_xss"} 0'))
        with self.assertRaisesRegex(SafetyError, "live_metric_delta"):
            self.check()

    def test_behavior_missing(self):
        p = self.folder / "metrics-after.prom"
        p.write_text(p.read_text().replace('status_class="4xx"} 3', 'status_class="4xx"} 2'))
        with self.assertRaisesRegex(SafetyError, "live_behavior_metric_delta"):
            self.check()

    def test_reputation_change(self):
        p = self.folder / "reputation-after.json"
        r = json.loads(p.read_text())
        r["counts"]["risk"] = 1
        p.write_text(json.dumps(r))
        with self.assertRaisesRegex(SafetyError, "live_reputation_contract"):
            self.check()

    def test_wrong_tls_pin_and_short_sequence(self):
        self.responses[0]["server_sha256"] = "0" * 64
        jsonl(self.folder / "live-responses.jsonl", self.responses)
        with self.assertRaisesRegex(SafetyError, "live_response_contract"):
            self.check()
        jsonl(self.folder / "live-responses.jsonl", self.responses[:1])
        with self.assertRaisesRegex(SafetyError, "live_case_count"):
            self.check()

    def test_wrong_post_benign(self):
        self.responses[-1]["status"] = 403
        jsonl(self.folder / "live-responses.jsonl", self.responses)
        with self.assertRaisesRegex(SafetyError, "live_response_contract"):
            self.check()


class RuntimeChecks(unittest.TestCase):
    def test_explicit_approval_required_before_docker(self):
        with patch("waf_live_enforcement.Docker") as docker:
            self.assertEqual(main(["--predecessor-batch", "unused"]), 1)
            docker.assert_not_called()

    def test_a_denied_before_lifecycle(self):
        adapter = LiveIntegration.__new__(LiveIntegration)
        with patch("waf_live_enforcement.Pilot.arm") as arm:
            with self.assertRaisesRegex(SafetyError, "live_b_only"):
                adapter.arm("A")
            arm.assert_not_called()

    def test_transport_fixed_target_no_redirect(self):
        conn = Mock()
        conn.sock.getpeercert.return_value = b"certificate"
        conn.sock.version.return_value = "TLSv1.3"
        response = conn.getresponse.return_value
        response.status = 302
        response.getheaders.return_value = [("X-Request-ID", "a" * 32), ("Location", "https://example.com")]
        response.read.return_value = b"body"
        with patch("waf_live_enforcement.ssl.create_default_context"), \
                patch("waf_live_enforcement.http.client.HTTPSConnection", return_value=conn) as create:
            row = request_control(CASES[0], {"benign": "control"},
                                  {"server_sha256": hashlib.sha256(b"certificate").hexdigest()})
        self.assertEqual(row["status"], 302)
        self.assertEqual(create.call_args.args, ("127.0.0.1", 18443))
        self.assertEqual(conn.request.call_args.args[0], "GET")
        self.assertTrue(conn.request.call_args.args[1].startswith("/?q="))
        conn.request.assert_called_once()
        conn.close.assert_called_once()

    def test_pin_failure_before_request(self):
        conn = Mock()
        conn.sock.getpeercert.return_value = b"wrong"
        with patch("waf_live_enforcement.ssl.create_default_context"), \
                patch("waf_live_enforcement.http.client.HTTPSConnection", return_value=conn):
            with self.assertRaisesRegex(SafetyError, "live_tls_pin"):
                request_control(CASES[0], {"benign": "control"}, {"server_sha256": PIN})
        conn.request.assert_not_called()
        conn.close.assert_called_once()

    def test_redis_probe_read_only(self):
        docker = Mock()
        docker.call.side_effect = [f"run_id:{EPOCH}\n", "", "", "", "0\n", f"run_id:{EPOCH}\n"]
        result = reputation(docker, "r", EPOCH)
        self.assertEqual(set(result["counts"].values()), {0})
        self.assertEqual([c.args[5] for c in docker.call.call_args_list], ["0"] * 6)
        self.assertEqual([c.args[6] for c in docker.call.call_args_list],
                         ["INFO", "--scan", "--scan", "--scan", "SCARD", "INFO"])
