"""Synthetic offline tests: no HTTP, Docker or k6 subprocesses."""

from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

from e1_evidence import FIXTURE_SHA, TIMINGS, distribution, reconcile, trace
from evidence_manifest import client_manifest, process_client_evidence, seal, verify_seal
from pilot_preflight import INSPECT_ID, verify_options
from safety_guards import SafetyError


ARM = "A"
RUN = INSPECT_ID


def synthetic():
    schedule = trace()
    events = [{"event": "schedule", "run_id": RUN, "arm": ARM, "trace": deepcopy(schedule),
               "fixture_id": "asg-synthetic-v1", "fixture_sha256": FIXTURE_SHA, "label": "benign", "schema": 1}]
    points = []
    for phase in ("warmup", "measurement"):
        for index, route in enumerate(schedule[phase]):
            common = {"schema": 1, "run_id": RUN, "arm": ARM, "scenario": "E1", "cohort": phase,
                      "trace_version": "E1-MAIN-v1", "seed": 20261203, "fixture_id": "asg-synthetic-v1",
                      "label": "benign", "started_index": index, "planned_slot_id": None, "route_id": route,
                      "method": "GET", "expected_status": 200, "marker_contract": route + "-v1",
                      "start_ms": 1000 + 1000 * index}
            events.append({**common, "event": "attempt_start", "scenario_start_ms": 1000})
            events.append({**common, "event": "attempt_end", "http_start_ms": common["start_ms"],
                           "end_ms": common["start_ms"] + 10, "wall_ms": 10, "outcome": "http",
                           "status": 200, "observed_status": 200, "error_code": None,
                           "html": True, "marker_present": True, "contract_success": True,
                           "protocol": "HTTP/1.1", "tls_version": None,
                           "timings_ms": {key: 5 for key in TIMINGS}})
            for metric in ("http_reqs", "iterations", "checks"):
                points.append(point(metric, phase, 1))
    return events, points


def point(metric, phase, value):
    tags = {"arm": ARM, "run_id": RUN, "trace": "E1-MAIN-v1", "scenario": phase}
    if metric == "checks":
        tags["check"] = "route_contract"
    return {"type": "Point", "metric": metric, "data": {"tags": tags, "value": value}}


def report(events, points, exit_code=0):
    return reconcile(events, points, ARM, RUN, exit_code=exit_code)


class AccountingChecks(unittest.TestCase):
    def test_full(self):
        result = report(*synthetic())
        self.assertTrue(result["client_accounting_complete"])
        self.assertTrue(result["intended_load_delivered"])
        measurement = result["phases"]["measurement"]
        self.assertEqual(measurement["successful"], 120)
        self.assertEqual(measurement["goodput_rps"], 1)
        self.assertEqual(measurement["started_route_counts"], {"R01": 60, "R02": 36, "R03": 24})
        self.assertFalse(result["workload_authorized"])

    def test_schedule_header_rejects_version_only(self):
        events, points = synthetic()
        events[0]["trace"] = "E1-MAIN-v1"
        with self.assertRaisesRegex(SafetyError, "schedule_header_mismatch"):
            report(events, points)

    def test_schedule_header_rejects_changed_content(self):
        for key, value in (("seed", 0), ("rate", True), ("warmup", ["R99"] * 60)):
            with self.subTest(key=key):
                events, points = synthetic()
                events[0]["trace"][key] = value
                with self.assertRaisesRegex(SafetyError, "schedule_header_mismatch"):
                    report(events, points)

    def test_schedule_header_rejects_duplicate(self):
        events, points = synthetic()
        with self.assertRaisesRegex(SafetyError, "schedule_header_mismatch"):
            report([events[0], *events], points)

    def test_drop_is_not_success(self):
        events, points = synthetic()
        events = events[:-2]
        points = points[:-3] + [point("dropped_iterations", "measurement", 1)]
        result = report(events, points)
        self.assertTrue(result["client_accounting_complete"])
        self.assertFalse(result["intended_load_delivered"])
        self.assertEqual(result["phases"]["measurement"]["dropped_observed"], 1)

    def test_missing_slot_not_inferred_drop(self):
        events, points = synthetic()
        result = report(events[:-2], points[:-3])
        self.assertFalse(result["client_accounting_complete"])
        self.assertEqual(result["phases"]["measurement"]["unaccounted_slots"], 1)

    def test_unresolved_retained(self):
        events, points = synthetic()
        result = report(events[:-1], points[:-3], 1)
        self.assertEqual(result["phases"]["measurement"]["unresolved"], 1)
        self.assertFalse(result["client_accounting_complete"])

    def test_http_error_not_transport(self):
        events, points = synthetic()
        events[-1].update(status=429, observed_status=429, error_code=1429, contract_success=False)
        points[-1]["data"]["value"] = 0
        result = report(events, points)
        self.assertEqual(result["phases"]["measurement"]["nonconforming_http"], 1)
        self.assertEqual(result["phases"]["measurement"]["transport"], 0)
        self.assertTrue(result["client_accounting_complete"])

    def test_transport_failure(self):
        events, points = synthetic()
        events[-1].update(outcome="transport", status=None, observed_status=None, error_code=1050,
                          html=False, marker_present=False, contract_success=False, protocol=None)
        points[-1]["data"]["value"] = 0
        result = report(events, points)
        self.assertEqual(result["phases"]["measurement"]["transport"], 1)
        self.assertTrue(result["client_accounting_complete"])

    def test_invalid_identity_or_raw_extra_field(self):
        for key, value in (("arm", "B"), ("body", "not_allowed"), ("route_id", "R99")):
            events, points = synthetic()
            events[-1][key] = value
            with self.assertRaises(SafetyError):
                report(events, points)

    def test_duplicate_or_orphan_denied(self):
        events, points = synthetic()
        for invalid in (events + [events[-1]], events[:-2] + [events[-1]]):
            with self.assertRaises(SafetyError):
                report(invalid, points)

    def test_wrong_metric_identity(self):
        events, points = synthetic()
        points[0]["data"]["tags"]["arm"] = "B"
        with self.assertRaises(SafetyError):
            report(events, points)

    def test_nonzero_exit_not_complete(self):
        self.assertFalse(report(*synthetic(), exit_code=1)["client_accounting_complete"])

    def test_latency_nearest_rank(self):
        self.assertEqual(distribution([1, 2, 3, 4, None])["p50_ms"], 2)
        self.assertIsNone(distribution([])["p95_ms"])
        self.assertTrue(distribution(range(19))["p95_low_resolution"])
        self.assertFalse(distribution(range(100))["p99_low_resolution"])


class IntegrityChecks(unittest.TestCase):
    def test_draft_not_authorized(self):
        manifest = client_manifest(report(*synthetic()))
        self.assertFalse(manifest["workload_authorized"])
        self.assertEqual(manifest["experiment_validity"], "not_evaluated")
        self.assertEqual(manifest["coverage_gaps"]["tls_policy"], "not_verified")

    def test_seal_and_tamper(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            path = root / "record.json"
            path.write_text("{}\n", encoding="utf-8")
            seal(root)
            verify_seal(root)
            path.write_text("[]\n", encoding="utf-8")
            with self.assertRaises(SafetyError):
                verify_seal(root)
            with self.assertRaises(FileExistsError):
                seal(root)

    def test_process_closed_streams(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            events, points = synthetic()
            raw_files = {"request-outcomes.jsonl": events, "k6-raw.jsonl": points}
            for name, records in raw_files.items():
                (root / name).write_text("".join(json.dumps(row) + "\n" for row in records), encoding="utf-8")
            before = {name: (root / name).read_bytes() for name in raw_files}
            result = process_client_evidence(root, ARM, RUN, exit_code=0)
            self.assertTrue(result["client_accounting_complete"])
            self.assertEqual(before, {name: (root / name).read_bytes() for name in raw_files})
            self.assertTrue((root / "draft-client-manifest.json").is_file())
            with self.assertRaises(SafetyError):
                process_client_evidence(root, ARM, RUN, exit_code=0)

    def test_added_file_detected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root / "record.json").write_text("{}\n", encoding="utf-8")
            seal(root)
            (root / "extra.json").write_text("{}\n", encoding="utf-8")
            with self.assertRaises(SafetyError):
                verify_seal(root)


class InspectionChecks(unittest.TestCase):
    def test_reviewed_shape_and_override_denial(self):
        common = {"executor": "constant-arrival-rate", "gracefulStop": "15s", "env": None,
                  "exec": "sendE1", "tags": None, "rate": 1, "timeUnit": "1s",
                  "preAllocatedVUs": 4, "maxVUs": 4}
        options = {key: None for key in ("hosts", "httpDebug", "tlsAuth", "executionSegment",
                   "executionSegmentSequence", "ext", "vus", "duration", "iterations", "stages", "rps",
                   "noSetup", "noTeardown")}
        options.update({"tags": {"arm": ARM, "run_id": RUN, "trace": "E1-MAIN-v1"},
                        "scenarios": {"warmup": {**common, "startTime": "0s", "duration": "59.5s"},
                                      "measurement": {**common, "startTime": "1m0s", "duration": "1m59.5s"}},
                        "maxRedirects": 0, "insecureSkipTLSVerify": False, "throw": False,
                        "discardResponseBodies": True, "noConnectionReuse": False, "noVUConnectionReuse": False,
                        "noCookiesReset": False, "systemTags": ["check", "error_code", "expected_response",
                        "method", "name", "proto", "scenario", "status", "tls_version"]})
        verify_options(options, ARM, RUN)
        for key, value in (("insecureSkipTLSVerify", True), ("hosts", {"localhost": "example.invalid"})):
            modified = deepcopy(options)
            modified[key] = value
            with self.assertRaises(SafetyError):
                verify_options(modified, ARM, RUN)
        options["scenarios"]["measurement"]["rate"] = 2
        with self.assertRaises(SafetyError):
            verify_options(options, ARM, RUN)


if __name__ == "__main__":
    unittest.main()
