"""Offline scheduler and one-time failed-pilot recovery checks."""

from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from e1_evidence import PHASES, trace
from evidence_manifest import verify_seal
from fresh_state_acceptance import expected_mounts
from pilot_recovery import FAILED_A, FAILED_BATCH, FAILED_IDS, PROM_ID, archive_recovered, validate_current
from pilot_runner import PREVIOUS_B, PREVIOUS_IDS, verify_scheduler_records
from safety_guards import SafetyError
from test_fresh_state_acceptance import RUN, service_row


def scheduler_rows():
    schedule = trace()
    events, points = [], []
    for phase, n in PHASES.items():
        for i in range(n):
            events.append({"phase": phase, "index": i, "route": schedule[phase][i], "start_ms": 1000 * (i + 1)})
            points.append({"type": "Point", "metric": "iterations", "data": {"value": 1, "tags": {
                "arm": "A", "run_id": RUN, "trace": "E1-MAIN-v1", "scenario": phase}}})
    return events, points


class SchedulerChecks(unittest.TestCase):
    def test_full_no_http(self):
        events, points = scheduler_rows()
        result = verify_scheduler_records(events, points, RUN)
        self.assertEqual([result[p]["iterations"] for p in PHASES], [60, 120])

    def test_extra_native_iteration_rejected(self):
        events, points = scheduler_rows()
        with self.assertRaisesRegex(SafetyError, "scheduler_native_count"):
            verify_scheduler_records(events, points + [points[-1]], RUN)

    def test_duplicate_or_missing_slot_rejected(self):
        events, points = scheduler_rows()
        with self.assertRaisesRegex(SafetyError, "scheduler_index"):
            verify_scheduler_records(events + [events[-1]], points, RUN)
        with self.assertRaisesRegex(SafetyError, "scheduler_slot_count"):
            verify_scheduler_records(events[:-1], points, RUN)

    def test_wrong_route_rejected(self):
        events, points = scheduler_rows()
        events[0]["route"] = "bad"
        with self.assertRaisesRegex(SafetyError, "scheduler_route_or_clock"):
            verify_scheduler_records(events, points, RUN)

    def test_drop_and_http_rejected(self):
        events, points = scheduler_rows()
        for metric, reason in (("dropped_iterations", "scheduler_native_count"),
                               ("http_reqs", "scheduler_probe_network")):
            with self.subTest(metric=metric):
                row = deepcopy(points[-1])
                row["metric"] = metric
                with self.assertRaisesRegex(SafetyError, reason):
                    verify_scheduler_records(events, points + [row], RUN)


def predecessor_rows():
    services = {}
    for name in ("app", "redis", "db", "gateway"):
        row, images, _ = service_row(name, "B" if name == "gateway" else "A", False)
        owner = PREVIOUS_B if name == "gateway" else FAILED_A
        row["Id"] = FAILED_IDS.get(name, PREVIOUS_IDS[name])
        row["State"].update(Status="exited", ExitCode=0, OOMKilled=False, StartedAt="recorded-start")
        row["RestartCount"] = 0
        row["Mounts"] = [{"Type": typ, "Name": vol, "Destination": dst, "RW": rw}
                         for typ, vol, dst, rw in expected_mounts(name, owner)]
        services[name] = row
    services["prometheus"] = {"Id": PROM_ID, "State": {
        "Running": False, "Status": "exited", "ExitCode": 0, "OOMKilled": False}}
    b = {"services": {"gateway": {"container_id": PREVIOUS_IDS["gateway"]}},
         "started_at": {"gateway": "recorded-start"}}
    a = {"started_at": {n: "recorded-start" for n in FAILED_IDS}}
    return services, b, a, images


class RecoveryChecks(unittest.TestCase):
    def test_current_mixed_owners(self):
        rows, b, a, images = predecessor_rows()
        result = validate_current(rows, b, a, images, PREVIOUS_B, PREVIOUS_IDS)
        self.assertEqual(result["redis"], FAILED_IDS["redis"])
        self.assertEqual(result["gateway"], PREVIOUS_IDS["gateway"])

    def test_replaced_or_restarted_predecessor_denied(self):
        for field, reason in (("Id", "predecessor_container_state"), ("StartedAt", "predecessor_start_epoch_changed")):
            rows, b, a, images = predecessor_rows()
            target = rows["redis"] if field == "Id" else rows["redis"]["State"]
            target[field] = "changed"
            with self.assertRaisesRegex(SafetyError, reason):
                validate_current(rows, b, a, images, PREVIOUS_B, PREVIOUS_IDS)

    def test_archive_preserves_bytes_and_retires_only_after_seal(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            folder = root / FAILED_BATCH
            folder.mkdir()
            marker = root / ".asg-benchmark.lock"
            payload = json.dumps({"run_id": FAILED_BATCH, "pid": 12980, "nonce": "a" * 32}).encode()
            marker.write_bytes(payload)
            (folder / "raw.log").write_bytes(b"original evidence")
            verify = Mock()
            with patch("pilot_recovery.marker_owner_dead"), patch("pilot_recovery.failed_report", return_value={}):
                result = archive_recovered(root, verify)
            self.assertEqual(verify.call_count, 2)
            self.assertEqual((folder / "exclusive-marker.json").read_bytes(), payload)
            self.assertEqual((folder / "raw.log").read_bytes(), b"original evidence")
            verify_seal(folder)
            self.assertFalse(marker.exists())
            self.assertFalse(result["workload_authorized"])

    def test_post_seal_runtime_drift_retains_marker(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            (root / FAILED_BATCH).mkdir()
            marker = root / ".asg-benchmark.lock"
            marker.write_bytes(b"original marker")
            verify = Mock(side_effect=[None, SafetyError("changed")])
            with patch("pilot_recovery.marker_owner_dead"), patch("pilot_recovery.failed_report", return_value={}):
                with self.assertRaisesRegex(SafetyError, "changed"):
                    archive_recovered(root, verify)
            self.assertEqual(marker.read_bytes(), b"original marker")
            verify_seal(root / FAILED_BATCH)
