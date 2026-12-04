"""Receipt adoption tests using temporary evidence and mocked Docker inventory."""

from dataclasses import asdict
import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from evidence_manifest import seal, verify_seal
from fixture_contract import expected_fixture, validate_fixture
from fresh_state_acceptance import expected_mounts, write_json
from pilot_recovery import PROM_ID
from pilot_runner import Pilot
from predecessor_receipt import dead_marker, inspect_predecessor, seal_predecessor
from runtime_inspector import normalize
from safety_guards import E1Plan, PROJECT, SafetyError, TLS_TARGET
from state_preparation import REFERENCE_VOLUME, compose_override
from test_fresh_state_acceptance import RUN, service_row
from test_runtime_inspector import volume

BATCH = "20261204T053729Z-6620c0a0b48147a1"
B_RUN = "20261204T054242Z-8ed4d91c0ba8486e"
TLS_DIR = Path("D:/ASG-Tools/asg-benchmark-tls-v1/server")
TLS = {"server_sha256": "a" * 64}


class ReceiptChecks(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.folder = self.root / BATCH
        self.folder.mkdir()
        self.rows = []
        self.volumes = {REFERENCE_VOLUME: volume(REFERENCE_VOLUME, "mysql_data")}
        self.fixture = {**validate_fixture(expected_fixture()), "operation": "validated",
                        "database": "asg_benchmark", "committed_projection_verified": True}
        self.docker = Mock()
        self.images = {}
        self.records = {}
        for arm, run_id, epoch in (("A", RUN, "a" * 40), ("B", B_RUN, "b" * 40)):
            directory = self.folder / arm
            directory.mkdir()
            services, current = {}, {}
            volumes = {}
            for key, spec in compose_override(E1Plan(arm, "L2"), run_id)["volumes"].items():
                meta = volume(spec["name"], key)
                meta["Labels"].update(spec["labels"])
                self.volumes[spec["name"]] = meta
                volumes[key] = meta
            for name in ("app", "redis", "db") + (("gateway",) if arm == "B" else ()):
                row, images, _ = service_row(name, arm, True)
                self.images.update(images)
                row["State"].update(StartedAt=f"start-{arm}-{name}", Health={"Status": "healthy"})
                if arm == "A" and name in ("app", "redis"):
                    row["Id"] = ("e" if name == "app" else "f") * 64
                row["Mounts"] = [{"Type": t, "Name": v, "Destination": d, "RW": rw,
                                  "Source": str(TLS_DIR) if d == TLS_TARGET else self.volumes[v]["Mountpoint"]}
                                 for t, v, d, rw in expected_mounts(name, run_id, TLS_DIR if arm == "B" else None)]
                services[name] = asdict(normalize(row))
                row["State"].update(Status="exited", Running=False, ExitCode=0, OOMKilled=False)
                row["NetworkSettings"]["Ports"] = {}
                current[name] = row
            result = {"arm": arm, "run_id": run_id, "services": services, "fixture": self.fixture,
                      "started_at": {n: r["State"]["StartedAt"] for n, r in current.items()}, "volumes": volumes,
                      "redis_before_app": {"run_id": epoch}, "redis_after_app": {"run_id": epoch},
                      "own_port_open": True, "opposing_port_closed": True, "workload_authorized": False}
            self.records[arm] = result
            write_json(directory / "runtime-acceptance.json", result)
            if arm == "A":
                write_json(directory / "stopped.json", {"all_containers_stopped": True,
                           "exit_codes": {n: 0 for n in services}})
                write_json(directory / "client-report.json", {"arm": "A", "run_id": run_id,
                           "client_accounting_complete": True, "intended_load_delivered": True})
                write_json(directory / "fixture-after.json", self.fixture)
                seal(directory)
            else:
                self.current = current
                write_json(directory / "health-tls.json", {"arm": "B", "verification": "chain_hostname_and_pin",
                           "server_sha256": TLS["server_sha256"]})
                probe = directory / "tls-probe"
                probe.mkdir()
                (probe / "request-outcomes.jsonl").write_text(json.dumps({"event": "tls_probe", "status": 200,
                    "protocol": "HTTP/1.1", "tls_version": "tls1.3", "healthy": True}) + "\n", encoding="utf-8")
        self.rows = list(self.current.values()) + [{"Id": PROM_ID, "Config": {"Labels": {
            "com.docker.compose.project": PROJECT, "com.docker.compose.service": "prometheus"}},
            "State": {"Status": "exited", "Running": False, "ExitCode": 0, "OOMKilled": False}, "Mounts": []}]
        self.docker.containers.return_value = self.rows
        self.docker.inspect.side_effect = lambda kind, operation, name: [self.volumes[name]]
        self.image_mock = patch("predecessor_receipt.approved_images", return_value=dict(self.images))
        self.image_mock.start()
        self.addCleanup(self.image_mock.stop)
        write_json(self.folder / "preflight.json", {"tls": TLS, "previous_epochs": ["c" * 40],
                   "workload_authorized": False})
        write_json(self.folder / "failure.json", {"reason": "resource_runtime_changed", "workload_authorized": False})
        before = {"container_ids": {"app": "dev"}, "scheduler": {"state": "Ready"}}
        write_json(self.folder / "development-before.json", before)
        write_json(self.folder / "operator-recovery.json", {**before, "restored": True, "workload_authorized": False})

    def inspect(self, sealed=False):
        return inspect_predecessor(self.docker, self.root, BATCH, TLS_DIR, TLS, sealed=sealed)

    def test_b_ready_receipt_adoption(self):
        result = self.inspect()
        self.assertEqual(result["owners"], {"redis": B_RUN, "gateway": B_RUN})
        self.assertEqual(result["previous_epochs"], ["c" * 40, "a" * 40, "b" * 40])
        self.assertEqual(result["experiment_validity"], "invalid_for_paired_comparison")
        self.assertFalse(result["workload_authorized"])

    def test_wrong_tls_mount_source_denied(self):
        mount = next(m for m in self.current["gateway"]["Mounts"] if m["Destination"] == TLS_TARGET)
        mount["Source"] = "D:/elsewhere"
        with self.assertRaisesRegex(SafetyError, "lab_tls_mount_source"):
            self.inspect()

    def test_tls_writable_denied(self):
        mount = next(m for m in self.current["gateway"]["Mounts"] if m["Destination"] == TLS_TARGET)
        mount["RW"] = True
        with self.assertRaisesRegex(SafetyError, "replacement_mount_mismatch"):
            self.inspect()

    def test_restart_or_replacement_denied(self):
        row = self.current["redis"]
        row["State"]["StartedAt"] = "other"
        with self.assertRaisesRegex(SafetyError, "predecessor_start_epoch_changed"):
            self.inspect()
        row["Id"] = "0" * 64
        with self.assertRaisesRegex(SafetyError, "predecessor_container_state"):
            self.inspect()

    def test_volume_metadata_change_denied(self):
        name = self.records["B"]["volumes"]["redis_data"]["Name"]
        self.volumes[name]["Labels"]["unexpected"] = "change"
        with self.assertRaisesRegex(SafetyError, "predecessor_volume_metadata_changed"):
            self.inspect()

    def test_group_a_checksum_failure_denied(self):
        (self.folder / "A/client-report.json").write_text("{}", encoding="utf-8")
        with self.assertRaisesRegex(SafetyError, "evidence_checksum_mismatch"):
            self.inspect()

    def test_b_workload_present_denied(self):
        (self.folder / "B/k6-raw.jsonl").touch()
        with self.assertRaisesRegex(SafetyError, "predecessor_b_workload_present"):
            self.inspect()

    def test_seal_and_reopen(self):
        marker = self.root / ".asg-benchmark.lock"
        payload = json.dumps({"run_id": BATCH, "pid": 123, "nonce": "a" * 32}).encode()
        marker.write_bytes(payload)
        with patch("predecessor_receipt.dead_marker"):
            result = seal_predecessor(self.root, BATCH, self.inspect)
        self.assertEqual(result["kind"], "recovered_predecessor_sealed")
        self.assertFalse(marker.exists())
        verify_seal(self.folder)
        self.assertEqual((self.folder / "exclusive-marker.json").read_bytes(), payload)
        self.assertEqual(self.inspect(True)["owners"]["gateway"], B_RUN)

    def test_post_seal_drift_preserves_marker(self):
        marker = self.root / ".asg-benchmark.lock"
        marker.write_bytes(b"marker")
        result = self.inspect()
        verify = Mock(side_effect=[result, {**result, "gateway_lab_tls": False}])
        with patch("predecessor_receipt.dead_marker"), self.assertRaisesRegex(SafetyError, "recovered_runtime_changed"):
            seal_predecessor(self.root, BATCH, verify)
        self.assertEqual(marker.read_bytes(), b"marker")

    def test_replacement_gate_rechecks_receipt_identity(self):
        result = self.inspect()
        pilot = Pilot.__new__(Pilot)
        pilot.predecessor_ids = result["container_ids"]
        pilot.predecessor_started = result["started_at"]
        pilot.images = self.images
        pilot.gateway_lab_tls = True
        row = self.current["gateway"]
        pilot.validate_replacement(row, "gateway", B_RUN)
        row["State"]["StartedAt"] = "changed"
        with self.assertRaisesRegex(SafetyError, "replacement_receipt_identity"):
            pilot.validate_replacement(row, "gateway", B_RUN)

    def test_completed_b_receipt_adoption(self):
        (self.folder / "failure.json").unlink()
        recovery = json.loads((self.folder / "operator-recovery.json").read_text(encoding="utf-8"))
        write_json(self.folder / "development-restored.json", recovery)
        write_json(self.folder / "B/stopped.json", {"all_containers_stopped": True,
                   "exit_codes": {n: 0 for n in self.records["B"]["services"]}})
        write_json(self.folder / "B/fixture-after.json", self.fixture)
        write_json(self.folder / "summary.json", {"kind": "pilot_candidate_pair", "batch_id": BATCH,
                   "A": RUN, "B": B_RUN, "development_restoration": "PASS", "workload_authorized": False})
        seal(self.folder / "B")
        seal(self.folder)
        self.assertEqual(self.inspect(True)["experiment_validity"], "pending_review")

    def test_live_marker_owner_denied(self):
        marker = self.root / ".asg-benchmark.lock"
        payload = json.dumps({"run_id": BATCH, "pid": 123, "nonce": "a" * 32}).encode()
        marker.write_bytes(payload)
        with patch("predecessor_receipt.subprocess.run", return_value=subprocess.CompletedProcess([], 0, "1", "")):
            with self.assertRaisesRegex(SafetyError, "marker_owner_active"):
                dead_marker(marker, payload, BATCH)
        self.assertEqual(marker.read_bytes(), payload)

    def test_native_tls_record_wrong_protocol_denied(self):
        p = self.folder / "B/tls-probe/request-outcomes.jsonl"
        p.write_text(p.read_text(encoding="utf-8").replace("HTTP/1.1", "HTTP/2"), encoding="utf-8")
        with self.assertRaisesRegex(SafetyError, "predecessor_native_tls"):
            self.inspect()
