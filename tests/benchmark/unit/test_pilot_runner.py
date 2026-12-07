"""Offline integration contracts; no Docker operations, OS trust changes or HTTP."""

from dataclasses import replace
from io import StringIO
import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import Mock, patch

from fresh_state_acceptance import validate_service, validate_previous_container
from pilot_runner import Pilot, PREVIOUS_B, k6_command, DevelopmentSession, source_probe
from resource_collector import (
    Watchdog, meminfo, storage_output, redis_info, stats_rows, windows_sample, windows_preflight_sample,
)
from safety_guards import GIB, MIB, E1Plan, SafetyError, TLS_TARGET
from safety_state import ResourceSample
from test_fresh_state_acceptance import RUN, service_row


class RuntimeIntegrationTests(unittest.TestCase):
    def test_readonly_tls_mount(self):
        row, images, config = service_row("gateway", "B", False)
        source = "D:/ASG-Tools/asg-benchmark-tls-v1/server"
        row["Mounts"].append({"Type": "bind", "Destination": TLS_TARGET, "RW": False,
                              "Source": "/run/desktop/mnt/host/d/ASG-Tools/asg-benchmark-tls-v1/server"})
        validate_service(row, "gateway", "B", RUN, images, config, running=False, tls_directory=Path(source))
        with self.assertRaises(SafetyError):
            validate_service(row, "gateway", "B", RUN, images, config, running=False)
        row["Mounts"][-1]["Source"] = "/run/desktop/mnt/host/d/other"
        with self.assertRaisesRegex(SafetyError, "lab_tls_mount_source"):
            validate_service(row, "gateway", "B", RUN, images, config, running=False, tls_directory=Path(source))
        row["Mounts"][-1].update(Source=source, RW=True)
        with self.assertRaisesRegex(SafetyError, "fresh_service_mount"):
            validate_service(row, "gateway", "B", RUN, images, config, running=False, tls_directory=Path(source))

    def test_previous_gateway_run_volumes(self):
        row, images, _ = service_row("gateway", "B", False)
        row["State"]["Status"] = "exited"
        validate_previous_container(row, "gateway", images, RUN)
        with self.assertRaisesRegex(SafetyError, "replacement_mount_mismatch"):
            validate_previous_container(row, "gateway", images, PREVIOUS_B)

    def test_distinct_previous_owners(self):
        pilot = Pilot.__new__(Pilot)
        pilot.owners = {"redis": RUN, "gateway": PREVIOUS_B}
        self.assertEqual(pilot.previous_owner("redis"), RUN)
        self.assertEqual(pilot.previous_owner("gateway"), PREVIOUS_B)
        self.assertIsNone(pilot.previous_owner("app"))

    def test_tls_override_only_b(self):
        pilot = Pilot.__new__(Pilot)
        with patch("pilot_runner.verify_lab"):
            a = pilot.run_override(E1Plan("A", "L2"), RUN)
            b = pilot.run_override(E1Plan("B", "L2"), RUN)
        self.assertEqual(set(a["services"]), {"app"})
        self.assertEqual(a["services"]["app"], b["services"]["app"])
        mount = b["services"]["gateway"]["volumes"][0]
        self.assertEqual(mount["target"], TLS_TARGET)
        self.assertTrue(mount["read_only"])
        self.assertFalse(mount["bind"]["create_host_path"])

    def test_native_command_fixed_options(self):
        args, env = k6_command(Path("workload.js"), Path("evidence"), arm="A", run_id=RUN)
        self.assertIn("--include-system-env-vars=false", args)
        self.assertIn("ASG_E1_EXECUTE=GUARDED_PILOT", args)
        self.assertIn("GODEBUG=http2client=0", args)
        self.assertNotIn("--insecure-skip-tls-verify", args)
        self.assertNotIn("--vus", args)
        self.assertEqual(env["GODEBUG"], "http2client=0")

    def test_scheduler_failure_does_not_stop_dev(self):
        dev = DevelopmentSession.__new__(DevelopmentSession)
        dev.marker, dev.docker = Mock(), Mock()
        dev.folder = Path("unused")
        with patch("pilot_runner.task_action", side_effect=SafetyError("scheduler_denied")):
            with self.assertRaisesRegex(SafetyError, "scheduler_denied"):
                dev.stop()
        dev.docker.call.assert_not_called()

    def test_development_identity_failure_no_restore(self):
        dev = DevelopmentSession.__new__(DevelopmentSession)
        dev.marker, dev.docker = Mock(), Mock()
        dev.ids = {"app": "expected"}
        with patch("pilot_runner.development_rows", return_value={"app": {"Id": "different"}}):
            with self.assertRaisesRegex(SafetyError, "development_identity_changed"):
                dev.restore()
        dev.docker.call.assert_not_called()


class ResourceIntegrationTests(unittest.TestCase):
    def windows_result(self, **overrides):
        data = {"available_mib": 2048, "cpu_percent": 10, "scheduler_state": "Ready",
                "generator_cpu_seconds": None, "generator_rss_bytes": None}
        data.update(overrides)
        return subprocess.CompletedProcess([], 0, stdout=json.dumps(data), stderr="")

    def test_windows_preflight_timeout_is_separate(self):
        with patch("resource_collector.subprocess.run", return_value=self.windows_result()) as run:
            result = windows_preflight_sample()
            self.assertEqual(run.call_args.kwargs["timeout"], 15)
            self.assertEqual(result["sample_timeout_s"], 15)
            self.assertGreaterEqual(result["sample_duration_ms"], 0)
            self.assertEqual(result["available_mib"], 2048)
            self.assertIn("if (0 -gt 0)", run.call_args.args[0][-1])
            run.assert_called_once()

    def test_windows_live_timeout_and_pid_unchanged(self):
        with patch("resource_collector.subprocess.run", return_value=self.windows_result()) as run:
            result = windows_sample(123)
            self.assertEqual(run.call_args.kwargs["timeout"], 5)
            self.assertEqual(result["sample_timeout_s"], 5)
            self.assertIn("Get-Process -Id 123", run.call_args.args[0][-1])
            run.assert_called_once()

    def test_windows_preflight_timeout_denies_without_retry(self):
        with patch("resource_collector.subprocess.run",
                   side_effect=subprocess.TimeoutExpired("powershell.exe", 15)) as run:
            with self.assertRaisesRegex(SafetyError, "windows_preflight_timeout"):
                windows_preflight_sample()
            run.assert_called_once()

    def test_windows_live_timeout_remains_missing_sample(self):
        with patch("resource_collector.subprocess.run",
                   side_effect=subprocess.TimeoutExpired("powershell.exe", 5)) as run:
            with self.assertRaises(subprocess.TimeoutExpired):
                windows_sample(123)
            run.assert_called_once()

    def test_source_probe_still_denies_low_memory(self):
        docker = Mock()
        with patch("pilot_runner.development_rows", return_value={}), \
                patch("pilot_runner.windows_preflight_sample",
                      return_value={"available_mib": 1535, "scheduler_state": "Ready"}):
            with self.assertRaisesRegex(SafetyError, "preflight_memory_floor"):
                source_probe(docker)
        docker.call.assert_not_called()

    def test_vm_memory_scope_and_units(self):
        text = "MemTotal: 4011116 kB\nMemAvailable: 2000000 kB\n"
        self.assertEqual(meminfo(text, 4011116 * 1024), 2000000 * 1024)
        with self.assertRaisesRegex(SafetyError, "vm_memory_scope_mismatch"):
            meminfo(text, 4011116 * 1024 + 1024)
        with self.assertRaisesRegex(SafetyError, "vm_memory_units"):
            meminfo(text.replace("kB", "MB"), 4011116 * 1024)

    def test_storage_real_bytes_and_floor(self):
        header = "Filesystem 1024-blocks Used Available Capacity Mounted on\n"
        raw = header + "/dev/x 99999999 1 6291456 1% /data\nASG_FILE_SIZES\n12\n34\n"
        self.assertEqual(storage_output(raw, 1), (6 * GIB, 46))
        with self.assertRaisesRegex(SafetyError, "vm_disk_floor"):
            storage_output(raw.replace("6291456", "1000"), 1)

    def test_stats_require_exact_ids(self):
        row = {"ID": "a" * 64, "CPUPerc": "1.2%", "MemUsage": "2MiB / 1GiB", "MemPerc": "1%",
               "BlockIO": "0B / 0B", "NetIO": "0B / 0B", "PIDs": "3"}
        self.assertEqual(stats_rows(json.dumps(row), [row["ID"]]), [row])
        with self.assertRaisesRegex(SafetyError, "container_stats_identity"):
            stats_rows(json.dumps(row), ["b" * 64])

    def test_redis_epoch_and_persistence(self):
        fields = {k: 0 for k in ("used_memory", "used_memory_rss", "used_memory_peak", "evicted_keys",
                                "total_commands_processed", "instantaneous_ops_per_sec", "rejected_connections",
                                "total_error_replies", "loading", "aof_pending_bio_fsync", "aof_delayed_fsync",
                                "aof_rewrite_in_progress")}
        fields.update(maxmemory=128 * MIB, aof_enabled=1, run_id="a" * 40, aof_last_write_status="ok",
                      aof_last_bgrewrite_status="ok", maxmemory_policy="noeviction")
        text = "\n".join(f"{k}:{v}" for k, v in fields.items())
        self.assertEqual(redis_info(text, "a" * 40)["maxmemory"], 128 * MIB)
        with self.assertRaisesRegex(SafetyError, "redis_sample_identity"):
            redis_info(text, "b" * 40)
        with self.assertRaisesRegex(SafetyError, "redis_persistence_or_policy"):
            redis_info(text.replace("aof_last_write_status:ok", "aof_last_write_status:err"), "a" * 40)

    def sample(self, timestamp):
        return ResourceSample(timestamp, 2 * GIB, GIB, 10 * GIB, 10 * GIB, MIB, 128 * MIB,
                              0, 0, 0, True, True, True, True, True, False)

    def test_rejected_sample_retained(self):
        watch = Watchdog(Mock(), StringIO())
        now = time.monotonic()
        bad = replace(self.sample(now), windows_available=100 * MIB)
        with self.assertRaisesRegex(SafetyError, "critical_memory_floor|preflight_memory_floor"):
            watch.accept_sample("idle", bad, {"policy_sample": "candidate"}, now)
        self.assertTrue(json.loads(watch.output.getvalue())["policy_rejected"])
        self.assertTrue(watch.policy.failed)

    def test_stale_sample_kills_owned_process(self):
        collector = Mock()
        process = Mock(pid=123)
        process.poll.return_value = None
        watch = Watchdog(collector, StringIO(), clock=lambda: 30)
        watch.policy.preflight(self.sample(1), 1)
        with self.assertRaisesRegex(SafetyError, "stale_sample"):
            watch.run_phase("workload", 240, process)
        process.kill.assert_called_once_with()
        process.wait.assert_called_once_with(timeout=10)

    def test_operator_stop_kills_owned_process(self):
        with TemporaryDirectory() as tmp:
            collector = Mock()
            collector.adapter.marker.root = Path(tmp)
            (Path(tmp) / "STOP-PILOT").touch()
            process = Mock(pid=123)
            process.poll.return_value = None
            watch = Watchdog(collector, StringIO())
            with self.assertRaisesRegex(SafetyError, "operator_stop"):
                watch.run_phase("workload", 240, process)
            process.kill.assert_called_once_with()
            collector.collect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
