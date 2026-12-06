"""Offline tests for prospective monitoring runtime acquisition."""

import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

import monitoring_runtime as m
from safety_guards import GIB, MIB, SafetyError
from test_monitoring_contract import fixture, target, RUN


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.images = {n: "sha256:" + c * 64 for n, c in zip(sorted(m.wp.SERVICES), "abcd")}
        ids = {n: c * 64 for n, c in zip(sorted(m.wp.SERVICES), "abcd")}
        ids["db"] = m.wp.REFERENCE_DB
        self.owner = {"run_id": m.P3_RUN, "container_ids": ids, "images": self.images,
                      "started_at": dict.fromkeys(ids, "synthetic"),
                      "owners": {"redis": m.P3_RUN, "gateway": m.P3_RUN}}
        self.epochs = ["a" * 40, "b" * 40]
        self.p2 = {"run_id": "p2-owner"}
        self.restored = {"restored": True, "scheduler": {"state": "Ready"},
                         "container_ids": {"app": "dev"}}
        self.before = {"container_ids": self.restored["container_ids"]}
        self.pf = {"predecessor_batch": m.P2, "predecessor_seal": m.P2_SEAL,
                   "predecessor": self.p2.copy(), "previous_epochs": self.epochs.copy(),
                   "runner_sha256": m.REPEAT_SHA, "script_sha256": m.repeat.SCRIPTS[3],
                   "review_adapter_sha256": m.repeat.WP_SHA, "design_sha256": m.repeat.DESIGNS[3],
                   "development_ids": self.before["container_ids"], "workload_authorized": False}
        self.summary = {"kind": m.repeat.KIND, "batch_id": m.P3, "run_id": m.P3_RUN,
                        "cell": "E2-L", "repetition": 3, "design_sha256": m.repeat.DESIGNS[3],
                        "result": "ACCOUNTING_COMPLETE", "development_restoration": "PASS",
                        "workload_authorized": False, "native_counts_consistent": True}
        self.epoch = "c" * 40
        self.runtime = {"run_id": m.P3_RUN, "arm": "B", "workload_authorized": False,
                        "started_at": self.owner["started_at"], "volumes": {},
                        "services": {n: {"container_id": cid, "image_id": self.images[n]}
                                     for n, cid in ids.items()},
                        "redis_before_app": {"run_id": self.epoch},
                        "redis_after_app": {"run_id": self.epoch}}

    def verify(self):
        with patch.object(m, "validate_created"):
            return m.verify_p3_identity(self.summary, self.pf, self.owner, self.runtime, self.restored,
                                        self.before, self.p2, self.epochs, self.images)

    def test_p3_identity(self):
        self.assertEqual(self.verify(), self.epoch)

    def test_wrong_seal(self):
        self.pf["predecessor_seal"] = "0" * 64
        with self.assertRaisesRegex(SafetyError, "monitor_p3_chain"):
            self.verify()

    def test_epoch_reuse(self):
        self.epochs.append(self.epoch)
        self.pf["previous_epochs"] = self.epochs.copy()
        with self.assertRaisesRegex(SafetyError, "monitor_p3_epoch"):
            self.verify()

    def test_incomplete(self):
        self.summary["result"] = "INCOMPLETE"
        with self.assertRaisesRegex(SafetyError, "monitor_p3_summary"):
            self.verify()

    def test_changed_owner(self):
        self.runtime["services"]["app"]["container_id"] = "f" * 64
        with self.assertRaisesRegex(SafetyError, "monitor_p3_service"):
            self.verify()

    def test_unrestored(self):
        self.restored["restored"] = False
        with self.assertRaisesRegex(SafetyError, "monitor_p3_restore"):
            self.verify()


class ApiTests(unittest.TestCase):
    def read(self, body, status=200):
        conn = MagicMock()
        conn.getresponse.return_value.status = status
        conn.getresponse.return_value.read.return_value = body
        with patch.object(m.http.client, "HTTPConnection", return_value=conn) as create:
            try:
                return m.target_payload()
            finally:
                create.assert_called_once_with("127.0.0.1", 19090, timeout=m.COMMAND_TIMEOUT)
                conn.close.assert_called_once()
                conn.request.assert_called_once_with("GET", "/api/v1/targets?state=active",
                                                     headers={"Accept": "application/json"})

    def test_target_api(self):
        payload = target(100)
        self.assertEqual(self.read(json.dumps(payload).encode())[0], payload)

    def test_redirect_rejected(self):
        with self.assertRaisesRegex(SafetyError, "monitor_api_http"):
            self.read(b"", status=302)

    def test_budget(self):
        with self.assertRaisesRegex(SafetyError, "monitor_api_budget"):
            self.read(b"x" * (m.TARGET_BYTES + 1))


class CollectorTests(unittest.TestCase):
    def make(self, on):
        f = fixture(on)
        running = {r["Config"]["Labels"]["com.docker.compose.service"]: r for r in f["rows"]}
        docker = MagicMock()

        def call(*args, **kwargs):
            if args[0] == "info":
                return str(4107378688 if args[-1] == "{{.MemTotal}}" else 2)
            if args[0] == "ps":
                return "\n".join(f["ids"].values())
            if args[0] == "container":
                return json.dumps(f["rows"])
            if args[0] == "network":
                return json.dumps([f["network"]])
            if args[0] == "volume":
                return json.dumps([f["prom_volume"]])
            if args[0] in ("exec", "stats"):
                return "synthetic"
            raise AssertionError(args)

        docker.call.side_effect = call
        marker = MagicMock(root=Path("D:/ASG-Benchmark"))
        adapter = SimpleNamespace(docker=docker, marker=marker, directory=Path("D:/ASG-Benchmark/run"),
                                  images=f["images"], tls_directory_for=lambda _: f["tls_directory"])
        collector = m.MonitoringCollector(adapter, RUN, f["config"], running, "epoch", adapter.directory,
                                          f["treatment"], f["prom_volume"])
        return f, collector

    def collect(self, on, changed_final=False):
        f, c = self.make(on)
        if changed_final:
            original = c.adapter.docker.call.side_effect
            c.adapter.docker.call.side_effect = lambda *a, **kw: (
                "f" * 64 if a[:2] == ("ps", "-q") else original(*a, **kw))
        now = m.contract.epoch_seconds(f["started_at"]["gateway"]) + 30
        stats = [{"ID": cid} for cid in f["ids"].values()]
        with patch.object(m, "ROOT", Path("D:/Projects/Adaptive-Security-Gateway")), \
                patch.object(m, "port_open", side_effect=lambda p: p == 18443 or (on and p == 19090)), \
                patch.object(m, "windows_sample", return_value={"scheduler_state": "Disabled",
                                                               "available_mib": 2048}), \
                patch.object(m, "meminfo", return_value=2048 * MIB), \
                patch.object(m, "redis_info", return_value={"used_memory": MIB, "maxmemory": 128 * MIB}), \
                patch.object(m, "storage", return_value=(10 * GIB, 123)), \
                patch.object(m, "stats_rows", return_value=stats), \
                patch.object(m, "directory_bytes", return_value=1000), \
                patch.object(m.shutil, "disk_usage", return_value=SimpleNamespace(free=10 * GIB)), \
                patch.object(m, "target_payload", return_value=(target(now), now + 1)) as api, \
                patch.object(c, "verify_runtime", wraps=c.verify_runtime) as verify:
            sample, detail = c.collect()
            verify.assert_called_once_with()
            self.assertEqual(detail["acquisition_contract"], "MON-ACQUISITION-v2")
            self.assertEqual(sample.timestamp, detail["monotonic"])
            expected = {"windows", "runtime", "vm", "redis", "redis_storage", "gateway_storage",
                        "docker_stats", "final_running_ids", "accounting"}
            if on:
                expected |= {"prom_storage", "target_api"}
            self.assertEqual(set(detail["component_duration_s"]), expected)
            self.assertTrue(all(0 <= v <= detail["duration_s"] for v in detail["component_duration_s"].values()))
            self.assertEqual(len(detail["docker_stats"]), 5 if on else 4)
            self.assertEqual(detail["lab_tree_bytes"], 369 if on else 246)
            self.assertEqual(sample.redis_max, 128 * MIB)
            if on:
                api.assert_called_once()
                self.assertEqual(detail["scrape_observation"]["scrape_s"], now)
                self.assertEqual(detail["prometheus_storage_bytes"], 123)
            else:
                api.assert_not_called()
                self.assertIsNone(detail["scrape_observation"])
                self.assertIsNone(detail["prometheus_storage_bytes"])

    def test_off_sample(self):
        self.collect(False)

    def test_on_sample(self):
        self.collect(True)

    def test_final_running_inventory_changed(self):
        with self.assertRaisesRegex(SafetyError, "monitor_final_running_inventory"):
            self.collect(False, changed_final=True)

    def test_foreign_runtime(self):
        f, c = self.make(True)
        f["rows"][-1]["Config"]["Labels"]["com.docker.compose.project"] = "other"
        with patch.object(m, "ROOT", Path("D:/Projects/Adaptive-Security-Gateway")), \
                patch.object(m, "port_open", side_effect=lambda p: p != 18000):
            with self.assertRaisesRegex(SafetyError, "monitor_unexpected_running_container"):
                c.verify_runtime()

    def test_off_open_port(self):
        _, c = self.make(False)
        with patch.object(m, "port_open", side_effect=lambda p: p != 18000):
            with self.assertRaisesRegex(SafetyError, "monitor_port_state"):
                c.verify_runtime()


if __name__ == "__main__":
    unittest.main()
