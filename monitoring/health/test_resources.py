"""Synthetic Docker metadata and cgroup v2 fixtures. No Docker daemon needed."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import collect as c
from test_collect import samples


class Resources(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        root = patch.object(c, "CGROUP_ROOT", self.root)
        root.start()
        self.addCleanup(root.stop)
        self.cid = "a" * 64
        self.path = self.root / "system.slice" / f"docker-{self.cid}.scope"
        self.path.mkdir(parents=True)
        for name, content in {
            "cpu.stat": "usage_usec 2500000\nuser_usec 500000\n",
            "cpu.max": "50000 100000",
            "memory.stat": "file 9000\ninactive_file 2048\n",
            "memory.current": "10240",
            "memory.max": "536870912",
        }.items():
            (self.path / name).write_text(content, encoding="ascii")
        self.row = dict(id=self.cid, status="running", restarts=2, oom=False,
                        created="2026-12-23T07:50:59.111Z", started="2026-12-23T07:52:00Z")

    def metrics(self):
        return samples(list(c.container_metrics({"docapp_django": self.row})))

    def test_working_set_and_quota(self):
        data = c.cgroup_sample(self.cid)
        self.assertEqual(data, dict(cpu_usage_seconds_total=2.5, memory_working_set_bytes=8192,
                                    memory_limit_bytes=536870912, cpu_limit_cores=0.5))

    def test_alternate_layout_and_unlimited(self):
        (self.path / "cpu.max").write_text("max 100000")
        (self.path / "memory.max").write_text("max")
        (self.root / "docker").mkdir()
        self.path.rename(self.root / "docker" / self.cid)
        data = c.cgroup_sample(self.cid)
        self.assertEqual(set(data), {"cpu_usage_seconds_total", "memory_working_set_bytes"})

    def test_negative_working_set_clamped(self):
        (self.path / "memory.current").write_text("1")
        self.assertEqual(c.cgroup_sample(self.cid)["memory_working_set_bytes"], 0)

    def test_missing_container_and_scope(self):
        data = self.metrics()
        self.assertEqual(sum(k.startswith("asg_container_present{") for k in data), 6)
        self.assertEqual(data['asg_container_present{service="grafana"}'], 0)
        self.assertNotIn('asg_container_restart_count{service="grafana"}', data)
        self.assertEqual(data['asg_container_restart_count{service="django"}'], 2)
        self.assertEqual(data['asg_container_resources_available{service="django"}'], 1)
        self.assertEqual(data['asg_container_oom_killed{service="django"}'], 0)

    def test_missing_cgroup_does_not_lose_health(self):
        (self.path / "cpu.stat").unlink()
        with patch.object(c, "inspect_services", return_value={"docapp_django": self.row}):
            data = samples(c.services())
        self.assertEqual(data['asg_container_resources_available{service="django"}'], 0)
        self.assertNotIn('asg_container_cpu_usage_seconds_total{service="django"}', data)
        self.assertEqual(len([k for k in data if k.startswith("asg_service_health{")]), 5)

    def test_stopped_oom_retains_lifecycle(self):
        self.row.update(status="exited", oom=True)
        data = self.metrics()
        self.assertEqual(data['asg_container_running{service="django"}'], 0)
        self.assertEqual(data['asg_container_oom_killed{service="django"}'], 1)
        self.assertNotIn('asg_container_memory_working_set_bytes{service="django"}', data)

    def test_untrusted_id_and_malformed_file(self):
        for invalid in ("", "../", "a" * 12, None):
            with self.assertRaises(ValueError):
                c.cgroup_sample(invalid)
        (self.path / "memory.stat").write_text("not a sample")
        self.assertEqual(self.metrics()['asg_container_resources_available{service="django"}'], 0)

    def test_six_containers_no_dynamic_labels(self):
        rows = {name: self.row for name in c.MONITORED.values()}
        rows["unrelated"] = self.row
        output = "\n".join(c.exposition(c.container_metrics(rows)))
        self.assertNotIn(self.cid, output)
        self.assertNotIn("unrelated", output)
        self.assertIn("# TYPE asg_container_cpu_usage_seconds_total counter", output)
        self.assertIn("# TYPE asg_container_restart_count gauge", output)
        self.assertEqual(output.count("asg_container_created_timestamp_seconds{"), 6)

    def test_restart_vs_recreate(self):
        created = 'asg_container_created_timestamp_seconds{service="django"}'
        started = 'asg_container_started_timestamp_seconds{service="django"}'
        first = self.metrics()
        self.row.update(started="2026-12-23T07:55:00Z", restarts=3)
        second = self.metrics()
        self.assertEqual(first[created], second[created])
        self.assertGreater(second[started], first[started])
        self.row.update(created="2026-12-23T07:56:00Z", started="2026-12-23T07:56:01Z", restarts=0)
        third = self.metrics()
        self.assertGreater(third[created], second[created])
        self.assertEqual(third['asg_container_restart_count{service="django"}'], 0)
