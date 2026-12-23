"""Offline contracts for the bounded Redis INFO textfile exporter."""
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import collect as c
from test_collect import samples

INFO = """# Server
uptime_in_seconds:600
# Clients
connected_clients:4
blocked_clients:0
# Memory
used_memory:1500
used_memory_rss:8192
maxmemory:2000
mem_not_counted_for_evict:100
maxmemory_policy:noeviction
# Stats
total_commands_processed:510
rejected_connections:3
evicted_keys:0
total_error_replies:7
# Commandstats
cmdstat_get:calls=5,usec=25,usec_per_call=5.00,rejected_calls=0,failed_calls=0
cmdstat_set:calls=4,usec=100,usec_per_call=25.00,rejected_calls=1,failed_calls=0
# Errorstats
errorstat_OOM:count=2
"""


class RedisInfo(unittest.TestCase):
    def test_snapshot(self):
        data = samples(c.redis_snapshot(INFO.replace("\n", "\r\n")))
        self.assertEqual(data["asg_redis_noeviction"], 1)
        self.assertEqual(data["asg_redis_maxmemory_bytes"], 2000)
        self.assertEqual(data["asg_redis_excluded_memory_bytes"], 100)
        self.assertEqual(data["asg_redis_connected_clients"], 4)
        self.assertEqual(data["asg_redis_rejected_connections_total"], 3)
        self.assertEqual(data["asg_redis_error_replies_total"], 7)
        self.assertEqual(data["asg_redis_oom_replies_total"], 2)
        self.assertEqual(data['asg_redis_command_calls_total{command="get"}'], 5)
        self.assertEqual(data['asg_redis_command_duration_seconds_total{command="set"}'], 0.0001)

    def test_empty_commandstats(self):
        data = samples(c.redis_snapshot(INFO.split("# Commandstats")[0] + "# Commandstats\n# Errorstats\n"))
        self.assertEqual(data['asg_redis_command_calls_total{command="set"}'], 0)
        self.assertEqual(data["asg_redis_oom_replies_total"], 0)

    def test_no_unbounded_labels(self):
        raw = INFO + 'cmdstat_private:calls=1,usec=100\nerrorstat_private:count=10\n'
        body = "\n".join(c.exposition(c.redis_snapshot(raw)))
        self.assertNotIn("private", body)
        self.assertIn("# TYPE asg_redis_command_duration_seconds_total counter", body)
        self.assertIn("# TYPE asg_redis_connected_clients gauge", body)

    def test_unlimited_and_disabled_errorstats(self):
        raw = INFO.replace("maxmemory:2000", "maxmemory:0").replace("noeviction", "allkeys-lru")
        data = samples(c.redis_snapshot(raw.replace("errorstat_OOM", "errorstat_ERRORSTATS_DISABLED")))
        self.assertEqual(data["asg_redis_maxmemory_bytes"], 0)
        self.assertEqual(data["asg_redis_noeviction"], 0)
        self.assertNotIn("asg_redis_oom_replies_total", data)

    def test_exact_read_only_command(self):
        with patch.object(c.subprocess, "run") as run:
            run.return_value.stdout = INFO.encode()
            data = samples(c.redis())
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0], [
                "docker", "--host=unix:///var/run/docker.sock", "exec", "--user", "redis",
                "docapp_redis", "redis-cli", "--raw", "INFO", "server", "clients", "memory",
                "stats", "commandstats", "errorstats"])
            self.assertEqual(run.call_args.kwargs["timeout"], 5)
            self.assertEqual(data["asg_redis_info_success"], 1)

    def test_reject_partial_or_malformed_info(self):
        for raw in ("NOAUTH", INFO.split("# Errorstats")[0], INFO.replace("used_memory:1500", ""),
                    INFO.replace("calls=5", "calls=-1"), INFO + "maxmemory:1\n",
                    INFO.replace("usec=25", "usec=nan"), INFO.replace("count=2", "count=bad")):
            with patch.object(c.subprocess, "run") as run:
                run.return_value.stdout = raw.encode()
                data = samples(c.redis())
                self.assertEqual(data["asg_redis_info_success"], 0)
                self.assertEqual(len(data), 2)

    def test_failed_collection_replaces_previous_file(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(c.subprocess, "run") as run:
            folder = Path(tmp)
            run.return_value.stdout = INFO.encode()
            c.publish(folder, "redis", c.redis())
            path = folder / "asg_redis.prom"
            self.assertIn("asg_redis_connected_clients 4", path.read_text())
            for failure in (FileNotFoundError(), subprocess.TimeoutExpired("docker", 5),
                            subprocess.CalledProcessError(1, "docker")):
                run.side_effect = failure
                c.publish(folder, "redis", c.redis())
                self.assertIn("asg_redis_info_success 0", path.read_text())
                self.assertNotIn("asg_redis_connected_clients", path.read_text())
                self.assertNotIn(b"\r", path.read_bytes())

    def test_redis_not_called_in_services_mode(self):
        with patch.object(c, "inspect_services", return_value={}), patch.object(c.subprocess, "run") as run:
            c.services()
            run.assert_not_called()
