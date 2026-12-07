"""Offline regression for WP4; no Docker, k6 or HTTP operations."""

from copy import deepcopy
from datetime import datetime, timezone
import unittest

import monitoring_contract as m
from main_plan import selected_pair
from safety_guards import (
    APP_V3_COMMAND, APP_V3_ID, APP_V3_REF, GATEWAY_V2_ID, GATEWAY_V2_REF,
    IMAGE_REFS, NETWORK, PROJECT, TLS_TARGET, SafetyError, volume_name,
)


RUN = "20261206T120000Z-0123456789abcdef"
OTHER = "20261206T121000Z-0123456789abcdef"
CONFIG_SOURCE = "D:/Projects/Adaptive-Security-Gateway/prometheus/prometheus.yml"
TLS_SOURCE = "D:/ASG-Benchmark/tls/server"


def mount(kind, name, target, rw, source=None):
    return {"Type": kind, "Name": name, "Destination": target, "RW": rw,
            "Source": source or "/var/lib/docker/volumes/" + name + "/_data"}


def fixture(on=True):
    names = ["db", "redis", "app", "gateway"] + (["prometheus"] if on else [])
    images = {"db": IMAGE_REFS["db"].split("@")[1], "redis": IMAGE_REFS["redis"].split("@")[1],
              "app": APP_V3_ID, "gateway": GATEWAY_V2_ID, "prometheus": m.PROM_IMAGE}
    refs = {**IMAGE_REFS, "app": APP_V3_REF, "gateway": GATEWAY_V2_REF, "prometheus": m.PROM_REF}
    vol = {"Name": volume_name(RUN, "prometheus"), "Driver": "local", "Scope": "local", "Options": {},
           "Labels": {"com.docker.compose.project": PROJECT, "com.docker.compose.volume": "prometheus_data",
                      "asg.benchmark.run_id": RUN, "asg.benchmark.purpose": "prometheus"}}
    vol["Mountpoint"] = "/var/lib/docker/volumes/" + vol["Name"] + "/_data"
    mounts = {"db": [mount("volume", PROJECT + "_mysql_data", "/var/lib/mysql", True)],
              "redis": [mount("volume", volume_name(RUN, "redis"), "/data", True)], "app": [],
              "gateway": [mount("volume", volume_name(RUN, "gateway_logs"),
                                "/usr/local/openresty/nginx/logs", True),
                          mount("volume", volume_name(RUN, "gateway_audit"), "/var/log/asg-audit", True),
                          mount("bind", "", TLS_TARGET, False, TLS_SOURCE)],
              "prometheus": [mount("bind", "", "/etc/prometheus/prometheus.yml", False, CONFIG_SOURCE),
                             mount("volume", vol["Name"], "/prometheus", True)]}
    rows, configs, ids, started = [], {}, {}, {}
    for i, name in enumerate(names, 1):
        cid = str(i) * 64
        ids[name] = cid
        started[name] = "2026-12-06T12:00:00Z"
        bindings = {"443/tcp": [{"HostIp": "127.0.0.1", "HostPort": "18443"}]} if name == "gateway" else {}
        if name == "prometheus":
            bindings = {"9090/tcp": [{"HostIp": "127.0.0.1", "HostPort": "19090"}]}
        cmd = list(APP_V3_COMMAND) if name == "app" else ["redis-server"] if name == "redis" else None
        if name == "prometheus":
            cmd = m.COMMAND.copy()
        env = {} if name == "redis" else {"SYNTHETIC": "test"}
        configs[name] = {"environment": env, "command": cmd}
        aliases = [name, "docapp_django"] if name == "app" else [name]
        if name == "gateway":
            aliases.append("openresty_gateway")
        row = {"Id": cid, "Image": images[name], "RestartCount": 0, "Mounts": mounts[name],
               "Config": {"Image": refs[name], "Cmd": cmd, "Env": [f"{k}={v}" for k, v in env.items()],
                          "Labels": {"com.docker.compose.project": PROJECT, "com.docker.compose.service": name}},
               "State": {"Status": "running", "Running": True, "OOMKilled": False,
                         "StartedAt": started[name], "ExitCode": 0},
               "NetworkSettings": {"Ports": bindings, "Networks": {NETWORK: {"Aliases": aliases}}},
               "HostConfig": {"NetworkMode": NETWORK, "Privileged": False, "PortBindings": bindings,
                              "RestartPolicy": {"Name": "no"},
                              "LogConfig": {"Type": "json-file", "Config": {"max-size": "20m", "max-file": "5"}}}}
        if name != "prometheus":
            row["State"]["Health"] = {"Status": "healthy"}
        rows.append(row)
    network = {"Name": NETWORK, "Driver": "bridge", "Labels": {"com.docker.compose.project": PROJECT,
               "com.docker.compose.network": "lab"}, "Containers": {cid: {} for cid in ids.values()}}
    return {"rows": rows, "network": network, "config": configs, "images": images, "run_id": RUN,
            "treatment": "ON" if on else "OFF", "ids": ids, "started_at": started,
            "tls_directory": TLS_SOURCE, "config_source": CONFIG_SOURCE, "inventory_complete": True,
            "opposing_port_closed": True, "host_binding_verified": True, "prom_volume": vol if on else None}


def target(t):
    return {"status": "success", "data": {"activeTargets": [{"labels": {"job": m.JOB, "instance": m.TARGET},
            "scrapeUrl": "http://" + m.TARGET + "/metrics", "scrapePool": m.JOB,
            "health": "up", "lastError": "", "lastScrape": datetime.fromtimestamp(t, timezone.utc).isoformat(),
            "lastScrapeDuration": 0.02}], "droppedTargets": []}}


def pair_runs(pair_id="MON-P1"):
    pair = next(p for p in m.design()["pairs"] if p["pair_id"] == pair_id)
    common = {"pair_id": pair_id, "schedule_sha256": pair["schedule_sha256"], "accounting_complete": True,
              "full_offered_load": True, "runtime_verified": True, "resource_samples_valid": True,
              "measurement_scheduled": 120, "measurement_successful": 120, "matched_context": {"fixture": "test"},
              "latency_ms": {"mean": 40, "p50": 35, "p95": 80, "p99": 150},
              "services": {n: {"cpu_mean": 1, "ram_mean_mib": 10} for n in m.CORE}}
    off, on = deepcopy(common), deepcopy(common)
    off.update(treatment="OFF", run_id=RUN, scrape_coverage_minimum_met=None)
    on.update(treatment="ON", run_id=OTHER, scrape_coverage_minimum_met=True)
    on["services"]["prometheus"] = {"cpu_mean": 2, "ram_mean_mib": 25}
    on["latency_ms"]["mean"] = 42
    for i, t in enumerate(pair["order"]):
        r = off if t == "OFF" else on
        r.update(start_s=100 + i * 300, end_s=300 + i * 300)
    return off, on


class RuntimeTests(unittest.TestCase):
    def test_fresh_volume(self):
        spec = m.validate_fresh_volume(RUN, set(), set(), inventory_complete=True)
        self.assertEqual(spec["name"], volume_name(RUN, "prometheus"))
        with self.assertRaises(SafetyError):
            m.validate_fresh_volume(RUN, {spec["name"]}, set(), inventory_complete=True)
        with self.assertRaises(SafetyError):
            m.validate_fresh_volume(RUN, set(), {spec["name"]}, inventory_complete=True)

    def test_off(self):
        self.assertEqual(m.validate_inventory(**fixture(False))["treatment"], "OFF")

    def test_on(self):
        self.assertEqual(len(m.validate_inventory(**fixture())["container_ids"]), 5)

    def test_foreign(self):
        f = fixture()
        f["rows"][-1]["Config"]["Labels"]["com.docker.compose.project"] = "dev"
        with self.assertRaises(SafetyError):
            m.validate_inventory(**f)

    def test_wrong_image(self):
        f = fixture()
        f["rows"][-1]["Image"] = "sha256:" + "a" * 64
        with self.assertRaises(SafetyError):
            m.validate_inventory(**f)

    def test_wrong_epoch(self):
        f = fixture()
        f["rows"][-1]["State"]["StartedAt"] = "changed"
        with self.assertRaises(SafetyError):
            m.validate_inventory(**f)

    def test_wrong_mount(self):
        f = fixture()
        f["rows"][-1]["Mounts"][0]["RW"] = True
        with self.assertRaises(SafetyError):
            m.validate_inventory(**f)

    def test_wrong_volume_owner(self):
        f = fixture()
        f["prom_volume"]["Labels"]["asg.benchmark.run_id"] = OTHER
        with self.assertRaises(SafetyError):
            m.validate_inventory(**f)

    def test_unexpected_attachment(self):
        f = fixture()
        stopped = deepcopy(f["rows"][-1])
        stopped["Id"] = "f" * 64
        stopped["State"]["Running"] = False
        f["rows"].append(stopped)
        with self.assertRaises(SafetyError):
            m.validate_inventory(**f)

    def test_wrong_port(self):
        f = fixture()
        f["rows"][-1]["HostConfig"]["PortBindings"]["9090/tcp"][0]["HostIp"] = "0.0.0.0"
        with self.assertRaises(SafetyError):
            m.validate_inventory(**f)

    def test_missing_core(self):
        f = fixture()
        f["rows"].pop(0)
        with self.assertRaises(SafetyError):
            m.validate_inventory(**f)

    def test_incomplete_inventory(self):
        f = fixture()
        f["inventory_complete"] = False
        with self.assertRaises(SafetyError):
            m.validate_inventory(**f)

    def test_network_membership(self):
        f = fixture()
        f["network"]["Containers"]["f" * 64] = {}
        with self.assertRaises(SafetyError):
            m.validate_inventory(**f)


class ScrapeTests(unittest.TestCase):
    def test_target(self):
        self.assertEqual(m.scrape_observation(target(100), acquired_at=101, epoch_start=90)["scrape_s"], 100)

    def test_wrong_target(self):
        p = target(100)
        p["data"]["activeTargets"][0]["scrapeUrl"] = "http://other/metrics"
        with self.assertRaises(SafetyError):
            m.scrape_observation(p, acquired_at=101, epoch_start=90)

    def test_stale(self):
        with self.assertRaises(SafetyError):
            m.scrape_observation(target(100), acquired_at=121, epoch_start=90)

    def test_failed(self):
        p = target(100)
        p["data"]["activeTargets"][0]["health"] = "down"
        with self.assertRaises(SafetyError):
            m.scrape_observation(p, acquired_at=101, epoch_start=90)

    def test_coverage(self):
        rows = [m.scrape_observation(target(t), acquired_at=t+1, epoch_start=80) for t in range(90, 241, 15)]
        r = m.scrape_coverage(rows, measurement_start=100, measurement_end=220, drain_end=225)
        self.assertTrue(r["coverage_minimum_met"])
        self.assertFalse(r["continuous_scrape_coverage_verified"])

    def test_gap_and_duplicate(self):
        rows = [m.scrape_observation(target(t), acquired_at=t+1, epoch_start=80) for t in (90, 105, 105, 240)]
        r = m.scrape_coverage(rows, measurement_start=100, measurement_end=220, drain_end=225)
        self.assertFalse(r["coverage_minimum_met"])
        self.assertEqual(r["measurement_distinct_scrapes"], 1)

    def test_missing_post_drain(self):
        rows = [m.scrape_observation(target(t), acquired_at=t+1, epoch_start=80) for t in range(90, 226, 15)]
        self.assertFalse(m.scrape_coverage(rows, measurement_start=100, measurement_end=220,
                                          drain_end=226)["coverage_minimum_met"])


class PairTests(unittest.TestCase):
    def test_design(self):
        d = m.design()
        self.assertEqual(d["warmup_slots"] + d["measurement_slots"], 1080)
        self.assertFalse(d["workload_authorized"])
        self.assertEqual([p["schedule_sha256"] for p in d["pairs"]],
                         [selected_pair(f"L2-P{i}")["schedule_sha256"] for i in range(1, 4)])

    def test_pair(self):
        off, on = pair_runs()
        result = m.pair_summary("MON-P1", off, on)
        self.assertEqual(result["latency_on_minus_off_ms"]["mean"], 2)
        self.assertEqual(result["cpu_on_minus_off_docker_pct"], 2)
        self.assertEqual(result["ram_on_minus_off_mib"], 25)

    def test_order(self):
        off, on = pair_runs()
        on["start_s"] = off["start_s"]
        with self.assertRaises(SafetyError):
            m.pair_summary("MON-P1", off, on)

    def test_different_context(self):
        off, on = pair_runs()
        on["matched_context"] = {"fixture": "changed"}
        with self.assertRaises(SafetyError):
            m.pair_summary("MON-P1", off, on)

    def test_missing_scrape(self):
        off, on = pair_runs()
        on["scrape_coverage_minimum_met"] = False
        with self.assertRaises(SafetyError):
            m.pair_summary("MON-P1", off, on)

    def test_adverse_latency_not_comparable(self):
        off, on = pair_runs()
        on["measurement_successful"] = 119
        r = m.pair_summary("MON-P1", off, on)
        self.assertIsNone(r["latency_on_minus_off_ms"]["mean"])
        self.assertAlmostEqual(r["goodput_on_minus_off_rps"], -1/120)

    def test_aggregate(self):
        rows = [m.pair_summary(f"MON-P{i}", *pair_runs(f"MON-P{i}")) for i in range(1, 4)]
        self.assertEqual(m.aggregate_pairs(rows)["statistics"]["latency_mean"]["median"], 2)
        with self.assertRaises(SafetyError):
            m.aggregate_pairs(rows[:2])


if __name__ == "__main__":
    unittest.main()
