"""Monitoring-specific read-only acquisition and pinned P3 handoff.

This module cannot start or stop containers or launch k6. A lifecycle owner
must supply the verified runtime, resolved config, marker and run folders.
"""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, fields
import http.client
import json
import os
import shutil
import time

import monitoring_contract as contract
import security_load_e2_repeat as repeat
import security_load_live_review as wp
from fresh_state_acceptance import port_open
from main_native import source_digest, verify_sources as native_sources
from resource_collector import (
    COMMAND_TIMEOUT, directory_bytes, meminfo, redis_info, stats_rows, storage, windows_sample,
)
from runtime_inspector import APPROVED_ROOT, BENCHMARK_ROOT, ROOT, Docker, approved_images, normalize
from safety_guards import APP_V3, GATEWAY_V2, MIB, NETWORK, SafetyError, gateway_identity, require
from safety_state import ResourceSample, validate_evidence_root
from security_load_handoff import USB, disk_check, idle, read_json, verify_archive, verify_sources
from security_load_qualification import validate_created
from security_load_plan import candidate


P2 = "20261206T111129Z-234bbd1f79154b47"
P2_SEAL = "0f5f4af7a068cff117ab6ea11b063271dc449c9d8d4c99f6f4d2df823c1f198f"
P3 = "20261206T112712Z-6fc553c4505a4019"
P3_RUN = "20261206T112732Z-7e8ddeee37224647"
P3_SEAL = "00f0bb42628bcdb5106889ed9c9946be15bd192056b5d0933329cf61d5dbabf4"
REPEAT_SHA = "76da08eb52188edb922b21802e70ad24da5e46d3f79c654e7d97a6f764880a19"
CONTRACT_SHA = "61b9dfdbf3846587990dbe6e4e4f6290b9107884c17eef3306e2b2c4c8e6a093"
TARGET_BYTES = 128 * 1024


def verify_p3_identity(summary, pf, owner, runtime, restored, before, p2_owner, p2_epochs, images):
    expected = {"kind": repeat.KIND, "batch_id": P3, "cell": "E2-L", "repetition": 3,
                "run_id": P3_RUN, "design_sha256": repeat.DESIGNS[3],
                "result": "ACCOUNTING_COMPLETE", "development_restoration": "PASS",
                "workload_authorized": False, "native_counts_consistent": True}
    require(all(type(summary.get(k)) is type(v) and summary[k] == v for k, v in expected.items()),
            "monitor_p3_summary")
    require(pf["predecessor_batch"] == P2 and pf["predecessor_seal"] == P2_SEAL
            and all(pf["predecessor"][k] == v for k, v in p2_owner.items())
            and pf["previous_epochs"] == p2_epochs and pf["runner_sha256"] == REPEAT_SHA
            and pf["script_sha256"] == repeat.SCRIPTS[3]
            and pf["review_adapter_sha256"] == repeat.WP_SHA
            and pf["design_sha256"] == repeat.DESIGNS[3]
            and pf["workload_authorized"] is False, "monitor_p3_chain")
    ids = owner["container_ids"]
    require(owner["run_id"] == P3_RUN and owner["owners"] == {"redis": P3_RUN, "gateway": P3_RUN}
            and owner["images"] == images and set(ids) == set(owner["started_at"]) == wp.SERVICES
            and len(set(ids.values())) == 4 and ids["db"] == wp.REFERENCE_DB, "monitor_p3_owner")
    require(runtime["run_id"] == P3_RUN and runtime["arm"] == "B"
            and runtime["workload_authorized"] is False and runtime["started_at"] == owner["started_at"]
            and set(runtime["services"]) == wp.SERVICES, "monitor_p3_runtime")
    for name, cid in ids.items():
        row = runtime["services"][name]
        require(row["container_id"] == cid and row["image_id"] == images[name], "monitor_p3_service")
    require(restored["restored"] is True and restored["scheduler"]["state"] == "Ready"
            and restored["container_ids"] == before["container_ids"] == pf["development_ids"],
            "monitor_p3_restore")
    epoch = runtime["redis_after_app"]["run_id"]
    require(isinstance(epoch, str) and len(epoch) == 40 and all(c in "0123456789abcdef" for c in epoch)
            and epoch == runtime["redis_before_app"]["run_id"] and epoch not in p2_epochs,
            "monitor_p3_epoch")
    validate_created(candidate("E2-L", 3), P3_RUN, runtime["volumes"])
    return epoch


def records(folder):
    return tuple(read_json(folder / "B" / name) for name in (
        "final-ownership.json", "runtime-acceptance.json",
    ))


def p3_archives(docker, root):
    """Authenticate P1/P2/P3 archives without asserting current runtime ownership."""
    require(repeat.sources(2) == repeat.sources(3) == REPEAT_SHA, "monitor_repeat_source")
    require(source_digest(BENCHMARK_ROOT / "harness/monitoring_contract.py") == CONTRACT_SHA,
            "monitor_contract_source")
    source_fingerprints = contract.verify_source_files(ROOT)
    native_sources()
    for base in (root, USB):
        for batch, seal in ((wp.BATCH, wp.SEAL), (P2, P2_SEAL), (P3, P3_SEAL)):
            verify_archive(base / batch, seal)
    p1, p2, p3 = (root / batch for batch in (wp.BATCH, P2, P3))
    pf1, pf2, pf3 = (read_json(f / "preflight.json") for f in (p1, p2, p3))
    verify_sources(ROOT, pf1["historical_sources"])
    for base in (root, USB):
        verify_archive(base / repeat.old.BATCH)
    env_sha = read_json(root / repeat.old.BATCH / "preflight.json")["freeze"]["private_env_sha256"]
    require(repeat.old.private_env_sha() == env_sha == pf2["private_env_sha256"]
            == pf3["private_env_sha256"], "monitor_env_changed")
    for key in ("historical_sources", "gateway_candidate", "app_candidate", "tls", "trust",
                "development_ids"):
        require(pf1[key] == pf2[key] == pf3[key], "monitor_predecessor_context")
    images = approved_images(docker, app_variant=APP_V3)
    images["gateway"] = gateway_identity(GATEWAY_V2)[1]
    prom = docker.inspect("image", "inspect", contract.PROM_REF)
    require(len(prom) == 1 and prom[0]["Id"] == contract.PROM_IMAGE
            and contract.PROM_REF in prom[0].get("RepoDigests", []), "monitor_prom_image")
    own1, rt1 = records(p1)
    epoch1 = wp.identity(read_json(p1 / "summary.json"), pf1, own1, rt1,
                         read_json(p1 / "development-restored.json"),
                         read_json(p1 / "development-before.json"), read_json(p1 / "B/design.json"),
                         read_json(p1 / "B/fixture-after.json"), images)
    epochs = list(dict.fromkeys(pf1["previous_epochs"] + [epoch1]))
    require(pf2["previous_epochs"] == epochs
            and all(pf2["predecessor"][k] == v for k, v in own1.items()), "monitor_p2_chain")
    own2, rt2 = records(p2)
    epoch2 = repeat.p2_identity(p2, pf2, own2, rt2, read_json(p2 / "development-restored.json"),
                                images, REPEAT_SHA)
    epochs.append(epoch2)
    own3, rt3 = records(p3)
    restored = read_json(p3 / "development-restored.json")
    summary = read_json(p3 / "summary.json")
    epoch3 = verify_p3_identity(summary, pf3, own3, rt3, restored,
                                read_json(p3 / "development-before.json"), own2, epochs, images)
    epochs.append(epoch3)
    require(rt3["fixture"] == read_json(p3 / "B/fixture-after.json") == rt2["fixture"] == rt1["fixture"],
            "monitor_fixture_changed")
    replay = repeat.closure_report(p3, P3_RUN, 3)
    require(repeat.accounting_complete(replay) and replay == read_json(p3 / "replay-v2.json")
            and replay["accounting"]["groups"] == summary["groups"], "monitor_p3_replay")
    audit = read_json(p3 / "B/audit-source-receipt.json")
    require(audit["run_id"] == P3_RUN and audit["container_id"] == own3["container_ids"]["gateway"]
            and audit["volume"] == rt3["volumes"]["gateway_audit"]["Name"]
            and audit["source_path"] == wp.AUDIT_PATH and audit["raw_exported"] is False
            and audit["state"] == summary["audit_source_state"] == "EMPTY" and audit["bytes"] == 0
            and audit["sha256"] == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "monitor_p3_audit")
    for name, cid in own3["container_ids"].items():
        require(read_json(p3 / "B" / f"owned-start-{name}.json") == {
            "service": name, "container_id": cid, "image_id": images[name],
        }, "monitor_p3_journal")
    require(len(epochs) == len(set(epochs)), "monitor_epoch_inventory")
    return {"owner": own3, "runtime": rt3, "restored": restored, "preflight": pf3,
            "epochs": epochs, "source_fingerprints_lf": source_fingerprints}


def p3_handoff(docker, root):
    """Historical admission: P3 must still be the current owner."""
    chain = p3_archives(docker, root)
    current = wp.current_owner(docker, chain["owner"], chain["runtime"],
                               chain["restored"], chain["preflight"])
    require(not port_open(19090), "monitor_prom_port_open")
    return {"kind": "monitor_p3_readonly_handoff", "batch_id": P3, "run_id": P3_RUN,
            "seal_sha256": P3_SEAL, "archives_verified": True, "runtime_owner_verified": True,
            "development_ready": current["development_ready"], "owner": current,
            "previous_epoch_count": len(chain["epochs"]),
            "source_fingerprints_lf": chain["source_fingerprints_lf"],
            "workload_authorized": False, "monitoring_overhead_evaluated": False}


def target_payload():
    """Read fixed loopback monitoring API, bounded response, no redirect handling."""
    conn = http.client.HTTPConnection("127.0.0.1", 19090, timeout=COMMAND_TIMEOUT)
    try:
        conn.request("GET", "/api/v1/targets?state=active", headers={"Accept": "application/json"})
        response = conn.getresponse()
        require(response.status == 200, "monitor_api_http")
        raw = response.read(TARGET_BYTES + 1)
        require(len(raw) <= TARGET_BYTES, "monitor_api_budget")
        return json.loads(raw), time.time()
    finally:
        conn.close()


class MonitoringCollector:
    """Watchdog-compatible acquisition for an independently owned live B treatment."""

    def __init__(self, adapter, run_id, config, running, epoch, folder, treatment, prom_volume=None):
        self.adapter, self.run_id, self.config = adapter, run_id, config
        self.running, self.epoch, self.folder = running, epoch, folder
        self.treatment, self.prom_volume = treatment, prom_volume
        require(set(running) == contract.expected_names(treatment), "monitor_collector_inventory")
        require((prom_volume is not None) == (treatment == "ON"), "monitor_collector_volume")
        self.ids = {n: row["Id"] for n, row in running.items()}
        self.started_at = {n: row["State"]["StartedAt"] for n, row in running.items()}
        self.previous_size = None
        self.growth_bytes = 0
        docker = adapter.docker
        self.total_memory = int(docker.call("info", "--format", "{{.MemTotal}}").strip())
        self.cpu_count = int(docker.call("info", "--format", "{{.NCPU}}").strip())
        require(self.total_memory == contract.design()["vm_total_bytes"]
                and self.cpu_count == contract.design()["vm_cpus"], "monitor_capacity")

    def verify_runtime(self):
        self.adapter.marker.verify()
        docker = self.adapter.docker

        def ids_snapshot():
            return docker.call("ps", "-aq", "--no-trunc", timeout=COMMAND_TIMEOUT).splitlines()

        def inventory():
            ids = ids_snapshot()
            require(ids and len(ids) == len(set(ids)) and all(
                len(cid) == 64 and all(c in "0123456789abcdef" for c in cid) for cid in ids
            ), "monitor_inventory_ids")
            rows = json.loads(docker.call("container", "inspect", *ids, timeout=COMMAND_TIMEOUT))
            require(len(rows) == len(ids) and {r["Id"] for r in rows} == set(ids)
                    and set(ids_snapshot()) == set(ids), "monitor_inventory_changed")
            return rows

        volume = self.prom_volume
        # Independent read-only checks: keep both inventory fences and all predicates.
        with ThreadPoolExecutor(max_workers=6) as pool:
            inv = pool.submit(inventory)
            net = pool.submit(docker.call, "network", "inspect", NETWORK, timeout=COMMAND_TIMEOUT)
            ports = {p: pool.submit(port_open, p) for p in (18443, 18000, 19090)}
            vol = (pool.submit(docker.call, "volume", "inspect", volume["Name"],
                               timeout=COMMAND_TIMEOUT) if volume is not None else None)
            rows = inv.result()
            networks = json.loads(net.result())
            require(len(networks) == 1, "monitor_network_inventory")
            require(ports[18443].result() and not ports[18000].result()
                    and ports[19090].result() == (self.treatment == "ON"), "monitor_port_state")
            if vol is not None:
                require(json.loads(vol.result()) == [volume], "monitor_tsdb_metadata_changed")
        contract.validate_inventory(
            rows, networks[0], self.config, self.adapter.images, self.run_id, self.treatment,
            self.ids, self.started_at, tls_directory=self.adapter.tls_directory_for("B"),
            config_source=ROOT / "prometheus/prometheus.yml", inventory_complete=True,
            opposing_port_closed=True, host_binding_verified=True, prom_volume=volume,
        )
        for name, cid in self.ids.items():
            row = next(r for r in rows if r["Id"] == cid)
            actual, baseline = normalize(row), normalize(self.running[name])
            if actual != baseline:
                changed = [f.name for f in fields(actual) if getattr(actual, f.name) != getattr(baseline, f.name)]
                raise SafetyError(f"monitor_runtime_changed:{name}:{','.join(changed)}")
        self.adapter.marker.verify()

    def collect(self, pid=None):
        begin = time.monotonic()
        self.adapter.marker.verify()
        docker = self.adapter.docker
        timings = {}

        def measured(name, function, *args, **kwargs):
            started = time.monotonic()
            try:
                return function(*args, **kwargs)
            finally:
                timings[name] = time.monotonic() - started

        # Read-only acquisition uses fixed owned IDs. No sample is accepted before
        # the complete runtime predicate, including both inventory fences, passes.
        with ThreadPoolExecutor(max_workers=9) as pool:
            win = pool.submit(measured, "windows", windows_sample, pid)
            identity = pool.submit(measured, "runtime", self.verify_runtime)
            vm = pool.submit(measured, "vm", docker.call, "exec", self.ids["redis"], "cat", "/proc/meminfo",
                             timeout=COMMAND_TIMEOUT)
            info = pool.submit(measured, "redis", docker.call, "exec", self.ids["redis"], "redis-cli", "INFO",
                               timeout=COMMAND_TIMEOUT)
            disk = pool.submit(measured, "redis_storage", storage, docker, self.ids["redis"], ("/data",))
            gw = pool.submit(measured, "gateway_storage", storage, docker, self.ids["gateway"],
                             ("/usr/local/openresty/nginx/logs", "/var/log/asg-audit"))
            stats = pool.submit(measured, "docker_stats", docker.call, "stats", "--no-stream", "--no-trunc", "--format",
                                "{{json .}}", *self.ids.values(), timeout=COMMAND_TIMEOUT)
            prom = target = None
            if self.treatment == "ON":
                prom = pool.submit(measured, "prom_storage", storage, docker, self.ids["prometheus"], ("/prometheus",))
                target = pool.submit(measured, "target_api", target_payload)
            w = win.result()
            require(w["scheduler_state"] == "Disabled", "scheduler_state_changed")
            available = meminfo(vm.result(), self.total_memory)
            redis = redis_info(info.result(), self.epoch)
            free, size = disk.result()
            gw_free, gw_size = gw.result()
            free, size = min(free, gw_free), size + gw_size
            prom_size, observation = None, None
            if prom is not None:
                prom_free, prom_size = prom.result()
                free, size = min(free, prom_free), size + prom_size
                payload, acquired = target.result()
                observation = contract.scrape_observation(
                    payload, acquired_at=acquired,
                    epoch_start=contract.epoch_seconds(self.started_at["prometheus"]),
                )
            docker_stats = stats_rows(stats.result(), self.ids.values())
            identity.result()
        live_ids = measured("final_running_ids", docker.call, "ps", "-q", "--no-trunc",
                            timeout=COMMAND_TIMEOUT).splitlines()
        require(len(live_ids) == len(self.ids) and set(live_ids) == set(self.ids.values()),
                "monitor_final_running_inventory")
        self.adapter.marker.verify()
        if self.previous_size is not None:
            self.growth_bytes += max(0, size - self.previous_size)
        self.previous_size = size
        accounting_begin = time.monotonic()
        c_free = shutil.disk_usage("C:/").free
        d_free = shutil.disk_usage(self.adapter.marker.root).free
        sample = ResourceSample(begin, w["available_mib"] * MIB, available, min(free, c_free), d_free,
                                redis["used_memory"], redis["maxmemory"], directory_bytes(self.folder),
                                self.growth_bytes, directory_bytes(self.adapter.directory),
                                True, True, True, True, True,
                                os.path.lexists(self.adapter.marker.root / "STOP-PILOT"))
        timings["accounting"] = time.monotonic() - accounting_begin
        self.adapter.marker.verify()
        detail = {"monotonic": begin, "utc_epoch_s": time.time(), "duration_s": time.monotonic() - begin,
                  "policy_sample": asdict(sample), "windows": w, "redis": redis,
                  "docker_stats": docker_stats, "lab_tree_bytes": size, "vm_disk_free": free,
                  "vm_total_bytes": self.total_memory, "vm_cpus": self.cpu_count,
                  "windows_c_free_bytes": c_free, "windows_d_free_bytes": d_free,
                  "treatment": self.treatment, "prometheus_storage_bytes": prom_size,
                  "scrape_observation": observation, "component_duration_s": timings,
                  "acquisition_contract": "MON-ACQUISITION-v2"}
        return sample, detail


def main():
    try:
        require(os.name == "nt", "monitor_windows_only")
        root = validate_evidence_root(APPROVED_ROOT, ROOT, APPROVED_ROOT)
        idle(root)
        disk_check(root)
        result = p3_handoff(Docker(), root)
        idle(root)
        print(json.dumps(result, indent=2, allow_nan=False))
        return 0
    except (SafetyError, OSError, ValueError, KeyError, TypeError) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, SafetyError) else type(exc).__name__))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
