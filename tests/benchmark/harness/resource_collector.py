"""Candidate five-second resource sampler and owned-process watchdog for E1 only."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, fields
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

from fresh_state_acceptance import benchmark_rows, validate_service
from runtime_inspector import normalize
from safety_guards import MIB, GIB, SafetyError, require
from safety_state import ResourcePolicy

CADENCE = 5
COMMAND_TIMEOUT = 5
WINDOWS_PREFLIGHT_TIMEOUT = 15
ORIGINAL_VM_TOTAL = 4107382784
REBOOT_VM_TOTAL = 4107378688
CAPACITY_REVISION = {
    "kind": "e1_capacity_revision_20261206",
    "original_vm_total_bytes": ORIGINAL_VM_TOTAL,
    "vm_total_bytes": REBOOT_VM_TOTAL,
    "vm_cpus": 2,
    "reason": "post_reboot_memtotal_minus_4096_bytes",
}


def expected_vm_total(adapter, plan):
    """Historical runs retain the original exact capacity contract."""
    freeze = adapter.evidence.get("freeze", {})
    revision = freeze.get("capacity_revision")
    if revision is None:
        return ORIGINAL_VM_TOTAL
    require(revision == CAPACITY_REVISION and plan.purpose == "main"
            and freeze.get("kind") == "e1_segment_freeze"
            and freeze.get("segment", {}).get("sequence") in (
                [["L1-P3", "A"], ["L1-P3", "B"]],
                [["L2-P3", "B"], ["L2-P3", "A"]],
            ), "capacity_revision_scope")
    return REBOOT_VM_TOTAL


def _windows_sample(pid, timeout):
    process_id = 0 if pid is None else int(pid)
    script = f'''
$ErrorActionPreference = 'Stop'
$m = Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory
$c = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'"
$tasks = @(Get-ScheduledTask -TaskName "ASG-Local-LogLifecycle")
if ($tasks.Count -ne 1) {{ throw 'scheduler inventory' }}
$p = $null
if ({process_id} -gt 0) {{ $p = Get-Process -Id {process_id} -ErrorAction SilentlyContinue }}
[pscustomobject]@{{available_mib=[long]$m.AvailableMBytes; cpu_percent=[int]$c.PercentProcessorTime;
  generator_cpu_seconds=$p.CPU; generator_rss_bytes=$p.WorkingSet64;
  scheduler_state=([string]$tasks[0].State)}} | ConvertTo-Json -Compress
'''
    started = time.monotonic()
    result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                            capture_output=True, text=True, timeout=timeout, check=False)
    elapsed_ms = round((time.monotonic() - started) * 1000)
    require(result.returncode == 0, "windows_sample_failed")
    data = json.loads(result.stdout)
    require(type(data["available_mib"]) is int and data["available_mib"] >= 0
            and type(data["cpu_percent"]) is int and 0 <= data["cpu_percent"] <= 100,
            "windows_sample_schema")
    data["sample_duration_ms"] = elapsed_ms
    data["sample_timeout_s"] = timeout
    return data


def windows_sample(pid=None):
    """Live sampler: retain the original bounded command and missing-sample policy."""
    return _windows_sample(pid, COMMAND_TIMEOUT)


def windows_preflight_sample():
    """Only for admission checks before k6 workload; never called by the watchdog."""
    try:
        return _windows_sample(None, WINDOWS_PREFLIGHT_TIMEOUT)
    except subprocess.TimeoutExpired as exc:
        raise SafetyError("windows_preflight_timeout") from exc


def meminfo(text, expected_total):
    fields = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if sep and key in {"MemTotal", "MemAvailable"}:
            words = value.split()
            require(len(words) == 2 and words[1] == "kB" and words[0].isdigit(), "vm_memory_units")
            fields[key] = int(words[0]) * 1024
    require(set(fields) == {"MemTotal", "MemAvailable"} and fields["MemTotal"] == expected_total
            and 0 <= fields["MemAvailable"] <= expected_total, "vm_memory_scope_mismatch")
    return fields["MemAvailable"]


def redis_info(text, epoch):
    fields = dict(line.split(":", 1) for line in text.splitlines() if ":" in line and not line.startswith("#"))
    keys = ("used_memory", "used_memory_rss", "used_memory_peak", "maxmemory", "evicted_keys",
            "total_commands_processed", "instantaneous_ops_per_sec", "rejected_connections",
            "total_error_replies", "loading", "aof_enabled", "aof_pending_bio_fsync",
            "aof_delayed_fsync", "aof_rewrite_in_progress")
    result = {key: int(fields[key]) for key in keys}
    require(all(v >= 0 for v in result.values()) and fields["run_id"] == epoch, "redis_sample_identity")
    require(result["loading"] == 0 and result["aof_enabled"] == 1
            and fields["aof_last_write_status"] == "ok" and fields["aof_last_bgrewrite_status"] == "ok"
            and fields["maxmemory_policy"] == "noeviction", "redis_persistence_or_policy")
    return result


def directory_bytes(path):
    total = 0
    from safety_state import _safe_existing_directory

    root = _safe_existing_directory(path)

    def walk_error(exc):
        raise exc

    for parent, dirs, files in os.walk(root, followlinks=False, onerror=walk_error):
        for name in [*dirs, *files]:
            p = Path(parent) / name
            info = p.lstat()
            require(not p.is_symlink() and not getattr(info, "st_file_attributes", 0) & 0x400,
                    "evidence_path_changed")
            if name in files:
                require(p.is_file(), "evidence_file_invalid")
                total += info.st_size
    return total


def storage_output(text, count):
    lines = text.splitlines()
    require(len(lines) >= count + 2 and lines[count + 1] == "ASG_FILE_SIZES", "storage_sample_shape")
    free = min(int(line.split()[3]) * 1024 for line in lines[1:count + 1])
    sizes = [int(line) for line in lines[count + 2:]]
    require(free >= 5 * GIB and all(n >= 0 for n in sizes), "vm_disk_floor")
    return free, sum(sizes)


def storage(docker, row_id, paths):
    # Paths are fixed internal lab directories, never user-controlled shell input.
    joined = " ".join(paths)
    cmd = "df -Pk " + joined + "; echo ASG_FILE_SIZES; find " + joined + " -type f -exec stat -c %s {} +"
    return storage_output(docker.call("exec", row_id, "sh", "-ec", cmd, timeout=COMMAND_TIMEOUT), len(paths))


def stats_rows(text, ids):
    rows = [json.loads(line) for line in text.splitlines() if line.strip()]
    require(len(rows) == len(ids) and {r["ID"] for r in rows} == set(ids), "container_stats_identity")
    for r in rows:
        require(r["CPUPerc"].endswith("%") and "/" in r["MemUsage"], "container_stats_shape")
    return [{k: r[k] for k in ("ID", "CPUPerc", "MemUsage", "MemPerc", "BlockIO", "NetIO", "PIDs")}
            for r in rows]


class ResourceCollector:
    def __init__(self, adapter, plan, run_id, config, running, epoch, folder):
        self.adapter, self.plan, self.run_id = adapter, plan, run_id
        self.config, self.running, self.epoch, self.folder = config, running, epoch, folder
        self.ids = {n: row["Id"] for n, row in running.items()}
        self.baseline = None
        self.previous_size = None
        self.growth_bytes = 0
        self.total_memory = int(adapter.docker.call("info", "--format", "{{.MemTotal}}").strip())
        self.cpu_count = int(adapter.docker.call("info", "--format", "{{.NCPU}}").strip())
        require(self.total_memory == expected_vm_total(adapter, plan)
                and self.cpu_count == 2, "docker_capacity_changed")

    def collect(self, pid=None):
        from safety_state import ResourceSample

        begin = time.monotonic()
        docker = self.adapter.docker
        self.adapter.marker.verify()
        # Independent bounded read-only commands; no Redis writes or workload requests.
        with ThreadPoolExecutor(max_workers=6) as pool:
            win = pool.submit(windows_sample, pid)
            vm = pool.submit(docker.call, "exec", self.ids["redis"], "cat", "/proc/meminfo",
                             timeout=COMMAND_TIMEOUT)
            info = pool.submit(docker.call, "exec", self.ids["redis"], "redis-cli", "INFO",
                               timeout=COMMAND_TIMEOUT)
            files = pool.submit(storage, docker, self.ids["redis"], ("/data",))
            stats = pool.submit(docker.call, "stats", "--no-stream", "--no-trunc", "--format", "{{json .}}",
                                *self.ids.values(), timeout=COMMAND_TIMEOUT)
            gw = None
            if "gateway" in self.ids:
                gw = pool.submit(storage, docker, self.ids["gateway"],
                                 ("/usr/local/openresty/nginx/logs", "/var/log/asg-audit"))
            w = win.result()
            require(w["scheduler_state"] == "Disabled", "scheduler_state_changed")
            available = meminfo(vm.result(), self.total_memory)
            redis = redis_info(info.result(), self.epoch)
            free, size = files.result()
            if gw:
                gw_free, gw_size = gw.result()
                free, size = min(free, gw_free), size + gw_size
            docker_stats = stats_rows(stats.result(), self.ids.values())
        # Compare exact container identity and health, not just service names.
        current_ids = docker.call("ps", "-q", "--no-trunc", timeout=COMMAND_TIMEOUT).splitlines()
        require(set(current_ids) == set(self.ids.values()), "runtime_membership_changed")
        rows = json.loads(docker.call("container", "inspect", *current_ids, timeout=COMMAND_TIMEOUT))
        services = benchmark_rows(rows)
        require(set(services) == set(self.ids), "resource_service_inventory")
        for name, row in services.items():
            require(row["Id"] == self.ids[name] and row["State"]["StartedAt"] ==
                    self.running[name]["State"]["StartedAt"], "resource_service_identity")
            validate_service(row, name, self.plan.arm, self.run_id, self.adapter.images, self.config[name],
                             running=True, tls_directory=self.adapter.tls_directory_for(self.plan.arm),
                             gateway_variant=self.adapter.gateway_variant,
                             app_variant=self.adapter.app_variant)
            observed, baseline = normalize(row), normalize(self.running[name])
            if observed != baseline:
                changed = [f.name for f in fields(observed)
                           if getattr(observed, f.name) != getattr(baseline, f.name)]
                raise SafetyError(f"resource_runtime_changed:{name}:{','.join(changed)}")
        self.adapter.marker.verify()
        if self.baseline is None:
            self.baseline = size
        if self.previous_size is not None:
            self.growth_bytes += max(0, size - self.previous_size)
        self.previous_size = size
        growth = self.growth_bytes
        c_free = shutil.disk_usage("C:/").free
        d_free = shutil.disk_usage(self.adapter.marker.root).free
        sample = ResourceSample(begin, w["available_mib"] * MIB, available, min(free, c_free), d_free,
                                redis["used_memory"], redis["maxmemory"], directory_bytes(self.folder),
                                growth, directory_bytes(self.adapter.directory), True, True, True, True, True,
                                os.path.lexists(self.adapter.marker.root / "STOP-PILOT"))
        return sample, {"monotonic": begin, "utc_epoch_s": time.time(), "duration_s": time.monotonic() - begin,
                        "policy_sample": asdict(sample), "windows": w, "redis": redis,
                        "docker_stats": docker_stats, "lab_tree_bytes": size, "vm_disk_free": free,
                        "vm_total_bytes": self.total_memory, "vm_cpus": self.cpu_count,
                        "windows_c_free_bytes": c_free, "windows_d_free_bytes": d_free}


class Watchdog:
    """Only supervises the Popen handle it launched; no name-based process termination."""
    def __init__(self, collector, output, *, clock=time.monotonic, sleep=time.sleep):
        self.collector, self.output, self.clock, self.sleep = collector, output, clock, sleep
        self.policy = ResourcePolicy()

    def record(self, row):
        self.output.write(json.dumps(row, allow_nan=False, sort_keys=True) + "\n")
        self.output.flush()

    def accept_sample(self, phase, sample, detail, now):
        try:
            if self.policy.last_timestamp is None:
                self.policy.preflight(sample, now)
                warnings = ()
            else:
                warnings = self.policy.observe(sample, now)
        except SafetyError:
            self.record({"phase": phase, "policy_rejected": True, **detail})
            raise
        self.record({"phase": phase, "warnings": warnings, **detail})

    def run_phase(self, phase, seconds, process=None):
        end = self.clock() + seconds
        next_sample = self.clock()
        pool = ThreadPoolExecutor(max_workers=1)
        pending = None
        try:
            while True:
                now = self.clock()
                if self.policy.last_timestamp is not None:
                    self.policy.check_freshness(now)
                self.collector.adapter.marker.verify()
                require(not os.path.lexists(self.collector.adapter.marker.root / "STOP-PILOT"), "operator_stop")
                if pending is not None and pending.done():
                    try:
                        sample, detail = pending.result()
                    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
                        self.record({"phase": phase, "missing": type(exc).__name__, "monotonic": now})
                        self.policy.missing_sample(now)
                    else:
                        self.accept_sample(phase, sample, detail, now)
                    pending = None
                if process is not None and process.poll() is not None:
                    require(process.returncode == 0, "generator_nonzero_exit")
                    break
                if now >= end:
                    require(process is None, "generator_watchdog_timeout")
                    break
                if pending is None and now >= next_sample:
                    pending = pool.submit(self.collector.collect, process.pid if process is not None else None)
                    next_sample = now + CADENCE
                # A missing first sample must not leave idle preflight waiting indefinitely.
                if self.policy.last_timestamp is None:
                    require(now < end - seconds + 15, "initial_resource_sample_timeout")
                self.sleep(.2)
            require(self.policy.last_timestamp is not None, "resource_preflight_missing")
            if pending is not None:
                sample, detail = pending.result(timeout=10)
                now = self.clock()
                self.accept_sample(phase, sample, detail, now)
        except BaseException:
            if process is not None and process.poll() is None:
                process.kill()
                process.wait(timeout=10)
            raise
        finally:
            pool.shutdown(wait=True, cancel_futures=True)
