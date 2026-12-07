"""One sequential E1 L2 pilot pair; explicit approval, fixed local targets, no retry."""

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import time

from app_candidate import verify_app_candidate
from evidence_manifest import process_client_evidence, seal, verify_seal
from e1_evidence import PHASES, json_lines, metric_counts, trace
from pilot_recovery import (
    FAILED_A, FAILED_BATCH, FAILED_EPOCH, archive_recovered, recovered_a,
    validate_current, verify_current_volumes,
)
from fresh_state_acceptance import (
    Acceptance, REFERENCE_DB, DIRECT_SHA, benchmark_rows, failure_diagnostic,
    fixture_readback, generator_idle, new_id, reference_receipt,
    port_open, validate_fixture_result, validate_previous_container, verify_inputs, write_json,
)
from gateway_candidate import verify_candidate
from lab_tls import TLS_ROOT, verify_lab
from predecessor_receipt import inspect_predecessor, seal_predecessor
from pilot_preflight import K6, inspect_native
from resource_collector import (
    ResourceCollector, Watchdog, windows_preflight_sample, meminfo, stats_rows, storage, redis_info,
    ORIGINAL_VM_TOTAL, REBOOT_VM_TOTAL,
)
from runtime_inspector import (
    APPROVED_ROOT, BENCHMARK_ROOT, ROOT, COMPOSE_SHA, PROTOCOL_SHA, Docker, approved_images, labels,
)
from safety_guards import (
    ACTIVE_APP, ACTIVE_GATEWAY, APP_LOCAL, APP_V3, APP_V3_COMMAND, GATEWAY_V1, GIB,
    IMAGE_IDS, PROJECT, TLS_TARGET, SafetyError, app_identity, gateway_identity, require,
)
from safety_state import RunMarker, validate_evidence_root

PREVIOUS_BATCH = "20261203T092848Z-91745b9a3d58480d"
PREVIOUS_A = "20261203T092850Z-34858cb01d184101"
PREVIOUS_B = "20261203T092943Z-c975c2a8d6684a0f"
PREVIOUS_IDS = {
    "app": "d534d24969b3c16d0c592fa99b7426ed46036d8cdddfcdab13ba07c2781d13d9",
    "redis": "df0935776f9a0f34f7527ee2fdaf419b686f24ca0d2b0404c2800e572fdac952",
    "gateway": "8bbd9f52733a47eb122388a58c45f6ec2586b4a20d00361c6c97b403833fba86",
    "db": REFERENCE_DB,
}
PROBE_SHA = "100f3003c0f67188e3c5fc8fe39d7c222401a21a133e1c481860a320981ba3e7"
UNIT_SHA = "421b36236fdc887cda82be2b7a46eee08e1bfed1c0a1323d8c4078db6cd54199"
SCHEDULER_SHA = "7aa63d702a8968d66473161b8e9a5e2d5d733880ac35a076882238006c87e418"
LOG_PATHS = {"security.v2.json.log": "/usr/local/openresty/nginx/logs/security.v2.json.log",
             "security.events.json.log": "/var/log/asg-audit/security.events.json.log"}


# Reviewed LOCAL pilot activation (2026-12-05); explicit approval and all gates remain.
# See docs/P0_7_APP_CANDIDATE_ACCEPTANCE_2026-12-05.md.
WAF_V2_INTEGRATION_ACCEPTED = True

DEV_PROJECT = "adaptive-security-local"
DEV_NAMES = {
    "app": "docapp_django", "gateway": "openresty_gateway", "db": "adaptive-security-local-db-1",
    "redis": "adaptive-security-local-redis-1", "grafana": "adaptive-security-local-grafana-1",
    "prometheus": "adaptive-security-local-prometheus-1",
}
DEV_APP_ID = "c4e71c308a4896aec6b6b5d5d72d20394a27e99e51ba213f8f6b33a95513e7ae"
DEV_GATEWAY_ID = "9e3bef54d7ec49b8aba98ace7a9e03dab6effc124dee367847a344c1a35b0dda"


def development_rows(docker, *, running):
    rows = docker.containers()
    dev = {}
    for row in rows:
        if labels(row).get("com.docker.compose.project") == DEV_PROJECT:
            name = labels(row).get("com.docker.compose.service")
            require(name in DEV_NAMES and name not in dev and row["Name"] == "/" + DEV_NAMES[name],
                    "development_inventory_mismatch")
            dev[name] = row
        else:
            require(row["State"]["Running"] is False, "unexpected_foreign_running_container")
    require(set(dev) == set(DEV_NAMES), "development_inventory_mismatch")
    require(all(r["State"]["Running"] is running for r in dev.values()), "development_state_mismatch")
    require(dev["app"]["Id"] == DEV_APP_ID and dev["gateway"]["Id"] == DEV_GATEWAY_ID
            and dev["app"]["Image"] == IMAGE_IDS["app"] and dev["gateway"]["Image"] == IMAGE_IDS["gateway"],
            "development_identity_changed")
    if running:
        require(all(dev[n]["State"].get("Health", {}).get("Status") == "healthy"
                    for n in ("app", "gateway", "db", "redis")), "development_unhealthy")
    return dev


def task_action(action):
    require(action in ("inspect", "disable", "enable"), "task_action_denied")
    script = r'''
$ErrorActionPreference = 'Stop'
$t = @(Get-ScheduledTask -TaskName 'ASG-Local-LogLifecycle')
if ($t.Count -ne 1 -or $t[0].TaskPath -ne '\') { throw 'Task identity' }
$task = $t[0]
$old = (Get-ScheduledTaskInfo -InputObject $task).LastRunTime.Ticks
if ('ACTION' -eq 'disable') {
    if ($task.State -ne 'Ready') { throw 'Task not idle' }
    Disable-ScheduledTask -InputObject $task | Out-Null
} elseif ('ACTION' -eq 'enable') {
    if ($task.State -ne 'Disabled') { throw 'Task not disabled' }
    Enable-ScheduledTask -InputObject $task | Out-Null
}
$task = Get-ScheduledTask -TaskName 'ASG-Local-LogLifecycle' -TaskPath '\'
$last = (Get-ScheduledTaskInfo -InputObject $task).LastRunTime.Ticks
if ('ACTION' -eq 'disable' -and ($task.State -ne 'Disabled' -or $old -ne $last)) {
    throw 'Task changed during disable'
}
if ('ACTION' -eq 'enable' -and $task.State -notin @('Ready','Running')) { throw 'Task not enabled' }
[pscustomobject]@{state=[string]$task.State; last_run_ticks=$last} | ConvertTo-Json -Compress
'''.replace("ACTION", action)
    result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                            capture_output=True, text=True, timeout=15, check=False)
    require(result.returncode == 0, "scheduler_action_failed")
    return json.loads(result.stdout)


def source_probe(docker, *, expected_total=ORIGINAL_VM_TOTAL):
    """Check collector command formats on the running Development stack without sending HTTP."""
    dev = development_rows(docker, running=True)
    w = windows_preflight_sample()
    require(w["scheduler_state"] == "Ready", "scheduler_not_ready")
    require(w["available_mib"] >= 1536, "preflight_memory_floor")
    total = int(docker.call("info", "--format", "{{.MemTotal}}").strip())
    cpus = int(docker.call("info", "--format", "{{.NCPU}}").strip())
    require(expected_total in (ORIGINAL_VM_TOTAL, REBOOT_VM_TOTAL)
            and total == expected_total and cpus == 2, "docker_capacity_changed")
    vm = meminfo(docker.call("exec", dev["redis"]["Id"], "cat", "/proc/meminfo", timeout=5), total)
    require(vm >= 768 * 1024**2, "preflight_vm_memory_floor")
    info = docker.call("exec", dev["redis"]["Id"], "redis-cli", "INFO", timeout=5)
    epoch = next(line.partition(":")[2] for line in info.splitlines() if line.startswith("run_id:"))
    redis_info(info, epoch)
    disk, _ = storage(docker, dev["redis"]["Id"], ("/data",))
    gateway_disk, _ = storage(docker, dev["gateway"]["Id"],
                              ("/usr/local/openresty/nginx/logs", "/var/log/asg-audit"))
    ids = [dev[n]["Id"] for n in ("db", "redis", "app", "gateway")]
    stats = stats_rows(docker.call("stats", "--no-stream", "--no-trunc", "--format", "{{json .}}",
                                  *ids, timeout=5), ids)
    return {"windows_available_mib": w["available_mib"], "vm_available_bytes": vm,
            "vm_total_bytes": total, "vm_cpus": cpus, "vm_disk_free_bytes": min(disk, gateway_disk),
            "stats_rows": len(stats), "scheduler": "Ready", "scope": "development_read_only_schema_probe",
            "windows_sample_duration_ms": w["sample_duration_ms"],
            "windows_sample_timeout_s": w["sample_timeout_s"]}


class DevelopmentSession:
    def __init__(self, docker, marker, folder):
        self.docker, self.marker, self.folder = docker, marker, folder
        self.ids = {n: r["Id"] for n, r in development_rows(docker, running=True).items()}
        task = task_action("inspect")
        require(task["state"] == "Ready", "scheduler_not_ready")
        write_json(folder / "development-before.json", {"container_ids": self.ids, "scheduler": task})

    def stop(self):
        self.marker.verify()
        write_json(self.folder / "scheduler-disabled.json", task_action("disable"))
        exits = {}
        for name in ("gateway", "grafana", "prometheus", "app", "redis", "db"):
            self.marker.verify()
            Docker()
            self.docker.call("container", "stop", "--timeout", "60", self.ids[name], timeout=75)
            row = self.docker.inspect("container", "inspect", self.ids[name])[0]
            require(row["Id"] == self.ids[name] and row["State"]["Status"] == "exited"
                    and row["State"]["OOMKilled"] is False, "development_stop_failed")
            exits[name] = row["State"]["ExitCode"]
            require(exits[name] == 0, "development_nonzero_exit")
        require(not any(r["State"]["Running"] for r in self.docker.containers()), "foreign_container_running")
        write_json(self.folder / "development-stopped.json", {"exit_codes": exits})

    def restore(self):
        self.marker.verify()
        rows = development_rows(self.docker, running=False)
        require({n: r["Id"] for n, r in rows.items()} == self.ids, "development_identity_changed")
        for name in ("db", "redis", "app", "gateway", "prometheus", "grafana"):
            self.marker.verify()
            Docker()
            self.docker.call("container", "start", self.ids[name], timeout=60)
            deadline = time.monotonic() + 180
            while True:
                row = self.docker.inspect("container", "inspect", self.ids[name])[0]
                require(row["Id"] == self.ids[name] and row["State"]["Running"] is True
                        and row["State"]["OOMKilled"] is False, "development_restore_failed")
                health = row["State"].get("Health", {}).get("Status")
                if health == "healthy" or (health is None and name in ("prometheus", "grafana")):
                    break
                require(health == "starting" and time.monotonic() < deadline, "development_restore_timeout")
                time.sleep(2)
        rows = development_rows(self.docker, running=True)
        require({n: r["Id"] for n, r in rows.items()} == self.ids, "development_restore_identity")
        task = task_action("enable")
        write_json(self.folder / "development-restored.json", {"container_ids": self.ids,
                   "scheduler": task, "restored": True})


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def previous_state(docker, root, *, sealed=True):
    """Verify historical B and the recovered (invalid) later A as distinct owners."""
    folder = root / PREVIOUS_BATCH
    verify_seal(folder)
    summary = read_json(folder / "summary.json")
    require(summary["batch_id"] == PREVIOUS_BATCH and summary["A"] == PREVIOUS_A and summary["B"] == PREVIOUS_B
            and summary["live_09"] == summary["live_10"] == "PASS"
            and summary["kind"] == "state_acceptance_no_workload", "previous_batch_identity")
    a, b = (read_json(folder / arm / "runtime-acceptance.json") for arm in ("A", "B"))
    for receipt, arm, run_id in ((a, "A", PREVIOUS_A), (b, "B", PREVIOUS_B)):
        require(receipt["arm"] == arm and receipt["run_id"] == run_id, "previous_run_identity")
        validate_fixture_result(receipt["fixture"])
        stopped = read_json(folder / arm / "stopped.json")
        require(stopped["all_containers_stopped"] is True and all(v == 0 for v in stopped["exit_codes"].values()),
                "previous_run_not_closed")
    require(all(b["services"][n]["container_id"] == cid for n, cid in PREVIOUS_IDS.items()),
            "historical_container_receipt")
    rows = docker.containers()
    services = benchmark_rows([r for r in rows if labels(r).get("com.docker.compose.project") == PROJECT])
    failed_a, _ = recovered_a(root, sealed=sealed)
    images = approved_images(docker)
    images["gateway"] = IMAGE_IDS["gateway"]
    expected = validate_current(services, b, failed_a, images, PREVIOUS_B, PREVIOUS_IDS)
    verify_current_volumes(docker, rows, expected, b, failed_a, PREVIOUS_B)
    epochs = [r["redis_after_app"]["run_id"] for r in (a, b)] + [FAILED_EPOCH]
    require(len(set(epochs)) == 3, "previous_epochs_reused")
    return epochs


def verify_recovered_runtime(docker, root):
    verify_inputs()
    previous_state(docker, root, sealed=False)
    _, recovery = recovered_a(root, sealed=False)
    require({n: r["Id"] for n, r in development_rows(docker, running=True).items()}
            == recovery["container_ids"], "recovered_development_identity")
    require(task_action("inspect")["state"] == "Ready", "recovered_scheduler_state")
    require(not port_open(18000) and not port_open(18443), "recovered_port_open")
    require(not os.path.lexists(root / "STOP-PILOT"), "operator_stop")


def scheduler_disabled():
    result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                             '(Get-ScheduledTask -TaskName "ASG-Local-LogLifecycle").State'],
                            capture_output=True, text=True, check=False, timeout=15)
    require(result.returncode == 0 and result.stdout.strip() == "Disabled", "scheduler_not_disabled")


def trust_receipt(tls):
    digest = tls["ca_sha256"]
    require(len(digest) == 64 and all(c in "0123456789abcdef" for c in digest), "ca_digest_shape")
    script = r'''
$ErrorActionPreference = 'Stop'
$sha = [System.Security.Cryptography.SHA256]::Create()
$matches = @(Get-ChildItem Cert:\CurrentUser\Root | Where-Object {
    ([BitConverter]::ToString($sha.ComputeHash($_.RawData))).Replace('-','').ToLowerInvariant() -eq 'DIGEST'
})
if ($matches.Count -ne 1) { exit 1 }
$matches[0].Thumbprint
'''.replace("DIGEST", digest)
    result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                            capture_output=True, text=True, check=False, timeout=15)
    thumb = result.stdout.strip()
    require(result.returncode == 0 and len(thumb) == 40 and all(c in "0123456789ABCDEF" for c in thumb),
            "lab_ca_not_trusted_current_user")
    return {"store": "CurrentUser/Root", "ca_sha256": digest, "thumbprint": thumb}


def k6_command(script, folder, *, arm=None, run_id=None, probe=False):
    env = dict(os.environ)
    env.update(GODEBUG="http2client=0", K6_NO_USAGE_REPORT="true")
    args = [str(K6), "run", "--no-usage-report", "--no-color", "--quiet", "--log-format", "raw",
            "--include-system-env-vars=false", "--config", str(BENCHMARK_ROOT / "k6/k6-local-config.json"),
            "--console-output", str(folder / "request-outcomes.jsonl"),
            "--out", "json=" + str(folder / "k6-raw.jsonl"), "--env", "GODEBUG=http2client=0"]
    if probe:
        args += ["--env", "ASG_E1_EXECUTE=GUARDED_TLS_PROBE"]
    elif arm is not None:
        args += ["--env", "ASG_E1_EXECUTE=GUARDED_PILOT", "--env", f"ASG_E1_ARM={arm}",
                 "--env", f"ASG_E1_RUN_ID={run_id}"]
    return args + [str(script)], env


def checked_source(relative, digest):
    path = BENCHMARK_ROOT / relative
    require(hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest() == digest,
            "pilot_auxiliary_source_changed")
    return path


def execute_short(script, folder, *, probe=False):
    folder.mkdir(exist_ok=False)
    args, env = k6_command(script, folder, probe=probe)
    with (folder / "stdout.log").open("xb") as out, (folder / "stderr.log").open("xb") as err:
        result = subprocess.run(args, env=env, stdout=out, stderr=err, timeout=30, check=False, shell=False)
    require(result.returncode == 0, "native_short_execution_failed")
    return (folder / "request-outcomes.jsonl").read_text(encoding="utf-8").splitlines()


def native_capture(root):
    # Pure contract test, zero HTTP requests. Verify the console and raw metric file format.
    folder = root / ("native-capture-" + new_id())
    records = execute_short(checked_source("unit/test_e1_contract.js", UNIT_SHA), folder)
    require("E1 CONTRACT: 13/13 PASS" in records and len(records) == 14, "native_console_shape")
    points = list(json_lines(folder / "k6-raw.jsonl"))
    require(sum(r["data"]["value"] for r in points if r.get("type") == "Point"
                and r.get("metric") == "iterations") == 1, "native_iteration_shape")
    require(not any(r.get("type") == "Point" and r.get("metric") == "http_reqs" for r in points),
            "native_capture_unexpected_http")
    seal(folder)
    return str(folder)


def verify_scheduler_records(events, points, run_id):
    schedule = trace()
    observed = {phase: {} for phase in PHASES}
    for row in events:
        require(set(row) == {"phase", "index", "route", "start_ms"}, "scheduler_record_shape")
        phase, index = row["phase"], row["index"]
        require(phase in PHASES and type(index) is int and 0 <= index < PHASES[phase]
                and index not in observed[phase], "scheduler_index")
        require(row["route"] == schedule[phase][index] and type(row["start_ms"]) is int
                and row["start_ms"] > 0, "scheduler_route_or_clock")
        observed[phase][index] = row["start_ms"]
    points = list(points)
    counts = metric_counts(points, "A", run_id)
    require(all(p["data"]["value"] == 1 for p in points if p.get("type") == "Point"
                and p.get("metric") == "iterations"), "scheduler_iteration_value")
    require(not any(p.get("type") == "Point" and (p.get("metric") == "http_reqs"
                    or (p.get("metric") in ("data_sent", "data_received") and p["data"]["value"] != 0))
                    for p in points), "scheduler_probe_network")
    result = {}
    for phase, n in PHASES.items():
        require(set(observed[phase]) == set(range(n)), "scheduler_slot_count")
        require(counts[phase]["iterations"] == n and counts[phase]["dropped_iterations"] == 0,
                "scheduler_native_count")
        times = [observed[phase][i] for i in range(n)]
        require(all(b >= a for a, b in zip(times, times[1:])), "scheduler_clock_order")
        result[phase] = {"iterations": n, "first_ms": times[0], "last_ms": times[-1]}
    return result


def scheduler_directory(root):
    return root / ("scheduler-check-" + FAILED_BATCH)


def scheduler_receipt(root, native):
    folder = scheduler_directory(root)
    verify_seal(folder)
    data = read_json(folder / "scheduler-receipt.json")
    checked_source("unit/test_e1_scheduler.js", SCHEDULER_SHA)
    require(data["kind"] == "zero_http_scheduler_probe" and data["result"] == "PASS"
            and data["native"] == native and data["script_sha256"] == SCHEDULER_SHA
            and data["workload_authorized"] is False and data["exit_code"] == 0
            and (folder / "stderr.log").stat().st_size == 0, "scheduler_receipt_mismatch")
    require(data["phases"] == verify_scheduler_records(json_lines(folder / "request-outcomes.jsonl"),
            json_lines(folder / "k6-raw.jsonl"), data["run_id"]), "scheduler_receipt_counts")
    return data


def run_scheduler_probe(docker, root):
    require(not os.path.lexists(root / ".asg-benchmark.lock")
            and not os.path.lexists(root / "STOP-PILOT"), "pilot_lock_or_stop_exists")
    previous_state(docker, root)
    native = inspect_native()
    probe = source_probe(docker)
    generator_idle()
    script = checked_source("unit/test_e1_scheduler.js", SCHEDULER_SHA)
    folder = scheduler_directory(root)
    folder.mkdir(exist_ok=False)
    run_id = new_id()
    args, env = k6_command(script, folder, arm="A", run_id=run_id)
    print(f"Zero-HTTP scheduler evidence: {folder}", flush=True)
    with (folder / "stdout.log").open("xb") as out, (folder / "stderr.log").open("xb") as err:
        result = subprocess.run(args, env=env, stdout=out, stderr=err, timeout=240, check=False)
    require(result.returncode == 0 and (folder / "stderr.log").stat().st_size == 0,
            "scheduler_execution_failed")
    phases = verify_scheduler_records(json_lines(folder / "request-outcomes.jsonl"),
                                      json_lines(folder / "k6-raw.jsonl"), run_id)
    data = {"kind": "zero_http_scheduler_probe", "result": "PASS", "run_id": run_id,
            "native": native, "script_sha256": SCHEDULER_SHA, "phases": phases, "exit_code": result.returncode,
            "resource_source_probe": probe, "workload_authorized": False}
    write_json(folder / "scheduler-receipt.json", data)
    seal(folder)
    return data


def image_transition_preflight(docker, root, predecessor_batch):
    """Inspect qualified image and exact predecessor; no service or workload mutation."""
    require(predecessor_batch is not None, "explicit_predecessor_required")
    verify_inputs()
    reference_receipt(root)
    require(not os.path.lexists(root / ".asg-benchmark.lock")
            and not os.path.lexists(root / "STOP-PILOT"), "pilot_lock_or_stop_exists")
    candidate = verify_candidate(docker, root)
    tls = verify_lab()
    predecessor = inspect_predecessor(docker, root, predecessor_batch, TLS_ROOT / "server", tls,
                                      sealed=True)
    dev = development_rows(docker, running=True)
    require({n: r["Id"] for n, r in dev.items()} == predecessor["development_ids"],
            "predecessor_development_changed")
    require(task_action("inspect")["state"] == "Ready", "transition_scheduler_state")
    require(not port_open(18000) and not port_open(18443), "transition_port_open")
    generator_idle()
    return {"kind": "gateway_image_transition_preflight", "gateway_candidate": candidate,
            "predecessor": predecessor, "tls": tls, "development_preserved": True,
            "benchmark_ports_closed": True, "workload_authorized": False}


def app_image_transition_preflight(docker, root, predecessor_batch):
    """Requalify the exact frontend candidate without starting or changing services."""
    transition = image_transition_preflight(docker, root, predecessor_batch)
    app = verify_app_candidate(docker, root)
    return {**transition, "kind": "app_image_transition_preflight", "app_candidate": app,
            "arms": {arm: {"app_image_id": app["image_id"], "app_image_ref": app["image_ref"]}
                     for arm in ("A", "B")}}


def preflight(docker, root, predecessor_batch=None):
    transition = app_image_transition_preflight(docker, root, predecessor_batch)
    native = inspect_native()
    checked_source("k6/tls_probe.js", PROBE_SHA)
    checked_source("unit/test_e1_contract.js", UNIT_SHA)
    tls = transition["tls"]
    trust = trust_receipt(tls)
    predecessor = transition["predecessor"]
    epochs = predecessor["previous_epochs"]
    scheduler = scheduler_receipt(root, native)
    require(not os.path.lexists(root / ".asg-benchmark.lock") and not os.path.lexists(root / "STOP-PILOT"),
            "pilot_lock_or_stop_exists")
    generator_idle()
    require(all(shutil.disk_usage(p).free >= 5 * GIB for p in (Path("C:/"), root)), "disk_headroom_low")
    probe = source_probe(docker)
    fingerprints = {p.name: hashlib.sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
                    for p in sorted((BENCHMARK_ROOT / "harness").glob("*.py"))}
    return {"native": native, "tls": tls, "trust": trust, "previous_epochs": epochs,
            "resource_source_probe": probe, "scheduler_probe": scheduler, "workload_authorized": False,
            "predecessor": predecessor, "gateway_candidate": transition["gateway_candidate"],
            "app_candidate": transition["app_candidate"],
            "scheduler_policy": {"nominal_windows_s": [60, 120], "admission_s": [59.5, 119.5],
                                 "measurement_start_s": 60, "rate_rps": 1},
            "harness_sha256": fingerprints, "protocol_sha256": PROTOCOL_SHA,
            "compose_sha256": COMPOSE_SHA, "direct_compose_sha256": DIRECT_SHA,
            "tls_probe_sha256": PROBE_SHA}


def verified_health(arm, tls):
    if arm == "A":
        conn = http.client.HTTPConnection("127.0.0.1", 18000, timeout=10)
    else:
        context = ssl.create_default_context(cafile=str(TLS_ROOT / "ca.pem"))
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        conn = http.client.HTTPSConnection("127.0.0.1", 18443, context=context, timeout=10)
    try:
        conn.connect()
        receipt = {"arm": arm, "verification": "not_applicable"}
        if arm == "B":
            digest = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
            require(digest == tls["server_sha256"], "served_certificate_mismatch")
            receipt = {"arm": arm, "verification": "chain_hostname_and_pin", "server_sha256": digest,
                       "tls_version": conn.sock.version()}
        conn.request("GET", "/health/", headers={"Connection": "close"})
        response = conn.getresponse()
        data = json.loads(response.read(4096))
        require(response.status == 200 and data["status"] == "healthy" and
                data["checks"] == {"db": "ok", "cache": "ok"}, "pilot_health_contract")
        return receipt
    finally:
        conn.close()


class Pilot(Acceptance):
    gateway_variant = ACTIVE_GATEWAY
    previous_gateway_variant = GATEWAY_V1
    app_variant = ACTIVE_APP
    previous_app_variant = APP_LOCAL

    def __init__(self, docker, marker, directory, evidence):
        super().__init__(docker, marker, directory)
        self.evidence = evidence
        require(verify_candidate(docker, marker.root) == evidence["gateway_candidate"],
                "gateway_candidate_receipt_changed")
        if self.app_variant == APP_V3:
            require(verify_app_candidate(docker, marker.root) == evidence["app_candidate"],
                    "app_candidate_receipt_changed")
        self.previous_epochs.extend(evidence["previous_epochs"])
        predecessor = evidence.get("predecessor")
        self.owners = dict(predecessor["owners"]) if predecessor else {"redis": FAILED_A, "gateway": PREVIOUS_B}
        self.gateway_lab_tls = bool(predecessor and predecessor["gateway_lab_tls"])
        self.previous_gateway_variant = (predecessor or {}).get("gateway_variant", GATEWAY_V1)
        self.previous_app_variant = (predecessor or {}).get("app_variant", APP_LOCAL)
        self.predecessor_ids = dict(predecessor["container_ids"]) if predecessor else {}
        self.predecessor_started = dict(predecessor["started_at"]) if predecessor else {}
        self.active = {}
        self.reports = {}

    def guard(self):
        scheduler_disabled()
        require(not os.path.lexists(self.marker.root / "STOP-PILOT"), "operator_stop")
        return super().guard()

    def tls_directory_for(self, arm):
        return TLS_ROOT / "server" if arm == "B" else None

    def previous_owner(self, service):
        return self.owners.get(service)

    def validate_replacement(self, row, service, previous_owner):
        if service in self.predecessor_ids:
            require(row["Id"] == self.predecessor_ids[service]
                    and row["State"]["StartedAt"] == self.predecessor_started[service]
                    and row["State"]["ExitCode"] == 0 and row["State"]["OOMKilled"] is False
                    and row["RestartCount"] == 0, "replacement_receipt_identity")
        directory = TLS_ROOT / "server" if service == "gateway" and self.gateway_lab_tls else None
        previous_images = dict(self.images)
        previous_images["gateway"] = gateway_identity(self.previous_gateway_variant)[1]
        previous_images["app"] = app_identity(self.previous_app_variant)[1]
        validate_previous_container(row, service, previous_images, previous_owner,
                                    tls_directory=directory, gateway_variant=self.previous_gateway_variant,
                                    app_variant=self.previous_app_variant)

    def run_override(self, plan, run_id):
        override = super().run_override(plan, run_id)
        if self.app_variant == APP_V3:
            override["services"] = {"app": {"image": app_identity(self.app_variant)[0],
                                            "command": list(APP_V3_COMMAND)}}
        if plan.arm == "B":
            verify_lab()
            override.setdefault("services", {})["gateway"] = {
                "image": gateway_identity(self.gateway_variant)[0],
                "volumes": [{"type": "bind", "source": self.tls_directory_for("B").as_posix(),
                             "target": TLS_TARGET, "read_only": True,
                             "bind": {"create_host_path": False}}],
            }
        return override

    def metrics(self, folder, gateway, phase):
        raw = self.docker.call("exec", gateway, "curl", "-fsS", "--max-time", "5",
                               "http://127.0.0.1:9145/metrics", timeout=10)
        require("nginx_http_requests_total" in raw or "# HELP" in raw, "gateway_metrics_shape")
        with (folder / f"metrics-{phase}.prom").open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(raw)

    def workload_inspect(self, plan, run_id, folder):
        inspect_native()

    def workload_command(self, plan, run_id, folder):
        return k6_command(BENCHMARK_ROOT / "k6/e1_workload.js", folder,
                          arm=plan.arm, run_id=run_id)

    def client_report(self, plan, run_id, folder, exit_code):
        return process_client_evidence(folder, plan.arm, run_id, exit_code=exit_code)

    def manifest_identity(self):
        return {"kind": "pilot_candidate"}

    def before_stop(self, plan, run_id, folder, config, running, result):
        self.active = {n: r["Id"] for n, r in running.items()}
        epoch = result["redis_after_app"]["run_id"]
        tls = self.evidence["tls"]
        write_json(folder / "health-tls.json", verified_health(plan.arm, tls))
        if plan.arm == "B":
            require(verify_lab() == tls and trust_receipt(tls) == self.evidence["trust"], "tls_identity_changed")
            records = execute_short(checked_source("k6/tls_probe.js", PROBE_SHA), folder / "tls-probe", probe=True)
            require(len(records) == 1, "native_tls_probe_record_count")
            probe = json.loads(records[0])
            require(probe == {"event": "tls_probe", "status": 200, "protocol": "HTTP/1.1",
                              "tls_version": probe.get("tls_version"), "healthy": True}
                    and probe["tls_version"] in ("tls1.2", "tls1.3"), "native_tls_probe_failed")
        self.snapshot(plan, run_id, config, set(running))
        generator_idle()
        self.workload_inspect(plan, run_id, folder)
        collector = ResourceCollector(self, plan, run_id, config, running, epoch, folder)
        timeline = {}
        with (folder / "resources.jsonl").open("x", encoding="utf-8", newline="\n") as handle:
            watchdog = Watchdog(collector, handle)
            timeline["idle_start_utc_s"] = time.time()
            watchdog.run_phase("idle", 30)
            if plan.arm == "B":
                self.metrics(folder, self.active["gateway"], "before")
            sample, detail = collector.collect()
            watchdog.accept_sample("launch_gate", sample, detail, time.monotonic())
            require(sample.windows_available >= 1536 * 1024**2 and sample.vm_available >= 768 * 1024**2,
                    "launch_memory_floor")
            generator_idle()
            watchdog.policy.check_freshness()
            self.marker.verify()
            args, env = self.workload_command(plan, run_id, folder)
            timeline["generator_start_utc_s"] = time.time()
            with (folder / "k6-stdout.log").open("xb") as out, (folder / "k6-stderr.log").open("xb") as err:
                process = subprocess.Popen(args, env=env, stdout=out, stderr=err, shell=False)
                try:
                    watchdog.run_phase("warmup_measurement_drain", 240, process)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=10)
            timeline["generator_end_utc_s"] = time.time()
            watchdog.run_phase("settle", 10)
            timeline["settle_end_utc_s"] = time.time()
        write_json(folder / "timeline.json", timeline)
        if plan.arm == "B":
            self.metrics(folder, self.active["gateway"], "after")
        _, final, _ = self.snapshot(plan, run_id, config, set(running))
        require(all(final[n]["Id"] == self.active[n] for n in final), "post_workload_identity")
        fixture = fixture_readback(self.docker, final)
        write_json(folder / "fixture-after.json", fixture)
        report = self.client_report(plan, run_id, folder, process.returncode)
        self.reports[plan.arm] = report
        # Adverse results remain evidence. Only the later review decides comparison validity.

    def after_stop(self, plan, run_id, folder, stopped):
        if plan.arm == "B":
            for name, path in LOG_PATHS.items():
                self.docker.call("cp", self.active["gateway"] + ":" + path, str(folder / name), timeout=30)
        report = self.reports[plan.arm]
        write_json(folder / "manifest.json", {
            **self.manifest_identity(), "schema": 1, "arm": plan.arm, "run_id": run_id,
            "preflight": self.evidence, "client_accounting_complete": report["client_accounting_complete"],
            "intended_load_delivered": report["intended_load_delivered"], "backup": "not_verified",
            "gateway_correlation": "pending_review" if plan.arm == "B" else "not_applicable",
            "image_source_parity": "verified_47_files" if plan.arm == "B" else "not_verified",
            "experiment_validity": "pending_review",
            "development_restoration": "operator_pending", "workload_authorized": False,
        })
        seal(folder)
        self.owners["redis"] = run_id
        for name, cid in self.active.items():
            require(stopped[name]["Id"] == cid, "closed_runtime_identity")
            self.predecessor_ids[name] = cid
            self.predecessor_started[name] = stopped[name]["State"]["StartedAt"]
        self.previous_app_variant = self.app_variant
        if plan.arm == "B":
            self.owners["gateway"] = run_id
            self.gateway_lab_tls = True
            self.previous_gateway_variant = self.gateway_variant
        self.active = {}

    def stop_owned_after_failure(self):
        # Only exact identities previously validated by this runner; no volume removal or retry.
        self.marker.verify()
        rows = {r["Id"]: r for r in self.docker.containers()}
        for name in ("gateway", "app", "redis", "db"):
            row = rows.get(self.active.get(name))
            if row is not None and row["State"]["Running"]:
                require(labels(row).get("com.docker.compose.project") == PROJECT
                        and labels(row).get("com.docker.compose.service") == name, "abort_identity_changed")
                self.docker.call("container", "stop", "--timeout", "10", row["Id"], timeout=25)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--approve-pilot", action="store_true")
    mode.add_argument("--seal-recovered", action="store_true")
    mode.add_argument("--verify-scheduler", action="store_true")
    mode.add_argument("--verify-image-transition", action="store_true")
    mode.add_argument("--verify-app-transition", action="store_true")
    parser.add_argument("--predecessor-batch", help="Explicit reviewed B-ready batch ID; never auto-selects")
    args = parser.parse_args()
    folder = None
    pilot = None
    try:
        root = validate_evidence_root(APPROVED_ROOT, ROOT, APPROVED_ROOT)
        docker = Docker()
        if args.seal_recovered:
            if args.predecessor_batch:
                verify_inputs()
                def verify_selected():
                    result = inspect_predecessor(docker, root, args.predecessor_batch,
                                                 TLS_ROOT / "server", verify_lab(), sealed=False)
                    dev = development_rows(docker, running=True)
                    require({n: r["Id"] for n, r in dev.items()} == result["development_ids"],
                            "recovered_development_identity")
                    require(task_action("inspect")["state"] == "Ready", "recovered_scheduler_state")
                    require(not port_open(18000) and not port_open(18443), "recovered_port_open")
                    require(not os.path.lexists(root / "STOP-PILOT"), "operator_stop")
                    return result

                result = seal_predecessor(root, args.predecessor_batch, verify_selected)
            else:
                result = archive_recovered(root, lambda: verify_recovered_runtime(docker, root))
            print(json.dumps(result, indent=2))
            return 0
        if args.verify_scheduler:
            require(args.predecessor_batch is None, "scheduler_predecessor_argument_not_supported")
            print(json.dumps(run_scheduler_probe(docker, root), indent=2))
            return 0
        if args.verify_image_transition:
            print(json.dumps(image_transition_preflight(docker, root, args.predecessor_batch), indent=2))
            return 0
        if args.verify_app_transition:
            print(json.dumps(app_image_transition_preflight(docker, root, args.predecessor_batch),
                             indent=2))
            return 0
        # Requalification does not authorize traffic; live integration must be accepted first.
        require(not args.approve_pilot or WAF_V2_INTEGRATION_ACCEPTED,
                "waf_v2_live_integration_pending")
        evidence = preflight(docker, root, args.predecessor_batch)
        evidence["native_capture"] = native_capture(root)
        if not args.approve_pilot:
            print(json.dumps({"kind": "pilot_read_only_preflight", **evidence}, indent=2))
            return 0
        require(windows_preflight_sample()["available_mib"] >= 1536, "preflight_memory_floor")
        marker = RunMarker(root, ROOT, root, new_id())
        marker.acquire()
        folder = marker.create_run_directory()
        print(f"Pilot evidence: {folder}", flush=True)
        write_json(folder / "preflight.json", evidence)
        if args.predecessor_batch:
            current = inspect_predecessor(docker, root, args.predecessor_batch, TLS_ROOT / "server",
                                          verify_lab(), sealed=True)
            require(current == evidence["predecessor"], "predecessor_changed")
            require({n: r["Id"] for n, r in development_rows(docker, running=True).items()}
                    == current["development_ids"], "predecessor_development_changed")
        else:
            require(previous_state(docker, root) == evidence["previous_epochs"], "predecessor_changed")
        require(verify_candidate(docker, root) == evidence["gateway_candidate"],
                "gateway_candidate_receipt_changed")
        require(verify_app_candidate(docker, root) == evidence["app_candidate"],
                "app_candidate_receipt_changed")
        dev = DevelopmentSession(docker, marker, folder)
        dev.stop()
        scheduler_disabled()
        require(windows_preflight_sample()["available_mib"] >= 1536, "post_stop_memory_floor")
        pilot = Pilot(docker, marker, folder, evidence)
        a, b = pilot.arm("A"), pilot.arm("B")
        require(a["redis_after_app"]["run_id"] != b["redis_after_app"]["run_id"]
                and a["fixture"]["sha256"] == b["fixture"]["sha256"], "pilot_ab_identity")
        dev.restore()
        summary = {"batch_id": marker.run_id, "kind": "pilot_candidate_pair", "A": a["run_id"], "B": b["run_id"],
                   "accounting_complete": all(r["client_accounting_complete"] for r in pilot.reports.values()),
                   "intended_load_delivered": all(r["intended_load_delivered"] for r in pilot.reports.values()),
                   "validity": "pending_review", "development_restoration": "PASS",
                   "workload_authorized": False}
        write_json(folder / "summary.json", summary)
        seal(folder)
        marker.release(closed=True, restored=True)
        print(json.dumps(summary, indent=2))
        return 0
    except (Exception, KeyboardInterrupt) as exc:
        diagnostic = failure_diagnostic(exc)
        reason = str(exc) if isinstance(exc, SafetyError) else "pilot_operation_failed"
        if folder is not None:
            try:
                write_json(folder / "failure.json", {"reason": reason, **diagnostic, "workload_authorized": False})
            except Exception:
                pass
            if pilot is not None:
                try:
                    pilot.stop_owned_after_failure()
                except Exception:
                    print("OWNED STOP UNVERIFIED; inspect inventory before recovery", flush=True)
        print(f"DENIED: {reason}; preserve evidence; no retry")
        print(json.dumps(diagnostic), flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
