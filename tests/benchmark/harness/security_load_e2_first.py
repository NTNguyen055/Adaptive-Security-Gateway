"""One explicitly approved benign E2-L candidate, repetition 1, on the isolated lab.

No abnormal cohort, arbitrary target, retries, policy changes or automatic continuation.
An observed adverse outcome is evidence, not proof of attack mitigation.
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import time

from e1_evidence import json_lines, safe_file
from evidence_manifest import _inventory, manifest_bytes, seal, verify_seal
from fresh_state_acceptance import (
    REFERENCE_DB, check_attachments, fixture_readback, generator_idle, inspect_volume,
    new_id, validate_previous_container, write_json,
)
from lab_tls import TLS_ROOT, verify_lab
from main_native import source_digest
from pilot_preflight import K6, K6_SHA
from pilot_runner import DevelopmentSession, development_rows, k6_command, task_action, trust_receipt
from resource_collector import Watchdog, windows_preflight_sample
from runtime_inspector import APPROVED_ROOT, BENCHMARK_ROOT, ROOT, Docker, approved_images, normalize
from safety_guards import APP_V3, GATEWAY_V2, GIB, MIB, SafetyError, gateway_identity, require
from safety_state import RunMarker, validate_evidence_root
from security_load_handoff import (
    BATCH, USB, disk_check, idle, read_json, verify_archive, verify_sources as verify_history,
    verify_stopped_rows,
)
from security_load_live_qualification import (
    LiveQualification, QualificationCollector, evaluate_controls, verify_zero,
)
from security_load_plan import candidate, validate_candidate
from security_load_qualification import duration_ms, validate_created, verify_sources
from security_load_replay import replay
from state_preparation import REFERENCE_VOLUME, validate_reference_volume


PREDECESSOR = "20261206T075735Z-2f53e32ae78643de"
PREDECESSOR_RUN = "20261206T075757Z-3fc83e7b433247c0"
PREDECESSOR_SEAL = "bf5aef35f88fe21de0599ee2e605b8dcc32413b29b77a43f9ce9821ab7cfbf21"
FAILED_BATCH = "20261206T081414Z-f2636a16355044dc"
RECOVERY_RUN = "20261206T081430Z-1afc089fb7f14d2d"
RECOVERY_SEAL = "c53e9ca5b485a69256c1881e14ac4df12677852ecc5eb1bec6ea241934b1155d"
FAILED_INVENTORY_SHA = "b7c293887c0b51f4be49b0864adbeac8de5e830df23552577e4a16fb7c323e7e"
RECOVERY_EPOCH = "fae40b32a0e3e26de9cb6e10118d809f0c037f49"
FAILED_RUNNER_SHA = "dd1d3ffbb49e2592a8083d49a2a7b4b685846dc08ff277a65f0d91b90c676ff4"
FAILED_SCRIPT_SHA = "d5ca7e9ae896e71288738dfcf7eb974dd604d9965dd96fb36db8626a502b2aa2"
MEMORY_BATCH = "20261206T084230Z-c2e9e87894d144ee"
MEMORY_RUN = "20261206T084248Z-364aae83184b4e82"
MEMORY_SEAL = "25d42b41f2f6f832ec58059b6e71d754e776c41610cefd9416accea5f2064475"
MEMORY_INVENTORY_SHA = "f62346c403e6bb08de5dcc12ce939ffccf5ab233fa4fe8bc9db3bd983687a1d5"
MEMORY_EPOCH = "312fb79214547276c144ac4757fd31c3fee77114"
MEMORY_RUNNER_SHA = "b7a3d204a938647022f392e3934f39f2bfe21c05b39fe415f990e457a3fb1e5c"
ADAPTER_SHA = "e50bdb5460f8b13685440093608499e222996d3fde0c8464e81b25973804ad7e"
DESIGN_SHA = "977f38c676f15728b44c30fc4cfcdd36de47031813b170c7e96c921b7f4d72fd"
SCRIPT_SHA = "0e98da189bac00d83817aa74ba87b964dd2222647e9949e9c2317928f49dacef"
SCRIPT = BENCHMARK_ROOT / "k6/security_load_e2_benign.js"
PHASES = {"before": (0, 59000, 1, 2000, 1, 30),
          "event": (60000, 19833, 3, 1000, 2, 60),
          "recovery": (80000, 119000, 1, 2000, 1, 60)}
QUALIFICATION_SHA = "974e6d64df43db6f3924243179d951137c3aaab85305e3516a9fa815e1c9da22"
HANDOFF_SHA = "b5c5618b025a6a8211937271f2cf119da244748bc488a3780349667f002563ab"


def now_ms():
    return time.time_ns() // 1_000_000


def sources():
    verify_sources()
    harness = BENCHMARK_ROOT / "harness"
    require(source_digest(SCRIPT) == SCRIPT_SHA and
            source_digest(harness / "security_load_live_qualification.py") == ADAPTER_SHA and
            source_digest(harness / "security_load_qualification.py") == QUALIFICATION_SHA and
            source_digest(harness / "security_load_handoff.py") == HANDOFF_SHA and
            validate_candidate(candidate("E2-L", 1)) == DESIGN_SHA, "e2_source_identity")


def private_env_sha():
    return hashlib.sha256(safe_file(ROOT / ".env.benchmark.local").read_bytes()).hexdigest()


def check_options(options, run_id):
    require(options["tags"] == {"arm": "B", "run_id": run_id, "design_sha256": DESIGN_SHA},
            "e2_native_tags")
    require(set(options["scenarios"]) == set(PHASES), "e2_native_phases")
    for phase, (start, duration, rate, unit, vus, _) in PHASES.items():
        row = options["scenarios"][phase]
        require(set(row) == {"executor", "startTime", "duration", "rate", "timeUnit",
                            "preAllocatedVUs", "maxVUs", "gracefulStop", "exec", "env", "tags"},
                "e2_native_shape")
        require(row["executor"] == "constant-arrival-rate" and row["exec"] == "sendBenign"
                and row["env"] is None and row["tags"] is None, "e2_native_executor")
        require(duration_ms(row["startTime"]) == start and duration_ms(row["duration"]) == duration
                and duration_ms(row["timeUnit"]) == unit and duration_ms(row["gracefulStop"]) == 15000,
                "e2_native_timing")
        require(type(row["rate"]) is int and row["rate"] == rate
                and type(row["maxVUs"]) is int and row["maxVUs"] == vus
                and type(row["preAllocatedVUs"]) is int and row["preAllocatedVUs"] == vus,
                "e2_native_budget")
    require(sum(row["maxVUs"] for row in options["scenarios"].values()) == 4, "e2_total_vus")
    for key, value in {"maxRedirects": 0, "insecureSkipTLSVerify": False, "throw": False,
                       "discardResponseBodies": True, "noConnectionReuse": False,
                       "noVUConnectionReuse": False, "noCookiesReset": False}.items():
        require(type(options.get(key)) is type(value) and options[key] == value,
                "e2_native_option:" + key)
    for key in ("hosts", "httpDebug", "tlsAuth", "executionSegment", "executionSegmentSequence",
                "ext", "vus", "duration", "iterations", "stages", "rps", "noSetup", "noTeardown"):
        require(key in options and options[key] is None, "e2_native_override")
    require(set(options["systemTags"]) == {"check", "error_code", "expected_response", "method", "name",
                                         "proto", "scenario", "status", "tls_version"},
            "e2_native_system_tags")


def native_arguments(run_id):
    return ["--env", "ASG_SL_MODE=BENIGN_E2_ONLY", "--env", "ASG_SL_DESIGN=" + DESIGN_SHA,
            "--env", "ASG_SL_RUN_ID=" + run_id]


def native_inspect(run_id):
    env = dict(os.environ, K6_NO_USAGE_REPORT="true", GODEBUG="http2client=0")
    result = subprocess.run([str(K6), "inspect", *native_arguments(run_id), str(SCRIPT)],
                            env=env, shell=False, capture_output=True, text=True,
                            encoding="utf-8", timeout=30, check=False)
    require(result.returncode == 0, "e2_native_inspect")
    options = json.loads(result.stdout)
    check_options(options, run_id)
    return options


def client_events(rows, plan, run_id, launch_ms, exit_ms):
    """Extract actual scenario clocks; no synthetic phase origin or dropped slot."""
    require(validate_candidate(plan) == DESIGN_SHA, "e2_design_identity")
    origins = {phase: set() for phase in PHASES}
    events = []
    slots = {s["slot_id"]: s for s in plan["slots"]}
    for row in rows:
        require(len(events) < 2 * len(slots) and row.get("run_id") == run_id,
                "e2_client_record_identity")
        if row.get("event") == "attempt_start":
            require(set(row) == {"event", "run_id", "slot_id", "route_id", "phase",
                                 "scenario_start_ms", "start_ms"}, "e2_client_start_schema")
            slot = slots.get(row["slot_id"])
            require(slot is not None and slot["route_id"] == row["route_id"]
                    and slot["phase"] == row["phase"], "e2_client_route_identity")
            origin = row["scenario_start_ms"]
            require(type(origin) is int and launch_ms <= origin <= exit_ms, "e2_native_clock")
            origins[row["phase"]].add(origin)
            events.append({k: v for k, v in row.items()
                           if k not in {"route_id", "phase", "scenario_start_ms"}})
        else:
            require(row.get("event") == "attempt_end", "e2_client_event")
            events.append(row)
    require(all(len(values) == 1 for values in origins.values()), "e2_phase_origins_incomplete")
    base = next(iter(origins["before"]))
    bounds = {phase: {"start_ms": base + timing["start_ms"], "end_ms": base + timing["end_ms"]}
              for phase, timing in plan["phase_bounds_ms"].items()}
    require(all(next(iter(origins[p])) == bounds[p]["start_ms"] for p in PHASES)
            and bounds["recovery"]["end_ms"] <= exit_ms + 1000, "e2_phase_clock_mapping")
    return events, bounds


def recovery_receipts(root, pf, historical_owner, historical_restored, images):
    """Read only the exact sealed recovery and unchanged failed evidence on both disks."""
    receipt_name = "recovery-" + FAILED_BATCH
    for base in (root, USB):
        verify_archive(base / receipt_name, RECOVERY_SEAL)
        failed = base / FAILED_BATCH
        require(not os.path.lexists(failed / "SHA256SUMS"), "e2_failed_batch_unexpected_seal")
        inventory_sha = hashlib.sha256(manifest_bytes(_inventory(failed, 4 * GIB))).hexdigest()
        require(inventory_sha == FAILED_INVENTORY_SHA, "e2_failed_inventory_changed")
    folder = root / FAILED_BATCH
    receipt = root / receipt_name
    recovered = read_json(receipt / "recovery.json")
    expected = {"kind": "e2_prelaunch_recovery", "batch_id": FAILED_BATCH,
                "reason": "e2_native_option", "measurement_started": False,
                "failed_inventory_sha256": FAILED_INVENTORY_SHA,
                "redis_epoch": RECOVERY_EPOCH, "backup_restore": "PASS",
                "development_restoration": "PASS", "scheduler": "Ready",
                "workload_authorized": False}
    require(all(type(recovered.get(k)) is type(v) and recovered[k] == v
                for k, v in expected.items()), "e2_recovery_identity")
    require(read_json(folder / "failure.json") == {"reason": "e2_native_option",
            "workload_authorized": False}, "e2_failed_reason")
    failed_pf = read_json(folder / "preflight.json")
    expected_prior = {**historical_owner, "gateway_lab_tls": True,
                      "gateway_variant": GATEWAY_V2, "app_variant": APP_V3}
    require(failed_pf["predecessor_batch"] == PREDECESSOR
            and failed_pf["predecessor_seal"] == PREDECESSOR_SEAL
            and failed_pf["predecessor"] == expected_prior
            and failed_pf["runner_sha256"] == FAILED_RUNNER_SHA
            and failed_pf["script_sha256"] == FAILED_SCRIPT_SHA
            and failed_pf["design_sha256"] == DESIGN_SHA
            and failed_pf["adapter_sha256"] == ADAPTER_SHA
            and failed_pf["workload_authorized"] is False, "e2_failed_preflight_link")
    for key in ("historical_sources", "gateway_candidate", "app_candidate", "tls", "trust"):
        require(failed_pf[key] == pf[key], "e2_recovery_preflight_changed:" + key)
    require(validate_candidate(read_json(folder / "B/design.json")) == DESIGN_SHA,
            "e2_failed_design_changed")
    runtime = read_json(folder / "B/runtime-acceptance.json")
    owner = recovered["final_ownership"]
    services = {"app", "db", "gateway", "redis"}
    require(runtime["arm"] == "B" and runtime["run_id"] == RECOVERY_RUN
            and runtime["workload_authorized"] is False
            and owner["run_id"] == RECOVERY_RUN and owner["images"] == images
            and owner["owners"] == {"redis": RECOVERY_RUN, "gateway": RECOVERY_RUN}
            and set(owner["container_ids"]) == set(owner["started_at"]) == services
            and set(runtime["services"]) == services
            and runtime["started_at"] == owner["started_at"]
            and runtime["redis_after_app"]["run_id"] == RECOVERY_EPOCH
            and owner["container_ids"]["db"] == REFERENCE_DB, "e2_recovered_owner")
    for name, cid in owner["container_ids"].items():
        require(runtime["services"][name]["container_id"] == cid
                and read_json(folder / "B" / f"owned-start-{name}.json") == {
                    "service": name, "container_id": cid, "image_id": images[name],
                }, "e2_recovered_journal")
    restored = read_json(receipt / "development-restored.json")
    before = read_json(folder / "development-before.json")
    require(restored["restored"] is True and restored["scheduler"]["state"] == "Ready"
            and restored["container_ids"] == before["container_ids"]
            == failed_pf["development_ids"] == historical_restored["container_ids"],
            "e2_recovered_development_identity")
    epochs = failed_pf["previous_epochs"]
    require(isinstance(epochs, list) and RECOVERY_EPOCH not in epochs,
            "e2_recovered_epoch_reuse")
    return owner, runtime, restored, list(dict.fromkeys(epochs + [RECOVERY_EPOCH]))


def memory_recovery_receipts(root, pf, prior_owner, prior_restored, images, prior_epochs):
    """Extend the verified options-recovery chain with the sealed RAM denial."""
    receipt_name = "recovery-" + MEMORY_BATCH
    for base in (root, USB):
        verify_archive(base / receipt_name, MEMORY_SEAL)
        failed = base / MEMORY_BATCH
        require(not os.path.lexists(failed / "SHA256SUMS"), "e2_memory_unexpected_seal")
        inventory = _inventory(failed, 4 * GIB)
        require(hashlib.sha256(manifest_bytes(inventory)).hexdigest() == MEMORY_INVENTORY_SHA,
                "e2_memory_inventory_changed")
        require(set(inventory) == {
            "B/compose.run.json", "B/design.json", "B/owned-start-app.json",
            "B/owned-start-db.json", "B/owned-start-gateway.json", "B/owned-start-redis.json",
            "B/redis-before-app.json", "B/runtime-acceptance.json", "B/native-inspect.json",
            "B/resources.jsonl", "development-before.json", "development-stopped.json",
            "failure.json", "preflight.json", "scheduler-disabled.json",
        }, "e2_memory_inventory_shape")
    folder = root / MEMORY_BATCH
    receipt = root / receipt_name
    recovered = read_json(receipt / "recovery.json")
    expected = {"kind": "e2_memory_prelaunch_recovery", "batch_id": MEMORY_BATCH,
                "reason": "preflight_memory_floor", "measurement_started": False,
                "result": "PASS", "backup_restore": "PASS", "development_restoration": "PASS",
                "scheduler": "Ready", "workload_authorized": False, "redis_epoch": MEMORY_EPOCH,
                "failed_inventory_sha256": MEMORY_INVENTORY_SHA,
                "vm_total_bytes": 4107378688, "vm_cpus": 2}
    require(all(type(recovered.get(k)) is type(v) and recovered[k] == v
                for k, v in expected.items()), "e2_memory_receipt_identity")
    require(read_json(folder / "failure.json") == {"reason": "preflight_memory_floor",
            "workload_authorized": False}, "e2_memory_failure_identity")
    failed_pf = read_json(folder / "preflight.json")
    require(failed_pf["predecessor_batch"] == FAILED_BATCH
            and failed_pf["predecessor_seal"] == RECOVERY_SEAL
            and failed_pf["predecessor"] == {**prior_owner, "gateway_lab_tls": True,
                                            "gateway_variant": GATEWAY_V2, "app_variant": APP_V3}
            and failed_pf["runner_sha256"] == MEMORY_RUNNER_SHA
            and failed_pf["script_sha256"] == SCRIPT_SHA
            and failed_pf["design_sha256"] == DESIGN_SHA and failed_pf["adapter_sha256"] == ADAPTER_SHA
            and failed_pf["workload_authorized"] is False
            and failed_pf["previous_epochs"] == prior_epochs, "e2_memory_preflight_link")
    for key in ("historical_sources", "gateway_candidate", "app_candidate", "tls", "trust"):
        require(failed_pf[key] == pf[key], "e2_memory_preflight_changed:" + key)
    require(validate_candidate(read_json(folder / "B/design.json")) == DESIGN_SHA,
            "e2_memory_design_identity")
    check_options(read_json(folder / "B/native-inspect.json"), MEMORY_RUN)
    samples = list(json_lines(folder / "B/resources.jsonl"))
    require(bool(samples) and all(row.get("phase") == "idle" and "missing" in row
                and "policy_sample" not in row for row in samples[:-1]), "e2_memory_prior_samples")
    last = samples[-1]
    require(last.get("phase") == "idle" and last.get("policy_rejected") is True,
            "e2_memory_sample_state")
    sample = last["policy_sample"]
    win, vm = sample["windows_available"], sample["vm_available"]
    require(type(win) is int and type(vm) is int and win == 819 * MIB
            and vm == 2710093824 and last["vm_total_bytes"] == 4107378688
            and last["vm_cpus"] == 2 and last["windows"]["available_mib"] == 819
            and last["windows"]["scheduler_state"] == "Disabled"
            and last["windows"]["generator_rss_bytes"] is None
            and last["windows"]["generator_cpu_seconds"] is None, "e2_memory_sample_identity")
    require(recovered["rejected_memory"] == {"windows_available_mib": win / MIB,
            "vm_available_mib": vm / MIB, "windows_below_floor": True, "vm_below_floor": False},
            "e2_memory_sample_receipt")
    runtime = read_json(folder / "B/runtime-acceptance.json")
    owner = recovered["final_ownership"]
    services = {"app", "db", "gateway", "redis"}
    require(runtime["arm"] == "B" and runtime["run_id"] == MEMORY_RUN
            and runtime["workload_authorized"] is False
            and owner["run_id"] == MEMORY_RUN and owner["images"] == images
            and owner["owners"] == {"redis": MEMORY_RUN, "gateway": MEMORY_RUN}
            and set(owner["container_ids"]) == set(owner["started_at"]) == services
            and set(runtime["services"]) == services and runtime["started_at"] == owner["started_at"]
            and runtime["redis_after_app"]["run_id"] == MEMORY_EPOCH
            and owner["container_ids"]["db"] == prior_owner["container_ids"]["db"] == REFERENCE_DB,
            "e2_memory_owner")
    for name, cid in owner["container_ids"].items():
        require(runtime["services"][name]["container_id"] == cid
                and read_json(folder / "B" / f"owned-start-{name}.json") == {
                    "service": name, "container_id": cid, "image_id": images[name],
                }, "e2_memory_journal")
    restored = read_json(receipt / "development-restored.json")
    before = read_json(folder / "development-before.json")
    require(restored["restored"] is True and restored["scheduler"]["state"] == "Ready"
            and restored["container_ids"] == before["container_ids"]
            == failed_pf["development_ids"] == prior_restored["container_ids"],
            "e2_memory_development_identity")
    require(RECOVERY_EPOCH in prior_epochs and MEMORY_EPOCH not in prior_epochs,
            "e2_memory_epoch_reuse")
    return owner, runtime, restored, prior_epochs + [MEMORY_EPOCH]


def previous(docker, root):
    """Preserve qualification history; adopt only the sealed prelaunch recovery."""
    for directory in (root / PREDECESSOR, USB / PREDECESSOR):
        verify_archive(directory, PREDECESSOR_SEAL)
    folder = root / PREDECESSOR
    summary = read_json(folder / "summary.json")
    require(all(summary.get(k) == v for k, v in {
        "batch_id": PREDECESSOR, "run_id": PREDECESSOR_RUN, "result": "PASS",
        "development_restoration": "PASS", "live_lifecycle_verified": True,
        "correlation_verified": True, "benign_controls": 3, "terminal_joined": 3,
        "workload_authorized": False,
    }.items()), "e2_predecessor_summary")
    evaluate_controls(json_lines(folder / "B/controls.jsonl"),
                      json_lines(folder / "B/security.v2.json.log"))
    pf = read_json(folder / "preflight.json")
    require(pf["adapter_sha256"] == ADAPTER_SHA and pf["zero_http_seal"] == verify_zero(root),
            "e2_predecessor_source")
    verify_history(ROOT, pf["historical_sources"])
    verify_archive(root / BATCH)
    historical = read_json(root / BATCH / "preflight.json")
    require(private_env_sha() == historical["freeze"]["private_env_sha256"], "e2_private_env_changed")
    owner = read_json(folder / "B/final-ownership.json")
    runtime = read_json(folder / "B/runtime-acceptance.json")
    images = approved_images(docker, app_variant=APP_V3)
    images["gateway"] = gateway_identity(GATEWAY_V2)[1]
    ids, started = owner["container_ids"], owner["started_at"]
    require(set(ids) == set(started) == {"app", "db", "gateway", "redis"}
            and owner["images"] == images and owner["run_id"] == PREDECESSOR_RUN
            and owner["owners"] == {"redis": PREDECESSOR_RUN, "gateway": PREDECESSOR_RUN}
            and ids["db"] == REFERENCE_DB and runtime["run_id"] == PREDECESSOR_RUN,
            "e2_predecessor_owner")
    historical_restored = read_json(folder / "development-restored.json")
    require(historical_restored["restored"] is True, "e2_predecessor_restore")
    owner, runtime, restored, epochs = recovery_receipts(root, pf, owner, historical_restored, images)
    owner, runtime, restored, epochs = memory_recovery_receipts(
        root, pf, owner, restored, images, epochs,
    )
    ids, started = owner["container_ids"], owner["started_at"]
    rows = docker.containers()
    services = verify_stopped_rows(rows, ids, started, images)
    require(normalize(services["db"]).mounts == (
        ("volume", REFERENCE_VOLUME, "/var/lib/mysql", True),
    ), "e2_recovered_db_mount")
    for name in ("app", "redis", "gateway"):
        validate_previous_container(services[name], name, images, owner["owners"].get(name),
                                    tls_directory=TLS_ROOT / "server" if name == "gateway" else None,
                                    gateway_variant=GATEWAY_V2, app_variant=APP_V3)
    reference = inspect_volume(docker, REFERENCE_VOLUME)
    validate_reference_volume(reference)
    check_attachments(rows, {REFERENCE_VOLUME: reference}, {REFERENCE_VOLUME: ids["db"]})
    validate_created(candidate("E2-L", 1), MEMORY_RUN, runtime["volumes"])
    for key, archived in runtime["volumes"].items():
        require(inspect_volume(docker, archived["Name"]) == archived, "e2_predecessor_volume")
        service = "redis" if key == "redis_data" else "gateway"
        check_attachments(rows, {archived["Name"]: archived}, {archived["Name"]: ids[service]})
    require(verify_lab() == pf["tls"] and trust_receipt(pf["tls"]) == pf["trust"], "e2_tls_identity")
    require({n: r["Id"] for n, r in development_rows(docker, running=True).items()}
            == restored["container_ids"] and task_action("inspect")["state"] == "Ready",
            "e2_recovered_development_not_ready")
    return {"kind": "e2_first_candidate", "predecessor_batch": MEMORY_BATCH,
            "predecessor_seal": MEMORY_SEAL, "adapter_sha256": ADAPTER_SHA,
            "predecessor_kind": "sealed_memory_prelaunch_recovery",
            "qualification_batch": PREDECESSOR, "qualification_seal": PREDECESSOR_SEAL,
            "historical_sources": pf["historical_sources"], "gateway_candidate": pf["gateway_candidate"],
            "app_candidate": pf["app_candidate"], "tls": pf["tls"], "trust": pf["trust"],
            "previous_epochs": epochs,
            "predecessor": {**owner, "gateway_lab_tls": True, "gateway_variant": GATEWAY_V2,
                            "app_variant": APP_V3}, "development_ids": restored["container_ids"],
            "runner_sha256": source_digest(runner_path()), "script_sha256": SCRIPT_SHA,
            "design_sha256": DESIGN_SHA, "workload_authorized": False}


def runner_path():
    return BENCHMARK_ROOT / "harness/security_load_e2_first.py"


def gateway_clock(docker, container_id):
    """Coarse UTC agreement probe, not per-request clock synchronization."""
    before = now_ms()
    value = int(docker.call("exec", container_id, "date", "+%s", timeout=5).strip()) * 1000
    after = now_ms()
    require(after - before <= 5000 and before - 2000 <= value <= after + 2000,
            "e2_gateway_clock_disagreement")
    return {"host_before_ms": before, "gateway_epoch_ms": value, "host_after_ms": after}


class E2First(LiveQualification):
    def guard(self):
        rows = super().guard()
        require(source_digest(SCRIPT) == SCRIPT_SHA
                and source_digest(runner_path()) == self.evidence["runner_sha256"]
                and private_env_sha() == self.env_sha, "e2_runtime_sources_changed")
        return rows

    def before_stop(self, plan, run_id, folder, config, running, result):
        require(self.active == {n: r["Id"] for n, r in running.items()}, "e2_ownership")
        sources()
        generator_idle()
        write_json(folder / "design.json", plan.design)
        write_json(folder / "native-inspect.json", native_inspect(run_id))
        collector = QualificationCollector(self, plan, run_id, config, running,
                                           result["redis_after_app"]["run_id"], folder)
        gw = self.active["gateway"]
        with (folder / "resources.jsonl").open("x", encoding="utf-8", newline="\n") as handle:
            watchdog = Watchdog(collector, handle)
            watchdog.run_phase("idle", 30)
            self.metrics(folder, gw, "before")
            write_json(folder / "clock-before.json", gateway_clock(self.docker, gw))
            sample, detail = collector.collect()
            watchdog.accept_sample("launch_gate", sample, detail, time.monotonic())
            require(sample.windows_available >= 1536 * MIB and sample.vm_available >= 768 * MIB,
                    "e2_launch_memory_floor")
            generator_idle()
            require(verify_lab() == self.evidence["tls"] and
                    trust_receipt(self.evidence["tls"]) == self.evidence["trust"], "e2_launch_tls")
            sources()
            self.guard()
            watchdog.policy.check_freshness()
            args, env = k6_command(SCRIPT, folder)
            args = args[:-1] + native_arguments(run_id) + [args[-1]]
            launch = now_ms()
            with (folder / "k6-stdout.log").open("xb") as out, (folder / "k6-stderr.log").open("xb") as err:
                process = subprocess.Popen(args, env=env, stdout=out, stderr=err, shell=False)
                try:
                    watchdog.run_phase("before_event_recovery_drain", 220, process)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=10)
            exit_ms = now_ms()
            watchdog.run_phase("settle", 10)
        write_json(folder / "timeline.json", {"launch_ms": launch, "exit_ms": exit_ms,
                                              "exit_code": process.returncode})
        self.metrics(folder, gw, "after")
        write_json(folder / "clock-after.json", gateway_clock(self.docker, gw))
        _, final, _ = self.snapshot(plan, run_id, config, set(running))
        require(all(final[n]["Id"] == self.active[n] and final[n]["State"]["StartedAt"] ==
                    running[n]["State"]["StartedAt"] for n in final), "e2_post_runtime_identity")
        fixture = fixture_readback(self.docker, final)
        require(fixture == result["fixture"], "e2_fixture_changed")
        write_json(folder / "fixture-after.json", fixture)


def closed_review(folder, run_id, capture_start_ms, capture_end_ms):
    arm = folder / "B"
    plan = read_json(arm / "design.json")
    timeline = read_json(arm / "timeline.json")
    events, bounds = client_events(json_lines(arm / "request-outcomes.jsonl"), plan, run_id,
                                  timeline["launch_ms"], timeline["exit_ms"])
    report = replay(plan, run_id, events, json_lines(arm / "security.v2.json.log"),
                    json_lines(arm / "k6-raw.jsonl"), phase_bounds_ms=bounds,
                    capture_start_ms=capture_start_ms, capture_end_ms=capture_end_ms,
                    generator_exit_code=timeline["exit_code"])
    # Only a single native origin was used. No per-request peer evidence is claimed.
    report["native_source_verified"] = True
    report["runtime_ownership_verified"] = True
    report["native_phase_origins_verified"] = True
    return report


def run():
    require(os.name == "nt", "e2_windows_only")
    root = validate_evidence_root(APPROVED_ROOT, ROOT, APPROVED_ROOT)
    sources()
    idle(root)
    disk_check(root)
    docker = Docker()
    evidence = previous(docker, root)
    # Inspect before acquiring the marker or suspending Development.
    native_inspect(new_id())
    require(windows_preflight_sample()["available_mib"] >= 1536, "e2_pre_stop_floor")
    marker = RunMarker(root, ROOT, root, new_id())
    marker.acquire()
    folder = marker.create_run_directory()
    print(f"E2-L candidate evidence: {folder}", flush=True)
    adapter = None
    try:
        require(previous(docker, root) == evidence, "e2_predecessor_changed")
        write_json(folder / "preflight.json", evidence)
        dev = DevelopmentSession(docker, marker, folder)
        require(dev.ids == evidence["development_ids"], "e2_development_identity")
        dev.stop()
        result = {"kind": "e2_first_candidate_result", "batch_id": marker.run_id,
                  "cell": "E2-L", "repetition": 1, "design_sha256": DESIGN_SHA,
                  "workload_authorized": False, "topology_verified": False,
                  "experimental_validity": "pending_review"}
        if windows_preflight_sample()["available_mib"] >= 1536:
            adapter = E2First(docker, marker, folder, evidence)
            adapter.env_sha = private_env_sha()
            capture_start = now_ms()
            adapter.arm("B")
            capture_end = now_ms()
            run_id = read_json(folder / "B/final-ownership.json")["run_id"]
            write_json(folder / "capture-bounds.json", {"start_ms": capture_start, "end_ms": capture_end})
            result["run_id"] = run_id
        else:
            result.update(result="DEFERRED", reason="e2_post_stop_floor")
        dev.restore()
        result["development_restoration"] = "PASS"
        if adapter is not None:
            try:
                report = closed_review(folder, run_id, capture_start, capture_end)
                write_json(folder / "replay.json", report)
                groups = report["accounting"]["groups"]
                complete = (report["full_load_candidate"] and report["decision_coverage_complete"]
                            and all(not row["transport"] and not row["missing_success_latency"]
                                    for row in groups))
                result.update(result="PASS" if complete else "INCOMPLETE",
                              full_load_candidate=report["full_load_candidate"],
                              decision_coverage_complete=report["decision_coverage_complete"],
                              groups=groups, recovery=report["windows"]["recovery"],
                              http_429_verified=any(row["limit"] > 0 for row in groups),
                              max_absolute_start_jitter_ms=report["windows"]["max_absolute_start_jitter_ms"])
            except (SafetyError, OSError, ValueError, KeyError, TypeError) as exc:
                result.update(result="INCOMPLETE", reason=str(exc) if isinstance(exc, SafetyError)
                              else type(exc).__name__)
        sources()
        write_json(folder / "summary.json", result)
        seal(folder)
        disk_check(root)
        backup = USB / marker.run_id
        require(not os.path.lexists(backup), "e2_backup_exists")
        shutil.copytree(folder, backup)
        verify_seal(backup)
        checksum = safe_file(folder / "SHA256SUMS").read_bytes()
        require(checksum == safe_file(backup / "SHA256SUMS").read_bytes(), "e2_backup_seal")
        marker.release(closed=True, restored=True)
        return {**result, "seal_sha256": hashlib.sha256(checksum).hexdigest(),
                "usb_copy_verified": True, "marker_retired": True}
    except (Exception, KeyboardInterrupt) as exc:
        try:
            write_json(folder / "failure.json", {"reason": str(exc) if isinstance(exc, SafetyError)
                       else type(exc).__name__, "workload_authorized": False})
            if adapter is not None:
                adapter.stop_owned_after_failure()
        except Exception:
            print("Closure unverified; preserve marker and evidence", flush=True)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--approve-e2-l-p1-benign-only", action="store_true", required=True)
    parser.parse_args()
    try:
        result = run()
        print(json.dumps(result, indent=2))
        return 0 if result["result"] == "PASS" else 1
    except (Exception, KeyboardInterrupt) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, SafetyError) else type(exc).__name__))
        print("Preserve evidence and marker if created. No automatic retry.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
