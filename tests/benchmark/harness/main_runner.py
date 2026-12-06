"""Explicitly approved E1 main batch; immutable schedule, no retry or volume retirement."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

from app_candidate import verify_app_candidate
from e1_evidence import safe_file
from evidence_manifest import (
    main_client_index, process_client_evidence, seal_main_batch, verify_seal,
)
from fresh_state_acceptance import (
    failure_diagnostic, generator_idle, new_id, port_open, write_json,
)
from gateway_candidate import verify_candidate
from lab_tls import TLS_ROOT, verify_lab
from main_native import arguments, native_inspect, source_digest, verify_receipt, verify_sources
from main_plan import build_design, digest, selected_pair
from pilot_runner import (
    DevelopmentSession, Pilot, WAF_V2_INTEGRATION_ACCEPTED, development_rows,
    k6_command, preflight, scheduler_disabled, task_action,
)
from predecessor_receipt import inspect_predecessor
from resource_collector import directory_bytes, windows_preflight_sample
from runtime_inspector import APPROVED_ROOT, BENCHMARK_ROOT, ROOT, Docker
from safety_guards import (
    APP_V3, GATEWAY_V2, GIB, HEX64, E1Plan, SafetyError, require, validate_main_plan,
)
from safety_state import RunMarker, _safe_existing_directory, validate_evidence_root

PILOT_BATCH = "20261205T043026Z-e90d6a3f96864184"
SCHEDULER_BATCH = "20261205T072508Z-fb767bc1cfbe4a2a"
PILOT_SEAL_SHA = "a25e59afc856452095b10b59de5c2e6359031a4f05f230879185e48feaf08df4"
BACKUP_ROOT = Path("E:/ASG-Backup")
# Explicit operator approval plus a matching admission digest is still mandatory.
# This policy enables the bounded candidate, not a claim of live validation.
MAIN_EXECUTION_POLICY_ENABLED = True


def read_json(path):
    return json.loads(safe_file(path).read_text(encoding="utf-8"))


def seal_sha(folder):
    return hashlib.sha256(safe_file(folder / "SHA256SUMS").read_bytes()).hexdigest()


def verify_backup(root):
    """Reverify the explicitly reviewed USB copy, not just a drive-letter difference."""
    source = _safe_existing_directory(root / PILOT_BATCH)
    backup = _safe_existing_directory(BACKUP_ROOT / PILOT_BATCH)
    script = r'''
$ErrorActionPreference = 'Stop'
$d = @(Get-Partition -DriveLetter D)
$e = @(Get-Partition -DriveLetter E)
if ($d.Count -ne 1 -or $e.Count -ne 1) { throw 'partition inventory' }
[pscustomobject]@{source=[int]$d[0].DiskNumber; backup=[int]$e[0].DiskNumber} | ConvertTo-Json -Compress
'''
    result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                            capture_output=True, text=True, timeout=15, check=False)
    require(result.returncode == 0, "main_backup_disk_inventory")
    disks = json.loads(result.stdout)
    require(disks == {"source": 0, "backup": 1}, "main_backup_disk_changed")
    for relative in ("", "A", "B"):
        verify_seal(source / relative)
        verify_seal(backup / relative)
        require(seal_sha(source / relative) == seal_sha(backup / relative), "main_backup_seal_changed")
    require(seal_sha(source) == PILOT_SEAL_SHA, "main_pilot_seal_changed")
    return {"kind": "pilot_backup_reverified", "batch_id": PILOT_BATCH,
            "source_disk": 0, "backup_disk": 1, "seal_sha256": PILOT_SEAL_SHA,
            "backup_path": str(backup), "restore_test": "owner_reported_PASS_2026-12-05"}


def verify_live_source():
    verify_sources()
    path = BENCHMARK_ROOT / "k6/e1_main_workload.js"
    candidate = safe_file(path).read_bytes().replace(b"\r\n", b"\n")
    latch = b"const MAIN_EXECUTION_ENABLED = false;"
    require(candidate.count(latch) == 1, "main_activation_source_shape")
    original_comment = b"// Main workload candidate. Native inspect only until a separate activation review."
    reviewed_comment = b"// Guarded main workload. Execute only through main_runner.py after explicit approval."
    require(candidate.count(original_comment) == 1, "main_activation_source_shape")
    expected = candidate.replace(latch, b"const MAIN_EXECUTION_ENABLED = true;")
    expected = expected.replace(original_comment, reviewed_comment)
    live = safe_file(path.with_name("e1_main_live.js")).read_bytes().replace(b"\r\n", b"\n")
    require(live == expected, "main_activation_source_changed")
    return hashlib.sha256(live).hexdigest()


def fingerprints():
    files = sorted((BENCHMARK_ROOT / "harness").glob("*.py"))
    files += sorted((BENCHMARK_ROOT / "k6").glob("*.js"))
    files += sorted((BENCHMARK_ROOT / "k6").glob("*.json"))
    files += [BENCHMARK_ROOT / "docs/BENCHMARK_PROTOCOL.md",
              BENCHMARK_ROOT / "docs/E1_MAIN_DESIGN.md",
              ROOT / "docker-compose.benchmark.yml", ROOT / "docker-compose.benchmark.direct.yml"]
    return {p.relative_to(ROOT).as_posix(): source_digest(p) for p in files}


def private_env_digest():
    # Local stability check only. Never print the environment or its individual digest.
    return hashlib.sha256(safe_file(ROOT / ".env.benchmark.local").read_bytes()).hexdigest()


def verify_frozen_sources(freeze):
    require(fingerprints() == freeze["sources"]
            and private_env_digest() == freeze["private_env_sha256"]
            and verify_live_source() == freeze["live_sha256"], "main_frozen_sources_changed")


def admission(docker, root):
    """Read-only preflight; no generator execution, Docker mutation or marker acquisition."""
    require(WAF_V2_INTEGRATION_ACCEPTED, "waf_v2_live_integration_pending")
    backup = verify_backup(root)
    scheduler = verify_receipt(root, SCHEDULER_BATCH)
    live_sha = verify_live_source()
    evidence = preflight(docker, root, PILOT_BATCH)
    predecessor = evidence["predecessor"]
    require(predecessor.get("app_variant") == APP_V3
            and predecessor.get("gateway_variant") == GATEWAY_V2, "main_predecessor_image_pair")
    require(shutil.disk_usage(root).free >= 9 * GIB, "main_evidence_disk_reserve")
    source_map = fingerprints()
    env_digest = private_env_digest()
    # Options must be validated on the exact executable candidate, not the locked predecessor.
    for pair in build_design()["pairs"]:
        for arm in pair["order"]:
            native_inspect(pair["pair_id"], arm, "20261205T000000Z-0123456789abcdef",
                           workload=True, live=True)
    require(fingerprints() == source_map and verify_live_source() == live_sha
            and private_env_digest() == env_digest, "main_sources_changed_during_admission")
    freeze = {"kind": "e1_main_freeze_candidate", "design": build_design(),
              "scheduler_batch": SCHEDULER_BATCH, "scheduler_seal_sha256": seal_sha(root / SCHEDULER_BATCH),
              "scheduler": scheduler, "backup": backup, "predecessor": predecessor,
              "gateway_candidate": evidence["gateway_candidate"],
              "app_candidate": evidence["app_candidate"], "tls": evidence["tls"],
              "trust": evidence["trust"], "native": evidence["native"],
              "sources": source_map, "live_sha256": live_sha,
              "private_env_sha256": env_digest,
              "workload_authorized": False}
    return {**evidence, "kind": "e1_main_preflight", "freeze": freeze,
            "freeze_sha256": digest(freeze), "workload_authorized": False}


def require_approval(evidence, supplied):
    require(MAIN_EXECUTION_POLICY_ENABLED, "main_execution_policy_disabled")
    require(isinstance(supplied, str) and HEX64.fullmatch(supplied) is not None
            and supplied == evidence["freeze_sha256"] == digest(evidence["freeze"]),
            "main_freeze_approval_mismatch")


class MainRunner(Pilot):
    """Reuse the Pilot lifecycle; only design, workload, folder and report are different."""

    def __init__(self, docker, marker, directory, evidence):
        super().__init__(docker, marker, directory, evidence)
        self.pair = None
        self.current_arm = None
        self.sequence = [(p["pair_id"], arm) for p in build_design()["pairs"] for arm in p["order"]]
        self.completed = []
        self.run_ids = set()

    def verify_frozen_sources(self):
        verify_frozen_sources(self.evidence["freeze"])

    def guard(self):
        rows = super().guard()
        require(directory_bytes(self.directory) < 4 * GIB, "main_batch_evidence_budget")
        return rows

    def make_plan(self, arm):
        plan = E1Plan(arm, self.pair["level"], purpose="main")
        require(validate_main_plan(plan) == sum(len(self.pair["schedule"][p])
                    for p in ("warmup", "measurement")), "main_plan_slots")
        return plan

    def run_folder(self, arm):
        return self.directory / self.pair["pair_id"] / arm

    def record_owned_start(self, service, row):
        require(service not in self.active, "main_duplicate_owned_start")
        # Durable journal before issuing Docker start; never record arbitrary container IDs.
        write_json(self.run_folder(self.current_arm) / f"owned-start-{service}.json", {
            "service": service, "container_id": row["Id"], "image_id": row["Image"],
            "pair_id": self.pair["pair_id"], "arm": self.current_arm,
        })
        self.active[service] = row["Id"]

    def before_stop(self, plan, run_id, folder, config, running, result):
        require(self.active == {n: row["Id"] for n, row in running.items()},
                "main_owned_runtime_mismatch")
        super().before_stop(plan, run_id, folder, config, running, result)

    def workload_inspect(self, plan, run_id, folder):
        self.verify_frozen_sources()
        options = native_inspect(self.pair["pair_id"], plan.arm, run_id, workload=True, live=True)
        write_json(folder / "native-inspect.json", options)

    def workload_command(self, plan, run_id, folder):
        require(MAIN_EXECUTION_POLICY_ENABLED, "main_execution_policy_disabled")
        self.verify_frozen_sources()
        require(self.make_plan(plan.arm) == plan, "main_plan_changed")
        args, env = k6_command(BENCHMARK_ROOT / "k6/e1_main_live.js", folder)
        args[-1:-1] = ["--env", "ASG_E1_EXECUTE=GUARDED_MAIN",
                       *arguments(self.pair["pair_id"], plan.arm, run_id)]
        return args, env

    def client_report(self, plan, run_id, folder, exit_code):
        return process_client_evidence(folder, plan.arm, run_id, exit_code=exit_code,
                                       pair_id=self.pair["pair_id"])

    def manifest_identity(self):
        return {"kind": "main_run_candidate", "pair_id": self.pair["pair_id"],
                "level": self.pair["level"], "order": self.pair["order"],
                "repetition": self.pair["repetition"],
                "schedule_sha256": self.pair["schedule_sha256"]}

    def run_one(self, pair_id, arm):
        require(len(self.completed) < len(self.sequence)
                and self.sequence[len(self.completed)] == (pair_id, arm), "main_execution_order")
        require(not self.active, "main_previous_run_not_closed")
        self.verify_frozen_sources()
        self.pair = selected_pair(pair_id)
        self.current_arm = arm
        folder = self.directory / pair_id
        if arm == self.pair["order"][0]:
            folder.mkdir(exist_ok=False)
        self.reports = {}
        receipt = self.arm(arm)
        require(receipt["run_id"] not in self.run_ids and not self.active,
                "main_run_identity_or_closure")
        self.run_ids.add(receipt["run_id"])
        self.completed.append((pair_id, arm))
        report = self.reports[arm]
        # Preserve adverse HTTP responses with complete accounting; stop on incomplete load.
        require(report["client_accounting_complete"] and report["intended_load_delivered"],
                "main_incomplete_client_accounting")
        return receipt

    def execute(self):
        for pair in build_design()["pairs"]:
            receipts = [self.run_one(pair["pair_id"], arm) for arm in pair["order"]]
            require(receipts[0]["fixture"] == receipts[1]["fixture"]
                    and receipts[0]["redis_after_app"]["run_id"] !=
                    receipts[1]["redis_after_app"]["run_id"], "main_pair_state_mismatch")
        require(self.completed == self.sequence, "main_execution_incomplete")


def run_batch(docker, root, evidence, supplied):
    require_approval(evidence, supplied)
    marker = RunMarker(root, ROOT, root, new_id())
    folder = None
    runner = None
    try:
        marker.acquire()
        folder = marker.create_run_directory()
        print(f"Main evidence: {folder}", flush=True)
        write_json(folder / "preflight.json", evidence)
        write_json(folder / "design.json", build_design())
        current = inspect_predecessor(docker, root, PILOT_BATCH, TLS_ROOT / "server",
                                      verify_lab(), sealed=True)
        require(current == evidence["predecessor"], "main_predecessor_changed")
        require({n: r["Id"] for n, r in development_rows(docker, running=True).items()}
                == current["development_ids"], "main_development_changed")
        require(verify_candidate(docker, root) == evidence["gateway_candidate"]
                and verify_app_candidate(docker, root) == evidence["app_candidate"],
                "main_candidate_changed")
        require(verify_backup(root) == evidence["freeze"]["backup"], "main_backup_changed")
        require(not port_open(18000) and not port_open(18443)
                and not os.path.lexists(root / "STOP-PILOT"), "main_port_or_stop")
        generator_idle()
        require(windows_preflight_sample()["available_mib"] >= 1536, "preflight_memory_floor")
        verify_frozen_sources(evidence["freeze"])
        dev = DevelopmentSession(docker, marker, folder)
        dev.stop()
        scheduler_disabled()
        require(windows_preflight_sample()["available_mib"] >= 1536, "post_stop_memory_floor")
        runner = MainRunner(docker, marker, folder, evidence)
        runner.execute()
        runner.verify_frozen_sources()
        index = main_client_index(folder)
        write_json(folder / "client-index.json", index)
        dev.restore()
        summary = {"kind": "main_candidate_batch", "batch_id": marker.run_id,
                   "freeze_sha256": supplied, "runs": len(index["runs"]),
                   "accounting_complete": all(r["accounting_complete"] for r in index["runs"]),
                   "intended_load_delivered": all(r["intended_load_delivered"] for r in index["runs"]),
                   "validity": "pending_review", "development_restoration": "PASS",
                   "workload_authorized": False}
        write_json(folder / "summary.json", summary)
        seal_main_batch(folder)
        marker.release(closed=True, restored=True)
        return summary
    except (Exception, KeyboardInterrupt) as exc:
        if folder is not None:
            try:
                reason = str(exc) if isinstance(exc, SafetyError) else "main_operation_failed"
                write_json(folder / "failure.json", {"reason": reason, **failure_diagnostic(exc),
                           "completed": [] if runner is None else runner.completed,
                           "workload_authorized": False})
            except Exception:
                pass
            if runner is not None:
                try:
                    runner.stop_owned_after_failure()
                    write_json(folder / "abort-stop.json", {"owned_stop_attempt": "completed",
                               "restoration": "not_verified", "workload_authorized": False})
                except Exception:
                    print("OWNED STOP UNVERIFIED; preserve marker", flush=True)
        # Never retry or restore an unverified partial state; do not remove volumes or marker.
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--verify-main", action="store_true")
    mode.add_argument("--approve-main", action="store_true")
    mode.add_argument("--verify-completed", metavar="BATCH_ID")
    parser.add_argument("--freeze-sha")
    args = parser.parse_args()
    try:
        require(args.approve_main == (args.freeze_sha is not None), "main_approval_arguments")
        if args.approve_main:
            require(MAIN_EXECUTION_POLICY_ENABLED, "main_execution_policy_disabled")
        root = validate_evidence_root(APPROVED_ROOT, ROOT, APPROVED_ROOT)
        docker = Docker()
        if args.verify_completed:
            require(not os.path.lexists(root / ".asg-benchmark.lock"), "main_marker_unresolved")
            from main_predecessor import verify_main_predecessor
            result = verify_main_predecessor(docker, root, args.verify_completed,
                                             TLS_ROOT / "server", verify_lab())
            require({n: r["Id"] for n, r in development_rows(docker, running=True).items()}
                    == result["development_ids"], "main_development_changed")
            require(task_action("inspect")["state"] == "Ready"
                    and not port_open(18000) and not port_open(18443), "main_restoration_state")
            generator_idle()
            print(json.dumps(result, indent=2))
            return 0
        evidence = admission(docker, root)
        if args.verify_main:
            print(json.dumps({"kind": "main_read_only_admission", "result": "PASS",
                              "freeze_sha256": evidence["freeze_sha256"],
                              "scheduler_batch": SCHEDULER_BATCH, "predecessor_batch": PILOT_BATCH,
                              "backup": evidence["freeze"]["backup"], "native_inspects": 18,
                              "planned_runs": 18, "execution_policy_enabled": MAIN_EXECUTION_POLICY_ENABLED,
                              "workload_authorized": False}, indent=2))
            return 0
        print(json.dumps(run_batch(docker, root, evidence, args.freeze_sha), indent=2))
        return 0
    except (Exception, KeyboardInterrupt) as exc:
        reason = str(exc) if isinstance(exc, SafetyError) else "main_operation_failed"
        print(f"DENIED: {reason}; preserve evidence; no retry", flush=True)
        print(json.dumps(failure_diagnostic(exc)), flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
