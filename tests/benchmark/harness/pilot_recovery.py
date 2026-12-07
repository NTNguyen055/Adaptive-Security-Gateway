"""One reviewed failed-A predecessor: no container changes, no automatic retry."""

import json
import os
import subprocess

from e1_evidence import json_lines, reconcile, safe_file
from evidence_manifest import seal, verify_seal
from fresh_state_acceptance import (
    REFERENCE_DB, check_attachments, generator_idle, inspect_volume,
    validate_fixture_result, validate_previous_container, write_json,
)
from runtime_inspector import normalize
from safety_guards import require, validate_volume
from safety_state import _safe_existing_directory
from state_preparation import VOLUME_KEYS

FAILED_BATCH = "20261204T044053Z-63de0ea3596b4738"
FAILED_A = "20261204T044108Z-cd998aa941b742f4"
FAILED_EPOCH = "78896047a983d45b83d6b68fac46c3e70ca8f1d5"
FAILED_IDS = {
    "app": "f60d723581a6adc5d44206f514f2f8f7294592c00097b51c359f7edaeae1ce1a",
    "redis": "d5aa1fee2a1c8c83077446046995febf11c1c002705470de22b78e4c120e8c75",
    "db": REFERENCE_DB,
}
PROM_ID = "7ada2202ad0ca21984c6b30632e81d3ff7582458ec260042d4a481b6689da4b4"


def read_receipt(path):
    return json.loads(safe_file(path).read_text(encoding="utf-8"))


def recovered_a(root, *, sealed):
    """Validate the original failed run, never relabel it an accepted experiment."""
    folder = _safe_existing_directory(root / FAILED_BATCH)
    if sealed:
        verify_seal(folder)
    require(not os.path.lexists(folder / "B"), "unexpected_failed_batch_b")
    arm = _safe_existing_directory(folder / "A")
    result = read_receipt(arm / "runtime-acceptance.json")
    require(result["arm"] == "A" and result["run_id"] == FAILED_A
            and result["workload_authorized"] is False, "failed_a_identity")
    require(set(result["services"]) == set(FAILED_IDS), "failed_a_service_set")
    require(all(result["services"][n]["container_id"] == cid for n, cid in FAILED_IDS.items()),
            "failed_a_container_receipt")
    require(result["redis_before_app"]["run_id"] == result["redis_after_app"]["run_id"] == FAILED_EPOCH,
            "failed_a_epoch")
    validate_fixture_result(result["fixture"])
    validate_fixture_result(read_receipt(arm / "fixture-after.json"))
    require(read_receipt(folder / "failure.json")["reason"] == "schedule_header_mismatch",
            "failed_a_failure_identity")
    before = read_receipt(folder / "development-before.json")
    recovery = read_receipt(folder / "operator-recovery.json")
    require(recovery["restored"] is True and recovery["workload_authorized"] is False
            and recovery["container_ids"] == before["container_ids"]
            and before["scheduler"]["state"] == "Ready"
            and recovery["scheduler"]["state"] in ("Ready", "Running"), "recovery_receipt_mismatch")
    if sealed:
        resolution = read_receipt(folder / "operator-resolution.json")
        require(resolution == resolution_record(), "failed_resolution_mismatch")
        require(read_receipt(folder / "exclusive-marker.json")["run_id"] == FAILED_BATCH,
                "archived_marker_identity")
    return result, recovery


def resolution_record():
    return {"kind": "recovered_invalid_pilot", "batch_id": FAILED_BATCH, "run_id": FAILED_A,
            "experiment_validity": "invalid_for_paired_comparison", "development_restoration": "PASS",
            "known_failure": "schedule_header_mismatch", "native_accounting_issue": "native_counter_mismatch",
            "workload_authorized": False, "backup": "not_verified"}


def validate_current(services, historical_b, failed_a, images, previous_b, historical_ids):
    """All exact stopped identities and their independently archived volume metadata."""
    expected = {**historical_ids, **FAILED_IDS, "prometheus": PROM_ID}
    require(set(services) == set(expected), "predecessor_service_set")
    for name, cid in expected.items():
        row = services[name]
        require(row["Id"] == cid and row["State"]["Status"] == "exited"
                and row["State"]["Running"] is False and row["State"]["ExitCode"] == 0
                and row["State"]["OOMKilled"] is False, "predecessor_container_state")
        if name != "prometheus":
            receipt = failed_a if name in FAILED_IDS else historical_b
            require(row["State"]["StartedAt"] == receipt["started_at"][name]
                    and row["RestartCount"] == 0, "predecessor_start_epoch_changed")
        if name in ("app", "redis", "gateway"):
            owner = previous_b if name == "gateway" else FAILED_A
            validate_previous_container(row, name, images, owner)
        if name == "db":
            require(normalize(row).mounts == (("volume", "asg-benchmark_mysql_data", "/var/lib/mysql", True),)
                    and row["Image"] == images["db"], "predecessor_db_identity")
    require(historical_b["services"]["gateway"]["container_id"] == historical_ids["gateway"],
            "predecessor_gateway_receipt")
    return expected


def verify_current_volumes(docker, rows, expected, historical_b, failed_a, previous_b):
    for receipt, run_id, purpose, owner in (
        (failed_a, FAILED_A, "redis", "redis"),
        (historical_b, previous_b, "gateway_logs", "gateway"),
        (historical_b, previous_b, "gateway_audit", "gateway"),
        (historical_b, previous_b, "redis", None),
    ):
        key = VOLUME_KEYS[purpose]
        archived = receipt["volumes"][key]
        meta = inspect_volume(docker, archived["Name"])
        validate_volume(meta, run_id, purpose, compose_key=key)
        require(meta == archived, "predecessor_volume_metadata_changed")
        owners = {meta["Name"]: expected[owner]} if owner else {}
        check_attachments(rows, {meta["Name"]: meta}, owners)


def failed_report(root):
    folder = _safe_existing_directory(root / FAILED_BATCH / "A")
    safe_file(folder / "timeline.json")
    require("Error: attempt_budget" in safe_file(folder / "k6-stderr.log").read_text(encoding="utf-8"),
            "failed_budget_error_missing")
    # Zero exit was inferred from the original runner's watchdog path, not a separate exit receipt.
    report = reconcile(json_lines(folder / "request-outcomes.jsonl"), json_lines(folder / "k6-raw.jsonl"),
                       "A", FAILED_A, exit_code=0)
    for phase, n, extra in (("warmup", 60, 0), ("measurement", 120, 1)):
        data = report["phases"][phase]
        require(data["scheduled"] == data["started"] == data["successful"] == data["http"] == n
                and data["native_counters"]["iterations"] == n + extra
                and data["accounting_issues"] == (["native_counter_mismatch"] if extra else [])
                and data["dropped_observed"] == data["transport"] == data["unresolved"] == 0,
                "failed_a_accounting_changed")
    require(report["client_accounting_complete"] is False, "failed_a_invalidity_missing")
    return report


def marker_owner_dead(marker, payload):
    require(safe_file(marker).read_bytes() == payload, "failed_marker_changed")
    owner = json.loads(payload)
    require(set(owner) == {"run_id", "pid", "nonce"} and owner["run_id"] == FAILED_BATCH
            and type(owner["pid"]) is int and owner["pid"] == 12980
            and isinstance(owner["nonce"], str) and len(owner["nonce"]) == 32
            and all(c in "0123456789abcdef" for c in owner["nonce"]), "failed_marker_identity")
    result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                             "@(Get-Process -Id 12980 -ErrorAction SilentlyContinue).Count"],
                            capture_output=True, text=True, timeout=15, check=False)
    require(result.returncode == 0 and result.stdout.strip() == "0", "failed_marker_owner_active")
    generator_idle()


def archive_recovered(root, verify_runtime):
    """Explicit operator action; preserve raw evidence before retiring this exact dead marker.

    verify_runtime must validate live Development/scheduler, predecessor and ports. If any
    write/check fails, the unresolved marker remains; no cleanup or overwrite is attempted.
    """
    folder = _safe_existing_directory(root / FAILED_BATCH)
    marker = root / ".asg-benchmark.lock"
    payload = safe_file(marker).read_bytes()
    marker_owner_dead(marker, payload)
    verify_runtime()
    report = failed_report(root)
    require(all(not os.path.lexists(folder / name) for name in (
        "exclusive-marker.json", "operator-resolution.json", "client-report-recovered.json", "SHA256SUMS")),
        "failed_archive_already_exists")
    with (folder / "exclusive-marker.json").open("xb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    write_json(folder / "client-report-recovered.json", {
        "exit_code_basis": "inferred_from_runner_watchdog_gate", "report": report,
        "experiment_validity": "invalid_for_paired_comparison",
    })
    write_json(folder / "operator-resolution.json", resolution_record())
    seal(folder)
    verify_runtime()
    marker_owner_dead(marker, payload)
    verify_seal(folder)
    marker.unlink()
    return {"kind": "recovered_predecessor_sealed", "batch_id": FAILED_BATCH,
            "experiment_validity": "invalid_for_paired_comparison", "workload_authorized": False}
