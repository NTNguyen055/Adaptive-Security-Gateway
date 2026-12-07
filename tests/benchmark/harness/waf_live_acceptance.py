"""Explicit, batch-scoped BENCH-EXEC-16 evidence correction; never run HTTP or Docker."""

import argparse
import hashlib
import json
import os
from pathlib import Path

from e1_evidence import json_lines, safe_file
from evidence_manifest import seal, verify_seal
from gateway_candidate import candidate_receipt, verify_build_evidence
from runtime_inspector import APPROVED_ROOT, ROOT
from safety_guards import SafetyError, require
from safety_state import _safe_existing_directory, validate_evidence_root
from waf_live_contract import evaluate, read_json


BATCH_ID = "20261204T134336Z-14956ace16c840b2"
RUN_ID = "20261204T134353Z-3ca8efdd20844975"
REDIS_EPOCH = "f2d265d6c4a680b3564ae84460bc521ee6102823"
SERVER_SHA = "d3b08b0bab5b0378f29c2549504078d9bd119917c2b19d181360ca031ca17938"
BUILD_MANIFEST_SHA = "bc8f4a37cc3c2bd21aef7e6c3b4f96fc999bd73f39c815f8ab05e7ad34bdb39b"
ORIGINAL_EVALUATOR_SHA = "0c67382f4ec3b4d5af802053d14e4a55bea4a4af6c0bfccb187725a2c1890710"
CORRECTED_EVALUATOR_SHA = "098aa757fd4405f0d74814aa4686f1c0946835f542c9ac7d913bbcd1b11defb6"
FAILURE_REPORT = {
    "kind": "waf_live_control_report", "accepted": False,
    "reason": "live_block_reached_upstream", "workload_authorized": False,
}
EXPECTED_REPORT = {
    "kind": "waf_live_control_report", "accepted": True, "cases": 5,
    "benign_passed": 2, "sqli_blocked": 2, "xss_blocked": 1,
    "terminal_joined": 5, "audit_joined": 3,
    "metric_delta": {"waf_sqli": 2, "waf_xss": 1},
    "privacy_schema_and_marker": "PASS", "persistent_reputation_keys": 0,
    "behavior_metric_delta": {
        "arrivals": 5, "2xx": 2, "4xx": 3, "size_samples": 5, "errors": 0,
    },
    "workload_authorized": False,
}


def receipt_directory(root):
    return root / f"waf-live-acceptance-{BATCH_ID}"


def digest(path, *, normalize=False):
    raw = safe_file(path).read_bytes()
    if normalize:
        raw = raw.replace(b"\r\n", b"\n")
    return hashlib.sha256(raw).hexdigest()


def original_seals(folder):
    verify_seal(folder)
    verify_seal(folder / "B")
    return {"batch": digest(folder / "SHA256SUMS"),
            "B": digest(folder / "B/SHA256SUMS")}


def corrected_receipt(root, batch_id):
    """Recompute only the reviewed correction; bind both seals and exact evaluator."""
    require(batch_id == BATCH_ID, "live_predecessor_acceptance")
    folder = _safe_existing_directory(root / batch_id)
    arm = _safe_existing_directory(folder / "B")
    require(not any(os.path.lexists(folder / name) for name in ("A", "failure.json")),
            "corrected_batch_shape")
    manifests = original_seals(folder)
    summary = read_json(folder / "summary.json")
    require(summary == {"kind": "waf_live_integration", "batch_id": BATCH_ID,
                        "B": RUN_ID, "integration_status": "FAIL",
                        "development_restoration": "PASS", "workload_authorized": False},
            "corrected_original_summary")
    require(read_json(arm / "live-report.json") == FAILURE_REPORT, "corrected_original_failure")
    preflight = read_json(folder / "preflight.json")
    candidate = candidate_receipt(BUILD_MANIFEST_SHA)
    require(preflight["kind"] == "waf_live_integration_preflight"
            and preflight["workload_authorized"] is False
            and preflight["gateway_candidate"] == candidate
            and verify_build_evidence(root) == candidate
            and preflight["tls"]["server_sha256"] == SERVER_SHA,
            "corrected_candidate_identity")
    require(preflight["harness_sha256"]["waf_live_contract.py"] == ORIGINAL_EVALUATOR_SHA,
            "corrected_original_evaluator")
    runtime = read_json(arm / "runtime-acceptance.json")
    require(runtime["arm"] == "B" and runtime["run_id"] == RUN_ID
            and runtime["workload_authorized"] is False
            and runtime["redis_before_app"]["run_id"] == REDIS_EPOCH
            and runtime["redis_after_app"]["run_id"] == REDIS_EPOCH
            and runtime["services"]["gateway"]["image_id"] == candidate["image_id"]
            and runtime["services"]["gateway"]["image_ref"] == candidate["image_ref"],
            "corrected_runtime_identity")
    evaluator = Path(__file__).resolve().with_name("waf_live_contract.py")
    require(digest(evaluator, normalize=True) == CORRECTED_EVALUATOR_SHA,
            "corrected_evaluator_identity")
    report = evaluate(arm, SERVER_SHA, REDIS_EPOCH)
    require(report == EXPECTED_REPORT, "corrected_report_mismatch")
    blocked = {row["request_id"] for row in json_lines(arm / "live-responses.jsonl")
               if row["status"] == 403}
    missing_timing = {row["request_id"] for row in json_lines(arm / "security.v2.json.log")
                      if row["request_id"] in blocked and row["upstream_time_seconds"] == ""}
    require(len(blocked) == 3 and missing_timing == blocked, "corrected_failure_not_reproduced")
    require(original_seals(folder) == manifests, "corrected_original_evidence_changed")
    require(digest(evaluator, normalize=True) == CORRECTED_EVALUATOR_SHA,
            "corrected_evaluator_identity")
    return {
        "kind": "waf_live_corrected_acceptance", "schema": 1,
        "correction": "BENCH-EXEC-16", "batch_id": BATCH_ID, "B": RUN_ID,
        "original_status": "FAIL", "original_reason": FAILURE_REPORT["reason"],
        "original_manifest_sha256": manifests,
        "original_evaluator_sha256": ORIGINAL_EVALUATOR_SHA,
        "corrected_evaluator_sha256": CORRECTED_EVALUATOR_SHA,
        "gateway_candidate": candidate, "server_sha256": SERVER_SHA,
        "redis_epoch": REDIS_EPOCH, "report": report,
        "experiment_validity": "not_performance_experiment",
        "workload_authorized": False,
    }


def verify_corrected_acceptance(root, batch_id):
    require(batch_id == BATCH_ID, "live_predecessor_acceptance")
    path = receipt_directory(root)
    require(os.path.lexists(path), "corrected_acceptance_missing")
    folder = _safe_existing_directory(path)
    require({p.name for p in folder.iterdir()} == {"acceptance.json", "SHA256SUMS"},
            "corrected_receipt_inventory")
    verify_seal(folder)
    receipt = read_json(folder / "acceptance.json")
    require(receipt == corrected_receipt(root, batch_id), "corrected_receipt_mismatch")
    verify_seal(folder)
    return receipt


def create_acceptance(root, batch_id):
    require(not any(os.path.lexists(root / name) for name in (".asg-benchmark.lock", "STOP-PILOT")),
            "pilot_lock_or_stop_exists")
    path = receipt_directory(root)
    require(not os.path.lexists(path), "corrected_acceptance_exists")
    receipt = corrected_receipt(root, batch_id)
    require(not any(os.path.lexists(root / name) for name in (".asg-benchmark.lock", "STOP-PILOT")),
            "pilot_lock_or_stop_exists")
    path.mkdir()
    with (path / "acceptance.json").open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(receipt, handle, indent=2, sort_keys=True, allow_nan=False)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    seal(path)
    require(verify_corrected_acceptance(root, batch_id) == receipt, "corrected_receipt_mismatch")
    return receipt


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--approve-correction", action="store_true")
    mode.add_argument("--verify-receipt", action="store_true")
    parser.add_argument("--batch", required=True)
    args = parser.parse_args(argv)
    try:
        root = validate_evidence_root(APPROVED_ROOT, ROOT, APPROVED_ROOT)
        operation = create_acceptance if args.approve_correction else verify_corrected_acceptance
        print(json.dumps(operation(root, args.batch), indent=2, sort_keys=True))
        return 0
    except (SafetyError, OSError, ValueError, KeyError, TypeError) as exc:
        reason = str(exc) if isinstance(exc, SafetyError) else "corrected_acceptance_operation_failed"
        print(f"DENIED: {reason}; preserve evidence; no retry")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
