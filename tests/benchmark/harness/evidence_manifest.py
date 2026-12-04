"""Draft client manifest and local integrity helpers; not a complete experiment seal."""

import hashlib
import json
import os
from pathlib import Path

from e1_evidence import FIXTURE_SHA, TRACE_SHA, json_lines, reconcile, safe_file
from safety_guards import MIB, require, validate_run_id
from safety_state import _safe_existing_directory


def client_manifest(report):
    validate_run_id(report["run_id"])
    require(report["arm"] in ("A", "B") and report["kind"] == "client_accounting_candidate"
            and report["schedule_sha256"] == TRACE_SHA and report["fixture_sha256"] == FIXTURE_SHA,
            "manifest_client_identity")
    missing = {"state_preparation": "runtime_receipts_not_linked",
               "resource_samples": "live_collector_not_integrated",
               "tls_policy": "not_verified", "source_image_provenance": "not_verified",
               "timeline": "runner_not_integrated", "gateway_metrics": "not_applicable" if report["arm"] == "A"
               else "not_collected", "backup": "not_verified", "restoration": "not_verified"}
    return {"schema": 1, "kind": "draft_client_manifest", "run_id": report["run_id"],
            "arm": report["arm"], "purpose": "pilot", "protocol_version": "0.5", "level": "L2",
            "workload": {"trace": "E1-MAIN-v1", "schedule_sha256": TRACE_SHA,
                         "fixture_sha256": FIXTURE_SHA, "seed": 20261203, "rate_rps": 1,
                         "warmup_s": 60, "measurement_s": 120},
            "client_accounting_complete": report["client_accounting_complete"],
            "intended_load_delivered": report["intended_load_delivered"],
            "coverage_gaps": missing, "experiment_validity": "not_evaluated", "workload_authorized": False}


def inventory(directory):
    """Hash only a closed, owner-controlled directory; caller must stop writers first."""
    root = _safe_existing_directory(directory)
    files = {}
    total = 0
    def walk_error(exc):
        raise exc

    for parent, folders, names in os.walk(root, followlinks=False, onerror=walk_error):
        for folder in folders:
            _safe_existing_directory(Path(parent) / folder)
        for name in names:
            path = Path(parent) / name
            if path == root / "SHA256SUMS":
                continue
            relative = path.relative_to(root).as_posix()
            require(all(ord(c) >= 32 and ord(c) != 127 for c in relative) and "\\" not in relative,
                    "invalid_evidence_filename")
            safe_file(path)
            before = path.stat()
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            after = path.stat()
            require((before.st_size, before.st_mtime_ns, before.st_ino) ==
                    (after.st_size, after.st_mtime_ns, after.st_ino), "evidence_changed_during_hash")
            total += after.st_size
            require(total < 128 * MIB, "evidence_budget")
            files[relative] = digest
    require(bool(files), "empty_evidence")
    return files


def manifest_bytes(files):
    return "".join(f"{digest}  {name}\n" for name, digest in sorted(files.items())).encode("utf-8")


def seal(directory):
    root = _safe_existing_directory(directory)
    expected = manifest_bytes(inventory(root))
    path = root / "SHA256SUMS"
    with path.open("xb") as handle:
        handle.write(expected)
        handle.flush()
        os.fsync(handle.fileno())
    verify_seal(root)


def verify_seal(directory):
    root = _safe_existing_directory(directory)
    manifest = safe_file(root / "SHA256SUMS")
    require(manifest.read_bytes() == manifest_bytes(inventory(root)), "evidence_checksum_mismatch")


def process_client_evidence(directory, arm, run_id, *, exit_code):
    """Read closed client streams and create derived files without overwriting raw data.

    The future runner must bind directory to the owned run and stop writers first.
    No full experiment seal is created here.
    """
    root = _safe_existing_directory(directory)
    raw = root / "k6-raw.jsonl"
    outcomes = root / "request-outcomes.jsonl"
    require(safe_file(raw).stat().st_size + safe_file(outcomes).stat().st_size < 128 * MIB,
            "evidence_budget")
    report = reconcile(json_lines(outcomes), json_lines(raw), arm, run_id, exit_code=exit_code)
    manifest = client_manifest(report)
    files = {"client-report.json": report, "draft-client-manifest.json": manifest}
    require(all(not os.path.lexists(root / name) for name in files), "derived_evidence_exists")
    for name, data in files.items():
        with (root / name).open("x", encoding="utf-8", newline="\n") as handle:
            json.dump(data, handle, indent=2, sort_keys=True, allow_nan=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
    return report
