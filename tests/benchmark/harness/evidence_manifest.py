"""Draft client manifest and local integrity helpers; not a complete experiment seal."""

import hashlib
import json
import os
from pathlib import Path

from e1_evidence import FIXTURE_SHA, TRACE_SHA, json_lines, reconcile, reconcile_main, safe_file
from main_plan import VERSION, build_design, selected_pair, verify_design
from safety_guards import GIB, MIB, require, validate_run_id
from safety_state import _safe_existing_directory


def client_manifest(report):
    validate_run_id(report["run_id"])
    require(report["arm"] in ("A", "B") and report["fixture_sha256"] == FIXTURE_SHA,
            "manifest_client_identity")
    if report["kind"] == "main_client_accounting_candidate":
        require(report["schema"] == 1 and report["workload_authorized"] is False
                and report["experiment_validity"] == "not_evaluated"
                and all(type(report[k]) is bool for k in ("client_accounting_complete",
                                                        "intended_load_delivered")),
                "manifest_main_state")
        pair = selected_pair(report["pair_id"])
        schedule = pair["schedule"]
        require(report["schedule_sha256"] == pair["schedule_sha256"]
                and report["level"] == pair["level"] and report["seed"] == schedule["seed"],
                "manifest_main_identity")
        workload = {"trace": VERSION, "schedule_sha256": pair["schedule_sha256"],
                    "fixture_sha256": FIXTURE_SHA, "seed": schedule["seed"],
                    "rate_rps": schedule["rate"] / schedule["time_unit_s"],
                    "warmup_s": 60, "measurement_s": 120}
        identity = {"purpose": "main", "level": pair["level"], "pair_id": pair["pair_id"],
                    "repetition": pair["repetition"], "order": pair["order"]}
    else:
        require(report["kind"] == "client_accounting_candidate"
                and report["schedule_sha256"] == TRACE_SHA, "manifest_client_identity")
        workload = {"trace": "E1-MAIN-v1", "schedule_sha256": TRACE_SHA,
                    "fixture_sha256": FIXTURE_SHA, "seed": 20261203, "rate_rps": 1,
                    "warmup_s": 60, "measurement_s": 120}
        identity = {"purpose": "pilot", "level": "L2"}
    missing = {"state_preparation": "runtime_receipts_not_linked",
               "resource_samples": "live_collector_not_integrated",
               "tls_policy": "not_verified", "source_image_provenance": "not_verified",
               "timeline": "runner_not_integrated", "gateway_metrics": "not_applicable" if report["arm"] == "A"
               else "not_collected", "backup": "not_verified", "restoration": "not_verified"}
    return {"schema": 1, "kind": "draft_client_manifest", "run_id": report["run_id"],
            "arm": report["arm"], "protocol_version": "0.5", **identity, "workload": workload,
            "client_accounting_complete": report["client_accounting_complete"],
            "intended_load_delivered": report["intended_load_delivered"],
            "coverage_gaps": missing, "experiment_validity": "not_evaluated", "workload_authorized": False}


def _inventory(directory, byte_limit):
    """Internal bounded hashing; caller must stop writers first."""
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
            require(total < byte_limit, "evidence_budget")
            files[relative] = digest
    require(bool(files), "empty_evidence")
    return files


def inventory(directory):
    """Historical per-run/Pilot seal policy; do not widen its default budget."""
    return _inventory(directory, 128 * MIB)


def manifest_bytes(files):
    return "".join(f"{digest}  {name}\n" for name, digest in sorted(files.items())).encode("utf-8")


def seal(directory):
    root = _safe_existing_directory(directory)
    expected = manifest_bytes(inventory(root))
    _write_checksum(root, expected)
    verify_seal(root)


def _write_checksum(root, expected):
    path = root / "SHA256SUMS"
    with path.open("xb") as handle:
        handle.write(expected)
        handle.flush()
        os.fsync(handle.fileno())


def verify_seal(directory):
    root = _safe_existing_directory(directory)
    manifest = safe_file(root / "SHA256SUMS")
    require(manifest.read_bytes() == manifest_bytes(inventory(root)), "evidence_checksum_mismatch")


def process_client_evidence(directory, arm, run_id, *, exit_code, pair_id=None):
    """Read closed client streams and create derived files without overwriting raw data.

    The future runner must bind directory to the owned run and stop writers first.
    No full experiment seal is created here.
    """
    root = _safe_existing_directory(directory)
    raw = root / "k6-raw.jsonl"
    outcomes = root / "request-outcomes.jsonl"
    require(safe_file(raw).stat().st_size + safe_file(outcomes).stat().st_size < 128 * MIB,
            "evidence_budget")
    if pair_id is None:
        report = reconcile(json_lines(outcomes), json_lines(raw), arm, run_id, exit_code=exit_code)
    else:
        report = reconcile_main(json_lines(outcomes), json_lines(raw), arm, run_id,
                                pair_id=pair_id, exit_code=exit_code)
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


def main_client_index(directory):
    """Review-only ordered index for a complete 18-run main evidence tree.

    Each run must already be sealed under the unchanged per-run limit. This
    checks identity and completeness of the layout, not runtime validity.
    The execution order must also be verified against runtime timelines later.
    """
    root = _safe_existing_directory(directory)
    design = build_design()
    verify_design(json.loads(safe_file(root / "design.json").read_text(encoding="utf-8")))
    pairs = {pair["pair_id"] for pair in design["pairs"]}
    root_entries = list(root.iterdir())
    require({p.name for p in root_entries if p.is_dir()} == pairs, "main_batch_pair_inventory")
    root_bytes = sum(safe_file(p).stat().st_size for p in root_entries if not p.is_dir())
    require(root_bytes < 128 * MIB, "main_batch_metadata_budget")
    runs = []
    seen = set()
    for pair in design["pairs"]:
        pair_id = pair["pair_id"]
        folder = _safe_existing_directory(root / pair_id)
        require({p.name for p in folder.iterdir()} == {"A", "B"}, "main_batch_arm_inventory")
        for arm in pair["order"]:
            run = _safe_existing_directory(folder / arm)
            verify_seal(run)
            report = json.loads(safe_file(run / "client-report.json").read_text(encoding="utf-8"))
            manifest = json.loads(safe_file(run / "draft-client-manifest.json").read_text(encoding="utf-8"))
            require(report["kind"] == "main_client_accounting_candidate" and report["arm"] == arm
                    and report["pair_id"] == pair_id and manifest == client_manifest(report),
                    "main_batch_client_identity")
            require(report["run_id"] not in seen, "main_batch_duplicate_run")
            seen.add(report["run_id"])
            runs.append({"pair_id": pair_id, "arm": arm, "run_id": report["run_id"],
                         "schedule_sha256": pair["schedule_sha256"],
                         "accounting_complete": report["client_accounting_complete"],
                         "intended_load_delivered": report["intended_load_delivered"]})
    require(len(runs) == design["runs"], "main_batch_run_count")
    return {"kind": "main_batch_client_index", "runs": runs,
            "experiment_validity": "not_evaluated", "workload_authorized": False}


def _main_batch_checksum(directory):
    root = _safe_existing_directory(directory)
    index = json.loads(safe_file(root / "client-index.json").read_text(encoding="utf-8"))
    require(index == main_client_index(root), "main_batch_index_mismatch")
    return manifest_bytes(_inventory(root, 4 * GIB))


def seal_main_batch(directory):
    """Seal a complete main tree only; never use for a partial/failed batch."""
    root = _safe_existing_directory(directory)
    _write_checksum(root, _main_batch_checksum(root))
    verify_main_batch_seal(root)


def verify_main_batch_seal(directory):
    root = _safe_existing_directory(directory)
    checksum = safe_file(root / "SHA256SUMS")
    require(checksum.read_bytes() == _main_batch_checksum(root), "evidence_checksum_mismatch")
