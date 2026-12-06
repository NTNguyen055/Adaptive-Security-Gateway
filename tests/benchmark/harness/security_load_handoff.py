"""Read-only E1-to-E2/E3 runtime handoff. Never starts a workload or changes Docker."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

from app_candidate import verify_app_candidate
from e1_evidence import safe_file
from evidence_manifest import _inventory, manifest_bytes, verify_seal
from fresh_state_acceptance import (
    REFERENCE_DB, check_attachments, generator_idle, inspect_volume, port_open,
    validate_previous_container,
)
from gateway_candidate import verify_candidate
from lab_tls import TLS_ROOT, verify_lab
from main_native import source_digest
from main_plan import digest as e1_digest
from main_predecessor import final_owners
from pilot_preflight import K6, K6_SHA
from pilot_recovery import PROM_ID
from pilot_runner import development_rows, source_probe, trust_receipt
from predecessor_receipt import runtime_receipt
from resource_collector import REBOOT_VM_TOTAL
from runtime_inspector import APPROVED_ROOT, ROOT, Docker, approved_images, labels, normalize
from safety_guards import APP_V3, GATEWAY_V2, GIB, PROJECT, SafetyError, gateway_identity, require
from safety_state import _safe_existing_directory, validate_evidence_root
from security_load_plan import inventory
from state_preparation import REFERENCE_VOLUME, validate_reference_volume


BATCH = "20261206T052942Z-7448adfc492e461d"
SEAL = "9a5f463bae9600aea072df81e84be9fd24e9ac85e5d5e62f90f2307d648f0a98"
FREEZE = "368b7b1c0f49eefd157c41b9a0447e2c6371c2983d65fd195102d5d8388c4b98"
USB = Path("E:/ASG-Backup")
NEW_SOURCES = {
    "security_load_evidence.py": "2c126e5c965ea530b72069f8cdd22ce7a539d675e1d864cc10693c062b1a8543",
    "security_load_plan.py": "99912a330dc170820fcb861c028a430e896552d03398c23d65f9dfc69b47e3ac",
    "security_load_windows.py": "cedd5fdf5e66e9b9708b5d63dd122d087ad461069b3f2cc4d8e83813fd5d133c",
    "security_load_replay.py": "fb11499b8714bd44dc16bc73cde6abff2c32e7b58ce28bc4f9d2c9e893e29736",
}


def read_json(path):
    return json.loads(safe_file(path).read_text(encoding="utf-8"))


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def verify_archive(folder, expected=SEAL):
    folder = _safe_existing_directory(folder)
    checksum = safe_file(folder / "SHA256SUMS").read_bytes()
    require(sha256(checksum) == expected, "handoff_seal_identity")
    require(manifest_bytes(_inventory(folder, 4 * GIB)) == checksum, "handoff_seal_contents")


def verify_summary(summary, preflight):
    expected = {"kind": "main_pair_segment_candidate", "batch_id": BATCH,
                "freeze_sha256": FREEZE, "new_runs": 2, "comparison_runs": 18,
                "remaining_runs": 0, "accounting_complete": True, "intended_load_delivered": True,
                "validity": "pending_review", "development_restoration": "PASS",
                "workload_authorized": False}
    require(all(summary.get(k) == v and type(summary.get(k)) is type(v)
                for k, v in expected.items()), "handoff_summary")
    require(preflight["freeze_sha256"] == FREEZE == e1_digest(preflight["freeze"])
            and preflight["freeze"]["segment"]["sequence"] == [["L2-P3", "B"], ["L2-P3", "A"]]
            and preflight["workload_authorized"] is False, "handoff_freeze")


def verify_sources(repository, frozen):
    # Historical E1 paths must remain identical; new modules do not rewrite that freeze.
    require(isinstance(frozen, dict) and bool(frozen), "handoff_source_inventory")
    for relative, expected in frozen.items():
        path = Path(relative)
        require(not path.is_absolute() and ".." not in path.parts, "handoff_source_path")
        require(source_digest(repository / path) == expected, "handoff_historical_source_changed")
    for name, expected in NEW_SOURCES.items():
        actual = source_digest(repository / "tests/benchmark/harness" / name)
        require(actual == expected, "handoff_security_load_source_changed")


def verify_stopped_rows(rows, ids, started, images):
    services = {}
    for row in rows:
        if labels(row).get("com.docker.compose.project") != PROJECT:
            continue
        service = labels(row).get("com.docker.compose.service")
        require(service not in services, "handoff_duplicate_service")
        services[service] = row
    require(set(services) == set(ids) | {"prometheus"}, "handoff_service_inventory")
    for name, row in services.items():
        state = row["State"]
        require(row["Id"] == ids.get(name, PROM_ID) and state["Status"] == "exited"
                and state["Running"] is False and state["ExitCode"] == 0
                and state["OOMKilled"] is False, "handoff_stopped_identity")
        if name != "prometheus":
            require(row["Image"] == images[name] and state["StartedAt"] == started[name]
                    and row["RestartCount"] == 0, "handoff_epoch_or_image")
    return services


def verify_ownership(docker, receipts, images, summary):
    common, gateway, owners, ids, started = final_owners(receipts)
    expected = {"owners": owners, "container_ids": ids, "started_at": started}
    require(summary["final_ownership"] == expected, "handoff_owner_receipt")
    rows = docker.containers()
    services = verify_stopped_rows(rows, ids, started, images)
    require(ids["db"] == REFERENCE_DB and normalize(services["db"]).mounts == (
        ("volume", REFERENCE_VOLUME, "/var/lib/mysql", True),), "handoff_reference_db")
    for name in ("app", "redis", "gateway"):
        validate_previous_container(services[name], name, images, owners.get(name),
                                    tls_directory=TLS_ROOT / "server" if name == "gateway" else None,
                                    gateway_variant=GATEWAY_V2, app_variant=APP_V3)
    reference = inspect_volume(docker, REFERENCE_VOLUME)
    validate_reference_volume(reference)
    check_attachments(rows, {REFERENCE_VOLUME: reference}, {REFERENCE_VOLUME: REFERENCE_DB})
    for receipt in receipts:
        for key, archived in receipt["volumes"].items():
            meta = inspect_volume(docker, archived["Name"])
            require(meta == archived, "handoff_volume_metadata")
            owner = "redis" if key == "redis_data" else "gateway"
            attached = ((owner == "redis" and receipt is common)
                        or (owner == "gateway" and receipt is gateway))
            check_attachments(rows, {meta["Name"]: meta},
                              {meta["Name"]: ids[owner]} if attached else {})
    return expected


def disk_check(root):
    script = r'''
$ErrorActionPreference = 'Stop'
$d = @(Get-Partition -DriveLetter D)
$e = @(Get-Partition -DriveLetter E)
if ($d.Count -ne 1 -or $e.Count -ne 1) { throw 'partition inventory' }
[pscustomobject]@{source=[int]$d[0].DiskNumber; backup=[int]$e[0].DiskNumber} |
    ConvertTo-Json -Compress
'''
    result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                            capture_output=True, text=True, timeout=15, check=False)
    require(result.returncode == 0 and json.loads(result.stdout) == {"source": 0, "backup": 1},
            "handoff_backup_disk_identity")
    require(shutil.disk_usage(root).free >= 9 * GIB and shutil.disk_usage("C:/").free >= 5 * GIB
            and shutil.disk_usage(USB).free >= GIB, "handoff_disk_headroom")


def idle(root):
    require(not any(os.path.lexists(root / name) for name in (".asg-benchmark.lock", "STOP-PILOT")),
            "handoff_marker_or_stop")
    generator_idle()
    require(not port_open(18000) and not port_open(18443), "handoff_benchmark_port_open")


def review():
    require(os.name == "nt", "handoff_windows_only")
    root = validate_evidence_root(APPROVED_ROOT, ROOT, APPROVED_ROOT)
    idle(root)
    disk_check(root)
    local = root / BATCH
    verify_archive(local)
    verify_archive(USB / BATCH)
    summary = read_json(local / "summary.json")
    preflight = read_json(local / "preflight.json")
    verify_summary(summary, preflight)
    verify_sources(ROOT, preflight["freeze"]["sources"])
    docker = Docker()
    images = approved_images(docker, app_variant=APP_V3)
    images["gateway"] = gateway_identity(GATEWAY_V2)[1]
    require(verify_app_candidate(docker, root) == preflight["app_candidate"]
            and verify_candidate(docker, root) == preflight["gateway_candidate"],
            "handoff_candidate_receipt_changed")
    tls = verify_lab()
    require(tls == preflight["tls"] and trust_receipt(tls) == preflight["trust"], "handoff_tls")
    require(sha256(safe_file(K6).read_bytes()) == K6_SHA, "handoff_k6_binary")
    receipts = []
    for arm in ("B", "A"):
        verify_seal(local / "L2-P3" / arm)
        receipts.append(runtime_receipt(local / "L2-P3", arm, images,
                                        gateway_variant=GATEWAY_V2, app_variant=APP_V3))
    ownership = verify_ownership(docker, receipts, images, summary)
    dev = development_rows(docker, running=True)
    require({name: row["Id"] for name, row in dev.items()} ==
            preflight["predecessor"]["development_ids"], "handoff_development_identity")
    probe = source_probe(docker, expected_total=REBOOT_VM_TOTAL)
    idle(root)
    require(verify_ownership(docker, receipts, images, summary) == ownership, "handoff_owner_changed")
    verify_sources(ROOT, preflight["freeze"]["sources"])
    return {"kind": "security_load_runtime_handoff", "result": "PASS", "predecessor_batch": BATCH,
            "predecessor_seal_sha256": SEAL, "historical_sources_verified": True,
            "final_ownership_verified": True, "candidate_images_verified": True,
            "resource_source_probe": probe, "native_binary_sha256": K6_SHA,
            "design_inventory": inventory(), "live_lifecycle_verified": False,
            "topology_verified": False, "native_generator_verified": False,
            "new_capacity_contract": "required", "workload_authorized": False}


if __name__ == "__main__":
    try:
        print(json.dumps(review(), indent=2))
    except (Exception, KeyboardInterrupt) as exc:
        reason = str(exc) if isinstance(exc, SafetyError) else type(exc).__name__
        print(f"DENIED: {reason}; preserve evidence; no retry")
        raise SystemExit(1)
