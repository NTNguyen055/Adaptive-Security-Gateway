"""WP2: read-only closed benign evidence and stopped-runtime handoff.

No workload execution, container start/stop, policy mutation or archive writes.
Audit bytes are processed in bounded memory; only metadata is exported.
"""

import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
import threading

from e1_evidence import json_lines, safe_file
from fresh_state_acceptance import (
    REFERENCE_DB, check_attachments, inspect_volume, validate_previous_container,
)
from lab_tls import TLS_ROOT, verify_lab
from main_native import source_digest
from pilot_runner import development_rows, task_action, trust_receipt
from runtime_inspector import APPROVED_ROOT, BENCHMARK_ROOT, ROOT, Docker, approved_images, normalize
from safety_guards import APP_V3, GATEWAY_V2, SafetyError, gateway_identity, require
from safety_state import validate_evidence_root
import security_load_e2_first as historical
from security_load_evidence import bounded, collect_events, reconcile, slot_index
from security_load_handoff import BATCH as E1_BATCH
from security_load_handoff import (
    USB, idle, read_json, verify_archive, verify_sources, verify_stopped_rows,
)
from security_load_plan import PHASES, validate_candidate
from security_load_qualification import validate_created
from security_load_replay import compare_counts, native_counts
from security_load_review_contract import audit_inventory, clock_review, compare_metrics
from state_preparation import REFERENCE_VOLUME, validate_reference_volume


BATCH = "20261206T090331Z-e8addae05cc74136"
RUN = "20261206T090349Z-8b89d6b506df42c9"
SEAL = "50db3e2d86f15a805df5fd490a79f04b1a190a06626306a5fbb3940f97144372"
RUNNER_SHA = "98e0f447f5659812a2a6cbd6342ee89ad5cc261ab5b37978fe0d5a6f5a70c31d"
REVIEW_SHA = "a1273f4cc5d3187db19de861eaa6b078b39dbe9a2bb69a7ccb73d855f4da3f08"
DESIGN = historical.DESIGN_SHA
AUDIT_NAME = "security.events.json.log"
AUDIT_PATH = "/var/log/asg-audit/" + AUDIT_NAME
AUDIT_LIMIT = 4 * 1024 * 1024
TAR_LIMIT = AUDIT_LIMIT + 64 * 1024
SERVICES = {"app", "db", "gateway", "redis"}


def verify_review_sources():
    harness = BENCHMARK_ROOT / "harness"
    require(source_digest(harness / "security_load_e2_first.py") == RUNNER_SHA
            and source_digest(harness / "security_load_review_contract.py") == REVIEW_SHA,
            "wp2_source_identity")
    historical.sources()


def identity(summary, pf, owner, runtime, restored, before, plan, fixture_after, images):
    """Check the pinned P1 closure and its historical predecessor link."""
    expected = {"kind": "e2_first_candidate_result", "batch_id": BATCH, "run_id": RUN,
                "cell": "E2-L", "repetition": 1, "design_sha256": DESIGN,
                "result": "INCOMPLETE", "reason": "e2_phase_clock_mapping",
                "development_restoration": "PASS", "workload_authorized": False}
    require(all(type(summary.get(k)) is type(v) and summary[k] == v
                for k, v in expected.items()), "wp2_summary_identity")
    require(pf["runner_sha256"] == RUNNER_SHA and pf["script_sha256"] == historical.SCRIPT_SHA
            and pf["adapter_sha256"] == historical.ADAPTER_SHA and pf["design_sha256"] == DESIGN
            and pf["predecessor_batch"] == historical.MEMORY_BATCH
            and pf["predecessor_seal"] == historical.MEMORY_SEAL
            and pf["predecessor"]["run_id"] == historical.MEMORY_RUN
            and pf["workload_authorized"] is False, "wp2_predecessor_link")
    require(validate_candidate(plan) == DESIGN, "wp2_design_identity")
    ids, started = owner["container_ids"], owner["started_at"]
    require(owner["run_id"] == RUN and owner["images"] == images
            and owner["owners"] == {"redis": RUN, "gateway": RUN}
            and set(ids) == set(started) == set(images) == SERVICES
            and len(set(ids.values())) == 4 and ids["db"] == REFERENCE_DB,
            "wp2_owner_identity")
    require(runtime["arm"] == "B" and runtime["run_id"] == RUN
            and runtime["workload_authorized"] is False and runtime["started_at"] == started
            and set(runtime["services"]) == SERVICES and runtime["fixture"] == fixture_after,
            "wp2_runtime_identity")
    for name in SERVICES:
        row = runtime["services"][name]
        require(row["container_id"] == ids[name] and row["image_id"] == images[name],
                "wp2_service_identity")
    epoch = runtime["redis_after_app"]["run_id"]
    require(isinstance(epoch, str) and re.fullmatch(r"[a-f0-9]{40}", epoch) is not None
            and runtime["redis_before_app"]["run_id"] == epoch
            and isinstance(pf["previous_epochs"], list)
            and historical.MEMORY_EPOCH in pf["previous_epochs"]
            and epoch not in pf["previous_epochs"], "wp2_redis_epoch")
    require(restored["restored"] is True and restored["scheduler"]["state"] == "Ready"
            and restored["container_ids"] == before["container_ids"] == pf["development_ids"],
            "wp2_development_receipt")
    validate_created(plan, RUN, runtime["volumes"])
    return epoch


def current_owner(docker, owner, runtime, restored, pf):
    """Read-only snapshot of exact stopped services and attached volumes."""
    ids = owner["container_ids"]
    rows = docker.containers()
    services = verify_stopped_rows(rows, ids, owner["started_at"], owner["images"])
    require(normalize(services["db"]).mounts == (
        ("volume", REFERENCE_VOLUME, "/var/lib/mysql", True),
    ), "wp2_reference_db_mount")
    for name in ("app", "redis", "gateway"):
        validate_previous_container(
            services[name], name, owner["images"], owner["owners"].get(name),
            tls_directory=TLS_ROOT / "server" if name == "gateway" else None,
            gateway_variant=GATEWAY_V2, app_variant=APP_V3,
        )
    reference = inspect_volume(docker, REFERENCE_VOLUME)
    validate_reference_volume(reference)
    check_attachments(rows, {REFERENCE_VOLUME: reference}, {REFERENCE_VOLUME: ids["db"]})
    for key, archived in runtime["volumes"].items():
        require(inspect_volume(docker, archived["Name"]) == archived, "wp2_volume_metadata")
        name = "redis" if key == "redis_data" else "gateway"
        check_attachments(rows, {archived["Name"]: archived}, {archived["Name"]: ids[name]})
    require(verify_lab() == pf["tls"] and trust_receipt(pf["tls"]) == pf["trust"],
            "wp2_tls_identity")
    require({n: r["Id"] for n, r in development_rows(docker, running=True).items()}
            == restored["container_ids"] and task_action("inspect")["state"] == "Ready",
            "wp2_development_not_ready")
    return {"container_ids": ids, "started_at": owner["started_at"],
            "volumes": {k: v["Name"] for k, v in runtime["volumes"].items()},
            "development_ready": True}


def review_bundle(arm, plan, run_id, timeline, capture):
    """Prospective closed-evidence hook, independent of exact-clock acceptance."""
    digest = validate_candidate(plan)
    require(plan["cell"] == "E2-L", "wp2_benign_only")
    begin, end = capture["start_ms"], capture["end_ms"]
    launch, exit_ms = timeline["launch_ms"], timeline["exit_ms"]
    require(all(type(t) is int for t in (begin, end, launch, exit_ms))
            and 0 < begin <= launch <= exit_ms <= end
            and type(timeline["exit_code"]) is int, "wp2_timeline_identity")
    slots = slot_index(plan["cell"], plan["slots"])
    origins = {p: set() for p in PHASES}
    events = []
    for row in bounded(json_lines(arm / "request-outcomes.jsonl"), 2 * len(slots)):
        require(row.get("run_id") == run_id, "wp2_client_identity")
        if row.get("event") == "attempt_start":
            require(set(row) == {"event", "run_id", "slot_id", "route_id", "phase",
                                 "scenario_start_ms", "start_ms"}, "wp2_start_schema")
            key = row["slot_id"]
            require(type(key) is int and key in slots and row["phase"] == slots[key]["phase"]
                    and row["route_id"] == slots[key]["route_id"], "wp2_slot_identity")
            origin = row["scenario_start_ms"]
            require(type(origin) is int and launch <= origin <= exit_ms, "wp2_origin_clock")
            origins[row["phase"]].add(origin)
            events.append({k: v for k, v in row.items()
                           if k not in {"route_id", "phase", "scenario_start_ms"}})
        else:
            require(row.get("event") == "attempt_end", "wp2_client_event")
            events.append(row)
    starts, ends, _ = collect_events(events, slots, run_id, begin, end)
    require(all(launch <= r["start_ms"] <= exit_ms for r in starts.values())
            and all(launch <= r["end_ms"] <= exit_ms for r in ends.values()), "wp2_process_clock")
    clock = {"observed_origins_ms": {p: sorted(v) for p, v in origins.items()},
             "temporal_recovery_verified": False, "clock_provenance_verified": False}
    if all(len(v) == 1 for v in origins.values()):
        actual = {p: next(iter(v)) for p, v in origins.items()}
        if actual["before"] < actual["event"] < actual["recovery"]:
            clock.update(clock_review(plan, actual, {k: r["start_ms"] for k, r in starts.items()},
                                      capture_start_ms=begin, capture_end_ms=end))
    if "phases" in clock:
        nominal_end = clock["phases"]["recovery"]["nominal_end_ms"]
        clock["nominal_end_minus_exit_observed_ms"] = nominal_end - exit_ms
        clock["original_exit_clause_pass"] = nominal_end <= exit_ms + 1000
    accounting = reconcile(plan["cell"], run_id, plan["slots"], events,
                           json_lines(arm / "security.v2.json.log"),
                           capture_start_ms=begin, capture_end_ms=end)
    counts = native_counts(json_lines(arm / "k6-raw.jsonl"), run_id, digest)
    comparison = compare_counts(accounting["groups"], counts)
    try:
        metrics = compare_metrics(*(safe_file(arm / f"metrics-{p}.prom").read_text(encoding="utf-8")
                                    for p in ("before", "after")))
    except (SafetyError, OSError, ValueError) as exc:
        metrics = {"error": str(exc) if isinstance(exc, SafetyError) else type(exc).__name__,
                   "epoch_verified": False, "workload_authorized": False}
    return {"clock": clock, "accounting": accounting, "native_comparison": comparison,
            "native_counts_consistent": all(r["counts_consistent"] for r in comparison.values()),
            "generator_exit_code": timeline["exit_code"], "metrics": metrics,
            "archived_audit": audit_inventory(arm), "workload_authorized": False}


def audit_tar_metadata(data):
    """Read only a single bounded regular file from Docker's uncompressed tar."""
    require(isinstance(data, bytes) and len(data) <= TAR_LIMIT, "wp2_audit_tar_budget")
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            members = archive.getmembers()
            require(len(members) == 1, "wp2_audit_tar_members")
            member = members[0]
            require(member.name in (AUDIT_NAME, "./" + AUDIT_NAME) and member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                    and not member.sparse and 0 <= member.size <= AUDIT_LIMIT, "wp2_audit_tar_shape")
            with archive.extractfile(member) as handle:
                content = handle.read(AUDIT_LIMIT + 1)
            require(len(content) == member.size, "wp2_audit_size")
            return {"state": "EMPTY" if not content else "PRESENT", "bytes": len(content),
                    "sha256": hashlib.sha256(content).hexdigest(), "raw_exported": False}
    except (tarfile.TarError, OSError, EOFError):
        raise SafetyError("wp2_audit_tar_invalid") from None


def read_audit_tar(container_id):
    """Bound stdout, suppress raw diagnostics, and kill only this read process on timeout."""
    require(re.fullmatch(r"[a-f0-9]{64}", container_id) is not None, "wp2_audit_container_id")
    data = []
    with subprocess.Popen(["docker", "--context", "desktop-linux", "cp",
                           container_id + ":" + AUDIT_PATH, "-"], shell=False,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as process:
        def drain():
            try:
                data.append(process.stdout.read(TAR_LIMIT + 1))
            except OSError:
                pass
            finally:
                process.stdout.close()

        thread = threading.Thread(target=drain, daemon=True)
        thread.start()
        try:
            thread.join(30)
            require(not thread.is_alive(), "wp2_audit_read_timeout")
            require(len(data) == 1 and len(data[0]) <= TAR_LIMIT, "wp2_audit_read_budget")
            require(process.wait(timeout=5) == 0, "wp2_audit_source_unavailable")
            return data[0]
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            thread.join(5)


def audit_receipt(docker, owner, runtime, restored, pf, *, reader=read_audit_tar):
    """Post-restoration hook for validated stopped owners; never export raw audit bytes."""
    first = current_owner(docker, owner, runtime, restored, pf)
    cid = owner["container_ids"]["gateway"]
    receipt = {"scope": "stopped_volume_metadata_only", "run_id": owner["run_id"],
               "container_id": cid, "source_path": AUDIT_PATH,
               "volume": runtime["volumes"]["gateway_audit"]["Name"],
               "raw_exported": False, "audit_verified": False}
    try:
        receipt.update(audit_tar_metadata(reader(cid)))
    except (SafetyError, OSError, subprocess.TimeoutExpired) as exc:
        receipt.update(state="UNAVAILABLE", bytes=None, sha256=None,
                       reason=str(exc) if isinstance(exc, SafetyError) else type(exc).__name__)
    require(current_owner(docker, owner, runtime, restored, pf) == first, "wp2_owner_changed")
    return receipt


def review_current():
    require(os.name == "nt", "wp2_windows_only")
    root = validate_evidence_root(APPROVED_ROOT, ROOT, APPROVED_ROOT)
    verify_review_sources()
    idle(root)
    folder = root / BATCH
    for base in (root, USB):
        verify_archive(base / BATCH, SEAL)
    pf = read_json(folder / "preflight.json")
    verify_sources(ROOT, pf["historical_sources"])
    verify_archive(root / E1_BATCH)
    require(historical.private_env_sha() == read_json(root / E1_BATCH / "preflight.json")
            ["freeze"]["private_env_sha256"], "wp2_environment_changed")
    docker = Docker()
    images = approved_images(docker, app_variant=APP_V3)
    images["gateway"] = gateway_identity(GATEWAY_V2)[1]
    arm = folder / "B"
    owner, runtime = (read_json(arm / name) for name in ("final-ownership.json", "runtime-acceptance.json"))
    restored = read_json(folder / "development-restored.json")
    plan = read_json(arm / "design.json")
    epoch = identity(read_json(folder / "summary.json"), pf, owner, runtime, restored,
                     read_json(folder / "development-before.json"), plan,
                     read_json(arm / "fixture-after.json"), images)
    for name, cid in owner["container_ids"].items():
        require(read_json(arm / f"owned-start-{name}.json") == {
            "service": name, "container_id": cid, "image_id": images[name],
        }, "wp2_owned_journal")
    historical.check_options(read_json(arm / "native-inspect.json"), RUN)
    report = review_bundle(arm, plan, RUN, read_json(arm / "timeline.json"),
                           read_json(folder / "capture-bounds.json"))
    report["gateway_clock_probes"] = {p: read_json(arm / f"clock-{p}.json")
                                      for p in ("before", "after")}
    audit = audit_receipt(docker, owner, runtime, restored, pf)
    idle(root)
    for base in (root, USB):
        verify_archive(base / BATCH, SEAL)
    verify_review_sources()
    return {"kind": "wp2_live_readonly_integration", "batch_id": BATCH, "run_id": RUN,
            "seal_sha256": SEAL, "archives_verified": True, "runtime_owner_verified": True,
            "final_ownership": owner, "redis_epoch_archived": epoch,
            "previous_epochs": list(dict.fromkeys(pf["previous_epochs"] + [epoch])),
            "development_ready": True, "review": report, "audit_source_receipt": audit,
            "historical_disposition": "INCOMPLETE", "temporal_recovery_verified": False,
            "prospective_runner_executed": False, "workload_authorized": False}


def main():
    try:
        print(json.dumps(review_current(), indent=2, allow_nan=False))
        return 0
    except (SafetyError, OSError, ValueError, KeyError, TypeError) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, SafetyError) else type(exc).__name__))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
