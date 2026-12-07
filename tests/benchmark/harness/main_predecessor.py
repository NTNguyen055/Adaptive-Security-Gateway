"""Read-only adoption of a complete, sealed E1 main batch, including dormant Gateway."""

import re

from app_candidate import validate_app_receipt
from e1_evidence import json_lines, reconcile_main, safe_file
from evidence_manifest import main_client_index, verify_main_batch_seal
from fresh_state_acceptance import (
    REFERENCE_DB, benchmark_rows, check_attachments, inspect_volume, validate_fixture_result,
    validate_previous_container,
)
from gateway_candidate import validate_candidate_receipt
from main_native import verify_options
from main_plan import build_design, digest
from pilot_recovery import PROM_ID, read_receipt
from runtime_inspector import approved_images, labels, normalize
from safety_guards import APP_V3, GATEWAY_V2, PROJECT, gateway_identity, require, validate_run_id
from safety_state import _safe_existing_directory
from state_preparation import REFERENCE_VOLUME, validate_reference_volume


def final_owners(receipts):
    """The final A run owns common services; the most recent B owns Gateway."""
    require(bool(receipts) and receipts[-1]["arm"] == "A", "main_final_arm")
    common = receipts[-1]
    gateways = [r for r in receipts if r["arm"] == "B"]
    require(bool(gateways), "main_gateway_owner_missing")
    gateway = gateways[-1]
    owners = {"redis": common["run_id"], "gateway": gateway["run_id"]}
    ids = {n: v["container_id"] for n, v in common["services"].items()}
    ids["gateway"] = gateway["services"]["gateway"]["container_id"]
    started = {**common["started_at"], "gateway": gateway["started_at"]["gateway"]}
    require(set(ids) == set(started) == {"app", "db", "redis", "gateway"}, "main_final_service_set")
    return common, gateway, owners, ids, started


def verify_completed_run(folder, entry, images, tls, preflight):
    from predecessor_receipt import runtime_receipt

    pair_id, arm, run_id = entry["pair_id"], entry["arm"], entry["run_id"]
    result = runtime_receipt(folder / pair_id, arm, images,
                             gateway_variant=GATEWAY_V2, app_variant=APP_V3)
    require(result["run_id"] == run_id, "main_runtime_run_identity")
    run = folder / pair_id / arm
    manifest = read_receipt(run / "manifest.json")
    require(manifest["kind"] == "main_run_candidate" and manifest["arm"] == arm
            and manifest["run_id"] == run_id and manifest["pair_id"] == pair_id
            and manifest["schedule_sha256"] == entry["schedule_sha256"]
            and manifest["preflight"] == preflight and manifest["workload_authorized"] is False,
            "main_runtime_manifest_identity")
    for service, observed in result["services"].items():
        journal = read_receipt(run / f"owned-start-{service}.json")
        require(journal == {"service": service, "container_id": observed["container_id"],
                            "image_id": observed["image_id"], "pair_id": pair_id, "arm": arm},
                "main_owned_start_identity")
    # Inventory of required resource/telemetry streams, not experimental validity.
    samples = list(json_lines(run / "resources.jsonl"))
    require(not any(row.get("policy_rejected") for row in samples)
            and {row.get("phase") for row in samples if "policy_sample" in row} ==
            {"idle", "launch_gate", "warmup_measurement_drain", "settle"},
            "main_resource_evidence_incomplete")
    for name in ("k6-stdout.log", "k6-stderr.log"):
        safe_file(run / name)
    stopped = read_receipt(run / "stopped.json")
    require(stopped["all_containers_stopped"] is True
            and set(stopped["exit_codes"]) == set(result["services"])
            and all(type(v) is int and v == 0 for v in stopped["exit_codes"].values()),
            "main_run_shutdown")
    fixture = read_receipt(run / "fixture-after.json")
    validate_fixture_result(fixture)
    require(fixture == result["fixture"], "main_fixture_changed")
    report = read_receipt(run / "client-report.json")
    require(report["generator_exit_code"] == 0 and report == reconcile_main(
        json_lines(run / "request-outcomes.jsonl"), json_lines(run / "k6-raw.jsonl"), arm,
        run_id, pair_id=pair_id, exit_code=0), "main_client_replay")
    require(report["client_accounting_complete"] and report["intended_load_delivered"],
            "main_incomplete_client_accounting")
    verify_options(read_receipt(run / "native-inspect.json"), pair_id, arm, run_id, exec_name="sendE1")
    health = read_receipt(run / "health-tls.json")
    require(health["arm"] == arm, "main_health_arm")
    if arm == "A":
        require(health["verification"] == "not_applicable", "main_direct_health")
    if arm == "B":
        for name in ("metrics-before.prom", "metrics-after.prom", "security.v2.json.log",
                     "security.events.json.log"):
            safe_file(run / name)
        require(health["arm"] == "B" and health["verification"] == "chain_hostname_and_pin"
                and health["server_sha256"] == tls["server_sha256"], "main_served_certificate")
        probes = list(json_lines(run / "tls-probe/request-outcomes.jsonl"))
        require(len(probes) == 1 and probes[0] == {"event": "tls_probe", "status": 200,
                "protocol": "HTTP/1.1", "tls_version": probes[0].get("tls_version"), "healthy": True}
                and probes[0]["tls_version"] in ("tls1.2", "tls1.3"), "main_native_tls")
    return result


def verify_main_predecessor(docker, root, batch_id, tls_directory, tls):
    validate_run_id(batch_id)
    folder = _safe_existing_directory(root / batch_id)
    verify_main_batch_seal(folder)
    require(not (folder / "failure.json").exists(), "main_failed_predecessor_not_adoptable")
    preflight = read_receipt(folder / "preflight.json")
    require(preflight["kind"] == "e1_main_preflight" and preflight["workload_authorized"] is False
            and preflight["tls"] == tls and preflight["freeze_sha256"] == digest(preflight["freeze"])
            and preflight["freeze"]["design"] == build_design(), "main_predecessor_freeze")
    validate_app_receipt(preflight["app_candidate"])
    validate_candidate_receipt(preflight["gateway_candidate"])
    summary = read_receipt(folder / "summary.json")
    require(summary == {"kind": "main_candidate_batch", "batch_id": batch_id,
            "freeze_sha256": preflight["freeze_sha256"], "runs": 18, "accounting_complete": True,
            "intended_load_delivered": True, "validity": "pending_review",
            "development_restoration": "PASS", "workload_authorized": False},
            "main_predecessor_summary")
    index = main_client_index(folder)
    images = approved_images(docker, app_variant=APP_V3)
    images["gateway"] = gateway_identity(GATEWAY_V2)[1]
    receipts = []
    last_end = 0
    for entry in index["runs"]:
        result = verify_completed_run(folder, entry, images, tls, preflight)
        timeline = read_receipt(folder / entry["pair_id"] / entry["arm"] / "timeline.json")
        times = [timeline[k] for k in ("idle_start_utc_s", "generator_start_utc_s",
                                     "generator_end_utc_s", "settle_end_utc_s")]
        require(all(type(t) in (int, float) and 0 < t < 2**63 for t in times)
                and last_end < times[0] < times[1] < times[2] < times[3], "main_run_timeline_order")
        last_end = times[-1]
        receipts.append(result)
    epochs = preflight["previous_epochs"] + [r["redis_after_app"]["run_id"] for r in receipts]
    require(all(re.fullmatch(r"[a-f0-9]{40}", e) for e in epochs)
            and len(epochs) == len(set(epochs)), "main_epoch_history")
    common, gateway, owners, ids, started = final_owners(receipts)
    before = read_receipt(folder / "development-before.json")
    restored = read_receipt(folder / "development-restored.json")
    require(restored["restored"] is True and restored["container_ids"] == before["container_ids"]
            and before["scheduler"]["state"] == "Ready"
            and restored["scheduler"]["state"] in ("Ready", "Running"), "main_restoration_receipt")
    rows = docker.containers()
    services = benchmark_rows([r for r in rows if labels(r).get("com.docker.compose.project") == PROJECT])
    require(set(services) == set(ids) | {"prometheus"}, "main_predecessor_service_set")
    for name, row in services.items():
        state = row["State"]
        require(row["Id"] == ids.get(name, PROM_ID) and state["Status"] == "exited"
                and state["Running"] is False and state["ExitCode"] == 0
                and state["OOMKilled"] is False, "main_predecessor_container_state")
        if name == "prometheus":
            continue
        require(state["StartedAt"] == started[name] and row["RestartCount"] == 0,
                "main_predecessor_start_epoch")
        if name == "db":
            require(row["Id"] == REFERENCE_DB and row["Image"] == images[name] and normalize(row).mounts ==
                    (("volume", REFERENCE_VOLUME, "/var/lib/mysql", True),), "main_reference_db")
        else:
            validate_previous_container(row, name, images, owners.get(name),
                                        tls_directory=tls_directory if name == "gateway" else None,
                                        gateway_variant=GATEWAY_V2, app_variant=APP_V3)
    reference = inspect_volume(docker, REFERENCE_VOLUME)
    validate_reference_volume(reference)
    check_attachments(rows, {REFERENCE_VOLUME: reference}, {REFERENCE_VOLUME: REFERENCE_DB})
    for receipt in receipts:
        for key, archived in receipt["volumes"].items():
            name = archived["Name"]
            meta = inspect_volume(docker, name)
            require(meta == archived, "main_predecessor_volume_metadata")
            owner = "redis" if key == "redis_data" else "gateway"
            attached = (owner == "redis" and receipt is common) or (owner == "gateway" and receipt is gateway)
            check_attachments(rows, {name: meta}, {name: ids[owner]} if attached else {})
    return {"kind": "receipt_predecessor", "batch_id": batch_id, "owners": owners,
            "container_ids": ids, "started_at": started, "previous_epochs": epochs,
            "gateway_lab_tls": True, "gateway_variant": GATEWAY_V2, "app_variant": APP_V3,
            "experiment_validity": "pending_review", "development_ids": restored["container_ids"],
            "workload_authorized": False}
