"""Explicit B-ready pilot predecessor adoption; never discover or retry a run automatically."""

import json
import os
import re
import subprocess

from app_candidate import validate_app_receipt
from e1_evidence import json_lines, safe_file
from evidence_manifest import seal, verify_seal
from fresh_state_acceptance import (
    REFERENCE_DB, benchmark_rows, check_attachments, generator_idle, inspect_volume,
    validate_fixture_result, validate_previous_container, write_json,
)
from gateway_candidate import validate_candidate_receipt
from pilot_recovery import PROM_ID, read_receipt
from runtime_inspector import approved_images, labels, normalize
from safety_guards import (
    APP_LOCAL, APP_V3, E1Plan, GATEWAY_V1, GATEWAY_V2, PROJECT, ServiceEvidence, gateway_identity,
    require, validate_run_id, validate_runtime,
)
from safety_state import _safe_existing_directory
from state_preparation import REFERENCE_VOLUME, validate_created_volumes, validate_reference_volume
from waf_live_acceptance import verify_corrected_acceptance
from waf_live_contract import evaluate as evaluate_live


def runtime_receipt(folder, arm, images, *, gateway_variant=GATEWAY_V1, app_variant=APP_LOCAL):
    result = read_receipt(_safe_existing_directory(folder / arm) / "runtime-acceptance.json")
    run_id = result["run_id"]
    validate_run_id(run_id)
    require(result["arm"] == arm and result["workload_authorized"] is False
            and result["own_port_open"] is True and result["opposing_port_closed"] is True,
            "receipt_runtime_identity")
    validate_fixture_result(result["fixture"])
    services = result["services"]
    expected = {"app", "redis", "db"} | ({"gateway"} if arm == "B" else set())
    require(set(services) == set(result["started_at"]) == expected, "receipt_service_set")
    normalized = []
    for name, raw in services.items():
        require(raw["service"] == name, "receipt_service_identity")
        normalized.append(ServiceEvidence(**{**raw, "networks": tuple(raw["networks"]),
            "mounts": tuple(tuple(m) for m in raw["mounts"]),
            "bindings": tuple(tuple(b) for b in raw["bindings"])}))
    validate_runtime(arm, run_id, tuple(normalized), expected_images={n: images[n] for n in expected},
                     network_member_ids=tuple(s.container_id for s in normalized), inventory_complete=True,
                     other_running_containers=0, opposing_port_closed=True, host_binding_verified=True,
                     lab_tls=arm == "B", gateway_variant=gateway_variant, app_variant=app_variant)
    require(services["db"]["container_id"] == REFERENCE_DB, "receipt_db_identity")
    epoch = result["redis_after_app"]["run_id"]
    require(epoch == result["redis_before_app"]["run_id"] and re.fullmatch(r"[a-f0-9]{40}", epoch) is not None,
            "receipt_redis_epoch")
    validate_created_volumes(E1Plan(arm, "L2"), run_id, result["volumes"])
    return result


def closed_a(folder, a):
    verify_seal(folder / "A")
    stopped = read_receipt(folder / "A/stopped.json")
    require(stopped["all_containers_stopped"] is True
            and set(stopped["exit_codes"]) == set(a["services"])
            and all(code == 0 for code in stopped["exit_codes"].values()), "receipt_a_shutdown")
    report = read_receipt(folder / "A/client-report.json")
    require(report["arm"] == "A" and report["run_id"] == a["run_id"]
            and report["client_accounting_complete"] is True and report["intended_load_delivered"] is True,
            "receipt_a_accounting")
    validate_fixture_result(read_receipt(folder / "A/fixture-after.json"))


def inspect_predecessor(docker, root, batch_id, tls_directory, tls, *, sealed):
    """Accept only an explicitly selected completed-B or recovered pre-workload-B batch."""
    validate_run_id(batch_id)
    folder = _safe_existing_directory(root / batch_id)
    preflight = read_receipt(folder / "preflight.json")
    if preflight.get("kind") == "e1_main_preflight":
        # Main has a separate read-only adoption command. No historical launch path
        # may treat a main candidate as already approved for a subsequent workload.
        require(False, "main_predecessor_requires_dedicated_review")
    if sealed:
        verify_seal(folder)
    require(preflight["workload_authorized"] is False and preflight["tls"] == tls,
            "predecessor_tls_identity")
    # Select historical identity from the sealed receipt schema, not from the live tag.
    gateway_variant = GATEWAY_V1
    if "gateway_candidate" in preflight:
        validate_candidate_receipt(preflight["gateway_candidate"])
        gateway_variant = GATEWAY_V2
    app_variant = APP_LOCAL
    if "app_candidate" in preflight:
        validate_app_receipt(preflight["app_candidate"])
        app_variant = APP_V3
        require(gateway_variant == GATEWAY_V2, "app_gateway_pair_not_approved")
    images = approved_images(docker, app_variant=app_variant)
    images["gateway"] = gateway_identity(gateway_variant)[1]
    integration = preflight.get("kind") == "waf_live_integration_preflight"
    b = runtime_receipt(folder, "B", images, gateway_variant=gateway_variant,
                        app_variant=app_variant)
    if integration:
        require(sealed and gateway_variant == GATEWAY_V2 and app_variant == APP_LOCAL
                and not os.path.lexists(folder / "A"),
                "live_predecessor_shape")
        receipts = (b,)
    else:
        a = runtime_receipt(folder, "A", images, gateway_variant=gateway_variant,
                            app_variant=app_variant)
        closed_a(folder, a)
        require(a["run_id"] != b["run_id"] and a["fixture"] == b["fixture"], "predecessor_pair_identity")
        receipts = (a, b)
    before = read_receipt(folder / "development-before.json")
    corrected = None
    failed = os.path.lexists(folder / "failure.json")
    if failed:
        require(not integration, "live_failed_predecessor_not_adoptable")
        failure = read_receipt(folder / "failure.json")
        reason = failure["reason"]
        require(failure["workload_authorized"] is False and
                (reason == "resource_runtime_changed" or reason.startswith("resource_runtime_changed:")),
                "unsupported_predecessor_failure")
        require(not any(os.path.lexists(folder / "B" / n) for n in (
            "k6-raw.jsonl", "request-outcomes.jsonl", "k6-stdout.log", "timeline.json", "manifest.json")),
            "predecessor_b_workload_present")
        recovery = read_receipt(folder / "operator-recovery.json")
        require(recovery["workload_authorized"] is False, "predecessor_recovery_authorization")
        validity = "invalid_for_paired_comparison"
    else:
        require(sealed, "completed_predecessor_must_be_sealed")
        summary = read_receipt(folder / "summary.json")
        require(summary["batch_id"] == batch_id and summary["B"] == b["run_id"]
                and summary["development_restoration"] == "PASS" and summary["workload_authorized"] is False,
                "completed_predecessor_identity")
        if integration:
            require(summary["kind"] == "waf_live_integration" and summary["integration_status"] in ("PASS", "FAIL")
                    and "A" not in summary, "live_predecessor_acceptance")
        else:
            require(summary["kind"] == "pilot_candidate_pair" and summary["A"] == a["run_id"],
                    "completed_predecessor_identity")
        verify_seal(folder / "B")
        stopped = read_receipt(folder / "B/stopped.json")
        require(stopped["all_containers_stopped"] is True and set(stopped["exit_codes"]) == set(b["services"])
                and all(v == 0 for v in stopped["exit_codes"].values()), "receipt_b_shutdown")
        validate_fixture_result(read_receipt(folder / "B/fixture-after.json"))
        recovery = read_receipt(folder / "development-restored.json")
        validity = "pending_review"
        if integration:
            require(read_receipt(folder / "B/fixture-after.json") == b["fixture"], "live_fixture_changed")
            report = evaluate_live(folder / "B", tls["server_sha256"], b["redis_after_app"]["run_id"])
            if summary["integration_status"] == "FAIL":
                corrected = verify_corrected_acceptance(root, batch_id)
                require(report == corrected["report"] and report["accepted"] is True,
                        "live_predecessor_report")
            else:
                require(report == read_receipt(folder / "B/live-report.json") and report["accepted"] is True,
                        "live_predecessor_report")
            validity = "not_performance_experiment"
    require(recovery["restored"] is True and recovery["container_ids"] == before["container_ids"]
            and before["scheduler"]["state"] == "Ready"
            and recovery["scheduler"]["state"] in ("Ready", "Running"), "predecessor_recovery_mismatch")
    health = read_receipt(folder / "B/health-tls.json")
    require(health["arm"] == "B" and health["verification"] == "chain_hostname_and_pin"
            and health["server_sha256"] == tls["server_sha256"], "predecessor_served_certificate")
    if not integration:
        probe_dir = _safe_existing_directory(folder / "B" / "tls-probe")
        probes = list(json_lines(probe_dir / "request-outcomes.jsonl"))
        require(len(probes) == 1 and probes[0] == {"event": "tls_probe", "status": 200,
                "protocol": "HTTP/1.1", "tls_version": probes[0].get("tls_version"), "healthy": True}
                and probes[0]["tls_version"] in ("tls1.2", "tls1.3"), "predecessor_native_tls")
    epochs = preflight["previous_epochs"] + [r["redis_after_app"]["run_id"] for r in receipts]
    require(all(re.fullmatch(r"[a-f0-9]{40}", e) for e in epochs)
            and len(epochs) == len(set(epochs)), "predecessor_epoch_history")
    rows = docker.containers()
    services = benchmark_rows([r for r in rows if labels(r).get("com.docker.compose.project") == PROJECT])
    ids = {n: v["container_id"] for n, v in b["services"].items()}
    require(set(services) == set(ids) | {"prometheus"}, "predecessor_service_set")
    for name, row in services.items():
        state = row["State"]
        require(row["Id"] == ids.get(name, PROM_ID) and state["Status"] == "exited"
                and state["Running"] is False and state["ExitCode"] == 0
                and state["OOMKilled"] is False, "predecessor_container_state")
        if name == "prometheus":
            continue
        require(state["StartedAt"] == b["started_at"][name] and row["RestartCount"] == 0,
                "predecessor_start_epoch_changed")
        if name == "db":
            require(row["Image"] == images[name] and normalize(row).mounts ==
                    (("volume", REFERENCE_VOLUME, "/var/lib/mysql", True),), "predecessor_db_identity")
        else:
            validate_previous_container(row, name, images, b["run_id"],
                                        tls_directory=tls_directory if name == "gateway" else None,
                                        gateway_variant=gateway_variant, app_variant=app_variant)
    reference = inspect_volume(docker, REFERENCE_VOLUME)
    validate_reference_volume(reference)
    check_attachments(rows, {REFERENCE_VOLUME: reference}, {REFERENCE_VOLUME: REFERENCE_DB})
    for receipt in receipts:
        for key, archived in receipt["volumes"].items():
            name = archived["Name"]
            meta = inspect_volume(docker, name)
            require(meta == archived, "predecessor_volume_metadata_changed")
            owner = "redis" if key == "redis_data" else "gateway"
            check_attachments(rows, {name: meta}, {name: ids[owner]} if receipt is b else {})
    result = {"kind": "receipt_predecessor", "batch_id": batch_id, "owners": {
        "redis": b["run_id"], "gateway": b["run_id"]}, "container_ids": ids,
        "started_at": b["started_at"], "previous_epochs": epochs, "gateway_lab_tls": True,
        "experiment_validity": validity, "development_ids": recovery["container_ids"],
        "workload_authorized": False}
    if gateway_variant == GATEWAY_V2:
        result["gateway_variant"] = gateway_variant
    if app_variant == APP_V3:
        result["app_variant"] = app_variant
    if corrected is not None:
        result["corrected_acceptance"] = corrected
    if sealed and failed:
        require(read_receipt(folder / "operator-resolution.json") == result,
                "predecessor_resolution_mismatch")
        require(read_receipt(folder / "exclusive-marker.json")["run_id"] == batch_id,
                "archived_marker_identity")
    return result


def dead_marker(marker, payload, batch_id):
    require(safe_file(marker).read_bytes() == payload, "marker_changed")
    owner = json.loads(payload)
    require(set(owner) == {"run_id", "pid", "nonce"} and owner["run_id"] == batch_id
            and type(owner["pid"]) is int and 0 < owner["pid"] <= 2**32 - 1
            and re.fullmatch(r"[a-f0-9]{32}", owner["nonce"]) is not None, "marker_identity")
    result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
        f"@(Get-Process -Id {owner['pid']} -ErrorAction SilentlyContinue).Count"],
        capture_output=True, text=True, timeout=15, check=False)
    require(result.returncode == 0 and result.stdout.strip() == "0", "marker_owner_active")
    generator_idle()


def seal_predecessor(root, batch_id, verify_runtime):
    validate_run_id(batch_id)
    folder = _safe_existing_directory(root / batch_id)
    marker = root / ".asg-benchmark.lock"
    payload = safe_file(marker).read_bytes()
    dead_marker(marker, payload, batch_id)
    resolution = verify_runtime()
    require(resolution["experiment_validity"] == "invalid_for_paired_comparison", "not_recovered_failure")
    require(all(not os.path.lexists(folder / name) for name in (
        "exclusive-marker.json", "operator-resolution.json", "SHA256SUMS")), "recovery_archive_exists")
    with (folder / "exclusive-marker.json").open("xb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    write_json(folder / "operator-resolution.json", resolution)
    seal(folder)
    require(verify_runtime() == resolution, "recovered_runtime_changed")
    dead_marker(marker, payload, batch_id)
    verify_seal(folder)
    marker.unlink()
    return {"kind": "recovered_predecessor_sealed", **{k: v for k, v in resolution.items() if k != "kind"}}
