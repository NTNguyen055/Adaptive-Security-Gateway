"""One B-only lifecycle qualification with three benign read-only controls.

Not an E2/E3 main runner. No flood, arbitrary target, retry or policy change.
Preserve historical evidence and retain marker on unverified closure.
"""

import argparse
from collections import Counter
from dataclasses import asdict, dataclass
import hashlib
import http.client
import json
import os
import re
import shutil
import ssl
import time

from e1_evidence import json_lines, safe_file
from evidence_manifest import seal, verify_seal
from fresh_state_acceptance import (
    REFERENCE_DB, benchmark_rows, check_attachments, compose_args, fixture_readback,
    generator_idle, inspect_volume, new_id, port_open, validate_service, verify_volume_set,
    volume_inventory, wait_healthy, write_json,
)
from lab_tls import TLS_ROOT, verify_lab
from main_native import source_digest
from pilot_runner import DevelopmentSession, Pilot, trust_receipt
from pilot_preflight import K6_SHA
from predecessor_receipt import runtime_receipt
from resource_collector import ResourceCollector, windows_preflight_sample
from runtime_inspector import APPROVED_ROOT, ROOT, Docker, approved_images, inspect_redis, normalize
from safety_guards import (
    APP_V3, APP_V3_COMMAND, GATEWAY_V2, MIB, PROJECT, ROUTES, TLS_TARGET, SafetyError,
    app_identity, gateway_identity, require, validate_runtime, volume_name,
)
from safety_state import ResourcePolicy, RunMarker, validate_evidence_root
from security_load_handoff import (
    BATCH, USB, disk_check, read_json, review, verify_ownership,
    verify_sources as verify_history,
)
from security_load_plan import candidate
from security_load_qualification import (
    DESIGN_SHA, SCRIPT_SHA, VM_CPUS, VM_TOTAL, validate_created,
    validate_new_volumes, verify_options, verify_records, verify_sources, volume_contract,
)
from state_preparation import REFERENCE_VOLUME, disposable_purposes, validate_redis_state
from waf_live_contract import ACCESS_FIELDS, REQUEST_ID


ZERO_BATCH = "20261206T073852Z-14c3a6be23e94fe8"
MARKERS = {"R01": "Synthetic", "R02": "Synthetic Specialty", "R03": "Tìm kiếm lịch hẹn"}
USER_AGENT = "Mozilla/5.0 ASG-Benchmark-E1/1.0"
MAX_BODY = MIB
HANDOFF_SHA = "b5c5618b025a6a8211937271f2cf119da244748bc488a3780349667f002563ab"
QUALIFICATION_SHA = "974e6d64df43db6f3924243179d951137c3aaab85305e3516a9fa815e1c9da22"


@dataclass(frozen=True)
class Preparation:
    # This is a volume namespace contract only; E2-L is not executed here.
    design: dict
    arm: str = "B"


def verify_zero(root):
    local, backup = root / ZERO_BATCH, USB / ZERO_BATCH
    for directory in (local, backup):
        verify_seal(directory)
    checksum = safe_file(local / "SHA256SUMS").read_bytes()
    require(checksum == safe_file(backup / "SHA256SUMS").read_bytes(), "zero_backup_mismatch")
    report = read_json(local / "summary.json")
    require(report["run_id"] == ZERO_BATCH and report["design_sha256"] == DESIGN_SHA
            and report["scheduler_sha256"] == SCRIPT_SHA and report["k6_sha256"] == K6_SHA
            and report["result"] == "PASS"
            and report["total_iterations"] == 270 and report["http_requests"] == 0
            and report["total_vus_cap"] == 4 and report["workload_authorized"] is False,
            "zero_receipt_mismatch")
    verify_options(read_json(local / "inspect.json"), ZERO_BATCH)
    phases = verify_records(json_lines(local / "slots.jsonl"),
                            json_lines(local / "k6-raw.jsonl"), ZERO_BATCH)
    require(phases == report["phases"], "zero_replay_mismatch")
    return hashlib.sha256(checksum).hexdigest()


def request_control(route, tls):
    require(route in MARKERS, "qualification_route")
    context = ssl.create_default_context(cafile=str(TLS_ROOT / "ca.pem"))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(["http/1.1"])
    conn = http.client.HTTPSConnection("127.0.0.1", 18443, context=context, timeout=5)
    try:
        conn.connect()
        require(hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
                == tls["server_sha256"], "qualification_tls_pin")
        conn.request("GET", ROUTES[route], headers={"User-Agent": USER_AGENT,
                     "Accept": "text/html", "Connection": "close"})
        response = conn.getresponse()
        ids = [v for k, v in response.getheaders() if k.lower() == "x-request-id"]
        body = response.read(MAX_BODY + 1)
        require(len(body) <= MAX_BODY, "qualification_body_budget")
        return {"route": route, "status": response.status,
                "request_id": ids[0] if len(ids) == 1 else None,
                "contract_success": response.status == 200 and response.version == 11
                and response.getheader("Content-Type", "").lower().split(";")[0] == "text/html"
                and MARKERS[route].encode("utf-8") in body}
    finally:
        conn.close()


def evaluate_controls(responses, terminals):
    """Fail closed on missing/duplicate IDs; no inference from status alone."""
    rows = list(responses)
    require(all(set(r) == {"route", "status", "request_id", "contract_success"}
                for r in rows), "control_response_schema")
    require(len(rows) == 3 and [r["route"] for r in rows] == list(MARKERS), "control_inventory")
    ids = [r["request_id"] for r in rows]
    require(all(isinstance(r, str) and REQUEST_ID.fullmatch(r) for r in ids)
            and len(set(ids)) == 3, "control_response_ids")
    by_id = {}
    counts = Counter()
    for row in terminals:
        require(set(row) == ACCESS_FIELDS and row["schema_version"] == 3, "control_log_schema")
        rid = row["request_id"]
        if rid in ids:
            counts[rid] += 1
            by_id[rid] = row
    for row in rows:
        rid = row["request_id"]
        require(row["contract_success"] is True and row["status"] == 200
                and counts[rid] == 1, "control_outcome_or_coverage")
        terminal = by_id[rid]
        require(terminal["status"] == 200 and terminal["method"] == "GET"
                and terminal["route_class"] == "main" and terminal["action"] == "pass"
                and terminal["reason"] == "none" and terminal["decision_source"] == "security_policy"
                and isinstance(terminal["upstream_time_seconds"], str)
                and re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", terminal["upstream_time_seconds"]) is not None,
                "control_terminal_provenance")
    return {"benign_controls": 3, "terminal_joined": 3, "correlation_verified": True,
            "http_429_verified": False,
            "topology_verified": False, "workload_authorized": False}


class QualificationCollector(ResourceCollector):
    """Reuse read-only collection; new capacity initialization, no E1 freeze impersonation."""

    def __init__(self, adapter, plan, run_id, config, running, epoch, folder):
        self.adapter, self.plan, self.run_id = adapter, plan, run_id
        self.config, self.running, self.epoch, self.folder = config, running, epoch, folder
        self.ids = {n: row["Id"] for n, row in running.items()}
        self.baseline = self.previous_size = None
        self.growth_bytes = 0
        self.total_memory = int(adapter.docker.call("info", "--format", "{{.MemTotal}}").strip())
        self.cpu_count = int(adapter.docker.call("info", "--format", "{{.NCPU}}").strip())
        require(self.total_memory == VM_TOTAL and self.cpu_count == VM_CPUS, "qualification_capacity")


class LiveQualification(Pilot):
    """Reuse validated per-service lifecycle and exact-ID abort handling."""

    def make_plan(self, arm):
        require(arm == "B", "qualification_b_only")
        return Preparation(candidate("E2-L", 1))

    def guard(self):
        rows = super().guard()
        verify_history(ROOT, self.evidence["historical_sources"])
        require(source_digest(ROOT / "tests/benchmark/harness/security_load_live_qualification.py")
                == self.evidence["adapter_sha256"], "qualification_adapter_changed")
        return rows

    def run_override(self, plan, run_id):
        override = volume_contract(plan.design, run_id)
        override["services"] = {
            "app": {"image": app_identity(APP_V3)[0], "command": list(APP_V3_COMMAND)},
            "gateway": {"image": gateway_identity(GATEWAY_V2)[0],
                        "volumes": [{"type": "bind", "source": (TLS_ROOT / "server").as_posix(),
                                     "target": TLS_TARGET, "read_only": True,
                                     "bind": {"create_host_path": False}}]},
        }
        return override

    def record_owned_start(self, service, row):
        require(service not in self.active, "qualification_duplicate_start")
        write_json(self.run_folder("B") / f"owned-start-{service}.json", {
            "service": service, "container_id": row["Id"], "image_id": row["Image"],
        })
        self.active[service] = row["Id"]

    def before_stop(self, plan, run_id, folder, config, running, result):
        require(self.active == {n: r["Id"] for n, r in running.items()}, "qualification_ownership")
        collector = QualificationCollector(self, plan, run_id, config, running,
                                           result["redis_after_app"]["run_id"], folder)
        with (folder / "controls.jsonl").open("x", encoding="utf-8", newline="\n") as handle:
            for route in MARKERS:
                self.guard()
                generator_idle()
                sample, detail = collector.collect()
                ResourcePolicy().preflight(sample, time.monotonic())
                write_json(folder / f"resource-{route}.json", detail)
                require(verify_lab() == self.evidence["tls"], "qualification_tls_changed")
                self.marker.verify()
                row = request_control(route, self.evidence["tls"])
                handle.write(json.dumps(row, sort_keys=True) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
                if row["contract_success"] is not True:
                    break
        time.sleep(5)
        sample, detail = collector.collect()
        ResourcePolicy().preflight(sample, time.monotonic())
        write_json(folder / "resource-after.json", detail)
        _, final, _ = self.snapshot(plan, run_id, config, set(running))
        require(all(final[n]["Id"] == self.active[n] and final[n]["State"]["StartedAt"]
                    == running[n]["State"]["StartedAt"] for n in final), "qualification_runtime_changed")
        fixture = fixture_readback(self.docker, final)
        require(fixture == result["fixture"], "qualification_fixture_changed")
        write_json(folder / "fixture-after.json", fixture)

    def after_stop(self, plan, run_id, folder, stopped):
        require(all(stopped[n]["Id"] == cid for n, cid in self.active.items()), "qualification_close")
        self.docker.call("cp", self.active["gateway"] +
                         ":/usr/local/openresty/nginx/logs/security.v2.json.log",
                         str(folder / "security.v2.json.log"), timeout=30)
        write_json(folder / "final-ownership.json", {
            "container_ids": dict(self.active), "run_id": run_id,
            "owners": {"redis": run_id, "gateway": run_id},
            "images": dict(self.images),
            "started_at": {n: stopped[n]["State"]["StartedAt"] for n in self.active},
        })
        self.active = {}

    def arm(self, arm):
        require(arm == "B", "qualification_b_only")
        generator_idle()
        print(f"Preparing Group {arm}", flush=True)
        plan = self.make_plan(arm)
        run_id = new_id()
        folder = self.run_folder(arm)
        folder.mkdir(exist_ok=False)
        rows = self.guard()
        services = benchmark_rows(rows)
        require(not any(row["State"]["Running"] for row in rows), "containers_must_be_stopped")
        owner_by_key = {"mysql_data": "db", "redis_data": "redis", "gateway_logs": "gateway",
                        "gateway_audit": "gateway", "prometheus_data": "prometheus"}
        original_owners = {name: services[owner_by_key[name.removeprefix(PROJECT + "_")]]["Id"]
                           for name in self.original_metadata
                           if owner_by_key[name.removeprefix(PROJECT + "_")] in services}
        check_attachments(rows, self.original_metadata, original_owners)
        require(not port_open(18000) and not port_open(18443), "benchmark_port_already_open")
        validate_new_volumes(
            plan.design, run_id, existing=volume_inventory(self.docker),
            attached=tuple(m.get("Name", "") for r in rows for m in r["Mounts"]),
            inventory_complete=True,
        )
        override = folder / "compose.run.json"
        write_json(override, self.run_override(plan, run_id))
        compose = compose_args(arm, override)
        resolved = json.loads(self.docker.call(*compose, "config", "--format", "json"))
        config = resolved["services"]
        require(resolved["name"] == PROJECT, "resolved_project_mismatch")
        require(config["app"]["image"] == app_identity(self.app_variant)[0],
                "resolved_app_image_mismatch")
        if self.app_variant == APP_V3:
            require(config["app"]["command"] == list(APP_V3_COMMAND),
                    "resolved_app_command_mismatch")
        if arm == "B":
            require(config["gateway"]["image"] == gateway_identity(self.gateway_variant)[0],
                    "resolved_gateway_image_mismatch")
        for key, spec in volume_contract(plan.design, run_id)["volumes"].items():
            require(resolved["volumes"][key]["name"] == spec["name"], "resolved_volume_mismatch")
        require(resolved["volumes"]["mysql_data"]["name"] == REFERENCE_VOLUME, "resolved_db_volume_mismatch")
        db = services["db"]
        require(db["Id"] == REFERENCE_DB, "canonical_db_container_changed")
        validate_service(db, "db", arm, run_id, self.images, config["db"], running=False)
        verify_volume_set(self.docker, rows, plan, run_id, {"db": db})
        self.marker.verify()
        self.record_owned_start("db", db)
        self.docker.call("container", "start", db["Id"], timeout=60)
        wait_healthy(self.docker, db["Id"])
        redis_id = self.create_start(plan, run_id, config, compose, "redis", {"db"})
        self.snapshot(plan, run_id, config, {"db", "redis"})
        print(f"Group {arm}: Redis started; checking empty keyspace", flush=True)
        fresh = inspect_redis(self.docker, redis_id)
        require(set(fresh.key_counts) == set(range(16)), "fresh_database_count")
        validate_redis_state(fresh, previous_run_ids=tuple(self.previous_epochs))
        write_json(folder / "redis-before-app.json", asdict(fresh))
        self.create_start(plan, run_id, config, compose, "app", {"db", "redis"})
        names = {"db", "redis", "app"}
        if arm == "B":
            self.create_start(plan, run_id, config, compose, "gateway", names)
            names = names | {"gateway"}
        _, running, created = self.snapshot(plan, run_id, config, names)
        validate_created(plan.design, run_id, created)
        own_port, other_port = (18000, 18443) if arm == "A" else (18443, 18000)
        require(port_open(own_port) and not port_open(other_port), "loopback_boundary_mismatch")
        validate_runtime(arm, run_id, tuple(normalize(r) for r in running.values()),
                         expected_images={n: self.images[n] for n in names},
                         network_member_ids=tuple(r["Id"] for r in running.values()),
                         inventory_complete=True, other_running_containers=0,
                         opposing_port_closed=True, host_binding_verified=True,
                         lab_tls=self.tls_directory_for(arm) is not None,
                         gateway_variant=self.gateway_variant, app_variant=self.app_variant)
        print(f"Group {arm}: verifying runtime and canonical fixture", flush=True)
        fixture = fixture_readback(self.docker, running)
        _, after, _ = self.snapshot(plan, run_id, config, names)
        require(all(after[n]["Id"] == running[n]["Id"] and
                    after[n]["State"]["StartedAt"] == running[n]["State"]["StartedAt"] for n in names),
                "runtime_changed_during_readback")
        state = inspect_redis(self.docker, redis_id)
        require(set(state.key_counts) == set(range(16)), "fresh_database_count")
        validate_redis_state(state, previous_run_ids=tuple(self.previous_epochs),
                             expected_run_id=fresh.run_id)
        self.previous_epochs.append(state.run_id)
        result = {"arm": arm, "run_id": run_id, "fixture": fixture, "redis_before_app": asdict(fresh),
                  "redis_after_app": asdict(state),
                  "services": {n: asdict(normalize(r)) for n, r in after.items()},
                  "started_at": {n: r["State"]["StartedAt"] for n, r in after.items()},
                  "volumes": created, "own_port_open": True, "opposing_port_closed": True,
                  "workload_authorized": False}
        write_json(folder / "runtime-acceptance.json", result)
        self.before_stop(plan, run_id, folder, config, after, result)
        for service in ("gateway", "app", "redis", "db"):
            if service not in names:
                continue
            current = benchmark_rows(self.guard())[service]
            require(current["Id"] == after[service]["Id"], "stop_identity_changed")
            validate_service(current, service, arm, run_id, self.images, config[service], running=True,
                             tls_directory=self.tls_directory_for(arm),
                             gateway_variant=self.gateway_variant, app_variant=self.app_variant)
            self.docker.call("container", "stop", "--timeout", "60", current["Id"], timeout=75)
        final_rows = self.guard()
        require(not any(r["State"]["Running"] for r in final_rows), "containers_not_stopped")
        stopped = benchmark_rows(final_rows)
        exits = {n: stopped[n]["State"]["ExitCode"] for n in names}
        write_json(folder / "stopped.json", {"all_containers_stopped": True, "exit_codes": exits})
        require(all(code == 0 for code in exits.values()), "nonzero_shutdown_exit")
        require(not port_open(18000) and not port_open(18443), "benchmark_ports_not_closed")
        expected_new = {volume_name(run_id, p) for p in disposable_purposes(arm)}
        require(volume_inventory(self.docker) == self.original_names | expected_new,
                "volume_inventory_changed_unexpectedly")
        require(all(inspect_volume(self.docker, n) == v for n, v in self.original_metadata.items()),
                "original_volume_metadata_changed")
        self.after_stop(plan, run_id, folder, stopped)
        self.previous_run = run_id
        self.original_names = volume_inventory(self.docker)
        return result


def run():
    require(os.name == "nt", "qualification_windows_only")
    root = validate_evidence_root(APPROVED_ROOT, ROOT, APPROVED_ROOT)
    harness = ROOT / "tests/benchmark/harness"
    require(source_digest(harness / "security_load_handoff.py") == HANDOFF_SHA
            and source_digest(harness / "security_load_qualification.py") == QUALIFICATION_SHA,
            "qualification_source_changed")
    own_source = source_digest(ROOT / "tests/benchmark/harness/security_load_live_qualification.py")
    verify_sources()
    zero_seal = verify_zero(root)
    handoff = review()
    require(handoff["result"] == "PASS", "qualification_handoff")
    historical = root / BATCH
    preflight = read_json(historical / "preflight.json")
    summary = read_json(historical / "summary.json")
    docker = Docker()
    images = approved_images(docker, app_variant=APP_V3)
    images["gateway"] = gateway_identity(GATEWAY_V2)[1]
    receipts = [runtime_receipt(historical / "L2-P3", arm, images,
                                gateway_variant=GATEWAY_V2, app_variant=APP_V3) for arm in ("B", "A")]
    owners = verify_ownership(docker, receipts, images, summary)
    epochs = list(dict.fromkeys(preflight["previous_epochs"] +
                                [r["redis_after_app"]["run_id"] for r in receipts]))
    evidence = {"kind": "security_load_live_qualification", "handoff": handoff,
                "zero_http_batch": ZERO_BATCH, "zero_http_seal": zero_seal,
                "adapter_sha256": own_source,
                "historical_sources": preflight["freeze"]["sources"],
                "gateway_candidate": preflight["gateway_candidate"],
                "app_candidate": preflight["app_candidate"], "tls": preflight["tls"],
                "trust": preflight["trust"], "previous_epochs": epochs,
                "predecessor": {**owners, "gateway_lab_tls": True,
                                "gateway_variant": GATEWAY_V2, "app_variant": APP_V3},
                "workload_authorized": False}
    marker = RunMarker(root, ROOT, root, new_id())
    marker.acquire()
    folder = marker.create_run_directory()
    adapter = None
    print(f"Live lifecycle qualification evidence: {folder}", flush=True)
    try:
        require(verify_ownership(docker, receipts, images, summary) == owners, "qualification_owner_changed")
        verify_history(ROOT, evidence["historical_sources"])
        require(verify_lab() == evidence["tls"] and trust_receipt(evidence["tls"]) == evidence["trust"],
                "qualification_tls_trust")
        require(not port_open(18000) and not port_open(18443), "qualification_ports")
        generator_idle()
        disk_check(root)
        write_json(folder / "preflight.json", evidence)
        dev = DevelopmentSession(docker, marker, folder)
        require(dev.ids == preflight["predecessor"]["development_ids"], "qualification_development_identity")
        dev.stop()
        admitted = windows_preflight_sample()["available_mib"] >= 1536
        if admitted:
            adapter = LiveQualification(docker, marker, folder, evidence)
            adapter.arm("B")
        # Restore only a cleanly closed run, or a deferral before Benchmark startup.
        dev.restore()
        result = {"kind": "security_load_live_lifecycle_qualification", "batch_id": marker.run_id,
                  "development_restoration": "PASS", "live_lifecycle_verified": admitted,
                  "native_live_generator_verified": False, "topology_verified": False,
                  "http_429_verified": False, "workload_authorized": False}
        if not admitted:
            result.update(result="DEFERRED", reason="qualification_post_stop_floor",
                          correlation_verified=False)
        else:
            result["run_id"] = read_json(folder / "B/final-ownership.json")["run_id"]
            try:
                result.update(evaluate_controls(json_lines(folder / "B/controls.jsonl"),
                                                json_lines(folder / "B/security.v2.json.log")))
                result["result"] = "PASS"
            except (SafetyError, OSError, ValueError, KeyError, TypeError) as exc:
                reason = str(exc) if isinstance(exc, SafetyError) else type(exc).__name__
                result.update(result="FAIL", reason=reason, correlation_verified=False)
        require(source_digest(harness / "security_load_live_qualification.py") == own_source,
                "qualification_adapter_changed")
        write_json(folder / "summary.json", result)
        seal(folder)
        disk_check(root)
        backup = USB / marker.run_id
        require(not os.path.lexists(backup), "qualification_backup_exists")
        shutil.copytree(folder, backup)
        verify_seal(backup)
        require(safe_file(folder / "SHA256SUMS").read_bytes() ==
                safe_file(backup / "SHA256SUMS").read_bytes(), "qualification_backup_mismatch")
        seal_hash = hashlib.sha256(safe_file(folder / "SHA256SUMS").read_bytes()).hexdigest()
        marker.release(closed=True, restored=True)
        return {**result, "seal_sha256": seal_hash, "usb_copy_verified": True,
                "marker_retired": True}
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
    parser.add_argument("--approve-three-benign-controls", action="store_true", required=True)
    parser.parse_args()
    try:
        result = run()
        print(json.dumps(result, indent=2))
        return 0 if result["result"] == "PASS" else 1
    except (Exception, KeyboardInterrupt) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, SafetyError) else type(exc).__name__))
        print("Preserve marker/evidence if created. Do not retry automatically.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
