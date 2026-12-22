#!/usr/bin/env python3
"""Passive, single-group evidence capture for a separately authorized experiment.

No workload generator, attack commands, replay, payloads, retries, or automatic
label assignment. An independent executor journal must already be available at
collection time. This is development-only evidence, not ground-truth approval.
"""

import argparse
from dataclasses import asdict
import json
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile
import time
import unittest

import check_behavior_feature_quality as quality

V3_SHA = "128e3e920734a396f88e5f20bab12a273db7625e5613946c604e95e6c0b3f102"
QUALITY_SHA = "5f58056afc6299413834c8d1604ffebabbc1acd529b9bb7070c6a48c314da351"
MAX_PAIRS = 32  # Existing capture buffer: 64 events, not a workload recommendation.
MARGIN = 250
require, digest, integer = quality.require, quality.digest, quality.integer


# Explicitly reviewed receipt for this one benign qualification. No generic
# override of historical identity, and no automatic selection of a new epoch.
EPOCH_ID = "546fbfc864ef0cb141a8c6161f249b07cdf263d24686a635767366b40d0aa236"
EPOCH_RECEIPT_SHA = "02630208473dba911ffd2c9b7ea1099fd9c04ff093ee41f80e5d19f0538df0cd"
BENIGN_PLAN_SHA = "745eea60199806d3ec0ef6639a0717d70cc1f9d26b91272d30c58b1ef1db24ac"
OWNER_SHA = "83a6b200b0f96ff0595d1c3bf1af5b4727c9e11cc2c948edd95201d4afe88ea7"
EPOCH_QUALIFIER_SHA = "35201edf4e56a466b741669e7cfe675b7896649cbc8238e855042bdf2a0e0227"
EPOCH_HISTORY = {
    "auth-transition-before.json": "16c398f477303ce9804e1d0ce7c68d8f9e505691e3beaf3bc153b7835a29b32f",
    "auth-fixture-v2.json": "219abdaee29b4a5bef14e3424ab2b7793f4722a79019eca6cd8f2e14f63081d6",
}


# Separate, exact authorization-regression scope; never a positive label source.
POLICY_EPOCH_ID = "d70b4bfaada66a7d0d266ef138d559972ec86dcb8679e3229c4c73c27cc2cae4"
POLICY_EPOCH_SHA = "5320a51a4f3512caa8b265faf3f1538732b12217f58086a111f085882dd9cd54"
POLICY_PLAN_SHA = "96abf8402854891e1a18f10bdf1cb7283537e721d1127a1a6e1b768b9cd47a91"
POLICY_CONTRACT_SHA = "b0ce284d1a3761190e1931e522eb80a3a8686235f10382fef27805401981e95f"
POLICY_JOURNAL = (
    ("login", 200), ("authenticate", 302), ("profile", 200),
    ("admin_denial", 403), ("logout", 302), ("post_logout", 302),
)


def epoch_digest(network_id, identity):
    return digest(json.dumps({"network_id": network_id, "identity": identity},
                             sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8"))


def verify_epoch_binding(row, network_id, identity, history, inventory, config_sha):
    """Check the exact epoch, including private endpoint identity via its digest."""
    require(row["schema_version"] == "asg-research-runtime-epoch-v1"
            and row["status"] == "scoped_runtime_requalification_pass", "epoch_schema")
    require(set(identity) == {"app", "db", "redis", "gateway"}, "epoch_roster")
    require(row["network_id"] == network_id
            and row["runtime_epoch_sha256"] == epoch_digest(network_id, identity), "epoch_identity")
    require(row["container_ids"] == {name: value[0] for name, value in identity.items()}
            and row["started_at"] == {name: value[1] for name, value in identity.items()}, "epoch_services")
    require(row["historical_receipts_sha256"] == history, "epoch_history")
    require(row["source_provenance"] == inventory and row["gateway_config_sha256"] == config_sha,
            "epoch_source_or_config")
    require(all(row[key] is True for key in ("isolation_verified", "fixture_revalidated",
                "runtime_identity_stable_during_check", "historical_receipts_unchanged")), "epoch_checks")
    require(all(row[key] is False for key in ("redis_state_continuity_verified", "workload_authorized",
                "dataset_eligible")), "epoch_scope")


def verify_epoch_receipt(v3, output, network_id, identity, services, inventory, plan_sha):
    require(plan_sha == BENIGN_PLAN_SHA, "epoch_benign_plan_only")
    require(digest(quality.read(output / "ASG-P2-POS-001-owner-authorization.json")) == OWNER_SHA,
            "epoch_owner_record")
    raw = quality.read(v3.OUTPUT / ("runtime-epoch-" + EPOCH_ID + ".json"))
    require(digest(raw) == EPOCH_RECEIPT_SHA, "epoch_receipt_digest")
    row = quality.decode(raw)
    require(row["runtime_epoch_sha256"] == EPOCH_ID and row["qualifier_sha256"] == EPOCH_QUALIFIER_SHA
            and row["fixture_sha256"] == v3.FIXTURE_SHA, "epoch_receipt_provenance")
    history = {name: digest(quality.read(v3.OUTPUT / name)) for name in EPOCH_HISTORY}
    require(history == EPOCH_HISTORY, "epoch_historical_digest")
    config_sha = digest(v3.docker("exec", services["gateway"]["Id"], "cat", v3.CONF))
    verify_epoch_binding(row, network_id, identity, history, inventory, config_sha)
    return history["auth-fixture-v2.json"]


def verify_policy_epoch(v3, output, network_id, identity, services, inventory, plan_sha):
    require(plan_sha == POLICY_PLAN_SHA, "epoch_policy_denial_plan_only")
    require(digest(quality.read(output / "ASG-P2-POS-001-owner-authorization.json")) == OWNER_SHA,
            "epoch_owner_record")
    require(digest(quality.read(output / "P2_3_POSITIVE_SCENARIO_CONTRACT.md")) == POLICY_CONTRACT_SHA,
            "policy_contract_digest")
    raw = quality.read(v3.OUTPUT / ("runtime-epoch-" + POLICY_EPOCH_ID + ".json"))
    require(digest(raw) == POLICY_EPOCH_SHA, "policy_epoch_receipt_digest")
    row = quality.decode(raw)
    require(row["runtime_epoch_sha256"] == POLICY_EPOCH_ID
            and row["qualifier_sha256"] == EPOCH_QUALIFIER_SHA
            and row["fixture_sha256"] == v3.FIXTURE_SHA, "policy_epoch_provenance")
    history = {name: digest(quality.read(v3.OUTPUT / name)) for name in EPOCH_HISTORY}
    require(history == EPOCH_HISTORY, "epoch_historical_digest")
    config_sha = digest(v3.docker("exec", services["gateway"]["Id"], "cat", v3.CONF))
    verify_epoch_binding(row, network_id, identity, history, inventory, config_sha)
    return history["auth-fixture-v2.json"]


def verify_policy_journal(rows):
    require(tuple((r["fixture_id"], r["response_status"]) for r in rows) == POLICY_JOURNAL,
            "epoch_policy_denial_journal_only")
    require(all(a["last_ms"] <= b["first_ms"] for a, b in zip(rows, rows[1:])),
            "policy_journal_overlap")


def identifier(value):
    return type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", value) is not None


def validate_plan(plan):
    fields = {"schema_version", "experiment_id", "approval_reference", "reviewer_reference",
              "source_lineage_id", "actor_scope", "fixtures"}
    require(type(plan) is dict and set(plan) == fields, "plan_schema")
    require(plan["schema_version"] == "asg-passive-plan-v1"
            and plan["actor_scope"] == "asg-ml-research-app-1", "plan_scope")
    for name in ("experiment_id", "approval_reference", "reviewer_reference", "source_lineage_id"):
        require(identifier(plan[name]), "plan_reference")
    fixtures = plan["fixtures"]
    require(type(fixtures) is dict and 0 < len(fixtures) <= MAX_PAIRS, "fixture_inventory")
    for fixture_id, item in fixtures.items():
        require(identifier(fixture_id) and type(item) is dict
                and set(item) == {"normalized_path", "synthetic_user_agent"}, "fixture_schema")
        path, ua = item["normalized_path"], item["synthetic_user_agent"]
        # Minimized synthetic equality inputs only, never destinations or request bodies.
        require(type(path) is str and re.fullmatch(r"/[A-Za-z0-9_./-]{0,127}", path) is not None
                and not path.startswith("//") and all(part not in (".", "..") for part in path.split("/")),
                "fixture_path")
        require(type(ua) is str and re.fullmatch(r"[A-Za-z0-9 ._/-]{1,80}", ua) is not None,
                "fixture_user_agent")
    return plan


def validate_journal(journal, plan, run_id, start, end):
    fields = {"schema_version", "run_id", "experiment_id", "source_lineage_id", "actor_scope",
              "execution_record_sha256", "rows"}
    require(type(journal) is dict and set(journal) == fields, "journal_schema")
    require(journal["schema_version"] == "asg-independent-execution-v1" and journal["run_id"] == run_id,
            "journal_identity")
    for key in ("experiment_id", "source_lineage_id", "actor_scope"):
        require(journal[key] == plan[key], "journal_scope")
    require(type(journal["execution_record_sha256"]) is str
            and re.fullmatch(r"[0-9a-f]{64}", journal["execution_record_sha256"]) is not None,
            "execution_reference")
    return validate_rows(journal["rows"], plan["fixtures"], start, end)


def validate_rows(rows, fixtures, start, end):
    """Validate actual journal intervals, ordered by start, not by completion."""
    require(integer(start) and integer(end, start + 1), "journal_window")
    require(type(rows) is list and 0 < len(rows) <= MAX_PAIRS, "journal_count")
    previous = start
    for row in rows:
        require(type(row) is dict and set(row) == {"fixture_id", "first_ms", "last_ms", "response_status"},
                "journal_row")
        require(identifier(row["fixture_id"]) and row["fixture_id"] in fixtures
                and integer(row["first_ms"], previous, end - 1)
                and integer(row["last_ms"], row["first_ms"], end - 1)
                and integer(row["response_status"], 100, 599), "journal_observation")
        previous = row["first_ms"]
    return rows


def unique_matching(candidates):
    """Require exactly one perfect matching in a bounded bipartite graph."""
    count = len(candidates)
    require(0 < count <= MAX_PAIRS, "matching_bound")

    def match(excluded=None):
        owners = {}

        def augment(row, visited):
            for pair in candidates[row]:
                if (row, pair) == excluded or pair in visited:
                    continue
                visited.add(pair)
                if pair not in owners or augment(owners[pair], visited):
                    owners[pair] = row
                    return True
            return False

        for row in range(count):
            if not augment(row, set()):
                return None
        return {row: pair for pair, row in owners.items()}

    mapping = match()
    require(mapping is not None, "journal_mapping_missing")
    # Any alternative perfect matching must omit at least one edge of this one.
    for row, pair in mapping.items():
        require(match((row, pair)) is None, "journal_mapping_ambiguous")
    return mapping


def reconcile(events, rows, group, start, end, expected_tokens):
    """Reconcile opaque, bounded observations without assuming adjacent event pairs."""
    require(quality.token(group), "group_mapping")
    require(type(expected_tokens) is dict, "fixture_tokens")
    validate_rows(rows, expected_tokens, start, end)
    require(type(events) is list and len(events) == len(rows) * 2, "event_count")
    pending, pairs = {}, []
    previous = start
    for sequence, event in enumerate(events, 1):
        require(type(event) is dict and event.get("kind") in ("arrival", "completion"), "event_type")
        arrival = event["kind"] == "arrival"
        require(set(event) == (quality.ARRIVAL if arrival else quality.COMPLETION), "event_schema")
        require(integer(event["sequence"], sequence, sequence), "event_sequence")
        require(event["group"] == group, "group_mapping")
        require(integer(event["at_ms"], previous, end - 1), "event_time")
        previous = event["at_ms"]
        if arrival:
            require(all(quality.token(event[k]) for k in ("uri_token", "ua_token")), "arrival_tokens")
            pending[sequence] = event
        else:
            origin = event["arrival_sequence"]
            require(integer(origin, 1, sequence - 1) and origin in pending, "completion_origin")
            require(integer(event["status"], 100, 599)
                    and (event["request_bytes"] is None or integer(event["request_bytes"], 1))
                    and type(event["login_outcome"]) is str
                    and event["login_outcome"] in quality.OUTCOMES, "event_values")
            pairs.append((pending.pop(origin), event))
    require(not pending and len(pairs) == len(rows), "incomplete_pairs")
    candidates = []
    for row in rows:
        tokens = expected_tokens[row["fixture_id"]]
        require(type(tokens) is tuple and len(tokens) == 2 and all(quality.token(t) for t in tokens),
                "fixture_tokens")
        candidates.append([
            index for index, (a, c) in enumerate(pairs)
            if (a["uri_token"], a["ua_token"]) == tokens
            and c["status"] == row["response_status"]
            and row["first_ms"] - MARGIN <= a["at_ms"] <= c["at_ms"] <= row["last_ms"] + MARGIN
        ])
    unique_matching(candidates)
    return events


def collect(args, plan, plan_sha):
    import run_behavior_authenticated_capture as v3
    import prepare_research_fixture as fixture
    import run_behavior_benign_research as benign
    import run_behavior_gateway_isolation as rt
    import run_behavior_pilot_capture as pilot
    from run_behavior_capture_smoke import verify_sources
    from run_behavior_window_lab import wait_until
    from ml.behavioral.capture_boundary import CaptureBoundary, WorkerCheckpoint, epoch_ms, scoped_token
    from ml.behavioral.collector_reference import Collector, Limits
    from ml.behavioral.feature_reference import Coverage, features_at

    ROOT, EVIDENCE = v3.ROOT, v3.EVIDENCE
    OUTPUT = EVIDENCE.parent / "positive"
    NETWORK, GATEWAY, CONF, LUA, POLICY = v3.NETWORK, v3.GATEWAY, v3.CONF, v3.LUA, v3.POLICY
    docker, inspect, environment, check_gateway = v3.docker, v3.inspect, v3.environment, v3.check_gateway
    snapshot, check_receipt, check_fixture_state = v3.snapshot, v3.check_receipt, v3.check_fixture_state
    check_sources, write_json = v3.check_sources, v3.write_json
    require(OUTPUT.is_dir() and not OUTPUT.is_symlink() and not OUTPUT.resolve().is_relative_to(ROOT),
            "evidence_directory")
    require(digest(Path(v3.__file__).read_bytes()) == V3_SHA
            and digest(Path(quality.__file__).read_bytes()) == QUALITY_SHA, "helper_identity")
    inventory = check_sources()
    adapter_sha = digest(Path(__file__).read_bytes())
    pilot.deletion_date(args.delete_by_utc, args.approved_at)
    verify_sources()
    require(not any(k.startswith(("COMPOSE_", "P2_RESEARCH_")) or k in {"DOCKER_HOST", "DOCKER_CONTEXT"}
                    for k in os.environ), "environment_override")
    require(fixture.call("docker", "context", "show").decode().strip() == "desktop-linux", "docker_context")
    context = json.loads(fixture.call("docker", "context", "inspect", "desktop-linux"))[0]
    require(context["Endpoints"]["docker"]["Host"] == "npipe:////./pipe/dockerDesktopLinuxEngine",
            "docker_endpoint")
    require(not (EVIDENCE / ".research-fixture.lock").exists(), "fixture_lock")
    require(not (EVIDENCE / ".application-capture.lock").exists(), "capture_lock")
    free = fixture.call("powershell.exe", "-NoProfile", "-Command",
                        "[math]::Floor((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1024)")
    require(free.decode().strip().isdigit() and int(free) >= 1536, "host_memory_reserve")
    network_id, identity, services = snapshot(fixture)
    def current_receipt():
        if args.use_qualified_benign_epoch:
            return verify_epoch_receipt(v3, OUTPUT, network_id, identity, services, inventory, plan_sha)
        if args.use_qualified_policy_denial_epoch:
            return verify_policy_epoch(v3, OUTPUT, network_id, identity, services, inventory, plan_sha)
        return check_receipt(fixture, services, network_id)

    receipt_sha = current_receipt()
    check_fixture_state(fixture, services)
    base = (ROOT / "nginx/nginx.conf").read_bytes().replace(b"\r\n", b"\n")
    require(rt.git_blob(base) == rt.CONF_BLOB, "base_config")
    qualified = docker("exec", services["gateway"]["Id"], "cat", CONF)
    require(qualified == base.replace(b"worker_processes auto;", b"worker_processes 1;", 1),
            "qualified_config")
    require(docker("image", "inspect", GATEWAY, "--format", "{{.Id}}").decode().strip() == GATEWAY,
            "capture_image")
    key, generation, start = secrets.token_bytes(32), secrets.token_hex(16), epoch_ms()
    group = scoped_token(key, generation, "group", identity["app"][2].encode("ascii"))
    run_id = "passive-" + secrets.token_hex(12)
    name = "asg-capture-" + run_id.split("-", 1)[1]
    marker = EVIDENCE / ".application-capture.lock"
    with marker.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(run_id + "\n")
    capture_id = None
    journal = OUTPUT / (run_id + "-attempt.json")
    write_json(journal, {"run_id": run_id, "started_at_utc": args.approved_at.isoformat(),
                         "experiment_id": plan["experiment_id"],
                         "plan_sha256": plan_sha,
                         "runner_sha256": digest(Path(__file__).read_bytes()),
                         "dataset_eligible": False, "retention_delete_by_utc": args.delete_by_utc})
    # Temporary secrets exist only within the temporary directory and disposable container.
    # On any failure keep the marker; do not retry or publish an accepted run.
    with tempfile.TemporaryDirectory(prefix="asg-app-capture-") as temporary:
        folder = Path(temporary)
        try:
            require(snapshot(fixture)[:2] == (network_id, identity), "runtime_changed_before_capture")
            conf = benign.lab_config(base.decode(), key, generation, group, start, rt).encode()
            config_sha = digest(conf)
            config = folder / "nginx.conf"
            config.write_bytes(conf)
            env = folder / "capture.env"
            values = {**POLICY, "JWT_SECRET_KEY": environment(services["gateway"])["JWT_SECRET_KEY"]}
            require(all("\n" not in v and "\r" not in v for v in values.values()), "environment_value")
            env.write_text("".join(f"{k}={v}\n" for k, v in values.items()), encoding="utf-8", newline="\n")
            capture_id = docker("create", "--pull", "never", "--name", name, "--network", NETWORK,
                                "--label", "asg.capture.run=" + run_id, "--no-healthcheck",
                                "--env-file", env.name, "--entrypoint", "openresty", GATEWAY,
                                "-c", CONF, "-g", "daemon off;", cwd=folder).decode().strip()
            require(re.fullmatch(r"[0-9a-f]{64}", capture_id), "capture_container_id")
            env.unlink()
            docker("cp", config.name, capture_id + ":" + CONF, cwd=folder)
            config.unlink()
            for module in ("behavior_observer.lua", "behavior_capture.lua", "behavior_token.lua"):
                source = ROOT / "nginx/lua" / module
                docker("cp", source.name, capture_id + ":" + LUA + module, cwd=source.parent)
            docker("start", capture_id)
            # Readiness endpoint is excluded from the behavioral observation contract.
            deadline = time.monotonic() + 20
            while True:
                try:
                    raw = docker("exec", capture_id, "cat", rt.READY, timeout=5).decode().strip()
                    if raw.isdigit() and int(raw) > 0:
                        pid = int(raw)
                        break
                except ValueError:
                    pass
                require(time.monotonic() < deadline, "capture_worker_readiness")
                time.sleep(0.2)
            check_gateway(inspect("inspect", capture_id), network_id)
            require(snapshot(fixture, capture_id)[:2] == (network_id, identity), "runtime_changed_after_start")
            health = json.loads(docker("exec", capture_id, "curl", "-kfsS", "--max-time", "5",
                                       "-H", "Host: localhost", "https://127.0.0.1/health/"))
            require(health.get("status") == "healthy" and health.get("checks") == {"db": "ok", "cache": "ok"},
                    "capture_upstream_health")
            worker = digest(f"{generation}:{pid}".encode())[:32]
            stable_start = epoch_ms()
            end = ((stable_start + 65000 + 59999) // 60000) * 60000
            require(end + 2000 < start + 300000, "capture_duration")
            journal_path = OUTPUT / (run_id + "-independent-journal.json")
            print(json.dumps({"state": "passive_observer_ready", "run_id": run_id,
                              "observer_container": name, "journal_path": str(journal_path),
                              "capture_scope": "single approved actor; bounded passive observations",
                              "observation_window_start_ms": end - 60000,
                              "observation_window_end_ms": end,
                              "dataset_eligible": False}), flush=True)
            # No workload is launched here. The separately approved executor owns its schedule.
            require(docker("exec", capture_id, "cat", rt.READY).decode().strip() == str(pid), "worker_changed")
            docker("exec", capture_id, "kill", "-0", str(pid))
            wait_until(end)
            trigger = epoch_ms()
            docker("exec", capture_id, "touch", benign.TRIGGER, timeout=5)
            raw = docker("exec", capture_id, "sh", "-c",
                         'set -eu; n=0; while [ ! -f /tmp/asg-benign-live.json ]; do '
                         'n=$((n+1)); [ "$n" -lt 30 ]; sleep 0.05; done; '
                         '[ "$(wc -c </tmp/asg-benign-live.json)" -le 65536 ]; '
                         'cat /tmp/asg-benign-live.json', timeout=5)
            received = epoch_ms()
            live = benign.decode(raw)
            benign.verify_live(live, generation, pid, end, received)
            journal_raw = quality.read(journal_path)
            independent = quality.decode(journal_raw)
            rows = validate_journal(independent, plan, run_id, end - 60000, end)
            if args.use_qualified_benign_epoch:
                require(len(rows) == 2 and {r["fixture_id"] for r in rows} == set(plan["fixtures"])
                        and all(r["response_status"] == 200 for r in rows), "epoch_benign_journal_only")
            if args.use_qualified_policy_denial_epoch:
                verify_policy_journal(rows)
            expected_tokens = {
                name: (scoped_token(key, generation, "path", item["normalized_path"].encode("ascii")),
                       scoped_token(key, generation, "ua", item["synthetic_user_agent"].encode("ascii")))
                for name, item in plan["fixtures"].items()
            }
            events = reconcile(live["events"], rows, group, end - 60000, end, expected_tokens)
            ticks = []
            limits = Limits(max_groups=1, max_events=64, max_events_per_group=64, max_capture_ms=300000)
            boundary = CaptureBoundary(Collector(generation, [group], start, limits), [worker],
                                       clock=lambda: pilot.clock_record(epoch_ms, ticks))
            records = []
            for event in events:
                require(boundary.ingest(generation, worker, [event]), "boundary_ingest")
                records.append(pilot.event_row(generation, worker, event, ticks[-1]))
            require(boundary.snapshot(group).coverage == Coverage(), "premature_coverage")
            cert = WorkerCheckpoint(worker, generation, len(events), end, end, True)
            require(boundary.certify([cert]), "certificate_rejected")
            cert_at = ticks[-1]
            wait_until(epoch_ms() + 5)
            snap = boundary.snapshot(group)
            require(end <= trigger <= received <= cert_at < snap.cutoff_ms <= end + 2000, "cutoff_deadline")
            require(snap.coverage == Coverage(True, True, True), "coverage")
            require(set(snap.event_ids) == {r["event_id"] for r in records}, "snapshot_inventory")
            require(docker("exec", capture_id, "cat", rt.READY).decode().strip() == str(pid), "worker_changed")
            docker("exec", capture_id, "kill", "-0", str(pid))
            wait_until(max(epoch_ms(), snap.cutoff_ms + 1))
            docker("kill", "--signal=QUIT", capture_id)
            require(docker("wait", capture_id, timeout=30).decode().strip() == "0", "gateway_exit")
            target = folder / "export.json"
            docker("cp", capture_id + ":" + rt.EXPORT, target.name, cwd=folder)
            require(target.stat().st_size <= 65536, "final_bound")
            final = benign.decode(target.read_bytes())
            benign.verify_final(final, live, snap.cutoff_ms, epoch_ms())
            drained = WorkerCheckpoint(worker, generation, len(events), end, end, True, True)
            require(boundary.certify([drained]), "drain_certificate")
            drained_at = ticks[-1]
            require(boundary.close() and boundary.eligible, "final_close")
            execution = {"scenario_id": plan["experiment_id"], "scenario_family": "ambiguous",
                         "source_lineage_id": plan["source_lineage_id"], "group": group,
                         "independent_journal_sha256": digest(journal_raw),
                         "execution_record_sha256": independent["execution_record_sha256"],
                         "execution_record_digest_independently_verified": False,
                         "journal_time_status_matched": True, "fixture_token_mapping_matched": True,
                         "group_mapping_verified": False,
                         "ground_truth_verified": False, "fixture_class": None,
                         "training_window_label": None}
            features = features_at(snap.cutoff_ms, snap.arrivals, snap.completions, snap.coverage)
            expected = quality.verify_snapshot(records, {"cutoff_ms": snap.cutoff_ms,
                "generation": generation, "worker": worker, "coverage": asdict(snap.coverage),
                "snapshot_event_ids": list(snap.event_ids)}, execution)
            quality.verify_vector(features, expected)
            capture = {"generation": generation, "worker": worker, "start_ms": start,
                       "window_end_ms": end, "checkpoint_trigger_ms": trigger,
                       "export_received_ms": received, "exported_at_ms": live["exported_at_ms"],
                       "cutoff_ms": snap.cutoff_ms, "coverage": asdict(snap.coverage),
                       "certificate_available_at_ms": cert_at, "certificate": asdict(cert),
                       "final_certificate_available_at_ms": drained_at, "final_certificate": asdict(drained),
                       "closed_at_ms": ticks[-1], "final_worker_closed_at_ms": final["closed_at_ms"],
                       "event_stream_sha256": digest(pilot.json_bytes(events)),
                       "final_stream_sha256": digest(pilot.json_bytes(final["events"])),
                       "snapshot_event_ids": list(snap.event_ids), "final_reconciled": True,
                       "producer_closed": True, "collector_coverage_certified": True,
                       "feature_vector": features, "label_reference_candidate": None,
                       "dataset_eligible": False}
        finally:
            if capture_id and re.fullmatch(r"[0-9a-f]{64}", capture_id):
                row = inspect("inspect", capture_id)
                require(row["Config"]["Labels"].get("asg.capture.run") == run_id
                        and row["Name"] == "/" + name, "cleanup_identity")
                docker("rm", "-f", capture_id)
    require(snapshot(fixture)[:2] == (network_id, identity), "runtime_changed_after_capture")
    check_fixture_state(fixture, services)
    require(snapshot(fixture)[:2] == (network_id, identity), "runtime_changed_after_readback")
    require(not docker("ps", "-aq", "--filter", "label=asg.capture.run=" + run_id).strip(), "cleanup_unverified")
    require(current_receipt() == receipt_sha
            and check_sources() == inventory and digest(Path(__file__).read_bytes()) == adapter_sha
            and digest(Path(quality.__file__).read_bytes()) == QUALITY_SHA, "source_drift")
    require(digest(quality.read(journal_path)) == digest(journal_raw), "journal_drift")
    require(digest(quality.read(args.experiment_plan)) == plan_sha, "plan_drift")
    pilot.deletion_date(args.delete_by_utc, pilot.utc_now())
    manifest = {"schema_version": "passive-evidence-development-v1", "run_id": run_id,
                "scenario_id": plan["experiment_id"], "source_lineage_id": plan["source_lineage_id"],
                "purpose": "development_only", "backend": "django_synthetic_fixture",
                "feature_contract": "behavioral-v1", "baseline_head": fixture.HEAD,
                "fixture_sha256": v3.FIXTURE_SHA, "fixture_receipt_sha256": receipt_sha,
                "gateway_image_id": GATEWAY, "config_sha256": config_sha, "provenance": inventory,
                "plan_sha256": plan_sha, "passive_adapter_sha256": adapter_sha,
                "cleanup_verified": True, "runtime_identity_unchanged": True,
                "fixture_revalidated": True, "confirmed_training_label": None, "dataset_eligible": False,
                "authorization": {"owner_approval_declared": True, "reference": plan["approval_reference"],
                                  "reviewer_reference": plan["reviewer_reference"],
                                  "approved_at_utc": args.approved_at.isoformat()},
                "retention": {"owner": "Project Owner", "delete_by_utc": args.delete_by_utc,
                              "enforcement": "owner_managed"}}
    if args.use_qualified_benign_epoch:
        manifest.update(runtime_epoch_sha256=EPOCH_ID, runtime_epoch_receipt_sha256=EPOCH_RECEIPT_SHA)
    if args.use_qualified_policy_denial_epoch:
        manifest.update(runtime_epoch_sha256=POLICY_EPOCH_ID,
                        runtime_epoch_receipt_sha256=POLICY_EPOCH_SHA,
                        qualification_scope="benign_policy_denial")
    target = pilot.publish(OUTPUT, manifest, records, execution, capture)
    marker.unlink()
    print(json.dumps({"status": "quarantined_passive_evidence", "run_id": run_id,
                      "artifact_directory": str(target), "observations": len(records),
                      "journal_time_status_matched": True, "fixture_token_mapping_matched": True,
                      "coverage": capture["coverage"], "feature_vector": features,
                      "ground_truth_verified": False, "label_reference_candidate": None,
                      "coverage_independently_certified": False, "dataset_eligible": False}, indent=2))


class ValidationTests(unittest.TestCase):
    def setUp(self):
        self.plan = dict(schema_version="asg-passive-plan-v1", experiment_id="exp-01",
                         approval_reference="approval-01", reviewer_reference="review-01",
                         source_lineage_id="synthetic-lineage", actor_scope="asg-ml-research-app-1",
                         fixtures={"fixture-01": {"normalized_path": "/", "synthetic_user_agent": "ASG-Research/1"}})
        self.rows = [dict(fixture_id="fixture-01", first_ms=100, last_ms=200, response_status=302)]
        self.journal = dict(schema_version="asg-independent-execution-v1", run_id="passive-test",
                            experiment_id="exp-01", source_lineage_id="synthetic-lineage",
                            actor_scope="asg-ml-research-app-1", execution_record_sha256="a" * 64,
                            rows=self.rows)
        self.group = "b" * 32
        self.expected_tokens = {"fixture-01": ("c" * 32, "d" * 32)}
        self.events = [dict(kind="arrival", sequence=1, at_ms=110, group=self.group,
                            uri_token="c" * 32, ua_token="d" * 32),
                       dict(kind="completion", sequence=2, arrival_sequence=1, at_ms=190,
                            group=self.group, status=302, request_bytes=120, login_outcome="not_applicable")]

    def test_plan(self):
        self.assertEqual(validate_plan(self.plan), self.plan)
        with self.assertRaises(ValueError):
            validate_plan(dict(self.plan, actor_scope="external"))
        with self.assertRaises(ValueError):
            validate_plan(dict(self.plan, fixtures={}))

    def test_independent_journal(self):
        self.assertEqual(validate_journal(self.journal, self.plan, "passive-test", 0, 1000), self.rows)
        with self.assertRaises(ValueError):
            validate_journal(self.journal, self.plan, "another-run", 0, 1000)
        with self.assertRaises(ValueError):
            validate_journal(dict(self.journal, rows=[]), self.plan, "passive-test", 0, 1000)

    def test_fixture_scope_and_token_mismatch(self):
        with self.assertRaises(ValueError):
            validate_plan(dict(self.plan, fixtures={"fixture-01": {
                "normalized_path": "https://example.invalid/", "synthetic_user_agent": "ASG-Research/1"}}))
        altered = [dict(self.events[0], uri_token="e" * 32), self.events[1]]
        with self.assertRaises(ValueError):
            reconcile(altered, self.rows, self.group, 0, 1000, self.expected_tokens)

    def test_reconcile(self):
        self.assertEqual(reconcile(self.events, self.rows, self.group, 0, 1000, self.expected_tokens), self.events)
        with self.assertRaises(ValueError):
            reconcile(self.events[:1], self.rows, self.group, 0, 1000, self.expected_tokens)
        with self.assertRaises(ValueError):
            reconcile(self.events, [dict(self.rows[0], response_status=200)], self.group, 0, 1000, self.expected_tokens)
        with self.assertRaises(ValueError):
            reconcile(self.events, self.rows, "a" * 32, 0, 1000, self.expected_tokens)

    def overlapping(self):
        rows = [self.rows[0], dict(self.rows[0], first_ms=120, last_ms=180, response_status=200)]
        a, c = self.events
        events = [a, dict(a, sequence=2, at_ms=130),
                  dict(c, sequence=3, arrival_sequence=2, at_ms=170, status=200),
                  dict(c, sequence=4, arrival_sequence=1)]
        return rows, events

    def test_overlapping_intervals(self):
        rows, _ = self.overlapping()
        journal = dict(self.journal, rows=rows)
        self.assertEqual(validate_journal(journal, self.plan, "passive-test", 0, 1000), rows)
        with self.assertRaisesRegex(ValueError, "journal_observation"):
            validate_journal(dict(journal, rows=rows[::-1]), self.plan, "passive-test", 0, 1000)

    def test_interleaved_completion(self):
        rows, events = self.overlapping()
        self.assertIs(reconcile(events, rows, self.group, 0, 1000, self.expected_tokens), events)

    def test_duplicate_completion(self):
        rows, events = self.overlapping()
        events[3] = dict(events[3], arrival_sequence=2)
        with self.assertRaisesRegex(ValueError, "completion_origin"):
            reconcile(events, rows, self.group, 0, 1000, self.expected_tokens)

    def test_missing_origin(self):
        rows, events = self.overlapping()
        events[2] = dict(events[2], arrival_sequence=3)
        with self.assertRaisesRegex(ValueError, "completion_origin"):
            reconcile(events, rows, self.group, 0, 1000, self.expected_tokens)

    def test_invalid_event_sequence_and_time(self):
        rows, events = self.overlapping()
        for changes, reason in (({"sequence": True}, "event_sequence"), ({"at_ms": 109}, "event_time")):
            altered = [events[0], dict(events[1], **changes), *events[2:]]
            with self.assertRaisesRegex(ValueError, reason):
                reconcile(altered, rows, self.group, 0, 1000, self.expected_tokens)

    def test_ambiguous_mapping(self):
        rows, events = self.overlapping()
        rows[1] = dict(rows[1], response_status=302)
        events[2] = dict(events[2], status=302)
        with self.assertRaisesRegex(ValueError, "journal_mapping_ambiguous"):
            reconcile(events, rows, self.group, 0, 1000, self.expected_tokens)

    def test_missing_mapping(self):
        rows, events = self.overlapping()
        rows[1] = dict(rows[1], response_status=404)
        with self.assertRaisesRegex(ValueError, "journal_mapping_missing"):
            reconcile(events, rows, self.group, 0, 1000, self.expected_tokens)

    def test_unique_non_greedy_matching(self):
        self.assertEqual(unique_matching([[0, 1], [0]]), {0: 1, 1: 0})
        with self.assertRaisesRegex(ValueError, "journal_mapping_missing"):
            unique_matching([[0], [0]])

    def test_resource_bound(self):
        rows = [self.rows[0]] * (MAX_PAIRS + 1)
        with self.assertRaisesRegex(ValueError, "journal_count"):
            reconcile([], rows, self.group, 0, 1000, self.expected_tokens)
        with self.assertRaisesRegex(ValueError, "matching_bound"):
            unique_matching([[0]] * (MAX_PAIRS + 1))
        self.assertEqual(len(unique_matching([[i] for i in range(MAX_PAIRS)])), MAX_PAIRS)

    def test_reconciliation_preserves_evidence(self):
        rows, events = self.overlapping()
        before = json.dumps([rows, events], sort_keys=True)
        result = reconcile(events, rows, self.group, 0, 1000, self.expected_tokens)
        self.assertEqual(json.dumps([rows, result], sort_keys=True), before)
        self.assertFalse(any("dataset_eligible" in event or "label" in event for event in result))

    def epoch_fixture(self):
        identity = {name: (name, "2026-12-12T16:31:39Z", "synthetic-endpoint")
                    for name in ("app", "gateway", "redis", "db")}
        row = dict(schema_version="asg-research-runtime-epoch-v1",
                   status="scoped_runtime_requalification_pass", network_id="network",
                   runtime_epoch_sha256=epoch_digest("network", identity),
                   container_ids={name: value[0] for name, value in identity.items()},
                   started_at={name: value[1] for name, value in identity.items()},
                   historical_receipts_sha256={"receipt": "a"}, source_provenance={"source": "b"},
                   gateway_config_sha256="c", isolation_verified=True, fixture_revalidated=True,
                   runtime_identity_stable_during_check=True, historical_receipts_unchanged=True,
                   redis_state_continuity_verified=False, workload_authorized=False, dataset_eligible=False)
        return row, identity

    def test_epoch_binding_valid(self):
        row, identity = self.epoch_fixture()
        verify_epoch_binding(row, "network", identity, {"receipt": "a"}, {"source": "b"}, "c")

    def test_epoch_restart_and_endpoint_drift(self):
        row, identity = self.epoch_fixture()
        for change in (("app", "2026-12-13T00:00:00Z", "synthetic-endpoint"),
                       ("app", identity["app"][1], "different-endpoint")):
            with self.assertRaisesRegex(ValueError, "epoch_identity"):
                verify_epoch_binding(row, "network", dict(identity, app=change),
                                     {"receipt": "a"}, {"source": "b"}, "c")

    def test_epoch_history_and_source_drift(self):
        row, identity = self.epoch_fixture()
        for history, inventory, config in (({"receipt": "x"}, {"source": "b"}, "c"),
                                           ({"receipt": "a"}, {"source": "x"}, "c"),
                                           ({"receipt": "a"}, {"source": "b"}, "x")):
            with self.assertRaises(ValueError):
                verify_epoch_binding(row, "network", identity, history, inventory, config)

    def test_epoch_scope_rejects_admission(self):
        row, identity = self.epoch_fixture()
        for field in ("workload_authorized", "dataset_eligible", "redis_state_continuity_verified"):
            with self.assertRaisesRegex(ValueError, "epoch_scope"):
                verify_epoch_binding(dict(row, **{field: True}), "network", identity,
                                     {"receipt": "a"}, {"source": "b"}, "c")

    def test_epoch_rejects_other_plan_before_reading(self):
        with self.assertRaisesRegex(ValueError, "epoch_benign_plan_only"):
            verify_epoch_receipt(None, None, None, None, None, None, "different-plan")

    def test_policy_epoch_rejects_other_plan(self):
        with self.assertRaisesRegex(ValueError, "epoch_policy_denial_plan_only"):
            verify_policy_epoch(None, None, None, None, None, None, BENIGN_PLAN_SHA)

    def test_policy_journal_exact_scope(self):
        rows = [dict(fixture_id=name, response_status=status, first_ms=i * 10, last_ms=i * 10 + 1)
                for i, (name, status) in enumerate(POLICY_JOURNAL)]
        verify_policy_journal(rows)
        for altered in (rows[:-1], [*rows[:3], dict(rows[3], response_status=200), *rows[4:]],
                        [*rows[:3], dict(rows[3], fixture_id="other"), *rows[4:]]):
            with self.assertRaisesRegex(ValueError, "epoch_policy_denial_journal_only"):
                verify_policy_journal(altered)
        rows[1]["first_ms"] = 0
        with self.assertRaisesRegex(ValueError, "policy_journal_overlap"):
            verify_policy_journal(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--check-plan", type=Path)
    parser.add_argument("--approve-passive-capture", action="store_true")
    parser.add_argument("--experiment-plan", type=Path)
    parser.add_argument("--delete-by-utc")
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--use-qualified-benign-epoch", action="store_true")
    scope.add_argument("--use-qualified-policy-denial-epoch", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        return 0 if unittest.TextTestRunner(verbosity=2).run(
            unittest.defaultTestLoader.loadTestsFromTestCase(ValidationTests)).wasSuccessful() else 1
    try:
        if args.check_plan is not None:
            plan = validate_plan(quality.decode(quality.read(args.check_plan)))
            print(json.dumps({"status": "plan_schema_valid", "experiment_id": plan["experiment_id"],
                              "approval_independently_verified": False, "dataset_eligible": False}))
            return 0
        require(args.approve_passive_capture and args.experiment_plan is not None
                and args.delete_by_utc == "2027-01-31T16:59:59Z", "approval_or_retention")
        root = Path(__file__).resolve().parents[2]
        require(not args.experiment_plan.resolve().is_relative_to(root), "external_plan_required")
        raw = quality.read(args.experiment_plan)
        plan = validate_plan(quality.decode(raw))
        sys.path.insert(0, str(root))
        import run_behavior_pilot_capture as pilot
        args.approved_at = pilot.utc_now()
        collect(args, plan, digest(raw))
        return 0
    except Exception as exc:
        reason = (str(exc) if isinstance(exc, ValueError) and re.fullmatch(r"[a-z0-9_]+", str(exc))
                  else type(exc).__name__)
        print(f"FAIL passive capture: {reason}; preserve marker and evidence; no retry", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
