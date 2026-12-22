#!/usr/bin/env python3
"""One owner-approved benign profile slot in the existing isolated Research lab.

Only the pinned public GET catalog; no arbitrary targets, concurrency, retries,
policy changes or training admission. Preserve outcome journals even on failure.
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

import benign_profile_contract as contract
import benign_capture_handoff as handoff
import run_behavior_application_capture as parent


ROOT = parent.ROOT
HERE = parent.HERE
EVIDENCE = parent.EVIDENCE
OUTPUT = contract.BASE / "diversity"
NETWORK = parent.NETWORK
GATEWAY = parent.GATEWAY
CONF = parent.CONF
LUA = parent.LUA
POLICY = parent.POLICY
LINEAGE = contract.LINEAGE
UA = parent.UA
HANDOFF_SHA = "3fb61258a989ce3360d3215921ae52f43ffa9bf673659ae4a91a0d641772c9b7"
CONTRACT_SHA = "889c64dfd34639a2c444b62e9bf60160b8bd6c7bafa6a332465b8b011c572024"
require = parent.require
digest = parent.digest
docker = parent.docker
inspect = parent.inspect
environment = parent.environment
snapshot = parent.snapshot
check_gateway = parent.check_gateway
check_receipt = parent.check_receipt
check_fixture_state = parent.check_fixture_state


def inputs():
    for name, expected in (("benign_capture_handoff.py", HANDOFF_SHA),
                           ("benign_profile_contract.py", CONTRACT_SHA),
                           ("run_behavior_application_capture.py", contract.RUNNER_SHA)):
        require(digest(contract.read(HERE / name)) == expected, "diversity_source_identity")
    profiles, totals = handoff.load_plan()
    return profiles, totals


def profile_cases(profile):
    require(profile.profile_id in contract.PROFILE_COUNTS
            and len(profile.route_ids) == contract.PROFILE_COUNTS[profile.profile_id], "profile_scope")
    cases = tuple((route, contract.ROUTES[route], "text/css" if route == "css" else "text/html")
                  for route in profile.route_ids)
    # Fixed spread over one completed minute, chosen for ordinary sequential browsing.
    offsets = tuple(52000 - (45000 * i // (len(cases) - 1)) for i in range(len(cases)))
    return cases, offsets


def write_json(path, value):
    with path.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(value, handle, ensure_ascii=True, allow_nan=False, indent=2)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())


class Attempt:
    """Exclusive slot reservation; a crash leaves evidence rather than a free slot."""

    def __init__(self, directory, profile, repetition, run_id, approval):
        require(type(repetition) is int and 1 <= repetition <= profile.repetitions, "slot_identity")
        require(re.fullmatch(r"diversity-[0-9a-f]{24}", run_id) is not None, "run_identity")
        self.profile = profile
        self.repetition = repetition
        self.run_id = run_id
        self.statuses = []
        self.render_checks = []
        self.directory = directory / f"{profile.profile_id}-r{repetition}"
        self.directory.mkdir(exist_ok=False)
        write_json(self.directory / "started.json", {
            "run_id": run_id, "profile_id": profile.profile_id, "repetition": repetition,
            "planned_fixture_ids": list(profile.route_ids), "approved_at_utc": approval,
            "plan_sha256": contract.PLAN_SHA, "runner_sha256": digest(Path(__file__).read_bytes()),
            "retention_delete_by_utc": "2027-01-31T16:59:59Z", "retention_enforcement": "owner_managed",
            "confirmed_training_label": None, "dataset_eligible": False,
        })

    def record(self, route, status, valid):
        index = len(self.statuses)
        require(index < len(self.profile.route_ids) and route == self.profile.route_ids[index]
                and type(status) is int and 200 <= status <= 599 and type(valid) is bool,
                "response_record")
        # Record every returned HTTP status before further quality checks.
        with (self.directory / "responses.jsonl").open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps({"index": index + 1, "fixture_id": route,
                                     "status": status, "render_valid": valid}) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        self.statuses.append(status)
        self.render_checks.append(valid)

    def receipt(self, disposition):
        row = dict(profile_id=self.profile.profile_id, repetition=self.repetition, run_id=self.run_id,
                   disposition=disposition, response_statuses=list(self.statuses),
                   confirmed_training_label=None, dataset_eligible=False)
        contract.summarize_attempts((self.profile,), [row])
        return row

    def finish(self, disposition, reason):
        write_json(self.directory / "receipt.json", self.receipt(disposition))
        write_json(self.directory / "result.json", {"reason": reason, "dataset_eligible": False})


def check_schedule(planned, cases, offsets, stable_start, end, cutoff, stable_end):
    require(len(planned) == len(cases) and stable_start <= end - 60000 < end < cutoff < stable_end,
            "scenario_interval")
    previous = stable_start
    for row, case, offset in zip(planned, cases, offsets):
        target = end - offset
        require(row["fixture_id"] == case[0] and previous <= row["first_ms"]
                and target <= row["first_ms"] <= row["last_ms"] <= target + 1500
                and type(row["response_status"]) is int and 200 <= row["response_status"] <= 599,
                "scenario_schedule")
        previous = row["last_ms"]


def validate_events(events, group, planned, start, end):
    """One sequential client, one worker; correlate every observed pair to a client interval."""
    require(type(events) is list and len(events) == 2 * len(planned), "event_count")
    require(4 <= len(planned) <= 10, "client_count")
    common = {"kind", "sequence", "at_ms", "group"}
    for index, expected in enumerate(planned):
        a, c = events[2 * index:2 * index + 2]
        require(type(a) is dict and type(c) is dict, "event_type")
        require(set(a) == common | {"uri_token", "ua_token"}, "arrival_schema")
        require(set(c) == common | {"arrival_sequence", "status", "request_bytes", "login_outcome"},
                "completion_schema")
        require(a["kind"] == "arrival" and c["kind"] == "completion", "event_kind")
        require(handoff.integer(a["sequence"], 2 * index + 1, 2 * index + 1), "arrival_sequence")
        require(handoff.integer(c["sequence"], 2 * index + 2, 2 * index + 2), "completion_sequence")
        require(handoff.integer(c["arrival_sequence"], a["sequence"], a["sequence"]), "correlation")
        require(a["group"] == c["group"] == group and handoff.token(group), "group_mapping")
        require(handoff.token(a["uri_token"]) and handoff.token(a["ua_token"]), "token_schema")
        require(a["uri_token"] == expected["uri_token"] and a["ua_token"] == expected["ua_token"],
                "token_mapping")
        require(handoff.integer(a["at_ms"], start, end - 1) and handoff.integer(c["at_ms"], a["at_ms"], end - 1),
                "event_time")
        require(expected["first_ms"] - 250 <= a["at_ms"] <= c["at_ms"]
                <= expected["last_ms"] + 250, "client_event_time")
        require(handoff.integer(c["status"], expected["response_status"], expected["response_status"])
                and handoff.integer(c["request_bytes"], 1)
                and c["login_outcome"] == "not_applicable", "completion_value")
        if index:
            require(events[2 * index - 1]["at_ms"] <= a["at_ms"], "event_order")
    return events


def collect(args, inventory, attempt, profiles):
    cases, offsets = profile_cases(attempt.profile)
    import prepare_research_fixture as fixture
    import run_behavior_benign_research as benign
    import run_behavior_gateway_isolation as rt
    import run_behavior_pilot_capture as pilot
    from run_behavior_capture_smoke import verify_sources
    from run_behavior_window_lab import wait_until
    from ml.behavioral.capture_boundary import CaptureBoundary, WorkerCheckpoint, epoch_ms, scoped_token
    from ml.behavioral.collector_reference import Collector, Limits
    from ml.behavioral.feature_reference import Coverage, features_at
    from ml.behavioral.label_reference import LabelEvidence, window_label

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
    receipt_sha = check_receipt(fixture, services)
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
    run_id = attempt.run_id
    name = "asg-capture-" + run_id.split("-", 1)[1]
    marker = EVIDENCE / ".application-capture.lock"
    with marker.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(run_id + "\n")
    capture_id = None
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
            stable_start, stable_mono = epoch_ms(), time.monotonic()
            end = ((stable_start + 65000 + 59999) // 60000) * 60000
            require(end + 2000 < start + 300000, "capture_duration")
            planned = []
            for case, offset in zip(cases, offsets):
                wait_until(end - offset)
                first, mono = epoch_ms(), time.monotonic()
                response = parent.client(identity["app"][0], name, case)
                last = epoch_ms()
                elapsed_ms = (time.monotonic() - mono) * 1000
                print(json.dumps({"fixture": case[0], "status": response["status"],
                                  "valid": response["valid"]}), flush=True)
                attempt.record(case[0], response["status"], response["valid"])
                require(abs(last - first - elapsed_ms) <= 250, "clock_drift")
                planned.append({"fixture_id": case[0], "first_ms": first, "last_ms": last,
                                "uri_token": scoped_token(key, generation, "path", case[1].encode()),
                                "ua_token": scoped_token(key, generation, "ua", UA.encode()),
                                "response_status": response["status"]})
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
            events = validate_events(live["events"], group, planned, end - 60000, end)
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
            stable_end = epoch_ms()
            require(abs(stable_end - stable_start - (time.monotonic() - stable_mono) * 1000) <= 250,
                    "stable_clock_drift")
            check_schedule(planned, cases, offsets, stable_start, end, snap.cutoff_ms, stable_end)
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
            execution = {"scenario_id": attempt.profile.profile_id, "scenario_family": "normal",
                         "profile_id": attempt.profile.profile_id, "repetition": attempt.repetition,
                         "run_id": run_id,
                         "source_lineage_id": LINEAGE, "stable_start_ms": stable_start,
                         "stable_end_ms": stable_end, "planned_window_end_ms": end,
                         "planned_fixture_ids": [case[0] for case in cases], "confirmed_requests": len(cases),
                         "client_intervals": planned, "group": group, "group_mapping_verified": True,
                         "fixture_class": 0, "training_window_label": None,
                         "qualification_scope": "public_gets_recorded_outcomes"}
            evidence = LabelEvidence(run_id, group, LINEAGE, "normal", stable_start, stable_end,
                                     digest(pilot.json_bytes(execution)), True, True)
            origins = [event["at_ms"] for event in events if event["kind"] == "arrival"]
            label = window_label(run_id, group, snap.cutoff_ms, [evidence], origins, len(snap.completions))
            require(label.confirmed_label == 0, "label_reference")
            features = features_at(snap.cutoff_ms, snap.arrivals, snap.completions, snap.coverage)
            require(features["requests_per_60s"] == len(cases), "feature_counts")
            capture = {"generation": generation, "worker": worker, "start_ms": start, "window_end_ms": end,
                       "checkpoint_trigger_ms": trigger, "export_received_ms": received,
                       "exported_at_ms": live["exported_at_ms"], "cutoff_ms": snap.cutoff_ms,
                       "certificate_available_at_ms": cert_at, "certificate": asdict(cert),
                       "coverage": asdict(snap.coverage), "snapshot_event_ids": list(snap.event_ids),
                       "final_certificate": asdict(drained), "final_certificate_available_at_ms": drained_at,
                       "closed_at_ms": ticks[-1], "final_worker_closed_at_ms": final["closed_at_ms"],
                       "event_stream_sha256": digest(pilot.json_bytes(events)),
                       "final_stream_sha256": digest(pilot.json_bytes(final["events"])),
                       "final_reconciled": True, "feature_vector": features,
                       "label_reference_candidate": asdict(label), "dataset_eligible": False}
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
    require(check_receipt(fixture, services) == receipt_sha and parent.check_sources() == inventory, "source_drift")
    pilot.deletion_date(args.delete_by_utc, pilot.utc_now())
    assessment = handoff.assess_attempt(profiles, attempt.receipt("completed"), execution, capture, records)
    require(assessment["quality"] == "recorded_evidence_consistent", "handoff_mismatch")
    require(all(s != 200 or valid for s, valid in zip(attempt.statuses, attempt.render_checks)),
            "unexpected_success_render")
    inputs()
    manifest = {"schema_version": "benign-diversity-development-v1", "run_id": run_id,
                "profile_id": attempt.profile.profile_id, "repetition": attempt.repetition,
                "plan_sha256": contract.PLAN_SHA, "parent_manifest_sha256": contract.MANIFEST_SHA,
                "diversity_runner_sha256": digest(Path(__file__).read_bytes()),
                "handoff_sha256": HANDOFF_SHA, "profile_contract_sha256": CONTRACT_SHA,
                "attempt_receipt": attempt.receipt("completed"),
                "response_journal_sha256": digest((attempt.directory / "responses.jsonl").read_bytes()),
                "attempt_start_sha256": digest((attempt.directory / "started.json").read_bytes()),
                "scenario_id": execution["scenario_id"], "source_lineage_id": LINEAGE,
                "purpose": "development_only", "backend": "django_synthetic_fixture",
                "feature_contract": "behavioral-v1", "baseline_head": fixture.HEAD,
                "fixture_sha256": fixture.FIXTURE_SHA, "fixture_receipt_sha256": receipt_sha,
                "gateway_image_id": GATEWAY, "app_image_id": fixture.IMAGES["app"],
                "redis_image_id": fixture.IMAGES["redis"], "mysql_image_id": fixture.IMAGES["db"],
                "config_sha256": config_sha, "provenance": inventory, "cleanup_verified": True,
                "runtime_identity_unchanged": True, "fixture_revalidated": True,
                "fresh_redis_epoch": False, "confirmed_training_label": None, "dataset_eligible": False,
                "authorization": {"approved": True, "approved_at_utc": args.approved_at.isoformat()},
                "retention": {"owner": "Project Owner", "access": "owner_and_authorized_reviewers",
                              "delete_by_utc": args.delete_by_utc, "enforcement": "owner_managed"}}
    target = pilot.publish(OUTPUT, manifest, records, execution, capture)
    attempt.finish("completed", "recorded_evidence_consistent")
    marker.unlink()
    return {"run_id": run_id, "artifact_directory": str(target), "requests": len(cases),
            "profile_id": attempt.profile.profile_id, "repetition": attempt.repetition,
            "response_statuses": list(attempt.statuses),
            "handoff_quality": assessment["quality"],
            "events": len(records), "coverage": capture["coverage"], "feature_vector": features,
            "cutoff_offset_ms": snap.cutoff_ms - end, "final_reconciled": True,
            "cleanup_verified": True, "fixture_revalidated": True, "runtime_identity_unchanged": True,
            "label_reference_candidate": 0, "confirmed_training_label": None,
            "dataset_eligible": False}


class ValidationTests(unittest.TestCase):
    profiles = ()

    def test_profile_scope(self):
        for profile in self.profiles:
            cases, offsets = profile_cases(profile)
            self.assertEqual(len(cases), contract.PROFILE_COUNTS[profile.profile_id])
            self.assertEqual(tuple(c[0] for c in cases), profile.route_ids)
            self.assertTrue(all(c[1] == contract.ROUTES[c[0]] for c in cases))
            self.assertEqual((offsets[0], offsets[-1]), (52000, 7000))
            self.assertTrue(all(a > b for a, b in zip(offsets, offsets[1:])))

    def test_schedule_preserves_status(self):
        cases, offsets = profile_cases(self.profiles[0])
        rows = [dict(fixture_id=c[0], first_ms=120000 - offset, last_ms=120010 - offset,
                     response_status=s) for c, offset, s in zip(cases, offsets, [200, 429, 503, 302])]
        check_schedule(rows, cases, offsets, 0, 120000, 120100, 120101)
        rows[0]["last_ms"] = 119999
        with self.assertRaises(ValueError):
            check_schedule(rows, cases, offsets, 0, 120000, 120100, 120101)

    def test_event_reconciliation(self):
        example = handoff.ValidationTests()
        example.profiles = self.profiles
        receipt, execution, capture, rows = example.example(statuses=[200, 429, 503, 302])
        events = [{k: v for k, v in row.items() if k not in handoff.META} for row in rows]
        self.assertEqual(validate_events(events, execution["group"], execution["client_intervals"],
                                         60000, 120000), events)
        result = handoff.assess_attempt(self.profiles, receipt, execution, capture, rows)
        self.assertEqual(result["quality"], "recorded_evidence_consistent")
        self.assertEqual(result["feature_vector"]["http_4xx_ratio"], 0.25)
        events[3]["status"] = 200
        with self.assertRaises(ValueError):
            validate_events(events, execution["group"], execution["client_intervals"], 60000, 120000)

    def test_failed_attempt_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            profile = self.profiles[0]
            attempt = Attempt(Path(directory), profile, 1, "diversity-" + "a" * 24, "offline")
            attempt.record(profile.route_ids[0], 429, False)
            attempt.finish("failed", "offline_test")
            row = contract.decode((attempt.directory / "receipt.json").read_bytes())
            self.assertEqual(row["response_statuses"], [429])
            self.assertFalse(row["dataset_eligible"])
            self.assertTrue((attempt.directory / "responses.jsonl").is_file())
            with self.assertRaises(FileExistsError):
                Attempt(Path(directory), profile, 1, "diversity-" + "b" * 24, "offline")

    def test_slot_bounds(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                Attempt(Path(directory), self.profiles[0], 3, "diversity-" + "a" * 24, "offline")
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_incomplete_not_completed(self):
        with tempfile.TemporaryDirectory() as directory:
            attempt = Attempt(Path(directory), self.profiles[0], 1, "diversity-" + "a" * 24, "offline")
            with self.assertRaises(ValueError):
                attempt.receipt("completed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--profile", choices=tuple(contract.PROFILE_COUNTS))
    parser.add_argument("--repetition", type=int, choices=(1, 2))
    parser.add_argument("--approve-benign-profile", action="store_true")
    parser.add_argument("--delete-by-utc")
    args = parser.parse_args()
    attempt = None
    try:
        profiles, totals = inputs()
        if args.self_test:
            ValidationTests.profiles = profiles
            suite = unittest.defaultTestLoader.loadTestsFromTestCase(ValidationTests)
            return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
        if not args.approve_benign_profile:
            require(not args.profile and not args.repetition and not args.delete_by_utc, "approval_required")
            print(json.dumps({"quality": "profile_runtime_adapter_ready", "planning_totals": totals,
                              "execution_authorized": False, "dataset_eligible": False}, indent=2))
            return 0
        require(args.profile and args.repetition and args.delete_by_utc == "2027-01-31T16:59:59Z",
                "approval_or_retention")
        require(OUTPUT.is_dir() and not OUTPUT.resolve().is_relative_to(ROOT)
                and not OUTPUT.is_symlink(), "external_directory_required")
        contract.readiness()
        sys.path.insert(0, str(ROOT))
        inventory = parent.check_sources()
        import run_behavior_pilot_capture as pilot
        args.approved_at = pilot.utc_now()
        pilot.deletion_date(args.delete_by_utc, args.approved_at)
        profile = next(p for p in profiles if p.profile_id == args.profile)
        require(not (EVIDENCE / ".application-capture.lock").exists()
                and not (EVIDENCE / ".research-fixture.lock").exists(), "research_marker_present")
        run_id = "diversity-" + secrets.token_hex(12)
        attempts = OUTPUT / "attempts"
        attempts.mkdir(exist_ok=True)
        require(not attempts.is_symlink() and attempts.resolve().parent == OUTPUT.resolve(), "attempt_directory")
        attempt = Attempt(attempts, profile, args.repetition, run_id, args.approved_at.isoformat())
        result = collect(args, inventory, attempt, profiles)
        print(json.dumps(result, indent=2))
        return 0
    except Exception as exc:
        reason = str(exc) if isinstance(exc, ValueError) and re.fullmatch(r"[a-z_]+", str(exc)) else type(exc).__name__
        if attempt is not None and not (attempt.directory / "receipt.json").exists():
            disposition = "excluded" if len(attempt.statuses) == len(attempt.profile.route_ids) else "failed"
            try:
                attempt.finish(disposition, reason)
            except Exception:
                print("Receipt finalization failed; preserve the started slot and journal.", file=sys.stderr)
        print(f"FAIL diversity capture: {reason}; preserve slot and any marker; no retry", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
