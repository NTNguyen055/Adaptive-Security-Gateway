#!/usr/bin/env python3
"""One bounded read-only benign development run through the isolated full Gateway.

Fixed synthetic mock upstream; no external targets, credentials, POST, concurrency,
load testing, production configuration changes, or training eligibility claims.
"""

import argparse
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[2]
GATEWAY = "sha256:97b8f9d21c3e97722087ed4186608dbe3d65e58fc5dc34d5e89a83aceb1fc13f"
APP = "sha256:55f75aadd97eaf6cf3d24f0bebfd02dc3c6b81d73666f5f5f98e853091327901"
REDIS = "sha256:7b1753b4c5ad8458906c272a8132b8c15f5557b000379eb115fb239706a384b7"
HEAD = "3bf8ef9f9dbf52a7306a24dda4f9a80b8db003fa"
PILOT_SHA = "eb282bc55cbbde48416057a2743293b3e0c238913a9100e11e52ab1b26906f64"
LABEL_SHA = "50a4948bc5b567c93a2d3b2ac95e24d65a9c5d63938cb4820ab3bb0052277c4b"
SOURCE_POLICY_SHA = "66d07ec04b30c96729580bb49ed23dc3b5ac5b51745580638c314c5ef83f8c5f"
SCENARIO = "ben-01-mock-readonly-v1"
LINEAGE = "asg-mock-readonly-v1"
# Only these previously qualified, ordinary GET fixtures; not a generic client.
NAMES = ("clean", "static", "media", "login") * 2
COUNT = len(NAMES)
MAX_EVENTS = 64
MARGIN = 250
LIVE = "/tmp/asg-benign-live.json"
TRIGGER = "/tmp/asg-benign-checkpoint"

LIVE_HOOK = r'''
            local published = false
            assert(ngx.timer.every(0.2, function(premature)
                if premature or published then return end
                local marker = io.open("/tmp/asg-benign-checkpoint", "r")
                if not marker then return end
                marker:close()
                ngx.update_time()
                local value = {
                    generation = asg_rt10_capture.generation,
                    pid = ngx.worker.pid(),
                    loss = asg_rt10_capture.failure ~= nil,
                    pending = asg_rt10_capture.pending_count,
                    exported_at_ms = math.floor(ngx.now() * 1000),
                    events = asg_rt10_capture.events,
                }
                local file = assert(io.open("/tmp/asg-benign-live.tmp", "w"))
                assert(file:write(assert(require("cjson.safe").encode(value)), "\n"))
                assert(file:close())
                assert(os.rename("/tmp/asg-benign-live.tmp", "/tmp/asg-benign-live.json"))
                published = true
            end))
'''


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def integer(value, low=0, high=9007199254740991):
    return type(value) is int and low <= value <= high


def opaque(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{32}", value) is not None


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate_json_key")
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError("nonfinite_json")


def decode(raw):
    require(type(raw) is bytes and 0 < len(raw) <= 65536, "export_bound")
    return json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_constant)


def replace_one(text, old, new):
    require(text.count(old) == 1, "config_hook_changed")
    return text.replace(old, new, 1)


def lab_config(base, key, generation, group, start, rt):
    """Retain RT-10 security settings; extend only its disposable observer export."""
    conf = rt.config(base, "enabled", key, generation, group, start)
    ready = 'assert(ready:write("ready\\n"))'
    conf = replace_one(conf, ready, 'assert(ready:write(tostring(ngx.worker.pid()), "\\n"))')
    marker = "            assert(ready:close())"
    conf = replace_one(conf, marker, marker + LIVE_HOOK)
    marker = "        local result = { attached = asg_rt10_capture ~= nil }"
    extra = ('\n        ngx.update_time()\n        result.pid = ngx.worker.pid()'
             '\n        result.generation = asg_rt10_capture.generation'
             '\n        result.closed_at_ms = math.floor(ngx.now() * 1000)')
    return replace_one(conf, marker, marker + extra)


def validate_events(events, group, planned, start, end):
    """One sequential client, one worker; correlate every observed pair to a client interval."""
    require(type(events) is list and len(events) == 2 * COUNT, "event_count")
    require(len(planned) == COUNT, "client_count")
    common = {"kind", "sequence", "at_ms", "group"}
    for index, expected in enumerate(planned):
        a, c = events[2 * index:2 * index + 2]
        require(type(a) is dict and type(c) is dict, "event_type")
        require(set(a) == common | {"uri_token", "ua_token"}, "arrival_schema")
        require(set(c) == common | {"arrival_sequence", "status", "request_bytes", "login_outcome"},
                "completion_schema")
        require(a["kind"] == "arrival" and c["kind"] == "completion", "event_kind")
        require(integer(a["sequence"], 2 * index + 1, 2 * index + 1), "arrival_sequence")
        require(integer(c["sequence"], 2 * index + 2, 2 * index + 2), "completion_sequence")
        require(integer(c["arrival_sequence"], a["sequence"], a["sequence"]), "correlation")
        require(a["group"] == c["group"] == group and opaque(group), "group_mapping")
        require(opaque(a["uri_token"]) and opaque(a["ua_token"]), "token_schema")
        require(a["uri_token"] == expected["uri_token"] and a["ua_token"] == expected["ua_token"],
                "token_mapping")
        require(integer(a["at_ms"], start, end - 1) and integer(c["at_ms"], a["at_ms"], end - 1),
                "event_time")
        require(expected["first_ms"] - MARGIN <= a["at_ms"] <= c["at_ms"]
                <= expected["last_ms"] + MARGIN, "client_event_time")
        require(integer(c["status"], 200, 200) and integer(c["request_bytes"], 1)
                and c["login_outcome"] == "not_applicable", "completion_value")
        if index:
            require(events[2 * index - 1]["at_ms"] <= a["at_ms"], "event_order")
    return events


def verify_live(value, generation, pid, end, received):
    fields = {"generation", "pid", "loss", "pending", "exported_at_ms", "events"}
    require(type(value) is dict and value.keys() == fields, "live_schema")
    require(value["generation"] == generation and integer(value["pid"], pid, pid), "worker_identity")
    require(value["loss"] is False and integer(value["pending"], 0, 0), "live_loss")
    require(integer(value["exported_at_ms"], end, received), "export_time")


def verify_final(value, live, cutoff, received):
    fields = {"attached", "closed", "pending", "events", "pid", "generation", "closed_at_ms"}
    require(type(value) is dict and value.keys() == fields, "final_schema")
    require(value["attached"] is True and value["closed"] is True
            and integer(value["pending"], 0, 0), "final_loss")
    require(value["generation"] == live["generation"] and value["pid"] == live["pid"], "worker_changed")
    require(integer(value["closed_at_ms"], cutoff, received), "final_time")
    require(json.dumps(value["events"], sort_keys=True) == json.dumps(live["events"], sort_keys=True),
            "final_stream_changed")


def validate_schedule(planned, stable_start, end, cutoff, stable_end):
    require(len(planned) == COUNT and stable_start <= end - 60000 < end < cutoff < stable_end,
            "stable_interval")
    previous = stable_start
    for i, row in enumerate(planned):
        phase = i // 4
        earliest, latest = ((end - 55000, end - 11000), (end - 8000, end - 1000))[phase]
        require(row["fixture_id"] == NAMES[i] and integer(row["phase"], phase, phase), "fixture_order")
        require(earliest <= row["first_ms"] <= row["last_ms"] <= latest
                and previous <= row["first_ms"], "phase_interval")
        require(integer(row["response_status"], 200, 200), "fixture_status")
        previous = row["last_ms"]


def source_inventory(directory, pilot):
    """Keep the historical pilot manifest untouched, pin newly used files separately."""
    raw = (directory.parent / "pilot/P2_SOURCE_SHA256.txt").read_bytes()
    pilot.verify_inventory(raw, ROOT)
    require(digest((directory.parent / "P2_3_RESEARCH_SOURCE_QUALIFICATION.md").read_bytes())
            == SOURCE_POLICY_SHA, "source_policy_identity")
    require(digest((ROOT / "tests/gateway_fault_lab/run_behavior_pilot_capture.py").read_bytes())
            == PILOT_SHA, "pilot_script_identity")
    require(digest((ROOT / "ml/behavioral/label_reference.py").read_bytes()) == LABEL_SHA,
            "label_reference_identity")
    require(subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, timeout=10)
            .decode().strip() == HEAD, "baseline_identity")
    helpers = ["tests/gateway_fault_lab/" + name for name in
               ("run_lab.py", "mock_backend.py", "run_security_event_lab.py", "run_terminal_telemetry_lab.py")]
    require(subprocess.run(["git", "diff", "--quiet", "HEAD", "--", *helpers], cwd=ROOT,
                           timeout=10).returncode == 0, "baseline_helper_changed")
    files = helpers + ["ml/behavioral/label_reference.py",
                       "tests/gateway_fault_lab/run_behavior_pilot_capture.py",
                       "tests/gateway_fault_lab/run_behavior_benign_research.py"]
    return {"historical_manifest_sha256": digest(raw), "source_policy_sha256": SOURCE_POLICY_SHA,
            "additional_sources_sha256": {name: digest((ROOT / name).read_bytes()) for name in files}}


def collect():
    # Imports deferred: self-tests are offline and need no Docker or project modules.
    import run_behavior_gateway_isolation as rt
    import run_behavior_pilot_capture as pilot
    from run_behavior_capture_smoke import verify_sources
    from run_behavior_window_lab import wait_until
    from run_behavior_resource_lab import ENV
    from run_behavioral_telemetry_lab import UA, cases, probe
    from run_lab import CONF, Lab, docker, image_id, normalize, out, read_image
    from ml.behavioral.capture_boundary import CaptureBoundary, WorkerCheckpoint, epoch_ms, scoped_token
    from ml.behavioral.collector_reference import Collector, Limits
    from ml.behavioral.feature_reference import Coverage, features_at
    from ml.behavioral.label_reference import LabelEvidence, window_label

    verify_sources()
    for image in (GATEWAY, APP, REDIS):
        require(image_id(image) == image, "image_identity")
    base = (ROOT / "nginx/nginx.conf").read_bytes()
    require(rt.git_blob(base) == rt.CONF_BLOB and normalize(read_image(GATEWAY, CONF)) == normalize(base),
            "config_identity")
    matrix = {row[0]: row for row in cases() if row[0] in set(NAMES)}
    require(set(matrix) == set(NAMES) and all(row[2] == [] and row[4] == 200 and row[5] is None
                                            for row in matrix.values()), "fixture_changed")
    env_args = [v for k, value in ENV.items() for v in ("-e", f"{k}={value}")]
    run_id = "benign-" + secrets.token_hex(12)
    with tempfile.TemporaryDirectory(prefix="asg-benign-") as temp:
        lab = Lab(Path(temp))
        try:
            lab.setup(GATEWAY, APP, REDIS)
            peer = out("inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                       lab.client).encode("ascii")
            require(bool(peer) and len(peer) <= 64, "peer_identity")
            key, generation, start = secrets.token_bytes(32), secrets.token_hex(16), epoch_ms()
            group = scoped_token(key, generation, "group", peer)
            conf = lab_config(base.decode(), key, generation, group, start, rt)
            config_sha = digest(conf.encode())
            path = Path(temp) / "nginx.conf"
            path.write_text(conf, encoding="utf-8", newline="\n")
            lab.create(lab.gateway, "--network-alias", "gateway", *env_args,
                       "--entrypoint", "openresty", GATEWAY, "-c", CONF, "-g", "daemon off;")
            lab.copy(path, lab.gateway + ":" + CONF)
            path.unlink()
            docker("start", lab.gateway)
            lab.wait(lambda: lab.curl("/health/", ready=True), "health")
            lab.wait(lambda: docker("exec", lab.gateway, "test", "-f", rt.READY,
                                    check=False).returncode == 0, "observer ready")

            def roster():
                raw = out("exec", lab.gateway, "cat", rt.READY, timeout=5)
                require(raw.isdigit() and int(raw) > 0, "worker_pid")
                docker("exec", lab.gateway, "kill", "-0", raw, timeout=5)
                return int(raw)

            pid = roster()
            worker = digest(f"{generation}:{pid}".encode())[:32]
            stable_start, stable_mono = epoch_ms(), time.monotonic()
            end = ((stable_start + 65000 + 59999) // 60000) * 60000
            planned = []
            seen_ids = set()
            # Four ordinary GETs in each phase. No retries; isolated client is the only source.
            for phase, (earliest, latest) in enumerate(((end - 55000, end - 11000),
                                                       (end - 8000, end - 1000))):
                wait_until(earliest)
                for name in NAMES[phase * 4:phase * 4 + 4]:
                    _, route, extra, _, _, _, _ = matrix[name]
                    first, mono = epoch_ms(), time.monotonic()
                    status, ids = probe(lab, route, extra)
                    last = epoch_ms()
                    require(earliest <= first <= last <= latest, "phase_timing")
                    require(abs(last - first - (time.monotonic() - mono) * 1000) <= MARGIN, "clock_drift")
                    require(status == 200 and len(ids) == 1 and ids[0] not in seen_ids, "fixture_response")
                    seen_ids.add(ids[0])
                    planned.append({"fixture_id": name, "phase": phase, "first_ms": first, "last_ms": last,
                                    "uri_token": scoped_token(key, generation, "path", route.split("?")[0].encode()),
                                    "ua_token": scoped_token(key, generation, "ua", UA.encode()),
                                    "response_status": status})
            require(roster() == pid, "worker_changed")
            wait_until(end)
            trigger = epoch_ms()
            docker("exec", lab.gateway, "touch", TRIGGER, timeout=5)
            raw = docker("exec", lab.gateway, "sh", "-c",
                         'set -eu; n=0; while [ ! -f /tmp/asg-benign-live.json ]; do '
                         'n=$((n+1)); [ "$n" -lt 30 ]; sleep 0.05; done; '
                         '[ "$(wc -c </tmp/asg-benign-live.json)" -le 65536 ]; '
                         'cat /tmp/asg-benign-live.json', timeout=5).stdout
            received = epoch_ms()
            live = decode(raw)
            verify_live(live, generation, pid, end, received)
            events = validate_events(live["events"], group, planned, end - 60000, end)
            ticks = []
            limits = Limits(max_groups=1, max_events=MAX_EVENTS, max_events_per_group=MAX_EVENTS,
                            max_capture_ms=300000)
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
            require(roster() == pid, "worker_changed")
            stable_end = epoch_ms()
            # Strictly after cutoff, including a same-tick read on some hosts.
            wait_until(max(stable_end, snap.cutoff_ms + 1))
            stable_end = epoch_ms()
            require(abs(stable_end - stable_start - (time.monotonic() - stable_mono) * 1000) <= MARGIN,
                    "stable_clock_drift")
            validate_schedule(planned, stable_start, end, snap.cutoff_ms, stable_end)
            docker("kill", "--signal=QUIT", lab.gateway)
            require(out("wait", lab.gateway, timeout=30) == "0", "gateway_exit")
            target = Path(temp) / "export.json"
            docker("cp", lab.gateway + ":" + rt.EXPORT, target.name, cwd=target.parent)
            require(target.stat().st_size <= 65536, "final_bound")
            final = decode(target.read_bytes())
            verify_final(final, live, snap.cutoff_ms, epoch_ms())
            drained = WorkerCheckpoint(worker, generation, len(events), end, end, True, True)
            require(boundary.certify([drained]), "drain_certificate")
            drained_at = ticks[-1]
            require(boundary.close() and boundary.eligible, "final_close")
            closed_at = ticks[-1]
            execution = {"scenario_id": SCENARIO, "scenario_family": "normal", "source_lineage_id": LINEAGE,
                         "stable_start_ms": stable_start, "stable_end_ms": stable_end,
                         "planned_at_ms": stable_start, "planned_window_end_ms": end,
                         "planned_fixture_ids": list(NAMES), "confirmed_requests": COUNT,
                         "client_intervals": planned, "group": group, "group_mapping_verified": True,
                         "fixture_class": 0, "training_window_label": None}
            evidence_sha = digest(pilot.json_bytes(execution))
            evidence = LabelEvidence(run_id, group, LINEAGE, "normal", stable_start, stable_end,
                                     evidence_sha, True, True)
            origins = [event["at_ms"] for event in events if event["kind"] == "arrival"]
            label = window_label(run_id, group, snap.cutoff_ms, [evidence], origins, len(snap.completions))
            require(label.confirmed_label == 0, "label_reference")
            features = features_at(snap.cutoff_ms, snap.arrivals, snap.completions, snap.coverage)
            require(features["requests_per_10s"] == 4 and features["requests_per_60s"] == COUNT,
                    "feature_counts")
            capture = {"generation": generation, "worker": worker, "start_ms": start,
                       "window_end_ms": end, "checkpoint_trigger_ms": trigger, "export_received_ms": received,
                       "exported_at_ms": live["exported_at_ms"], "cutoff_ms": snap.cutoff_ms,
                       "certificate_available_at_ms": cert_at, "certificate": asdict(cert),
                       "coverage": asdict(snap.coverage), "snapshot_event_ids": list(snap.event_ids),
                       "final_certificate": asdict(drained), "final_certificate_available_at_ms": drained_at,
                       "closed_at_ms": closed_at, "final_worker_closed_at_ms": final["closed_at_ms"],
                       "event_stream_sha256": digest(pilot.json_bytes(events)),
                       "final_stream_sha256": digest(pilot.json_bytes(final["events"])),
                       "event_stream_canonical_sha256": digest(json.dumps(events, sort_keys=True).encode()),
                       "final_stream_canonical_sha256": digest(json.dumps(final["events"], sort_keys=True).encode()),
                       "final_reconciled": True,
                       "feature_vector": features, "label_reference_candidate": asdict(label),
                       "dataset_eligible": False}
        finally:
            require(not lab.cleanup(), "cleanup_unverified")
    return run_id, records, execution, capture, config_sha


def run(args):
    import run_behavior_pilot_capture as pilot

    require(args.approve_isolated_benign, "owner_approval_required")
    approved_at = pilot.utc_now()
    pilot.deletion_date(args.delete_by_utc, approved_at)
    directory = args.directory.resolve()
    require(directory.is_dir() and directory.name == "benign" and not directory.is_relative_to(ROOT),
            "external_benign_directory_required")
    inventory = source_inventory(directory, pilot)
    run_id, records, execution, capture, config_sha = collect()
    require(source_inventory(directory, pilot) == inventory, "source_drift")
    pilot.deletion_date(args.delete_by_utc, pilot.utc_now())
    manifest = {"schema_version": "benign-research-development-v1", "run_id": run_id,
                "scenario_id": SCENARIO, "source_lineage_id": LINEAGE, "purpose": "development_only",
                "backend": "synthetic_mock_upstream", "feature_contract": "behavioral-v1",
                "seed": 0, "seed_semantics": "fixed fixture", "baseline_head": HEAD,
                "gateway_image_id": GATEWAY, "app_image_id": APP, "redis_image_id": REDIS,
                "provenance": inventory, "config_sha256": config_sha,
                "authorization": {"approved": True, "approved_at_utc": approved_at.isoformat()},
                "retention": {"owner": "Project Owner", "access": "owner_and_authorized_reviewers",
                              "delete_by_utc": args.delete_by_utc, "enforcement": "owner_managed"},
                "cleanup_verified": True, "confirmed_training_label": None, "dataset_eligible": False}
    target = pilot.publish(directory, manifest, records, execution, capture)
    print(json.dumps({"run_id": run_id, "artifact_directory": str(target), "requests": COUNT,
                      "events": len(records), "coverage": capture["coverage"],
                      "cutoff_offset_ms": capture["cutoff_ms"] - capture["window_end_ms"],
                      "feature_vector": capture["feature_vector"], "final_reconciled": True,
                      "cleanup_verified": True, "fixture_class": 0, "label_reference_candidate": 0,
                      "confirmed_training_label": None, "dataset_eligible": False}, indent=2))


class ValidationTests(unittest.TestCase):
    def fixture(self):
        group = "a" * 32
        planned, events = [], []
        for i, name in enumerate(NAMES):
            stamp = 1000 + i * 1000
            planned.append({"fixture_id": name, "first_ms": stamp, "last_ms": stamp + 10,
                            "uri_token": "b" * 32, "ua_token": "c" * 32})
            events.extend([{"kind": "arrival", "sequence": 2 * i + 1, "group": group, "at_ms": stamp,
                            "uri_token": "b" * 32, "ua_token": "c" * 32},
                           {"kind": "completion", "sequence": 2 * i + 2, "group": group,
                            "at_ms": stamp + 1, "arrival_sequence": 2 * i + 1, "status": 200,
                            "request_bytes": 100, "login_outcome": "not_applicable"}])
        return group, planned, events

    def test_valid_events(self):
        group, planned, events = self.fixture()
        self.assertEqual(len(validate_events(events, group, planned, 0, 60000)), 16)

    def test_event_mutations(self):
        for index, field, value in ((0, "uri_token", "d" * 32), (1, "arrival_sequence", 3),
                                    (0, "at_ms", 50000), (1, "status", 403), (1, "raw_ip", "test"),
                                    (0, "sequence", True), (0, "group", "d" * 32)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                group, planned, events = self.fixture()
                events[index][field] = value
                validate_events(events, group, planned, 0, 60000)

    def test_live_and_final(self):
        live = {"generation": "a" * 32, "pid": 10, "loss": False, "pending": 0,
                "exported_at_ms": 60001, "events": []}
        verify_live(live, "a" * 32, 10, 60000, 60005)
        final = {"generation": "a" * 32, "pid": 10, "attached": True, "closed": True,
                 "pending": 0, "closed_at_ms": 60015, "events": []}
        verify_final(final, live, 60010, 60020)
        with self.assertRaises(ValueError):
            verify_final(dict(final, events=[{}]), live, 60010, 60020)
        with self.assertRaises(ValueError):
            verify_live(dict(live, loss=True), "a" * 32, 10, 60000, 60005)

    def test_strict_json(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b"x" * 65537):
            with self.assertRaises(ValueError):
                decode(raw)

    def test_schedule(self):
        planned = [{"fixture_id": name, "phase": i // 4, "response_status": 200,
                    "first_ms": (5000 if i < 4 else 52000) + i * 100,
                    "last_ms": (5000 if i < 4 else 52000) + i * 100 + 10}
                   for i, name in enumerate(NAMES)]
        validate_schedule(planned, 0, 60000, 60500, 60501)
        with self.assertRaises(ValueError):
            validate_schedule(planned, 1, 60000, 60500, 60501)
        planned[0]["fixture_id"] = "wrong"
        with self.assertRaises(ValueError):
            validate_schedule(planned, 0, 60000, 60500, 60501)

    def test_hook_guard(self):
        self.assertEqual(replace_one("a b", "a", "c"), "c b")
        with self.assertRaises(ValueError):
            replace_one("a a", "a", "c")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--directory", type=Path)
    parser.add_argument("--approve-isolated-benign", action="store_true")
    parser.add_argument("--delete-by-utc")
    args = parser.parse_args()
    if args.self_test:
        unittest.main(argv=[__file__], verbosity=2)
        return
    if args.directory is None or args.delete_by_utc is None:
        parser.error("--directory and --delete-by-utc are required")
    try:
        run(args)
    except Exception as exc:
        # Do not print raw Docker stderr, request headers, temporary config, or input records.
        reason = str(exc) if isinstance(exc, ValueError) and re.fullmatch(r"[a-z_]+", str(exc)) else type(exc).__name__
        parser.exit(1, f"FAIL benign: {reason}; no accepted research run published\n")


if __name__ == "__main__":
    main()
