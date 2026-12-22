#!/usr/bin/env python3
"""Read-only offline audit of the single qualified benign pilot, not a dataset builder."""

import argparse
from collections import Counter
from dataclasses import asdict
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
RUN = "pilot-a7dc57b93a2cdbb4211c64e2"
SOURCE_SHA = "034ded1b2af19983c572186db8cad16c2f30d9b553d49979e2110edd2248362c"
PILOT_SHA = "eb282bc55cbbde48416057a2743293b3e0c238913a9100e11e52ab1b26906f64"
TEMPLATE_SHA = "eb161d44e3d792e11313e6283ba87c5dc26763362adc24631e6a19c66638f37f"
IMAGE = "sha256:97b8f9d21c3e97722087ed4186608dbe3d65e58fc5dc34d5e89a83aceb1fc13f"
FILES = ("observations.jsonl", "execution.json", "capture.json")
META = {"generation", "worker", "event_id", "available_at_ms"}
COMMON = {"kind", "sequence", "at_ms", "group"}
COVERAGE = {"arrivals_10s": True, "arrivals_60s": True, "completions_60s": True}


def require(condition, code):
    if not condition:
        raise ValueError(code)


def digest(data):
    return sha256(data).hexdigest()


def integer(value, lower=0, upper=9007199254740991):
    return type(value) is int and lower <= value <= upper


def token(value, size=32):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{%d}" % size, value) is not None


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate_json_key")
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError("nonfinite_json")


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                      parse_constant=reject_constant)


def read_bounded(path, limit=262144):
    require(path.is_file() and not path.is_symlink(), "artifact_missing_or_symlink")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(0 < len(data) <= limit, "artifact_size")
    return data


def fields(row, names, code):
    require(type(row) is dict and set(row) == set(names.split()), code)


def verify_hashes(manifest, raw):
    hashes = manifest["artifacts_sha256"]
    require(type(hashes) is dict and set(hashes) == set(FILES), "artifact_hash_inventory")
    require(all(digest(raw[name]) == hashes[name] for name in FILES), "artifact_hash_mismatch")


def parse_rows(raw):
    lines = raw.splitlines()
    require(len(lines) == 48 and raw.endswith(b"\n"), "event_inventory")
    return [decode(line) for line in lines]


def verify_manifest(manifest, template, capture):
    # Exact known producer schema; compare all unchanged template fields.
    expected = template.copy()
    expected.update(run_id=RUN, source_lineage_id="fixed-benign-loopback-v1",
                    synthetic_actor_id="fixture-actor-01", seed=0,
                    status="pilot_capture_reconciled", execution_evidence="execution.json",
                    capture_evidence="capture.json", label_evidence="execution.json",
                    retention_enforcement="owner_managed", seed_semantics="fixed deterministic fixture",
                    artifacts_sha256=manifest["artifacts_sha256"])
    auth = manifest["authorization"]
    approval = datetime.fromisoformat(auth["approved_at_utc"])
    deadline = datetime(2027, 1, 31, 16, 59, 59, tzinfo=timezone.utc)
    require(approval.tzinfo is not None and approval < deadline, "approval_time")
    require(datetime.now(timezone.utc) < deadline, "retention_expired")
    expected["authorization"] = dict(template["authorization"], approved=True,
                                     approval_reference="owner_cli_approval",
                                     approved_at_utc=auth["approved_at_utc"])
    expected["retention"] = dict(template["retention"], approved=True,
                                 delete_by_utc="2027-01-31T16:59:59Z")
    provenance = manifest["provenance"]
    require(token(provenance["config_sha256"], 64), "config_digest")
    expected["provenance"] = dict(template["provenance"], source_manifest_sha256=SOURCE_SHA,
                                  fixture_version="benign-loopback-v1", pilot_script_sha256=PILOT_SHA,
                                  config_sha256=provenance["config_sha256"])
    expected["planned"] = dict(template["planned"], start_ms=capture["window_end_ms"] - 60000,
                               end_ms=capture["window_end_ms"])
    # JSON comparison also distinguishes booleans from integers.
    require(json.dumps(expected, sort_keys=True) == json.dumps(manifest, sort_keys=True),
            "manifest_contract")
    require(provenance["gateway_image_id"] == IMAGE, "gateway_identity")
    require(int(approval.timestamp() * 1000) <= capture["start_ms"], "approval_after_start")


def verify_capture(rows, execution, capture):
    fields(capture, "generation start_ms window_end_ms cutoff_ms checkpoint_trigger_ms "
           "export_received_ms certificate_available_at_ms certificates worker_exports coverage "
           "snapshot_event_ids final_certificates final_worker_exports final_certificate_available_at_ms "
           "closed_at_ms final_reconciled clock event_count dataset_eligible", "capture_schema")
    fields(execution, "fixture scenario_family planned_at_ms planned_phases planned_requests "
           "confirmed_emitted_requests successful_fixture_responses group_token phases label_basis "
           "fixture_class training_window_label", "execution_schema")
    generation, group = capture["generation"], execution["group_token"]
    require(token(generation) and token(group), "group_scope")
    start, end, cutoff = (capture[k] for k in ("start_ms", "window_end_ms", "cutoff_ms"))
    trigger, received, cert, drained, closed = (capture[k] for k in (
        "checkpoint_trigger_ms", "export_received_ms", "certificate_available_at_ms",
        "final_certificate_available_at_ms", "closed_at_ms"))
    require(all(integer(t) for t in (start, end, cutoff, trigger, received, cert, drained, closed)),
            "time_type")
    require(start <= end - 60000 and end % 60000 == 0 and end <= trigger <= received <= cert
            < cutoff <= end + 2000 and cutoff <= drained <= closed <= start + 300000, "time_order")
    require(capture["final_reconciled"] is True and capture["dataset_eligible"] is False
            and capture["event_count"] == 48 and capture["clock"] == "consumer epoch milliseconds",
            "capture_contract")
    require(capture["coverage"] == COVERAGE and all(v is True for v in capture["coverage"].values()),
            "coverage_contract")
    require(execution["fixture"] == "fixed_benign_loopback_v1"
            and execution["scenario_family"] == "normal"
            and execution["label_basis"] == "coordinator-controlled benign fixture, not HTTP status"
            and type(execution["fixture_class"]) is int and execution["fixture_class"] == 0
            and execution["training_window_label"] is None
            and all(integer(execution[k], 24, 24) for k in ("planned_requests",
                    "confirmed_emitted_requests", "successful_fixture_responses")), "execution_contract")
    plans = [{"earliest_ms": end - 55000, "latest_ms": end - 11000},
             {"earliest_ms": end - 8000, "latest_ms": end - 1000}]
    require(execution["planned_phases"] == plans
            and integer(execution["planned_at_ms"], start, plans[0]["earliest_ms"]), "planned_phases")
    phases = execution["phases"]
    require(type(phases) is list and len(phases) == 2, "phase_inventory")
    for i, phase in enumerate(phases):
        fields(phase, "first_ms last_ms requests_by_slot", "phase_schema")
        lower, upper = ((end - 60000, end - 10000), (end - 10000, end))[i]
        counts = phase["requests_by_slot"]
        require(integer(phase["first_ms"], lower + 250, upper - 250)
                and integer(phase["last_ms"], phase["first_ms"], upper - 250)
                and type(counts) is list and len(counts) == 2
                and all(integer(n, 0, 12) for n in counts) and sum(counts) == 12, "phase_evidence")
    require(phases[0]["last_ms"] < phases[1]["first_ms"], "phase_overlap")
    exports = capture["worker_exports"]
    require(type(exports) is list and len(exports) == 2, "worker_inventory")
    workers = []
    for slot, export in enumerate(exports):
        fields(export, "worker slot exported_at_ms event_count loss pending", "export_schema")
        worker = export["worker"]
        require(token(worker) and worker not in workers and integer(export["slot"], slot, slot)
                and integer(export["event_count"], 0, 48) and export["loss"] is False
                and integer(export["pending"], 0, 0)
                and integer(export["exported_at_ms"], max(end, trigger - 250), received), "worker_export")
        workers.append(worker)
    streams = {worker: [] for worker in workers}
    pending = {worker: set() for worker in workers}
    observed = Counter()
    ids = set()
    available = received
    uris, agents = set(), set()
    for row in rows:
        require(type(row) is dict and META <= row.keys(), "event_schema")
        event = {k: v for k, v in row.items() if k not in META}
        kind, worker = event.get("kind"), row["worker"]
        require(row["generation"] == generation and worker in workers and event.get("group") == group,
                "event_scope")
        require(integer(row["available_at_ms"], available, cert), "event_availability")
        available = row["available_at_ms"]
        seq = event.get("sequence")
        require(integer(seq, len(streams[worker]) + 1, len(streams[worker]) + 1), "event_sequence")
        identity = digest(f"{generation}:{worker}:{seq}".encode("ascii"))[:32]
        require(row["event_id"] == identity and identity not in ids, "event_identity")
        ids.add(identity)
        stamp = event.get("at_ms")
        require(integer(stamp, end - 60000, end - 1), "event_time")
        require(not streams[worker] or stamp >= streams[worker][-1]["at_ms"], "worker_time_order")
        if kind == "arrival":
            require(set(event) == COMMON | {"uri_token", "ua_token"}
                    and token(event["uri_token"]) and token(event["ua_token"]), "arrival_schema")
            uris.add(event["uri_token"])
            agents.add(event["ua_token"])
            pending[worker].add(seq)
        else:
            require(kind == "completion" and set(event) == COMMON | {"arrival_sequence", "status",
                    "request_bytes", "login_outcome"} and integer(event["arrival_sequence"], 1, 48)
                    and integer(event["status"], 200, 200) and integer(event["request_bytes"], 1)
                    and event["login_outcome"] == "not_applicable", "completion_schema")
            require(event["arrival_sequence"] in pending[worker], "event_correlation")
            pending[worker].remove(event["arrival_sequence"])
        phase_ids = [i for i, p in enumerate(phases) if p["first_ms"] - 250 <= stamp <= p["last_ms"] + 250]
        require(len(phase_ids) == 1, "event_outside_phase")
        observed[phase_ids[0], worker, kind] += 1
        streams[worker].append(event)
    require(not any(pending.values()), "pending_arrivals")
    require(len(uris) == len(agents) == 1 and len(ids) == 48, "fixture_tokens")
    snapshot_ids = capture["snapshot_event_ids"]
    require(type(snapshot_ids) is list and len(snapshot_ids) == 48 and set(snapshot_ids) == ids,
            "snapshot_inventory")
    for slot, worker in enumerate(workers):
        require(len(streams[worker]) == exports[slot]["event_count"], "export_count")
        for i, phase in enumerate(phases):
            for kind in ("arrival", "completion"):
                require(observed[i, worker, kind] == phase["requests_by_slot"][slot], "client_count")
    for name, is_drained in (("certificates", False), ("final_certificates", True)):
        expected = [{"worker": w, "generation": generation, "through_sequence": len(streams[w]),
                     "arrivals_before_ms": end, "completions_before_ms": end,
                     "loss_free": True, "drained": is_drained} for w in workers]
        require(json.dumps(capture[name], sort_keys=True) == json.dumps(expected, sort_keys=True),
                "certificate_contract")
    final = capture["final_worker_exports"]
    require(type(final) is list and len(final) == 2, "final_inventory")
    seen = set()
    for row in final:
        fields(row, "worker closed_at_ms event_count event_stream_sha256", "final_schema")
        worker = row["worker"]
        require(worker in workers and worker not in seen, "final_roster")
        seen.add(worker)
        stream = streams[worker]
        encoded = (json.dumps(stream, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode()
        require(integer(row["closed_at_ms"], exports[workers.index(worker)]["exported_at_ms"], drained)
                and integer(row["event_count"], len(stream), len(stream))
                and row["event_stream_sha256"] == digest(encoded), "final_stream")
    return workers, streams


def replay(rows, execution, capture, workers):
    # Historical replay only: never pass these times off as live availability.
    from ml.behavioral.capture_boundary import CaptureBoundary, WorkerCheckpoint
    from ml.behavioral.collector_reference import Collector, Limits
    from ml.behavioral.feature_reference import Coverage, FEATURE_NAMES, features_at

    generation, group = capture["generation"], execution["group_token"]
    clock = [capture["start_ms"]]
    boundary = CaptureBoundary(Collector(generation, [group], clock[0], Limits(1, 128, 128, 300000)),
                               workers, clock=lambda: clock[0])
    for row in rows:
        clock[0] = row["available_at_ms"]
        require(boundary.ingest(generation, row["worker"], [{k: v for k, v in row.items() if k not in META}]),
                "replay_ingest")
    require(boundary.snapshot(group).coverage == Coverage(), "replay_premature_coverage")
    clock[0] = capture["certificate_available_at_ms"]
    require(boundary.certify([WorkerCheckpoint(**c) for c in capture["certificates"]]), "replay_certificate")
    clock[0] = capture["cutoff_ms"]
    snap = boundary.snapshot(group)
    require(asdict(snap.coverage) == COVERAGE and list(snap.event_ids) == capture["snapshot_event_ids"],
            "replay_snapshot")
    vector = features_at(snap.cutoff_ms, snap.arrivals, snap.completions, snap.coverage)
    require(tuple(vector) == FEATURE_NAMES and all(v is not None for v in vector.values()), "feature_schema")
    require(all(vector[k] == v for k, v in {"requests_per_10s": 12, "requests_per_60s": 24,
            "unique_uri_count": 1, "http_4xx_ratio": 0, "http_5xx_ratio": 0,
            "user_agent_change_count": 0, "login_failure_count": 0}.items()), "feature_fixture")
    clock[0] = capture["final_certificate_available_at_ms"]
    require(boundary.certify([WorkerCheckpoint(**c) for c in capture["final_certificates"]]), "replay_drain")
    clock[0] = capture["closed_at_ms"]
    require(boundary.close() and boundary.eligible, "replay_close")
    return vector


def audit(directory):
    require(directory.name == RUN and not directory.is_relative_to(ROOT), "run_directory")
    require(set(p.name for p in directory.iterdir()) == set(FILES) | {"manifest.json"}, "artifact_inventory")
    # Verify source pins before importing any project modules.
    pilot = ROOT / "tests/gateway_fault_lab/run_behavior_pilot_capture.py"
    require(digest(read_bounded(pilot)) == PILOT_SHA, "pilot_source_identity")
    inventory = read_bounded(directory.parent / "P2_SOURCE_SHA256.txt")
    require(digest(inventory) == SOURCE_SHA and len(inventory.splitlines()) == 43, "source_inventory")
    seen = set()
    for line in inventory.decode("ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64}) [ *]([A-Za-z0-9_./-]+)", line)
        require(match is not None, "source_schema")
        checksum, name = match.groups()
        path = (ROOT / name).resolve()
        require(path.is_relative_to(ROOT) and name not in seen, "source_path")
        require(digest(read_bounded(path, 1048576)) == checksum, "source_mismatch")
        seen.add(name)
    template_raw = read_bounded(directory.parent / "P2_3_PILOT_MANIFEST.template.json")
    require(digest(template_raw) == TEMPLATE_SHA, "template_identity")
    raw = {name: read_bounded(directory / name) for name in FILES}
    manifest_raw = read_bounded(directory / "manifest.json")
    manifest = decode(manifest_raw)
    verify_hashes(manifest, raw)
    execution, capture = decode(raw["execution.json"]), decode(raw["capture.json"])
    verify_manifest(manifest, decode(template_raw), capture)
    rows = parse_rows(raw["observations.jsonl"])
    workers, _ = verify_capture(rows, execution, capture)
    sys.path.insert(0, str(ROOT))
    vector = replay(rows, execution, capture, workers)
    return {"run_id": RUN, "quality": "scoped_pilot_pass", "source_files_verified": len(seen),
            "artifact_hashes_verified": 3, "manifest_sha256": digest(manifest_raw), "events": len(rows),
            "workers": len(workers), "groups": 1, "coverage": COVERAGE,
            "cutoff_offset_ms": capture["cutoff_ms"] - capture["window_end_ms"],
            "recorded_time_replay": True, "feature_vector": vector,
            "confirmed_training_label": None, "dataset_eligible": False}


def synthetic_fixture():
    """Fabricated local test records only; never represent an actual capture."""
    end = 180000
    generation, group, uri, ua = (c * 32 for c in "abcd")
    workers = ["e" * 32, "f" * 32]
    phases = [{"first_ms": end - 55000, "last_ms": end - 54000, "requests_by_slot": [6, 6]},
              {"first_ms": end - 8000, "last_ms": end - 7000, "requests_by_slot": [6, 6]}]
    rows, exports, final, certificates = [], [], [], []
    for slot, worker in enumerate(workers):
        stream = []
        for phase in phases:
            for index in range(6):
                stamp = phase["first_ms"] + 10 * index
                seq = len(stream) + 1
                stream.extend([
                    {"kind": "arrival", "sequence": seq, "at_ms": stamp, "group": group,
                     "uri_token": uri, "ua_token": ua},
                    {"kind": "completion", "sequence": seq + 1, "at_ms": stamp + 1, "group": group,
                     "arrival_sequence": seq, "status": 200, "request_bytes": 112,
                     "login_outcome": "not_applicable"},
                ])
        for event in stream:
            identity = digest(f"{generation}:{worker}:{event['sequence']}".encode())[:32]
            rows.append({"generation": generation, "worker": worker, "event_id": identity,
                         "available_at_ms": end + 300, **event})
        exports.append({"worker": worker, "slot": slot, "exported_at_ms": end + 100,
                        "event_count": len(stream), "loss": False, "pending": 0})
        encoded = (json.dumps(stream, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode()
        final.append({"worker": worker, "closed_at_ms": end + 600, "event_count": len(stream),
                      "event_stream_sha256": digest(encoded)})
        certificates.append({"worker": worker, "generation": generation, "through_sequence": len(stream),
                             "arrivals_before_ms": end, "completions_before_ms": end,
                             "loss_free": True, "drained": False})
    execution = {"fixture": "fixed_benign_loopback_v1", "scenario_family": "normal",
                 "planned_at_ms": end - 65000,
                 "planned_phases": [{"earliest_ms": end - 55000, "latest_ms": end - 11000},
                                    {"earliest_ms": end - 8000, "latest_ms": end - 1000}],
                 "planned_requests": 24, "confirmed_emitted_requests": 24,
                 "successful_fixture_responses": 24, "group_token": group, "phases": phases,
                 "label_basis": "coordinator-controlled benign fixture, not HTTP status",
                 "fixture_class": 0, "training_window_label": None}
    capture = {"generation": generation, "start_ms": end - 90000, "window_end_ms": end,
               "cutoff_ms": end + 518, "checkpoint_trigger_ms": end, "export_received_ms": end + 200,
               "certificate_available_at_ms": end + 400, "certificates": certificates,
               "worker_exports": exports, "coverage": COVERAGE.copy(),
               "snapshot_event_ids": [r["event_id"] for r in rows],
               "final_certificates": [dict(c, drained=True) for c in certificates],
               "final_worker_exports": final, "final_certificate_available_at_ms": end + 700,
               "closed_at_ms": end + 701, "final_reconciled": True,
               "clock": "consumer epoch milliseconds", "event_count": 48, "dataset_eligible": False}
    return rows, execution, capture


class ValidationTests(unittest.TestCase):
    def test_valid_capture(self):
        rows, execution, capture = synthetic_fixture()
        workers, streams = verify_capture(rows, execution, capture)
        self.assertEqual([len(streams[w]) for w in workers], [24, 24])

    def test_recorded_time_replay(self):
        sys.path.insert(0, str(ROOT))
        rows, execution, capture = synthetic_fixture()
        workers, _ = verify_capture(rows, execution, capture)
        vector = replay(rows, execution, capture, workers)
        self.assertEqual(vector["avg_request_size"], 112)
        self.assertEqual(len(vector), 10)

    def test_capture_mutations(self):
        mutations = (
            ("event_sequence", lambda r, e, c: r[0].update(sequence=2)),
            ("arrival_schema", lambda r, e, c: r[0].update(raw_ip="127.0.0.1")),
            ("event_correlation", lambda r, e, c: r[1].update(arrival_sequence=3)),
            ("event_availability", lambda r, e, c: r[0].update(available_at_ms=c["cutoff_ms"])),
            ("client_count", lambda r, e, c: e["phases"][0].update(requests_by_slot=[5, 7])),
            ("certificate_contract", lambda r, e, c: c["certificates"][0].update(loss_free=False)),
            ("final_stream", lambda r, e, c: c["final_worker_exports"][0].update(event_stream_sha256="0"*64)),
            ("execution_contract", lambda r, e, c: e.update(training_window_label=0)),
        )
        for expected, mutate in mutations:
            with self.subTest(expected=expected):
                rows, execution, capture = synthetic_fixture()
                mutate(rows, execution, capture)
                with self.assertRaisesRegex(ValueError, "^" + expected + "$"):
                    verify_capture(rows, execution, capture)


    def test_duplicate_json_key(self):
        with self.assertRaisesRegex(ValueError, "duplicate_json_key"):
            decode(b'{"a":1,"a":2}')

    def test_nonfinite_json(self):
        with self.assertRaisesRegex(ValueError, "nonfinite_json"):
            decode(b'{"a":NaN}')

    def test_hash_mismatch(self):
        raw = {name: b"test" for name in FILES}
        manifest = {"artifacts_sha256": {name: digest(data) for name, data in raw.items()}}
        verify_hashes(manifest, raw)
        raw[FILES[0]] = b"changed"
        with self.assertRaisesRegex(ValueError, "artifact_hash_mismatch"):
            verify_hashes(manifest, raw)

    def test_event_inventory(self):
        self.assertEqual(len(parse_rows(b"{}\n" * 48)), 48)
        with self.assertRaisesRegex(ValueError, "event_inventory"):
            parse_rows(b"{}\n" * 47)

    def test_types(self):
        self.assertFalse(integer(True))
        self.assertFalse(token("/raw/path"))
        self.assertTrue(token("a" * 32))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--run-directory", type=Path)
    args = parser.parse_args()
    if args.self_test:
        return int(not unittest.TextTestRunner(verbosity=2).run(
            unittest.defaultTestLoader.loadTestsFromTestCase(ValidationTests)).wasSuccessful())
    if args.run_directory is None:
        parser.error("--run-directory required")
    try:
        print(json.dumps(audit(args.run_directory.resolve()), indent=2, allow_nan=False))
    except (Exception, KeyboardInterrupt) as exc:
        reason = str(exc) if type(exc) is ValueError and re.fullmatch(r"[a-z_]+", str(exc)) else "audit_error"
        print(f"FAIL quality: {reason}; no dataset accepted")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
