#!/usr/bin/env python3
"""Offline, read-only acceptance of the single Django development capture."""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import math
from pathlib import Path
import re
import statistics
import unittest


ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
BASE = Path("D:/ASG-Benchmark/P2.3/application")
RUN = "application-0aab27df0ccd8ce187ceebe2"
RUNNER_SHA = "cefcd54801befde446afd614c248a1f18e9cc516fafd7bc03d0766263bd20529"
RECEIPT = "fixture-34ac0032245644c19ae38f9d.json"
FILES = {"execution.json", "observations.jsonl", "capture.json"}
META = {"generation", "worker", "event_id", "available_at_ms"}
COMMON = {"kind", "sequence", "at_ms", "group"}
CASES = ("home", "login", "signup", "css", "appointment", "home", "login", "css")
OFFSETS = (48000, 46000, 44000, 42000, 9000, 7000, 5000, 3000)
COVERAGE = dict(arrivals_10s=True, arrivals_60s=True, completions_60s=True)
LINEAGE = "asg-django-public-readonly-v1"
SCENARIO = "ben-01-django-public-readonly-v1"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return sha256(raw).hexdigest()


def integer(value, lower=0, upper=9007199254740991):
    return type(value) is int and lower <= value <= upper


def token(value, size=32):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{%d}" % size, value) is not None


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate_json_key")
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError("nonfinite_json")


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject_constant)


def read(path):
    require(path.is_file() and not path.is_symlink(), "artifact_missing_or_link")
    with path.open("rb") as handle:
        raw = handle.read(262145)
    require(0 < len(raw) <= 262144, "artifact_size")
    return raw


def verify_hashes(manifest, raw):
    require(set(manifest["artifacts_sha256"]) == FILES and set(raw) == FILES, "artifact_inventory")
    require(all(digest(value) == manifest["artifacts_sha256"][name] for name, value in raw.items()),
            "artifact_digest")


def json_bytes(value):
    return (json.dumps(value, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode()


def verify_capture(execution, capture, rows, execution_raw):
    generation, worker, group = capture["generation"], capture["worker"], execution["group"]
    require(all(token(x) for x in (generation, worker, group)), "opaque_scope")
    start, end, cutoff = (capture[k] for k in ("start_ms", "window_end_ms", "cutoff_ms"))
    trigger, exported, received, cert, drained, closed, final = (capture[k] for k in (
        "checkpoint_trigger_ms", "exported_at_ms", "export_received_ms", "certificate_available_at_ms",
        "final_certificate_available_at_ms", "closed_at_ms", "final_worker_closed_at_ms"))
    stable_start, stable_end = execution["stable_start_ms"], execution["stable_end_ms"]
    require(all(integer(x) for x in (start, end, cutoff, trigger, exported, received, cert, drained,
                                    closed, final, stable_start, stable_end)), "timestamp_type")
    require(start <= stable_start <= end - 60000 and end % 60000 == 0
            and end <= trigger <= received <= cert < cutoff <= end + 2000
            and end <= exported <= received and cutoff < stable_end <= final <= drained <= closed
            <= start + 300000, "timestamp_order")
    require(capture["coverage"] == COVERAGE and all(v is True for v in capture["coverage"].values())
            and capture["final_reconciled"] is True and capture["dataset_eligible"] is False,
            "capture_state")
    checkpoint = dict(worker=worker, generation=generation, through_sequence=16, arrivals_before_ms=end,
                      completions_before_ms=end, loss_free=True, drained=False)
    require(capture["certificate"] == checkpoint and capture["final_certificate"] == dict(checkpoint, drained=True),
            "checkpoint_contract")
    require(execution["scenario_id"] == SCENARIO and execution["source_lineage_id"] == LINEAGE
            and execution["scenario_family"] == "normal" and execution["planned_window_end_ms"] == end
            and execution["planned_fixture_ids"] == list(CASES) and execution["confirmed_requests"] == 8
            and execution["group_mapping_verified"] is True and type(execution["fixture_class"]) is int
            and execution["fixture_class"] == 0 and execution["training_window_label"] is None
            and execution["qualification_scope"] == "successful_public_gets", "execution_contract")
    plans = execution["client_intervals"]
    require(len(plans) == 8 and len(rows) == 16, "event_count")
    previous, available, previous_event = stable_start, received, start
    events, ids, path_map = [], [], {}
    for i, row in enumerate(rows):
        require(type(row) is dict and META <= row.keys(), "event_metadata")
        event = {k: v for k, v in row.items() if k not in META}
        seq = i + 1
        event_id = digest(f"{generation}:{worker}:{seq}".encode())[:32]
        require(row["generation"] == generation and row["worker"] == worker and row["event_id"] == event_id
                and integer(row["available_at_ms"], available, cert), "event_identity_or_availability")
        available = row["available_at_ms"]
        require(integer(event["sequence"], seq, seq) and event["group"] == group
                and integer(event["at_ms"], max(end - 60000, previous_event), end - 1), "event_order")
        previous_event = event["at_ms"]
        events.append(event)
        ids.append(event_id)
    for i, (plan, name, offset) in enumerate(zip(plans, CASES, OFFSETS)):
        require(set(plan) == {"fixture_id", "first_ms", "last_ms", "uri_token", "ua_token", "response_status"},
                "client_schema")
        target = end - offset
        require(plan["fixture_id"] == name and integer(plan["first_ms"], max(previous, target), target + 1500)
                and integer(plan["last_ms"], plan["first_ms"], target + 1500)
                and integer(plan["response_status"], 200, 200), "client_schedule")
        previous = plan["last_ms"]
        a, c = events[i * 2:i * 2 + 2]
        require(set(a) == COMMON | {"uri_token", "ua_token"} and a["kind"] == "arrival"
                and token(a["uri_token"]) and token(a["ua_token"]), "arrival_schema")
        require(set(c) == COMMON | {"arrival_sequence", "status", "request_bytes", "login_outcome"}
                and c["kind"] == "completion" and integer(c["arrival_sequence"], a["sequence"], a["sequence"])
                and integer(c["status"], 200, 200) and integer(c["request_bytes"], 1)
                and c["login_outcome"] == "not_applicable", "completion_schema")
        require(a["uri_token"] == plan["uri_token"] and a["ua_token"] == plan["ua_token"]
                and plan["first_ms"] - 250 <= a["at_ms"] <= c["at_ms"] <= plan["last_ms"] + 250,
                "client_event_mapping")
        require(path_map.setdefault(name, a["uri_token"]) == a["uri_token"], "path_consistency")
    arrivals, completions = events[::2], events[1::2]
    require(len(set(path_map.values())) == 5 and len({a["ua_token"] for a in arrivals}) == 1, "token_inventory")
    require(capture["snapshot_event_ids"] == ids, "snapshot_identity")
    stream_digest = digest(json_bytes(events))
    require(capture["event_stream_sha256"] == capture["final_stream_sha256"] == stream_digest, "stream_digest")
    label = dict(confirmed_label=0, reason="confirmed_interval", source_lineage_id=LINEAGE,
                 execution_sha256=digest(execution_raw))
    require(capture["label_reference_candidate"] == label, "candidate_label")
    return arrivals, completions, cutoff


def calculate(arrivals, completions, cutoff):
    end10 = cutoff // 10000 * 10000
    intervals = [b["at_ms"] - a["at_ms"] for a, b in zip(arrivals, arrivals[1:])]
    return {
        "requests_per_10s": sum(end10 - 10000 <= a["at_ms"] < end10 for a in arrivals),
        "requests_per_60s": len(arrivals),
        "avg_interarrival_ms": statistics.mean(intervals),
        "interarrival_std_ms": statistics.pstdev(intervals),
        "unique_uri_count": len({a["uri_token"] for a in arrivals}),
        "http_4xx_ratio": sum(400 <= c["status"] < 500 for c in completions) / len(completions),
        "http_5xx_ratio": sum(500 <= c["status"] < 600 for c in completions) / len(completions),
        "avg_request_size": statistics.mean(c["request_bytes"] for c in completions),
        "user_agent_change_count": sum(a["ua_token"] != b["ua_token"] for a, b in zip(arrivals, arrivals[1:])),
        "login_failure_count": sum(c["login_outcome"] == "sync_v3_failure" for c in completions),
    }


def verify_vector(actual, expected):
    require(set(actual) == set(expected), "feature_schema")
    for key, value in actual.items():
        require(type(value) in (int, float) and math.isfinite(value), "feature_type")
        require(math.isclose(value, expected[key], rel_tol=1e-12, abs_tol=1e-9), "feature_mismatch")


def audit():
    path = BASE / RUN
    require(path.is_dir() and not path.is_symlink() and not path.resolve().is_relative_to(ROOT), "run_directory")
    require({p.name for p in path.iterdir()} == FILES | {"manifest.json"}, "run_inventory")
    manifest_raw = read(path / "manifest.json")
    manifest = decode(manifest_raw)
    raw = {name: read(path / name) for name in FILES}
    verify_hashes(manifest, raw)
    require(manifest["run_id"] == RUN and manifest["schema_version"] == "application-research-development-v1"
            and manifest["purpose"] == "development_only" and manifest["backend"] == "django_synthetic_fixture"
            and manifest["feature_contract"] == "behavioral-v1" and manifest["source_lineage_id"] == LINEAGE
            and manifest["scenario_id"] == SCENARIO and manifest["confirmed_training_label"] is None
            and manifest["dataset_eligible"] is False and manifest["fresh_redis_epoch"] is False
            and all(manifest[k] is True for k in ("cleanup_verified", "fixture_revalidated",
                                                "runtime_identity_unchanged")), "manifest_scope")
    require(manifest["authorization"]["approved"] is True and manifest["retention"]["enforcement"] == "owner_managed"
            and manifest["retention"]["delete_by_utc"] == "2027-01-31T16:59:59Z", "retention_contract")
    deadline = datetime(2027, 1, 31, 16, 59, 59, tzinfo=timezone.utc)
    require(datetime.now(timezone.utc) < deadline, "retention_expired")
    require(digest(read(HERE / "run_behavior_application_capture.py")) == RUNNER_SHA, "runner_identity")
    import run_behavior_application_capture as producer
    inventory = producer.check_sources()
    require(manifest["provenance"] == inventory, "source_provenance")
    import prepare_research_fixture as fixture
    receipt_raw = read(BASE / RECEIPT)
    receipt = decode(receipt_raw)
    fixture.validate_result(receipt["fixture"])
    require(manifest["fixture_receipt_sha256"] == digest(receipt_raw)
            and manifest["fixture_sha256"] == fixture.FIXTURE_SHA and manifest["baseline_head"] == fixture.HEAD
            and manifest["gateway_image_id"] == producer.GATEWAY and manifest["app_image_id"] == fixture.IMAGES["app"]
            and manifest["mysql_image_id"] == fixture.IMAGES["db"]
            and manifest["redis_image_id"] == fixture.IMAGES["redis"]
            and token(manifest["config_sha256"], 64), "fixture_or_image_provenance")
    capture, execution = decode(raw["capture.json"]), decode(raw["execution.json"])
    approval = datetime.fromisoformat(manifest["authorization"]["approved_at_utc"])
    require(approval.tzinfo is not None and approval.timestamp() * 1000 <= capture["start_ms"], "approval_time")
    rows = [decode(line) for line in raw["observations.jsonl"].splitlines()]
    arrivals, completions, cutoff = verify_capture(execution, capture, rows, raw["execution.json"])
    features = calculate(arrivals, completions, cutoff)
    verify_vector(capture["feature_vector"], features)
    require(features["requests_per_10s"] == 4 and features["requests_per_60s"] == 8, "window_counts")
    print(json.dumps(dict(run_id=RUN, quality="scoped_application_pass", manifest_sha256=digest(manifest_raw),
                          artifact_hashes_verified=3, source_provenance_verified=True, events=len(rows),
                          coverage=capture["coverage"], independent_feature_recalculation=True,
                          feature_vector=features, label_reference_candidate=0,
                          confirmed_training_label=None, dataset_eligible=False), indent=2))


class ValidationTests(unittest.TestCase):
    def test_json(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}'):
            with self.assertRaises(ValueError):
                decode(raw)

    def test_hashes(self):
        raw = {name: name.encode() for name in FILES}
        manifest = {"artifacts_sha256": {name: digest(value) for name, value in raw.items()}}
        verify_hashes(manifest, raw)
        raw["capture.json"] = b"changed"
        with self.assertRaises(ValueError):
            verify_hashes(manifest, raw)

    def test_capture_contract(self):
        from copy import deepcopy

        end = 120000
        generation, worker, group = "a" * 32, "b" * 32, "c" * 32
        plans, rows, events, ids = [], [], [], []
        for i, (name, offset) in enumerate(zip(CASES, OFFSETS)):
            stamp = end - offset
            uri = digest(name.encode())[:32]
            plans.append(dict(fixture_id=name, first_ms=stamp, last_ms=stamp + 10,
                              uri_token=uri, ua_token="d" * 32, response_status=200))
            events.extend([dict(kind="arrival", sequence=2 * i + 1, at_ms=stamp, group=group,
                                uri_token=uri, ua_token="d" * 32),
                           dict(kind="completion", sequence=2 * i + 2, at_ms=stamp + 5, group=group,
                                arrival_sequence=2 * i + 1, status=200, request_bytes=116,
                                login_outcome="not_applicable")])
        for event in events:
            event_id = digest(f"{generation}:{worker}:{event['sequence']}".encode())[:32]
            ids.append(event_id)
            rows.append(dict(generation=generation, worker=worker, event_id=event_id,
                             available_at_ms=end + 100, **event))
        execution = dict(scenario_id=SCENARIO, source_lineage_id=LINEAGE, scenario_family="normal",
                         stable_start_ms=1000, stable_end_ms=end + 501, planned_window_end_ms=end,
                         planned_fixture_ids=list(CASES), confirmed_requests=8, client_intervals=plans,
                         group=group, group_mapping_verified=True, fixture_class=0,
                         training_window_label=None, qualification_scope="successful_public_gets")
        raw = json_bytes(execution)
        checkpoint = dict(worker=worker, generation=generation, through_sequence=16,
                          arrivals_before_ms=end, completions_before_ms=end, loss_free=True, drained=False)
        capture = dict(generation=generation, worker=worker, start_ms=0, window_end_ms=end,
                       cutoff_ms=end + 500, checkpoint_trigger_ms=end, exported_at_ms=end + 50,
                       export_received_ms=end + 90, certificate_available_at_ms=end + 110,
                       final_certificate_available_at_ms=end + 600, closed_at_ms=end + 610,
                       final_worker_closed_at_ms=end + 510, coverage=COVERAGE, final_reconciled=True,
                       dataset_eligible=False, certificate=checkpoint, final_certificate=dict(checkpoint, drained=True),
                       snapshot_event_ids=ids, event_stream_sha256=digest(json_bytes(events)),
                       final_stream_sha256=digest(json_bytes(events)), label_reference_candidate=dict(
                           confirmed_label=0, reason="confirmed_interval", source_lineage_id=LINEAGE,
                           execution_sha256=digest(raw)))
        a, c, cutoff = verify_capture(execution, capture, rows, raw)
        self.assertEqual(calculate(a, c, cutoff)["requests_per_10s"], 4)
        for field, value in (("available_at_ms", end + 500), ("sequence", 9), ("uri_token", "raw_path")):
            damaged = deepcopy(rows)
            damaged[0][field] = value
            with self.assertRaises(ValueError):
                verify_capture(execution, capture, damaged, raw)

    def test_calculation(self):
        a = [{"at_ms": 12000, "uri_token": "a", "ua_token": "x"},
             {"at_ms": 52000, "uri_token": "b", "ua_token": "x"}]
        c = [{"status": 200, "request_bytes": 100, "login_outcome": "not_applicable"},
             {"status": 200, "request_bytes": 120, "login_outcome": "not_applicable"}]
        vector = calculate(a, c, 60500)
        self.assertEqual(vector["requests_per_10s"], 1)
        self.assertEqual(vector["avg_interarrival_ms"], 40000)
        self.assertEqual(vector["avg_request_size"], 110)
        verify_vector(vector, dict(vector))
        with self.assertRaises(ValueError):
            verify_vector(dict(vector, requests_per_60s=3), vector)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        unittest.main(argv=[__file__], verbosity=2)
    else:
        try:
            audit()
        except Exception as exc:
            safe_reason = isinstance(exc, ValueError) and re.fullmatch(r"[a-z_]+", str(exc))
            reason = str(exc) if safe_reason else type(exc).__name__
            parser.exit(1, f"FAIL application quality: {reason}; preserve artifacts\n")
