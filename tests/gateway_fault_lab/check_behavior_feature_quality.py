#!/usr/bin/env python3
"""Independent, offline behavioral-v1 feature arithmetic and snapshot checks.

No traffic, label assignment, certificate issuance or dataset admission.
Coverage and availability must originate from a separately qualified collector.
The artifact reader supports the current single-worker Research Lab export.
"""

import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import statistics
import unittest


FEATURE_NAMES = (
    "requests_per_10s", "requests_per_60s", "avg_interarrival_ms",
    "interarrival_std_ms", "unique_uri_count", "http_4xx_ratio",
    "http_5xx_ratio", "avg_request_size", "user_agent_change_count",
    "login_failure_count",
)
COVERAGE_KEYS = {"arrivals_10s", "arrivals_60s", "completions_60s"}
OUTCOMES = {"not_applicable", "not_admitted", "sync_v3_success", "sync_v3_failure", "unknown"}
META = {"generation", "worker", "event_id", "available_at_ms"}
COMMON = {"kind", "sequence", "at_ms", "group"}
ARRIVAL = COMMON | {"uri_token", "ua_token"}
COMPLETION = COMMON | {"arrival_sequence", "status", "request_bytes", "login_outcome"}
MAX_INT = 9007199254740991
MAX_ROWS = 4096
MAX_BYTES = 4 * 1024 * 1024


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def integer(value, low=0, high=MAX_INT):
    return type(value) is int and low <= value <= high


def token(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{32}", value) is not None


def digest(data):
    return hashlib.sha256(data).hexdigest()


def calculate(arrivals, completions, cutoff, coverage):
    """Compute from validated, available, deduplicated observations of one group.

    Explicit coverage is required; this function cannot certify completeness.
    Arrival and completion times are selected independently.
    """
    require(integer(cutoff, 60000), "invalid_cutoff")
    require(type(coverage) is dict and set(coverage) == COVERAGE_KEYS
            and all(type(v) is bool for v in coverage.values()), "invalid_coverage")
    require(isinstance(arrivals, (list, tuple)) and isinstance(completions, (list, tuple))
            and len(arrivals) + len(completions) <= MAX_ROWS, "invalid_observations")
    for row in arrivals:
        require(type(row) is dict and {"at_ms", "uri_token", "ua_token"} <= row.keys(), "arrival_fields")
        require(integer(row["at_ms"]) and all(row[k] is None or token(row[k])
                for k in ("uri_token", "ua_token")), "invalid_arrival")
    for row in completions:
        require(type(row) is dict and {"at_ms", "status", "request_bytes", "login_outcome"} <= row.keys(),
                "completion_fields")
        require(integer(row["at_ms"]) and (row["status"] is None or integer(row["status"], 100, 599))
                and (row["request_bytes"] is None or integer(row["request_bytes"], 1))
                and type(row["login_outcome"]) is str and row["login_outcome"] in OUTCOMES,
                "invalid_completion")

    def window(rows, width):
        end = cutoff // width * width
        return sorted((r for r in rows if end - width <= r["at_ms"] < end), key=lambda r: r["at_ms"])

    a10, a60, c60 = window(arrivals, 10000), window(arrivals, 60000), window(completions, 60000)
    result = dict.fromkeys(FEATURE_NAMES)
    if coverage["arrivals_10s"]:
        result["requests_per_10s"] = len(a10)
    if coverage["arrivals_60s"]:
        result["requests_per_60s"] = len(a60)
        intervals = [b["at_ms"] - a["at_ms"] for a, b in zip(a60, a60[1:])]
        if intervals:
            result["avg_interarrival_ms"] = statistics.mean(intervals)
        if len(intervals) >= 2:
            result["interarrival_std_ms"] = statistics.pstdev(intervals)
        if all(r["uri_token"] is not None for r in a60):
            result["unique_uri_count"] = len({r["uri_token"] for r in a60})
        pairs = list(zip(a60, a60[1:]))
        if a60 and all(r["ua_token"] is not None for r in a60) and not any(
            a["at_ms"] == b["at_ms"] and a["ua_token"] != b["ua_token"] for a, b in pairs
        ):
            result["user_agent_change_count"] = sum(a["ua_token"] != b["ua_token"] for a, b in pairs)
    if coverage["completions_60s"]:
        if c60 and all(r["status"] is not None for r in c60):
            result["http_4xx_ratio"] = sum(400 <= r["status"] < 500 for r in c60) / len(c60)
            result["http_5xx_ratio"] = sum(500 <= r["status"] < 600 for r in c60) / len(c60)
        if c60 and all(r["request_bytes"] is not None for r in c60):
            result["avg_request_size"] = statistics.mean(r["request_bytes"] for r in c60)
        if all(r["login_outcome"] != "unknown" for r in c60):
            result["login_failure_count"] = sum(r["login_outcome"] == "sync_v3_failure" for r in c60)
    return result


def verify_vector(actual, expected):
    require(type(actual) is dict and set(actual) == set(FEATURE_NAMES), "feature_schema")
    require(set(expected) == set(FEATURE_NAMES), "expected_schema")
    for name in FEATURE_NAMES:
        value, reference = actual[name], expected[name]
        if reference is None:
            require(value is None, "missingness_mismatch")
        else:
            require(type(value) in (int, float) and math.isfinite(value), "feature_type")
            if name in {"requests_per_10s", "requests_per_60s", "unique_uri_count",
                        "user_agent_change_count", "login_failure_count"}:
                require(type(value) is int and value == reference, "count_mismatch")
            else:
                require(math.isclose(value, reference, rel_tol=1e-12, abs_tol=1e-9), "feature_mismatch")


def decode(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate_json_key")
            result[key] = value
        return result

    def invalid(_):
        raise ValueError("nonfinite_json")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid)


def read(path):
    require(path.is_file() and not path.is_symlink(), "artifact_missing_or_link")
    with path.open("rb") as handle:
        raw = handle.read(MAX_BYTES + 1)
    require(0 < len(raw) <= MAX_BYTES, "artifact_size")
    return raw


def verify_snapshot(rows, capture, execution):
    """Validate the current single-worker snapshot export, not its authenticity."""
    cutoff = capture["cutoff_ms"]
    group, generation, worker = execution["group"], capture["generation"], capture["worker"]
    require(all(token(v) for v in (group, generation, worker)), "snapshot_identity")
    require(integer(cutoff, 60000), "invalid_cutoff")
    require(len(rows) <= MAX_ROWS, "snapshot_size")
    arrivals, completions, seen, origins, completed = [], [], set(), {}, set()
    previous_available = 0
    for i, row in enumerate(rows, 1):
        require(type(row) is dict and row.get("kind") in ("arrival", "completion"), "event_kind")
        arrival = row["kind"] == "arrival"
        require(set(row) == META | (ARRIVAL if arrival else COMPLETION), "event_schema")
        require(row["group"] == group and row["generation"] == generation and row["worker"] == worker,
                "event_scope")
        require(integer(row["sequence"], i, i), "event_sequence")
        event_id = digest(f"{generation}:{worker}:{i}".encode())[:32]
        require(row["event_id"] == event_id and event_id not in seen, "event_identity")
        seen.add(event_id)
        at, available = row["at_ms"], row["available_at_ms"]
        require(integer(at) and integer(available, max(at, previous_available), cutoff - 1),
                "event_availability")
        previous_available = available
        if arrival:
            arrivals.append(row)
            origins[i] = at
        else:
            origin = row["arrival_sequence"]
            require(integer(origin, 1, i - 1) and origin in origins and origins[origin] <= at
                    and origin not in completed, "completion_origin")
            completed.add(origin)
            completions.append(row)
    ids = capture["snapshot_event_ids"]
    require(type(ids) is list and len(ids) == len(seen) and set(ids) == seen, "snapshot_inventory")
    return calculate(arrivals, completions, cutoff, capture["coverage"])


def audit(directory):
    """Read-only audit of four artifacts; never certify ground truth or admit rows."""
    directory = Path(directory)
    require(directory.is_dir() and not directory.is_symlink(), "run_directory")
    manifest = decode(read(directory / "manifest.json"))
    names = {"execution.json", "observations.jsonl", "capture.json"}
    require(manifest["run_id"] == directory.name and manifest["feature_contract"] == "behavioral-v1"
            and manifest["purpose"] == "development_only", "manifest_scope")
    require(manifest["dataset_eligible"] is False and manifest["confirmed_training_label"] is None,
            "unexpected_admission")
    require(set(manifest["artifacts_sha256"]) == names, "artifact_inventory")
    raw = {name: read(directory / name) for name in names}
    require(all(digest(data) == manifest["artifacts_sha256"][name] for name, data in raw.items()),
            "artifact_digest")
    execution, capture = decode(raw["execution.json"]), decode(raw["capture.json"])
    require(capture["dataset_eligible"] is False and capture["final_reconciled"] is True
            and manifest["cleanup_verified"] is True, "capture_state")
    require(execution["source_lineage_id"] == manifest["source_lineage_id"], "lineage_mismatch")
    rows = [decode(line) for line in raw["observations.jsonl"].splitlines()]
    expected = verify_snapshot(rows, capture, execution)
    verify_vector(capture["feature_vector"], expected)
    return {"status": "scoped_feature_quality_pass", "run_id": manifest["run_id"],
            "artifact_hash_matches": len(names), "observations_verified": len(rows),
            "feature_values_verified": len(expected), "missing_features": sum(v is None for v in expected.values()),
            "coverage_claims": capture["coverage"], "ground_truth_verified": False,
            "coverage_independently_certified": False, "dataset_eligible": False}


class ValidationTests(unittest.TestCase):
    full = dict(arrivals_10s=True, arrivals_60s=True, completions_60s=True)
    cutoff = 120500

    def a(self, at, uri="a" * 32, ua="b" * 32):
        return dict(at_ms=at, uri_token=uri, ua_token=ua)

    def c(self, at, status=200, size=100, outcome="not_applicable"):
        return dict(at_ms=at, status=status, request_bytes=size, login_outcome=outcome)

    def test_empty_and_uncertified(self):
        v = calculate([], [], self.cutoff, self.full)
        self.assertEqual(list(v.values()), [0, 0, None, None, 0, None, None, None, None, 0])
        self.assertTrue(all(v is None for v in calculate([], [], self.cutoff,
                            dict.fromkeys(COVERAGE_KEYS, False)).values()))

    def test_partial_coverage(self):
        coverage = dict(self.full, arrivals_60s=False)
        v = calculate([self.a(115000)], [self.c(115001)], self.cutoff, coverage)
        self.assertEqual(v["requests_per_10s"], 1)
        self.assertIsNone(v["requests_per_60s"])
        self.assertEqual(v["avg_request_size"], 100)

    def test_windows_and_order(self):
        a = [self.a(119000), self.a(60000), self.a(120000), self.a(59999), self.a(110000)]
        c = [self.c(119000, 404), self.c(60000, 200), self.c(120000, 500)]
        v = calculate(a, c, self.cutoff, self.full)
        self.assertEqual(v["requests_per_10s"], 2)
        self.assertEqual(v["requests_per_60s"], 3)
        self.assertEqual(v["avg_interarrival_ms"], 29500)
        self.assertEqual(v["http_4xx_ratio"], 0.5)
        self.assertEqual(v["http_5xx_ratio"], 0)

    def test_one_interval(self):
        v = calculate([self.a(60000), self.a(61000)], [], self.cutoff, self.full)
        self.assertEqual(v["avg_interarrival_ms"], 1000)
        self.assertIsNone(v["interarrival_std_ms"])

    def test_unknown_fields(self):
        v = calculate([self.a(60000, uri=None, ua=None)],
                      [self.c(60001, None, None, "unknown")], self.cutoff, self.full)
        for name in ("unique_uri_count", "user_agent_change_count", "http_4xx_ratio", "http_5xx_ratio",
                     "avg_request_size", "login_failure_count"):
            self.assertIsNone(v[name])

    def test_tied_user_agents(self):
        a = [self.a(60000), self.a(60000, ua="c" * 32)]
        self.assertIsNone(calculate(a, [], self.cutoff, self.full)["user_agent_change_count"])
        a[1] = self.a(60000)
        self.assertEqual(calculate(a, [], self.cutoff, self.full)["user_agent_change_count"], 0)

    def test_trusted_outcomes(self):
        c = [self.c(60001, 429, outcome="not_admitted"), self.c(60002, 302, outcome="sync_v3_failure"),
             self.c(60003, 302, outcome="sync_v3_success")]
        v = calculate([], c, self.cutoff, self.full)
        self.assertEqual(v["login_failure_count"], 1)
        self.assertEqual(v["http_4xx_ratio"], 1 / 3)

    def test_vector_missingness_and_types(self):
        v = calculate([], [], self.cutoff, self.full)
        verify_vector(v, v)
        for change in ({"avg_request_size": 0}, {"requests_per_10s": False}, {"requests_per_60s": 1}):
            with self.assertRaises(ValueError):
                verify_vector(dict(v, **change), v)

    def test_invalid_input(self):
        with self.assertRaises(ValueError):
            calculate([self.a(60000, uri="raw-path")], [], self.cutoff, self.full)
        with self.assertRaises(ValueError):
            calculate([], [self.c(60000, status=True)], self.cutoff, self.full)
        with self.assertRaises(ValueError):
            calculate([], [], self.cutoff, dict(self.full, arrivals_10s=1))

    def test_snapshot_dependencies(self):
        g, w, group = "a" * 32, "b" * 32, "c" * 32
        rows = [dict(kind="arrival", sequence=1, group=group, **self.a(60000)),
                dict(kind="completion", sequence=2, group=group, arrival_sequence=1, **self.c(60001))]
        for row in rows:
            row.update(generation=g, worker=w, available_at_ms=120100,
                       event_id=digest(f"{g}:{w}:{row['sequence']}".encode())[:32])
        capture = dict(generation=g, worker=w, cutoff_ms=self.cutoff, coverage=self.full,
                       snapshot_event_ids=[row["event_id"] for row in rows])
        self.assertEqual(verify_snapshot(rows, capture, {"group": group})["requests_per_60s"], 1)
        for change in ({"available_at_ms": self.cutoff}, {"arrival_sequence": 2}, {"group": "d" * 32}):
            with self.assertRaises(ValueError):
                verify_snapshot([rows[0], dict(rows[1], **change)], capture, {"group": group})

    def test_artifact_audit_and_tamper(self):
        from tempfile import TemporaryDirectory

        g, w, group = "a" * 32, "b" * 32, "c" * 32
        rows = [dict(kind="arrival", sequence=1, group=group, **self.a(60000)),
                dict(kind="completion", sequence=2, group=group, arrival_sequence=1, **self.c(60001))]
        for row in rows:
            row.update(generation=g, worker=w, available_at_ms=120100,
                       event_id=digest(f"{g}:{w}:{row['sequence']}".encode())[:32])
        execution = dict(group=group, source_lineage_id="unit-test-only")
        capture = dict(generation=g, worker=w, cutoff_ms=self.cutoff, coverage=self.full,
                       snapshot_event_ids=[row["event_id"] for row in rows],
                       final_reconciled=True, dataset_eligible=False)
        capture["feature_vector"] = verify_snapshot(rows, capture, execution)
        with TemporaryDirectory() as temporary:
            directory = Path(temporary) / "unit-test-only"
            directory.mkdir()
            raw = {"execution.json": json.dumps(execution).encode(),
                   "capture.json": json.dumps(capture).encode(),
                   "observations.jsonl": "\n".join(json.dumps(row) for row in rows).encode()}
            manifest = dict(run_id=directory.name, feature_contract="behavioral-v1",
                            purpose="development_only", dataset_eligible=False, confirmed_training_label=None,
                            source_lineage_id="unit-test-only", cleanup_verified=True,
                            artifacts_sha256={name: digest(data) for name, data in raw.items()})
            for name, data in raw.items():
                (directory / name).write_bytes(data)
            (directory / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            result = audit(directory)
            self.assertEqual(result["feature_values_verified"], 10)
            self.assertIs(result["ground_truth_verified"], False)
            self.assertIs(result["dataset_eligible"], False)
            (directory / "capture.json").write_bytes(raw["capture.json"] + b" ")
            with self.assertRaisesRegex(ValueError, "artifact_digest"):
                audit(directory)

        for raw in (b'{"x":1,"x":2}', b'{"x":NaN}'):
            with self.assertRaises(ValueError):
                decode(raw)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--self-test", action="store_true")
    mode.add_argument("--run-dir", type=Path)
    args = parser.parse_args()
    if args.self_test:
        unittest.main(argv=[__file__], verbosity=2)
    else:
        try:
            print(json.dumps(audit(args.run_dir), indent=2, allow_nan=False))
        except (ValueError, KeyError, TypeError, OSError, OverflowError) as exc:
            reason = str(exc) if type(exc) is ValueError and re.fullmatch(r"[a-z_]+", str(exc)) else type(exc).__name__
            parser.exit(1, f"FAIL feature quality: {reason}; preserve artifacts\n")
