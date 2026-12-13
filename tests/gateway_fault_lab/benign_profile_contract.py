#!/usr/bin/env python3
"""Offline contract for the first benign development batch; no runtime actions.

The plan is not execution authorization. Attempt receipts are proposed records,
not proof of observation coverage, ground truth, or dataset admission.
"""

import argparse
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import re
import unittest


HERE = Path(__file__).resolve().parent
BASE = Path("D:/ASG-Benchmark/P2.3")
PLAN_SHA = "6a6b0fe948b8dd13e47098736665add26917efa42656db16f1e699cd5620be0f"
PARENT = "application-0aab27df0ccd8ce187ceebe2"
MANIFEST_SHA = "810337be6c1d9b91a9cbbcd1011435992d0199d9d4a12dce3d8c02f1c85a509d"
HEAD = "3bf8ef9f9dbf52a7306a24dda4f9a80b8db003fa"
FIXTURE_SHA = "6f85ed0e3c21e4b76e4c6b5a565a4e91e2f6afde11031e460a381191fea4b2f7"
LINEAGE = "asg-django-public-readonly-v1"
RUNNER_SHA = "cefcd54801befde446afd614c248a1f18e9cc516fafd7bc03d0766263bd20529"
CHECKER_SHA = "b20013bfde53e8e48ba3a4ebdd082664a000369b4cd296a6652a31aaa976755e"
ROUTES = {
    "home": "/",
    "login": "/login/",
    "signup": "/doctor/signup/",
    "css": "/static/css/style.css",
    "appointment": "/userappointment/",
}
PROFILE_COUNTS = {
    "ben-nav-01": 4,
    "ben-appointment-01": 6,
    "ben-signup-01": 8,
    "ben-mixed-01": 10,
}
FILES = {"execution.json", "observations.jsonl", "capture.json"}


@dataclass(frozen=True)
class Profile:
    profile_id: str
    route_ids: tuple[str, ...]
    repetitions: int


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(raw):
    return sha256(raw).hexdigest()


def read(path, maximum=262144):
    require(path.is_file() and not path.is_symlink(), "input_file")
    with path.open("rb") as handle:
        raw = handle.read(maximum + 1)
    require(0 < len(raw) <= maximum, "input_size")
    return raw


def decode(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate_json_key")
            result[key] = value
        return result

    def constant(_):
        raise ValueError("nonfinite_json")

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def load_profiles(plan):
    """Validate semantic invariants in addition to the external plan hash."""
    require(type(plan) is dict, "plan_schema")
    require(plan["schema_version"] == "benign-diversity-plan-v1"
            and plan["status"] == "design_candidate_not_authorized"
            and plan["purpose"] == "development_only"
            and plan["feature_contract"] == "behavioral-v1"
            and plan["baseline_head"] == HEAD and plan["fixture_id"] == "asg-synthetic-v1"
            and plan["fixture_sha256"] == FIXTURE_SHA
            and plan["source_lineage_id"] == LINEAGE, "plan_identity")
    require(plan["parent_evidence"] == {
        "run_id": PARENT, "manifest_sha256": MANIFEST_SHA,
        "capture_runner_sha256": RUNNER_SHA, "quality_checker_sha256": CHECKER_SHA,
    }, "parent_identity")
    scope = plan["scope"]
    flags = {"external_targets", "authenticated_activity", "state_mutation", "concurrent_workload",
             "policy_changes", "fresh_redis_epoch_claim", "execution_authorized"}
    require(set(scope) == flags | {"method", "route_catalog"}
            and scope["method"] == "GET" and scope["route_catalog"] == ROUTES
            and all(scope[key] is False for key in flags), "scope_violation")
    admission = plan["admission"]
    required = {"require_actual_execution_evidence", "require_group_mapping",
                "require_temporal_coverage_and_reconciliation", "require_independent_feature_recalculation",
                "require_fixture_and_runtime_preservation", "require_recording_failures_and_exclusions",
                "status_is_not_ground_truth", "no_automatic_retry", "no_synthetic_missing_rows"}
    require(set(admission) == required | {"confirmed_training_label", "dataset_eligible"}
            and all(admission[key] is True for key in required)
            and admission["confirmed_training_label"] is None
            and admission["dataset_eligible"] is False, "admission_policy")
    require(plan["retention"] == {
        "owner": "Project Owner", "access": "owner_and_authorized_reviewers",
        "proposed_delete_by_utc": "2027-01-31T16:59:59Z",
        "approval_required_before_capture": True, "enforcement": "owner_managed",
    }, "retention_policy")
    require(type(plan["profiles"]) is list and len(plan["profiles"]) == 4, "profile_count")
    profiles = []
    for row, (profile_id, count) in zip(plan["profiles"], PROFILE_COUNTS.items()):
        require(type(row) is dict and row["profile_id"] == profile_id, "profile_identity")
        routes = row["route_ids"]
        require(type(routes) is list and len(routes) == count
                and all(type(route) is str and route in ROUTES for route in routes), "profile_routes")
        require(type(row["request_count_per_run"]) is int and row["request_count_per_run"] == count
                and type(row["planned_repetitions"]) is int and row["planned_repetitions"] == 2
                and type(row["candidate_windows_per_run"]) is int
                and row["candidate_windows_per_run"] == 1
                and row["scenario_family"] == "normal"
                and type(row["intended_label"]) is int and row["intended_label"] == 0, "profile_contract")
        profiles.append(Profile(profile_id, tuple(routes), 2))
    runs = sum(p.repetitions for p in profiles)
    requests = sum(len(p.route_ids) * p.repetitions for p in profiles)
    totals = {"runs": runs, "requests": requests, "observations_if_complete": requests * 2,
              "candidate_windows_upper_bound": runs, "admitted_samples": 0}
    require(plan["planning_totals"] == totals and all(type(v) is int for v in plan["planning_totals"].values()),
            "planning_totals")
    return tuple(profiles), totals


def verify_parent(manifest_raw, artifacts):
    require(digest(manifest_raw) == MANIFEST_SHA, "parent_manifest_identity")
    manifest = decode(manifest_raw)
    require(manifest["run_id"] == PARENT and manifest["source_lineage_id"] == LINEAGE
            and manifest["purpose"] == "development_only" and manifest["fixture_sha256"] == FIXTURE_SHA
            and manifest["confirmed_training_label"] is None and manifest["dataset_eligible"] is False,
            "parent_scope")
    require(set(artifacts) == FILES and manifest["artifacts_sha256"] == {
        name: digest(raw) for name, raw in artifacts.items()}, "parent_artifact_hashes")


def summarize_attempts(profiles, receipts):
    """Pure receipt bookkeeping. Failures are retained; no execution or admission.

    One attempt per planned slot. Statuses are actual reported HTTP responses in
    order, not an assertion of successful rendering. An incomplete attempt must
    be marked failed or excluded. A missing response is not replaced with a 200.
    """
    slots = {(p.profile_id, n): p for p in profiles for n in range(1, p.repetitions + 1)}
    seen, run_ids = set(), set()
    counts = {"completed": 0, "failed": 0, "excluded": 0}
    responses = {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0}
    for row in receipts:
        require(type(row) is dict and set(row) == {
            "profile_id", "repetition", "run_id", "disposition", "response_statuses",
            "confirmed_training_label", "dataset_eligible",
        }, "receipt_schema")
        require(type(row["profile_id"]) is str and type(row["repetition"]) is int, "slot_type")
        slot = (row["profile_id"], row["repetition"])
        run_id = row["run_id"]
        require(slot in slots and slot not in seen and type(run_id) is str
                and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", run_id) is not None
                and run_id not in run_ids, "duplicate_or_unknown_attempt")
        disposition, statuses = row["disposition"], row["response_statuses"]
        require(type(disposition) is str and disposition in counts and type(statuses) is list
                and len(statuses) <= len(slots[slot].route_ids)
                and all(type(s) is int and 200 <= s <= 599 for s in statuses), "attempt_outcomes")
        require(disposition != "completed" or len(statuses) == len(slots[slot].route_ids),
                "incomplete_attempt")
        require(row["confirmed_training_label"] is None and row["dataset_eligible"] is False,
                "attempt_admission")
        seen.add(slot)
        run_ids.add(run_id)
        counts[disposition] += 1
        for status in statuses:
            responses[f"{status // 100}xx"] += 1
    return {"planned_slots": len(slots), "attempted_slots": len(seen), "unattempted_slots": len(slots) - len(seen),
            "dispositions": counts, "reported_http_status_classes": responses, "admitted_samples": 0}


def readiness():
    raw = read(BASE / "diversity/P2_BENIGN_DIVERSITY_PLAN.v1.json")
    require(digest(raw) == PLAN_SHA, "plan_hash")
    profiles, totals = load_profiles(decode(raw))
    for name, expected in (("run_behavior_application_capture.py", RUNNER_SHA),
                           ("check_behavior_application_quality.py", CHECKER_SHA)):
        require(digest(read(HERE / name)) == expected, "source_hash")
    folder = BASE / "application" / PARENT
    require(folder.is_dir() and not folder.is_symlink(), "parent_directory")
    verify_parent(read(folder / "manifest.json"), {name: read(folder / name) for name in FILES})
    return {"quality": "offline_profile_contract_pass", "plan_sha256": PLAN_SHA,
            "parent_manifest_sha256": MANIFEST_SHA, "parent_artifact_hashes_verified": 3,
            "source_hashes_verified": 2, "profiles": [{"profile_id": p.profile_id,
            "requests_per_run": len(p.route_ids), "repetitions": p.repetitions} for p in profiles],
            "planning_totals": totals, "attempt_summary": summarize_attempts(profiles, []),
            "source_lineage_id": LINEAGE, "execution_authorized": False, "dataset_eligible": False}


class ValidationTests(unittest.TestCase):
    def setUp(self):
        raw = read(BASE / "diversity/P2_BENIGN_DIVERSITY_PLAN.v1.json")
        require(digest(raw) == PLAN_SHA, "plan_hash")
        self.plan = decode(raw)
        self.profiles, _ = load_profiles(self.plan)

    def receipt(self, **changes):
        row = {"profile_id": "ben-nav-01", "repetition": 1, "run_id": "unit-run-01",
               "disposition": "completed", "response_statuses": [200, 200, 429, 200],
               "confirmed_training_label": None, "dataset_eligible": False}
        row.update(changes)
        return row

    def test_plan(self):
        _, totals = load_profiles(self.plan)
        self.assertEqual(totals["requests"], 56)
        self.assertEqual(totals["observations_if_complete"], 112)

    def test_scope(self):
        self.plan["scope"]["execution_authorized"] = True
        with self.assertRaises(ValueError):
            load_profiles(self.plan)

    def test_routes(self):
        self.plan["profiles"][0]["route_ids"][0] = "unknown"
        with self.assertRaises(ValueError):
            load_profiles(self.plan)

    def test_totals(self):
        self.plan["planning_totals"]["requests"] = 55
        with self.assertRaises(ValueError):
            load_profiles(self.plan)

    def test_outcomes(self):
        summary = summarize_attempts(self.profiles, [self.receipt(), self.receipt(
            repetition=2, run_id="unit-run-02", disposition="failed", response_statuses=[503])])
        self.assertEqual(summary["reported_http_status_classes"], {"2xx": 3, "3xx": 0, "4xx": 1, "5xx": 1})
        self.assertEqual(summary["dispositions"], {"completed": 1, "failed": 1, "excluded": 0})
        self.assertEqual(summary["unattempted_slots"], 6)

    def test_duplicate_attempt(self):
        with self.assertRaises(ValueError):
            summarize_attempts(self.profiles, [self.receipt(), self.receipt(run_id="other")])

    def test_incomplete_or_admitted(self):
        for changes in ({"response_statuses": [200]}, {"confirmed_training_label": 0},
                        {"dataset_eligible": True}, {"response_statuses": [True] * 4}):
            with self.assertRaises(ValueError):
                summarize_attempts(self.profiles, [self.receipt(**changes)])

    def test_parent_artifacts(self):
        from unittest.mock import patch

        artifacts = {name: name.encode() for name in FILES}
        manifest = {"run_id": PARENT, "source_lineage_id": LINEAGE, "purpose": "development_only",
                    "fixture_sha256": FIXTURE_SHA, "confirmed_training_label": None,
                    "dataset_eligible": False, "artifacts_sha256": {
                        name: digest(raw) for name, raw in artifacts.items()}}
        raw = json.dumps(manifest).encode()
        with patch(__name__ + ".MANIFEST_SHA", digest(raw)):
            verify_parent(raw, artifacts)
            with self.assertRaises(ValueError):
                verify_parent(raw + b" ", artifacts)
            artifacts["capture.json"] = b"changed"
            with self.assertRaises(ValueError):
                verify_parent(raw, artifacts)

    def test_json(self):
        for raw in (b'{"x":1,"x":2}', b'{"x":NaN}'):
            with self.assertRaises(ValueError):
                decode(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    try:
        if args.self_test:
            unittest.main(argv=[__file__], verbosity=2)
        else:
            print(json.dumps(readiness(), indent=2))
    except (ValueError, OSError, KeyError, TypeError) as exc:
        reason = str(exc) if isinstance(exc, ValueError) and re.fullmatch(r"[a-z_]+", str(exc)) else type(exc).__name__
        parser.exit(1, f"FAIL profile contract: {reason}\n")


if __name__ == "__main__":
    main()
