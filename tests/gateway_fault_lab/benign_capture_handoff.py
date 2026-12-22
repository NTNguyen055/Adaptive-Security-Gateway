#!/usr/bin/env python3
"""Profile-aware offline handoff for recorded benign application observations.

No request generation, Docker operations, database access, or dataset admission.
Producer claims are inputs, not independent proof of runtime completeness.
"""

import argparse
from copy import deepcopy
import json
from pathlib import Path
import unittest

import benign_profile_contract as contract
import check_behavior_application_quality as quality


HERE = Path(__file__).resolve().parent
CONTRACT_SHA = "889c64dfd34639a2c444b62e9bf60160b8bd6c7bafa6a332465b8b011c572024"
COVERAGE = {"arrivals_10s": True, "arrivals_60s": True, "completions_60s": True}
META = {"generation", "worker", "event_id", "available_at_ms"}
COMMON = {"kind", "sequence", "at_ms", "group"}
CLIENT_FIELDS = {"fixture_id", "first_ms", "last_ms", "uri_token", "ua_token", "response_status"}


require = contract.require
integer = quality.integer
token = quality.token
digest = contract.digest


def load_plan():
    require(digest(contract.read(HERE / "benign_profile_contract.py")) == CONTRACT_SHA,
            "profile_contract_hash")
    require(digest(contract.read(HERE / "check_behavior_application_quality.py")) == contract.CHECKER_SHA,
            "quality_checker_hash")
    raw = contract.read(contract.BASE / "diversity/P2_BENIGN_DIVERSITY_PLAN.v1.json")
    require(digest(raw) == contract.PLAN_SHA, "plan_hash")
    return contract.load_profiles(contract.decode(raw))


def _reconcile(profile, receipt, execution, capture, rows):
    """Check one completed attempt and compute a development-only candidate.

    Callers must authenticate and hash the input artifacts separately. A recorded
    certificate is validated for consistency, never synthesized from event counts.
    Failed/excluded attempts belong in outcome accounting, not this function.
    """
    n = len(profile.route_ids)
    require(receipt["disposition"] == "completed", "attempt_not_completed")
    require(receipt["profile_id"] == profile.profile_id, "profile_mismatch")
    require(execution["profile_id"] == profile.profile_id
            and execution["repetition"] == receipt["repetition"]
            and execution["run_id"] == receipt["run_id"]
            and execution["source_lineage_id"] == contract.LINEAGE
            and execution["scenario_family"] == "normal"
            and execution["planned_fixture_ids"] == list(profile.route_ids)
            and integer(execution["confirmed_requests"], n, n)
            and execution["group_mapping_verified"] is True
            and execution["training_window_label"] is None, "execution_identity")
    generation, worker, group = capture["generation"], capture["worker"], execution["group"]
    require(all(token(x) for x in (generation, worker, group)), "scope_identity")
    start, end, cutoff = (capture[k] for k in ("start_ms", "window_end_ms", "cutoff_ms"))
    trigger, exported, received, cert, final, drained, closed = (capture[k] for k in (
        "checkpoint_trigger_ms", "exported_at_ms", "export_received_ms", "certificate_available_at_ms",
        "final_worker_closed_at_ms", "final_certificate_available_at_ms", "closed_at_ms"))
    stable_start, stable_end = execution["stable_start_ms"], execution["stable_end_ms"]
    require(all(integer(x) for x in (start, end, cutoff, trigger, exported, received, cert,
                                    final, drained, closed, stable_start, stable_end)), "timestamp_type")
    require(end >= 60000 and end % 60000 == 0 and start <= stable_start <= end - 60000
            and end <= trigger <= received <= cert < cutoff <= end + 2000
            and end <= exported <= received and cutoff < stable_end <= final <= drained <= closed
            <= start + 300000 and execution["planned_window_end_ms"] == end, "timestamp_order")
    require(capture["coverage"] == COVERAGE and all(v is True for v in capture["coverage"].values())
            and capture["final_reconciled"] is True and capture["dataset_eligible"] is False, "capture_state")
    expected = dict(worker=worker, generation=generation, through_sequence=2 * n,
                    arrivals_before_ms=end, completions_before_ms=end, loss_free=True, drained=False)
    for key, wanted in (("certificate", expected), ("final_certificate", dict(expected, drained=True))):
        supplied = capture[key]
        require(type(supplied) is dict and set(supplied) == set(wanted)
                and all(type(supplied[k]) is type(v) and supplied[k] == v for k, v in wanted.items()),
                "certificate_mismatch")
    intervals = execution["client_intervals"]
    require(type(intervals) is list and len(intervals) == n
            and type(rows) is list and len(rows) == 2 * n, "event_count")
    events, ids = [], []
    available, previous_event = received, end - 60000
    for i, row in enumerate(rows, 1):
        require(type(row) is dict and META <= row.keys(), "event_metadata")
        event = {k: v for k, v in row.items() if k not in META}
        event_id = digest(f"{generation}:{worker}:{i}".encode())[:32]
        require(row["generation"] == generation and row["worker"] == worker and row["event_id"] == event_id
                and integer(row["available_at_ms"], available, cert), "event_availability")
        require(integer(event["sequence"], i, i) and event["group"] == group
                and integer(event["at_ms"], previous_event, end - 1), "event_order")
        available, previous_event = row["available_at_ms"], event["at_ms"]
        events.append(event)
        ids.append(event_id)
    previous = stable_start
    path_map = {}
    for i, (interval, route, status) in enumerate(zip(intervals, profile.route_ids, receipt["response_statuses"])):
        require(type(interval) is dict and set(interval) == CLIENT_FIELDS, "client_schema")
        require(interval["fixture_id"] == route and integer(interval["response_status"], status, status)
                and integer(interval["first_ms"], max(previous, end - 60000), end - 1)
                and integer(interval["last_ms"], interval["first_ms"], end - 1), "client_evidence")
        previous = interval["last_ms"]
        arrival, completion = events[2 * i:2 * i + 2]
        require(set(arrival) == COMMON | {"uri_token", "ua_token"} and arrival["kind"] == "arrival"
                and token(arrival["uri_token"]) and token(arrival["ua_token"]), "arrival_schema")
        require(set(completion) == COMMON | {"arrival_sequence", "status", "request_bytes", "login_outcome"}
                and completion["kind"] == "completion"
                and integer(completion["arrival_sequence"], arrival["sequence"], arrival["sequence"])
                and integer(completion["status"], status, status) and integer(completion["request_bytes"], 1)
                and completion["login_outcome"] == "not_applicable", "completion_schema")
        require(arrival["uri_token"] == interval["uri_token"] and arrival["ua_token"] == interval["ua_token"]
                and interval["first_ms"] - 250 <= arrival["at_ms"] <= completion["at_ms"]
                <= interval["last_ms"] + 250, "client_event_mapping")
        require(path_map.setdefault(route, arrival["uri_token"]) == arrival["uri_token"], "path_consistency")
    arrivals, completions = events[::2], events[1::2]
    require(len(set(path_map.values())) == len(set(profile.route_ids))
            and len({a["ua_token"] for a in arrivals}) == 1, "token_inventory")
    require(capture["snapshot_event_ids"] == ids, "snapshot_identity")
    stream_digest = digest(quality.json_bytes(events))
    require(capture["event_stream_sha256"] == capture["final_stream_sha256"] == stream_digest, "stream_digest")
    features = quality.calculate(arrivals, completions, cutoff)
    quality.verify_vector(capture["feature_vector"], features)
    require(features["requests_per_60s"] == n, "feature_count")
    return features


def assess_attempt(profiles, receipt, execution=None, capture=None, rows=None):
    """Preserve outcome accounting separately from feature reconciliation.

    An invalid receipt is rejected. A valid receipt with insufficient evidence
    remains counted; its candidate is excluded rather than silently replaced.
    """
    summary = contract.summarize_attempts(profiles, [receipt])
    result = {"attempt": deepcopy(receipt), "outcome_summary": summary,
              "quality": "not_evaluated", "feature_vector": None,
              "confirmed_training_label": None, "dataset_eligible": False,
              "execution_authorized": False}
    if receipt["disposition"] != "completed":
        return result
    profile = next(p for p in profiles if p.profile_id == receipt["profile_id"])
    try:
        result["feature_vector"] = _reconcile(profile, receipt, execution, capture, rows)
    except (ValueError, KeyError, TypeError, AttributeError):
        result["quality"] = "excluded_evidence_mismatch"
        return result
    result["quality"] = "recorded_evidence_consistent"
    return result


class ValidationTests(unittest.TestCase):
    profiles = ()

    def example(self, profile=None, statuses=None):
        # Synthetic offline records only; never written to a research dataset.
        profile = profile or self.profiles[0]
        n = len(profile.route_ids)
        statuses = statuses or [200] * n
        generation, worker, group = "a" * 32, "b" * 32, "c" * 32
        end = 120000
        receipt = dict(profile_id=profile.profile_id, repetition=1, run_id="offline-example",
                       disposition="completed", response_statuses=list(statuses),
                       confirmed_training_label=None, dataset_eligible=False)
        intervals, events, rows, ids = [], [], [], []
        for i, (route, status) in enumerate(zip(profile.route_ids, statuses)):
            stamp = end - 50000 + i * 4000
            uri = digest(route.encode())[:32]
            intervals.append(dict(fixture_id=route, first_ms=stamp, last_ms=stamp + 20,
                                  uri_token=uri, ua_token="d" * 32, response_status=status))
            events.extend([
                dict(kind="arrival", sequence=2 * i + 1, at_ms=stamp, group=group,
                     uri_token=uri, ua_token="d" * 32),
                dict(kind="completion", sequence=2 * i + 2, at_ms=stamp + 10, group=group,
                     arrival_sequence=2 * i + 1, status=status, request_bytes=110, login_outcome="not_applicable"),
            ])
        for i, event in enumerate(events, 1):
            event_id = digest(f"{generation}:{worker}:{i}".encode())[:32]
            ids.append(event_id)
            rows.append(dict(event, generation=generation, worker=worker, event_id=event_id,
                             available_at_ms=end + 50))
        execution = dict(profile_id=profile.profile_id, repetition=1, run_id=receipt["run_id"],
                         source_lineage_id=contract.LINEAGE, scenario_family="normal",
                         planned_fixture_ids=list(profile.route_ids), confirmed_requests=n,
                         group_mapping_verified=True, training_window_label=None, group=group,
                         stable_start_ms=end - 61000, stable_end_ms=end + 200, planned_window_end_ms=end,
                         client_intervals=intervals)
        cert = dict(worker=worker, generation=generation, through_sequence=2 * n,
                    arrivals_before_ms=end, completions_before_ms=end, loss_free=True, drained=False)
        stream = digest(quality.json_bytes(events))
        capture = dict(generation=generation, worker=worker, start_ms=end - 62000, window_end_ms=end,
                       cutoff_ms=end + 100, checkpoint_trigger_ms=end, exported_at_ms=end + 10,
                       export_received_ms=end + 50, certificate_available_at_ms=end + 60,
                       final_worker_closed_at_ms=end + 250, final_certificate_available_at_ms=end + 300,
                       closed_at_ms=end + 300, coverage=dict(COVERAGE), final_reconciled=True,
                       dataset_eligible=False, certificate=cert, final_certificate=dict(cert, drained=True),
                       snapshot_event_ids=ids, event_stream_sha256=stream, final_stream_sha256=stream,
                       feature_vector=quality.calculate(events[::2], events[1::2], end + 100))
        return receipt, execution, capture, rows

    def assess(self, args):
        return assess_attempt(self.profiles, *args)

    def test_all_profiles(self):
        for profile in self.profiles:
            with self.subTest(profile=profile.profile_id):
                result = self.assess(self.example(profile))
                self.assertEqual(result["quality"], "recorded_evidence_consistent")
                self.assertEqual(result["feature_vector"]["requests_per_60s"], len(profile.route_ids))
                self.assertFalse(result["dataset_eligible"])

    def test_non200_outcomes(self):
        result = self.assess(self.example(statuses=[200, 429, 503, 302]))
        self.assertEqual(result["quality"], "recorded_evidence_consistent")
        self.assertEqual(result["feature_vector"]["http_4xx_ratio"], 0.25)
        self.assertEqual(result["feature_vector"]["http_5xx_ratio"], 0.25)
        self.assertIsNone(result["confirmed_training_label"])

    def test_incomplete_attempt(self):
        receipt, *_ = self.example()
        receipt.update(disposition="failed", response_statuses=[200, 429])
        result = assess_attempt(self.profiles, receipt)
        self.assertEqual(result["quality"], "not_evaluated")
        self.assertEqual(result["outcome_summary"]["reported_http_status_classes"]["4xx"], 1)
        self.assertIsNone(result["feature_vector"])

    def test_missing_observation(self):
        args = self.example()
        args[3].pop()
        self.assertEqual(self.assess(args)["quality"], "excluded_evidence_mismatch")

    def test_availability(self):
        args = self.example()
        args[3][-1]["available_at_ms"] = args[2]["cutoff_ms"]
        self.assertEqual(self.assess(args)["quality"], "excluded_evidence_mismatch")

    def test_status_mismatch(self):
        args = self.example()
        args[3][1]["status"] = 429
        self.assertEqual(self.assess(args)["quality"], "excluded_evidence_mismatch")

    def test_profile_mismatch(self):
        args = self.example()
        args[1]["planned_fixture_ids"].reverse()
        self.assertEqual(self.assess(args)["quality"], "excluded_evidence_mismatch")

    def test_certificate(self):
        args = self.example()
        args[2]["final_certificate"]["drained"] = False
        self.assertEqual(self.assess(args)["quality"], "excluded_evidence_mismatch")

    def test_feature_mismatch(self):
        args = self.example()
        args[2]["feature_vector"]["http_4xx_ratio"] = 0.5
        self.assertEqual(self.assess(args)["quality"], "excluded_evidence_mismatch")

    def test_group_mismatch(self):
        args = self.example()
        args[3][0]["group"] = "e" * 32
        self.assertEqual(self.assess(args)["quality"], "excluded_evidence_mismatch")

    def test_stream_mismatch(self):
        args = self.example()
        args[2]["final_stream_sha256"] = "0" * 64
        self.assertEqual(self.assess(args)["quality"], "excluded_evidence_mismatch")

    def test_no_admission(self):
        args = self.example()
        args[0]["dataset_eligible"] = True
        with self.assertRaises(ValueError):
            self.assess(args)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    try:
        profiles, totals = load_plan()
        if args.self_test:
            ValidationTests.profiles = profiles
            suite = unittest.defaultTestLoader.loadTestsFromTestCase(ValidationTests)
            return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
        print(json.dumps({"quality": "offline_handoff_ready", "profiles": len(profiles),
                          "planning_totals": totals, "execution_authorized": False,
                          "dataset_eligible": False}, indent=2))
        return 0
    except (OSError, ValueError, KeyError, TypeError):
        print("DENIED: offline_handoff_input_invalid")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
