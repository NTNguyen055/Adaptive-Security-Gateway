"""Deterministic reference tests; never load production request data."""

import unittest

from ml.behavioral.feature_reference import (
    Arrival, Completion, Coverage, FEATURE_NAMES, features_at, previous_window,
)

A, B = "a" * 32, "b" * 32
FULL = Coverage(True, True, True)


class FeatureContractTests(unittest.TestCase):
    def test_complete_window_values(self):
        arrivals = [Arrival(0, A, A), Arrival(10000, B, B), Arrival(50000, B, B)]
        completions = [
            Completion(100, 200, 100, "not_applicable"),
            Completion(200, 403, 200, "not_admitted"),
            Completion(300, 503, 300, "not_applicable"),
            Completion(400, 302, 400, "sync_v3_failure"),
        ]
        f = features_at(60000, arrivals, completions, FULL)
        self.assertEqual(tuple(f), FEATURE_NAMES)
        self.assertEqual(f["requests_per_10s"], 1)
        self.assertEqual(f["requests_per_60s"], 3)
        self.assertEqual(f["avg_interarrival_ms"], 25000)
        self.assertEqual(f["interarrival_std_ms"], 15000)
        self.assertEqual(f["unique_uri_count"], 2)
        self.assertEqual(f["http_4xx_ratio"], 1 / 4)
        self.assertEqual(f["http_5xx_ratio"], 1 / 4)
        self.assertEqual(f["avg_request_size"], 250)
        self.assertEqual(f["user_agent_change_count"], 1)
        self.assertEqual(f["login_failure_count"], 1)

    def test_current_and_future_observations_excluded(self):
        past = [Arrival(59999, A, A)]
        outcomes = [Completion(59999, 200, 100, "not_applicable")]
        expected = features_at(65000, past, outcomes, FULL)
        actual = features_at(65000, past + [Arrival(60000, B, B), Arrival(999999, B, B)],
                             outcomes + [Completion(60000, 503, 999, "sync_v3_failure")], FULL)
        self.assertEqual(actual, expected)

    def test_window_edges_inclusive_start_exclusive_end(self):
        self.assertEqual(previous_window(75000, 10000), (60000, 70000))
        self.assertEqual(previous_window(75000, 60000), (0, 60000))
        f = features_at(75000, [Arrival(t, A, A) for t in (0, 59999, 60000, 69999, 70000)], [], FULL)
        self.assertEqual(f["requests_per_10s"], 2)
        self.assertEqual(f["requests_per_60s"], 2)

    def test_missing_coverage_is_not_zero(self):
        self.assertTrue(all(value is None for value in features_at(60000, [], [], Coverage()).values()))

    def test_certified_empty_window(self):
        f = features_at(60000, [], [], FULL)
        for name in ("requests_per_10s", "requests_per_60s", "unique_uri_count", "login_failure_count"):
            self.assertEqual(f[name], 0)
        self.assertIsNone(f["avg_interarrival_ms"])
        self.assertIsNone(f["http_4xx_ratio"])
        self.assertIsNone(f["user_agent_change_count"])

    def test_arrival_and_completion_coverage_independent(self):
        f = features_at(60000, [Arrival(1, A, A)], [], Coverage(True, False, True))
        self.assertEqual(f["requests_per_10s"], 0)
        self.assertIsNone(f["requests_per_60s"])
        self.assertEqual(f["login_failure_count"], 0)

    def test_single_and_two_arrivals(self):
        f = features_at(60000, [Arrival(1000, A, A)], [], FULL)
        self.assertIsNone(f["avg_interarrival_ms"])
        self.assertIsNone(f["interarrival_std_ms"])
        self.assertEqual(f["user_agent_change_count"], 0)
        f = features_at(60000, [Arrival(1000, A, A), Arrival(1001, A, A)], [], FULL)
        self.assertEqual(f["avg_interarrival_ms"], 1)
        self.assertIsNone(f["interarrival_std_ms"])

    def test_unknown_tokens_invalidate_cardinality_and_changes(self):
        f = features_at(60000, [Arrival(1, A, A), Arrival(2)], [], FULL)
        self.assertIsNone(f["unique_uri_count"])
        self.assertIsNone(f["user_agent_change_count"])
        self.assertEqual(f["requests_per_60s"], 2)

    def test_tied_distinct_ua_has_no_order(self):
        f = features_at(60000, [Arrival(1, A, A), Arrival(1, B, B)], [], FULL)
        self.assertIsNone(f["user_agent_change_count"])
        self.assertEqual(f["avg_interarrival_ms"], 0)

    def test_unknown_outcome_invalidates_only_login_feature(self):
        f = features_at(60000, [], [Completion(5, 403, 128, "unknown")], FULL)
        self.assertIsNone(f["login_failure_count"])
        self.assertEqual(f["http_4xx_ratio"], 1)
        self.assertEqual(f["avg_request_size"], 128)

    def test_http_denial_is_not_login_failure(self):
        f = features_at(60000, [], [Completion(5, 403, 128, "not_admitted")], FULL)
        self.assertEqual(f["login_failure_count"], 0)

    def test_missing_status_and_size(self):
        f = features_at(60000, [], [Completion(5, None, None, "not_applicable")], FULL)
        self.assertIsNone(f["http_4xx_ratio"])
        self.assertIsNone(f["http_5xx_ratio"])
        self.assertIsNone(f["avg_request_size"])

    def test_invalid_observation_rejected(self):
        for callback in (lambda: Arrival(1, "/private/path"), lambda: Arrival(True),
                         lambda: Completion(1, 999, 10, "not_applicable"),
                         lambda: Completion(1, 200, 0, "not_applicable"),
                         lambda: Completion(1, 200, 10, "failed"),
                         lambda: Coverage(1), lambda: previous_window(1, 10000)):
            with self.assertRaises(ValueError):
                callback()


if __name__ == "__main__":
    unittest.main()
