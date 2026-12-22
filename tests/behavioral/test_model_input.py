"""Unit tests for the versioned predictor projection."""

import unittest

from ml.behavioral import model_input as contract


NAMES = (
    "requests_per_10s", "requests_per_60s", "avg_interarrival_ms",
    "interarrival_std_ms", "unique_uri_count", "http_4xx_ratio",
    "http_5xx_ratio", "avg_request_size", "user_agent_change_count",
    "login_failure_count",
)
VALUES = (0, 3, 1500.0, 500.0, 2, 1 / 3, 0.0, 101.0, 0, 0)


class ModelInputTests(unittest.TestCase):
    def test_canonical_order(self):
        self.assertEqual(contract.FEATURE_NAMES, NAMES)
        vector = dict(reversed(list(zip(NAMES, VALUES))))
        self.assertEqual(contract.project_features(vector), VALUES)

    def test_null_preserved(self):
        vector = dict(zip(NAMES, VALUES))
        vector["interarrival_std_ms"] = None
        values = contract.project_features(vector)
        self.assertIsNone(values[3])
        self.assertEqual(values[0], 0)
        self.assertEqual(contract.project_features(dict.fromkeys(NAMES)), (None,) * 10)

    def test_missing_key(self):
        vector = dict(zip(NAMES, VALUES))
        del vector["login_failure_count"]
        with self.assertRaisesRegex(ValueError, "feature_keys_mismatch"):
            contract.project_features(vector)

    def test_metadata_rejected(self):
        for name in ("label", "risk_score", "run_id", "group_token", "action", "coverage", "x0"):
            with self.subTest(name=name):
                vector = dict(zip(NAMES, VALUES), **{name: 0})
                with self.assertRaisesRegex(ValueError, "feature_keys_mismatch"):
                    contract.project_features(vector)

    def test_invalid_scalars(self):
        for name, value in (
            ("requests_per_60s", True), ("requests_per_60s", 3.0),
            ("unique_uri_count", -1), ("avg_request_size", 0),
            ("avg_interarrival_ms", float("inf")), ("interarrival_std_ms", float("nan")),
            ("http_4xx_ratio", 1.1), ("http_5xx_ratio", -0.1),
            ("login_failure_count", "0"), ("avg_request_size", 10 ** 400),
        ):
            with self.subTest(name=name, value=value):
                vector = dict(zip(NAMES, VALUES), **{name: value})
                with self.assertRaisesRegex(ValueError, "invalid_feature_value"):
                    contract.project_features(vector)

    def test_input_not_mutated(self):
        vector = dict(zip(NAMES, VALUES))
        original = vector.copy()
        contract.project_features(vector)
        self.assertEqual(vector, original)

    def test_independent_window_counts(self):
        # At a non-minute cutoff the 10-second window may be in a newer minute.
        vector = dict(zip(NAMES, VALUES), requests_per_10s=4, requests_per_60s=3)
        self.assertEqual(contract.project_features(vector)[:2], (4, 3))


if __name__ == "__main__":
    unittest.main(verbosity=2)
