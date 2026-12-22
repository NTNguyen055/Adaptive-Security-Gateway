"""Offline dataset-row contract tests; all fixtures are non-training examples."""

from copy import deepcopy
from hashlib import sha256
import unittest

from ml.behavioral.dataset_row import review_row
from ml.behavioral.feature_reference import Coverage
from ml.behavioral.label_reference import LabelEvidence
from ml.behavioral.model_input import FEATURE_NAMES


class DatasetRowTests(unittest.TestCase):
    generation = "a" * 32
    worker = "b" * 32
    group = "c" * 32
    cutoff = 120500
    full = Coverage(True, True, True)

    def pair(self, arrival=45000, completion=77000, worker=None, group=None):
        worker = self.worker if worker is None else worker
        group = self.group if group is None else group
        rows = []
        for sequence, kind, at in ((1, "arrival", arrival), (2, "completion", completion)):
            identity = f"{self.generation}:{worker}:{sequence}".encode("ascii")
            row = dict(generation=self.generation, worker=worker, group=group, kind=kind,
                       sequence=sequence, at_ms=at, available_at_ms=at,
                       event_id=sha256(identity).hexdigest()[:32])
            if kind == "arrival":
                row.update(uri_token="d" * 32, ua_token="e" * 32)
            else:
                row.update(arrival_sequence=1, status=403, request_bytes=100,
                           login_outcome="not_admitted")
            rows.append(row)
        return rows

    def vector(self, **changes):
        values = (0, 0, None, None, 0, 1.0, 0.0, 100.0, None, 0)
        return dict(dict(zip(FEATURE_NAMES, values)), **changes)

    def evidence(self, start=45000, family="normal", **changes):
        fields = dict(run_id="fixture-run", group=self.group, source_lineage_id="fixture-lineage",
                      scenario_family=family, start_ms=start, end_ms=121000,
                      execution_sha256="1" * 64, execution_confirmed=True, group_mapping_verified=True)
        return LabelEvidence(**dict(fields, **changes))

    def review(self, rows=None, **changes):
        rows = self.pair() if rows is None else rows
        args = dict(run_id="fixture-run", purpose="research_candidate", generation=self.generation,
                    workers=[self.worker], group=self.group, cutoff_ms=self.cutoff,
                    snapshot_event_ids=[rows[-1]["event_id"]] if rows else [], coverage=self.full,
                    recorded_features=self.vector(), label_evidence=[self.evidence()])
        return review_row(rows, **dict(args, **changes))

    def test_prior_arrival_excluded_but_dependency_kept(self):
        rows = self.pair()
        result = self.review(rows)
        self.assertEqual(result.predictor_values, tuple(self.vector().values()))
        self.assertEqual(result.dependencies.feature_event_ids, (rows[1]["event_id"],))
        self.assertEqual(result.dependencies.dependency_event_ids, tuple(r["event_id"] for r in rows))
        self.assertEqual(result.dependencies.support_start_ms, 45000)
        self.assertEqual(result.label_decision.confirmed_label, 0)
        self.assertFalse(result.dataset_eligible)

    def test_candidate_not_admission(self):
        for family, label in (("normal", 0), ("legitimate_burst", 0), ("controlled_abuse", 1)):
            result = self.review(label_evidence=[self.evidence(family=family)])
            self.assertEqual(result.label_decision.confirmed_label, label)
            self.assertIsNone(result.confirmed_training_label)
            self.assertFalse(result.ground_truth_verified)
            self.assertFalse(result.coverage_independently_certified)
            self.assertFalse(result.dataset_eligible)

    def test_development_only_never_admitted(self):
        result = self.review(purpose="development_only")
        self.assertIn("development_only", result.quality_reasons)
        self.assertFalse(result.dataset_eligible)

    def test_label_support_and_missing_evidence(self):
        for evidence, reason in (([self.evidence(start=60000)], "unstable_scenario_interval"),
                                 ([], "missing_evidence"),
                                 ([self.evidence(group_mapping_verified=False)],
                                  "unconfirmed_execution_or_mapping")):
            result = self.review(label_evidence=evidence)
            self.assertIsNone(result.label_decision.confirmed_label)
            self.assertEqual(result.label_decision.reason, reason)
            self.assertIn("no_label_candidate", result.quality_reasons)
            self.assertTrue(result.feature_parity_verified)

    def test_login_provenance_is_not_http_denial(self):
        result = self.review(label_evidence=[self.evidence(family="login_abuse")])
        self.assertIsNone(result.label_decision.confirmed_label)
        self.assertEqual(result.predictor_values[-1], 0)
        self.assertEqual(result.label_decision.reason, "unqualified_login_provenance")

    def test_missingness_is_not_zero(self):
        result = self.review()
        self.assertEqual(result.missing_features, ("avg_interarrival_ms", "interarrival_std_ms",
                                                   "user_agent_change_count"))
        with self.assertRaisesRegex(ValueError, "feature_parity_mismatch: avg_interarrival_ms"):
            self.review(recorded_features=self.vector(avg_interarrival_ms=0))

    def test_partial_coverage_stays_incomplete(self):
        vector = self.vector(requests_per_60s=None, unique_uri_count=None)
        result = self.review(coverage=Coverage(True, False, True), recorded_features=vector)
        self.assertIn("incomplete_coverage_claims", result.quality_reasons)
        self.assertIsNone(result.predictor_values[1])
        self.assertFalse(result.dataset_eligible)
        with self.assertRaisesRegex(ValueError, "feature_parity_mismatch"):
            self.review(coverage=Coverage(True, False, True))

    def test_empty_prefix_does_not_create_training_row(self):
        vector = self.vector(http_4xx_ratio=None, http_5xx_ratio=None, avg_request_size=None)
        result = self.review([], recorded_features=vector)
        self.assertIn("empty_feature_support", result.quality_reasons)
        self.assertFalse(result.dataset_eligible)

    def test_tampered_feature_values_and_metadata(self):
        for vector in (self.vector(requests_per_60s=1), self.vector(http_4xx_ratio=0.0),
                       self.vector(requests_per_10s=False), self.vector(label=1)):
            with self.assertRaises(ValueError):
                self.review(recorded_features=vector)
        vector = self.vector(avg_request_size=100.00000000001)
        self.assertEqual(self.review(recorded_features=vector).predictor_values[7], 100.0)

    def test_cutoff_and_inventory_rejected(self):
        rows = self.pair()
        with self.assertRaisesRegex(ValueError, "snapshot_inventory_mismatch"):
            self.review(rows, snapshot_event_ids=[])
        rows[1]["available_at_ms"] = self.cutoff
        with self.assertRaisesRegex(ValueError, "event_availability"):
            self.review(rows)

    def test_other_group_scalar_validated_but_not_counted(self):
        other = self.pair(50000, 78000, "f" * 32, "9" * 32)
        rows = self.pair()
        prefix = [rows[0], other[0], rows[1], other[1]]
        args = dict(workers=[self.worker, "f" * 32], snapshot_event_ids=[rows[1]["event_id"]])
        result = self.review(prefix, **args)
        self.assertEqual(result.predictor_values, tuple(self.vector().values()))
        other[1]["status"] = True
        with self.assertRaises(ValueError):
            self.review(prefix, **args)

    def test_input_immutable_and_purpose_strict(self):
        rows, vector = self.pair(), self.vector()
        before = deepcopy((rows, vector))
        self.review(rows, recorded_features=vector)
        self.assertEqual((rows, vector), before)
        with self.assertRaisesRegex(ValueError, "invalid_review_purpose"):
            self.review(purpose="training_approved")
        with self.assertRaisesRegex(ValueError, "invalid_coverage_claims"):
            self.review(coverage={"arrivals_10s": True})


if __name__ == "__main__":
    unittest.main()
