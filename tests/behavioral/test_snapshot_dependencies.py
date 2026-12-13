"""Offline provenance regression; synthetic metadata only, never training data."""

from hashlib import sha256
import unittest

from ml.behavioral.label_reference import LabelEvidence, window_label
from ml.behavioral.snapshot_dependencies import reconcile_dependencies


class DependencyTests(unittest.TestCase):
    generation = "a" * 32
    worker = "b" * 32
    other_worker = "c" * 32
    group = "d" * 32
    other_group = "e" * 32
    cutoff = 120500

    def event(self, kind, seq, at, worker=None, group=None, origin=None, available=None):
        worker = self.worker if worker is None else worker
        event_id = sha256(f"{self.generation}:{worker}:{seq}".encode()).hexdigest()[:32]
        row = dict(kind=kind, sequence=seq, at_ms=at, generation=self.generation,
                   worker=worker, group=self.group if group is None else group,
                   event_id=event_id, available_at_ms=at if available is None else available)
        if kind == "arrival":
            row.update(uri_token="1" * 32, ua_token="2" * 32)
        else:
            row.update(arrival_sequence=origin, login_outcome="not_applicable",
                       status=200, request_bytes=100)
        return row

    def pair(self, arrival=45000, completion=77000):
        return [self.event("arrival", 1, arrival), self.event("completion", 2, completion, origin=1)]

    def reconcile(self, rows, ids, **overrides):
        args = dict(generation=self.generation, workers=[self.worker], group=self.group,
                    cutoff_ms=self.cutoff, snapshot_event_ids=ids)
        return reconcile_dependencies(rows, **dict(args, **overrides))

    def test_prior_window_origin_is_not_a_feature_event(self):
        rows = self.pair()
        a, c = [r["event_id"] for r in rows]
        result = self.reconcile(rows, [c])
        self.assertEqual(result.feature_event_ids, (c,))
        self.assertEqual(result.dependency_event_ids, (a, c))
        self.assertEqual(result.completion_origin_ids, (a,))
        self.assertEqual(result.completion_origins_ms, (45000,))
        self.assertEqual(result.support_start_ms, 45000)
        self.assertEqual(result.completion_count, 1)

    def test_label_join_requires_earlier_support(self):
        rows = self.pair()
        result = self.reconcile(rows, [rows[1]["event_id"]])
        evidence = LabelEvidence("fixture-run", self.group, "fixture-lineage", "normal", 60000,
                                 121000, "1" * 64, True, True)
        decision = window_label("fixture-run", self.group, self.cutoff, [evidence],
                                result.completion_origins_ms, result.completion_count)
        self.assertIsNone(decision.confirmed_label)
        self.assertEqual(decision.reason, "unstable_scenario_interval")

    def test_in_window_origin_not_duplicated(self):
        rows = self.pair(60000, 119999)
        ids = tuple(r["event_id"] for r in rows)
        result = self.reconcile(rows, ids)
        self.assertEqual(result.feature_event_ids, result.dependency_event_ids)
        self.assertEqual(result.dependency_event_ids, ids)
        self.assertEqual(result.support_start_ms, 60000)

    def test_independent_windows(self):
        rows = self.pair(125000, 126000)
        result = self.reconcile(rows, [rows[0]["event_id"]], cutoff_ms=130500)
        self.assertEqual(result.completion_count, 0)
        self.assertEqual(result.feature_event_ids, (rows[0]["event_id"],))
        self.assertEqual(result.support_start_ms, 60000)

    def test_multiple_workers_same_sequence(self):
        a, c = self.pair()
        b = self.event("arrival", 1, 65000, worker=self.other_worker)
        d = self.event("completion", 2, 78000, worker=self.other_worker, origin=1)
        rows = [a, b, c, d]
        result = self.reconcile(rows, [r["event_id"] for r in rows[1:]],
                                workers=[self.worker, self.other_worker])
        self.assertEqual(result.completion_origins_ms, (45000, 65000))
        self.assertEqual(result.dependency_event_ids, tuple(r["event_id"] for r in rows))

    def test_other_group_excluded(self):
        a = self.event("arrival", 1, 70000, group=self.other_group)
        c = self.event("completion", 2, 71000, group=self.other_group, origin=1)
        self.assertEqual(self.reconcile([a, c], []).dependency_event_ids, ())

    def test_missing_or_cross_group_origin(self):
        a, c = self.pair()
        with self.assertRaisesRegex(ValueError, "worker_sequence"):
            self.reconcile([c], [c["event_id"]])
        with self.assertRaisesRegex(ValueError, "completion_origin"):
            self.reconcile([dict(a, group=self.other_group), c], [c["event_id"]])

    def test_cross_worker_origin_rejected(self):
        a = self.event("arrival", 1, 45000)
        b = self.event("arrival", 1, 65000, worker=self.other_worker, group=self.other_group)
        c = self.event("completion", 2, 77000, worker=self.other_worker, origin=1)
        with self.assertRaisesRegex(ValueError, "completion_origin"):
            self.reconcile([a, b, c], [c["event_id"]], workers=[self.worker, self.other_worker])

    def test_duplicate_completion_rejected(self):
        rows = self.pair() + [self.event("completion", 3, 78000, origin=1)]
        with self.assertRaisesRegex(ValueError, "completion_origin"):
            self.reconcile(rows, [r["event_id"] for r in rows[1:]])

    def test_cutoff_availability_and_order(self):
        a, c = self.pair()
        for invalid in (dict(c, available_at_ms=self.cutoff), dict(c, available_at_ms=40000),
                        dict(c, at_ms=44000)):
            with self.assertRaisesRegex(ValueError, "event_availability"):
                self.reconcile([a, invalid], [c["event_id"]])

    def test_snapshot_membership_and_identity(self):
        a, c = self.pair()
        for ids in ([], [a["event_id"], c["event_id"]], [c["event_id"]] * 2):
            with self.assertRaisesRegex(ValueError, "snapshot_inventory"):
                self.reconcile([a, c], ids)
        with self.assertRaisesRegex(ValueError, "event_identity"):
            self.reconcile([a, dict(c, event_id="0" * 32)], [c["event_id"]])

    def test_empty_prefix_and_scope_guards(self):
        self.assertEqual(self.reconcile([], []).dependency_event_ids, ())
        a = self.event("arrival", 1, 70000)
        for invalid in (dict(a, generation="0" * 32), dict(a, worker=self.other_worker)):
            with self.assertRaisesRegex(ValueError, "event_scope"):
                self.reconcile([invalid], [a["event_id"]])
        with self.assertRaisesRegex(ValueError, "event_schema"):
            self.reconcile([dict(a, unexpected="fixture")], [a["event_id"]])
        with self.assertRaisesRegex(ValueError, "worker_roster"):
            self.reconcile([], [], workers=[self.worker, self.worker])


if __name__ == "__main__":
    unittest.main()
