"""Deterministic synthetic worker batches; no network or production input."""

import unittest

from ml.behavioral.capture_boundary import CaptureBoundary, WorkerCheckpoint, scoped_token
from ml.behavioral.collector_reference import Collector, Limits
from ml.behavioral.feature_reference import Coverage, features_at


GEN, W1, W2, G1, G2 = (letter * 32 for letter in "abcde")
KEY = b"k" * 32


def arrival(sequence=1, at_ms=1000, group=G1):
    return dict(kind="arrival", sequence=sequence, at_ms=at_ms, group=group,
                uri_token="f" * 32, ua_token="f" * 32)


def completion(sequence=2, at_ms=1100, group=G1, arrival_sequence=1):
    return dict(kind="completion", sequence=sequence, at_ms=at_ms, group=group,
                arrival_sequence=arrival_sequence, status=200, request_bytes=200,
                login_outcome="not_applicable")


class BoundaryTests(unittest.TestCase):
    def setUp(self):
        self.now = 2000
        self.collector = Collector(GEN, [G1, G2], 0)
        self.boundary = CaptureBoundary(self.collector, [W1, W2], lambda: self.now)

    def checkpoint(self, worker, sequence, arrival_frontier=60000, completion_frontier=60000,
                   loss_free=True, drained=False):
        return WorkerCheckpoint(worker, GEN, sequence, arrival_frontier, completion_frontier,
                                loss_free, drained)

    def ingest_pair(self, worker=W1, group=G1):
        self.assertTrue(self.boundary.ingest(GEN, worker, [arrival(group=group),
                                                          completion(group=group)]))

    def test_cross_worker_sequence_and_group_isolation(self):
        self.ingest_pair(W1, G1)
        self.ingest_pair(W2, G2)
        self.now = 60001
        self.assertTrue(self.boundary.certify([self.checkpoint(W1, 2), self.checkpoint(W2, 2)]))
        self.now = 60002
        a = self.boundary.snapshot(G1)
        b = self.boundary.snapshot(G2)
        self.assertEqual(a.coverage, Coverage(True, True, True))
        self.assertEqual(b.coverage, a.coverage)
        self.assertEqual(features_at(a.cutoff_ms, a.arrivals, a.completions, a.coverage)[
            "requests_per_60s"], 1)
        self.assertEqual(len(set(a.event_ids + b.event_ids)), 4)
        self.assertEqual(self.collector.event_count, 4)

    def test_shared_group_merged_across_workers(self):
        self.ingest_pair(W1)
        self.ingest_pair(W2)
        self.now = 60001
        self.assertTrue(self.boundary.certify([self.checkpoint(W1, 2), self.checkpoint(W2, 2)]))
        self.now = 60002
        s = self.boundary.snapshot(G1)
        self.assertEqual(len(s.arrivals), 2)
        self.assertEqual(len(s.completions), 2)

    def test_no_certificate_from_contiguous_sequence(self):
        self.ingest_pair()
        self.now = 60001
        self.assertEqual(self.boundary.snapshot(G1).coverage, Coverage())

    def test_minimum_frontiers_and_cutoff_equality(self):
        self.now = 65000
        self.assertTrue(self.boundary.certify([self.checkpoint(W1, 0),
                                              self.checkpoint(W2, 0, 60000, 50000)]))
        self.assertEqual(self.boundary.snapshot(G1).coverage, Coverage())
        self.now += 1
        self.assertEqual(self.boundary.snapshot(G1).coverage, Coverage(True, True, False))

    def test_late_arrival_on_worker_frontier_even_if_global_lower(self):
        self.now = 65000
        self.assertTrue(self.boundary.certify([self.checkpoint(W1, 0, 60000, 50000),
                                              self.checkpoint(W2, 0, 50000, 50000)]))
        self.assertFalse(self.boundary.ingest(GEN, W1, [arrival(at_ms=55000)]))
        self.assertEqual(self.boundary.failure, "worker_late_arrival")
        self.assertEqual(self.boundary.snapshot(G1).coverage, Coverage())

    def test_missing_worker_invalidates_certificate(self):
        self.now = 60001
        self.assertFalse(self.boundary.certify([self.checkpoint(W1, 0)]))
        self.assertEqual(self.boundary.failure, "incomplete_roster")

    def test_duplicate_worker_certificate(self):
        self.now = 60001
        self.assertFalse(self.boundary.certify([self.checkpoint(W1, 0)] * 2))

    def test_reported_loss_invalidates_generation(self):
        self.now = 60001
        self.assertFalse(self.boundary.certify([self.checkpoint(W1, 0),
                                              self.checkpoint(W2, 0, loss_free=False)]))
        self.assertFalse(self.boundary.eligible)

    def test_sequence_gap_and_replay_rejected(self):
        self.assertTrue(self.boundary.ingest(GEN, W1, [arrival()]))
        self.assertFalse(self.boundary.ingest(GEN, W1, [arrival()]))
        self.assertEqual(self.boundary.failure, "worker_sequence")
        self.assertEqual(self.collector.event_count, 1)
        self.setUp()
        self.assertFalse(self.boundary.ingest(GEN, W1, [arrival(sequence=2)]))

    def test_completion_cannot_correlate_to_other_worker(self):
        self.assertTrue(self.boundary.ingest(GEN, W1, [arrival()]))
        self.assertFalse(self.boundary.ingest(GEN, W2, [completion(sequence=1)]))
        self.assertEqual(self.boundary.failure, "invalid_correlation")

    def test_raw_extra_field_rejected(self):
        event = arrival()
        event["raw_path"] = "synthetic-private-canary"
        self.assertFalse(self.boundary.ingest(GEN, W1, [event]))
        self.assertEqual(self.boundary.failure, "invalid_schema")
        self.assertEqual(self.collector.event_count, 0)

    def test_availability_comes_from_consumer_clock(self):
        self.now = 900
        self.assertFalse(self.boundary.ingest(GEN, W1, [arrival()]))
        self.setUp()
        self.now = 2000
        self.ingest_pair()
        self.now = 1999
        self.assertFalse(self.boundary.ingest(GEN, W2, [arrival()]))

    def test_final_reconciliation_required(self):
        self.ingest_pair()
        self.now = 60001
        self.assertTrue(self.boundary.certify([self.checkpoint(W1, 2, drained=True),
                                              self.checkpoint(W2, 0, drained=True)]))
        self.now = 60002
        self.assertFalse(self.boundary.eligible)
        self.assertTrue(self.boundary.close())
        self.assertTrue(self.boundary.eligible)

    def test_drain_with_pending_arrival_rejected(self):
        self.assertTrue(self.boundary.ingest(GEN, W1, [arrival()]))
        self.now = 60001
        self.assertFalse(self.boundary.certify([self.checkpoint(W1, 1, drained=True),
                                              self.checkpoint(W2, 0, drained=True)]))
        self.assertEqual(self.boundary.failure, "unreconciled_arrivals")

    def test_close_without_final_drain_rejected(self):
        self.now = 60001
        self.assertTrue(self.boundary.certify([self.checkpoint(W1, 0), self.checkpoint(W2, 0)]))
        self.assertFalse(self.boundary.close())

    def test_global_capacity_applies_across_workers(self):
        self.collector = Collector(GEN, [G1, G2], 0, Limits(max_events=2, max_events_per_group=2))
        self.boundary = CaptureBoundary(self.collector, [W1, W2], lambda: self.now)
        self.ingest_pair()
        self.assertFalse(self.boundary.ingest(GEN, W2, [arrival(group=G2)]))
        self.assertEqual(self.collector.event_count, 2)

    def test_unknown_worker_and_generation(self):
        self.assertFalse(self.boundary.ingest(GEN, G1, [arrival()]))
        self.setUp()
        self.assertFalse(self.boundary.ingest(G2, W1, [arrival()]))

    def test_later_loss_invalidates_earlier_snapshot(self):
        self.now = 60001
        self.assertTrue(self.boundary.certify([self.checkpoint(W1, 0), self.checkpoint(W2, 0)]))
        self.now = 60002
        self.assertEqual(self.boundary.snapshot(G1).coverage, Coverage(True, True, True))
        self.boundary.report_loss()
        self.assertFalse(self.boundary.eligible)
        self.assertEqual(self.boundary.snapshot(G1).coverage, Coverage())

    def test_drain_is_sticky(self):
        self.now = 60001
        self.assertTrue(self.boundary.certify([self.checkpoint(W1, 0, drained=True),
                                              self.checkpoint(W2, 0)]))
        self.assertFalse(self.boundary.ingest(GEN, W1, [arrival(at_ms=60001)]))

    def test_drained_frontiers_cannot_advance(self):
        self.now = 60001
        self.assertTrue(self.boundary.certify([self.checkpoint(W1, 0, drained=True),
                                              self.checkpoint(W2, 0)]))
        self.now = 70001
        self.assertFalse(self.boundary.certify([self.checkpoint(W1, 0, 70000, 70000, drained=True),
                                              self.checkpoint(W2, 0)]))
        self.assertEqual(self.boundary.failure, "drained_frontier_changed")

    def test_missing_completion_fields_remain_missing(self):
        event = completion()
        del event["status"]
        del event["request_bytes"]
        self.assertTrue(self.boundary.ingest(GEN, W1, [arrival(), event]))
        self.now = 60001
        self.assertTrue(self.boundary.certify([self.checkpoint(W1, 2), self.checkpoint(W2, 0)]))
        self.now = 60002
        snapshot = self.boundary.snapshot(G1)
        f = features_at(snapshot.cutoff_ms, snapshot.arrivals, snapshot.completions,
                        snapshot.coverage)
        self.assertIsNone(f["http_4xx_ratio"])
        self.assertIsNone(f["avg_request_size"])

    def test_reference_bounds_cannot_be_expanded(self):
        collector = Collector(GEN, [G1], 0, Limits(max_events=4097))
        with self.assertRaises(ValueError):
            CaptureBoundary(collector, [W1], lambda: self.now)

    def test_token_reference_vectors_and_scope(self):
        self.assertEqual(scoped_token(KEY, GEN, "group", b"fixture-peer"),
                         "67f1d854cd3c75ef3daffcd199e40fb2")
        self.assertEqual(scoped_token(KEY, GEN, "path", b"fixture-peer"),
                         "5e8e56d981202d9af7710f038eb63fbf")
        self.assertEqual(scoped_token(KEY, GEN, "ua", b"a\x00b"),
                         "4ddcae957d1a30a45be75465322d042b")
        self.assertEqual(scoped_token(KEY, W1, "group", b"fixture-peer"),
                         "2cbefdb6352b5fe714785c6c555853f1")
        with self.assertRaises(ValueError):
            scoped_token(KEY, GEN, "group", b"x" * 65)
        with self.assertRaises(ValueError):
            scoped_token(b"short", GEN, "group", b"fixture-peer")


if __name__ == "__main__":
    unittest.main()
