"""Deterministic synthetic-only tests for the bounded collection core."""

import unittest

from ml.behavioral.collector_reference import Collector, Limits
from ml.behavioral.feature_reference import Arrival, Completion, Coverage, features_at


GEN, G1, G2 = "a" * 32, "b" * 32, "c" * 32
PATH, UA = "d" * 32, "e" * 32


def event_id(number):
    return f"{number:032x}"


class CollectorTests(unittest.TestCase):
    def new(self, limits=None, start=0):
        return Collector(GEN, [G1, G2], start, limits)

    def add(self, collector, sequence, at=1000, received=1001, group=G1, observation=None,
            identity=None, generation=GEN):
        observation = Arrival(at, PATH, UA) if observation is None else observation
        return collector.ingest(generation, sequence, identity or event_id(sequence), group,
                                observation, received)

    def test_group_isolation_and_reference_parity(self):
        collector = self.new()
        self.assertTrue(self.add(collector, 1))
        self.assertTrue(self.add(collector, 2, 2000, 2001, G2))
        self.assertTrue(self.add(collector, 3, 50000, 50001))
        self.assertTrue(self.add(collector, 4, received=50002,
                                 observation=Completion(50002, 200, 120, "not_applicable")))
        self.assertTrue(collector.certify(GEN, 4, 60000, 60000, 60001))
        row = collector.snapshot(G1, 60002)
        self.assertEqual(row.coverage, Coverage(True, True, True))
        self.assertEqual((row.generation, row.group), (GEN, G1))
        self.assertEqual(row.event_ids, (event_id(1), event_id(3), event_id(4)))
        f = features_at(row.cutoff_ms, row.arrivals, row.completions, row.coverage)
        self.assertEqual(f["requests_per_10s"], 1)
        self.assertEqual(f["requests_per_60s"], 2)
        self.assertEqual(f["avg_interarrival_ms"], 49000)
        self.assertEqual(f["avg_request_size"], 120)
        self.assertEqual(features_at(60002, collector.snapshot(G2, 60002).arrivals, (),
                                     row.coverage)["requests_per_60s"], 1)

    def test_no_certificate_is_not_zero(self):
        row = self.new().snapshot(G1, 60001)
        self.assertEqual(row.coverage, Coverage())
        self.assertTrue(all(v is None for v in features_at(row.cutoff_ms, row.arrivals,
                                                         row.completions, row.coverage).values()))

    def test_certified_empty_group(self):
        collector = self.new()
        self.assertTrue(collector.certify(GEN, 0, 60000, 60000, 60001))
        row = collector.snapshot(G1, 60002)
        f = features_at(row.cutoff_ms, row.arrivals, row.completions, row.coverage)
        self.assertEqual(f["requests_per_60s"], 0)
        self.assertIsNone(f["http_4xx_ratio"])

    def test_independent_windows_and_frontiers(self):
        collector = self.new()
        self.assertTrue(collector.certify(GEN, 0, 60000, 50000, 70001))
        row = collector.snapshot(G1, 75000)
        self.assertEqual(row.coverage, Coverage(False, True, False))

    def test_warmup_not_certified(self):
        collector = self.new(start=30000)
        self.assertTrue(collector.certify(GEN, 0, 60000, 60000, 60001))
        self.assertEqual(collector.snapshot(G1, 60002).coverage, Coverage(True, False, False))

    def test_cutoff_equality_excluded(self):
        collector = self.new()
        self.assertTrue(self.add(collector, 1, 59000, 60001))
        self.assertTrue(collector.certify(GEN, 1, 60000, 60000, 60001))
        row = collector.snapshot(G1, 60001)
        self.assertEqual(row.coverage, Coverage())
        self.assertEqual(row.arrivals, ())
        self.assertEqual(collector.snapshot(G1, 60002).coverage, Coverage(True, True, True))

    def test_replay_preserves_first_observation(self):
        collector = self.new()
        self.assertTrue(self.add(collector, 1))
        self.assertTrue(self.add(collector, 1, received=1002))
        self.assertEqual(collector.event_count, 1)
        self.assertTrue(collector.certify(GEN, 1, 60000, 60000, 60001))
        self.assertEqual(len(collector.snapshot(G1, 60002).arrivals), 1)

    def test_conflicting_replay_and_duplicate_id(self):
        collector = self.new()
        self.assertTrue(self.add(collector, 1))
        self.assertFalse(self.add(collector, 1, 1002, 1003))
        self.assertEqual(collector.failure, "conflicting_replay")
        collector = self.new()
        self.assertTrue(self.add(collector, 1))
        self.assertFalse(self.add(collector, 2, identity=event_id(1)))
        self.assertEqual(collector.failure, "duplicate_event_id")

    def test_gap_latches_failure(self):
        collector = self.new()
        self.assertFalse(self.add(collector, 2))
        self.assertFalse(self.add(collector, 1))
        self.assertEqual(collector.failure, "sequence_gap")
        self.assertEqual(collector.snapshot(G1, 60001).coverage, Coverage())

    def test_late_after_watermark_quarantines_generation(self):
        collector = self.new()
        self.assertTrue(collector.certify(GEN, 0, 60000, 60000, 60001))
        self.assertEqual(collector.snapshot(G1, 60002).coverage, Coverage(True, True, True))
        self.assertFalse(self.add(collector, 1, 59000, 60003))
        self.assertEqual(collector.failure, "late_after_watermark")
        self.assertFalse(collector.eligible)
        self.assertEqual(collector.snapshot(G1, 60004).coverage, Coverage())

    def test_event_on_watermark_boundary_is_not_late(self):
        collector = self.new()
        self.assertTrue(collector.certify(GEN, 0, 60000, 60000, 60001))
        self.assertTrue(self.add(collector, 1, 60000, 60002))
        self.assertEqual(collector.snapshot(G1, 60003).arrivals, ())

    def test_capacity_is_bounded(self):
        collector = self.new(Limits(2, 2, 2, 300000))
        self.assertTrue(self.add(collector, 1))
        self.assertTrue(self.add(collector, 2))
        self.assertFalse(self.add(collector, 3))
        self.assertEqual(collector.failure, "total_capacity")
        self.assertEqual(collector.event_count, 2)
        collector = self.new(Limits(2, 4, 1, 300000))
        self.assertTrue(self.add(collector, 1))
        self.assertFalse(self.add(collector, 2))
        self.assertEqual(collector.failure, "group_capacity")
        self.assertEqual(collector.event_count, 1)

    def test_generation_mismatch_and_reported_loss(self):
        collector = self.new()
        self.assertFalse(self.add(collector, 1, generation="f" * 32))
        self.assertEqual(collector.failure, "generation_mismatch")
        collector = self.new()
        self.assertFalse(collector.report_loss())
        self.assertEqual(collector.failure, "producer_loss")

    def test_invalid_watermark(self):
        collector = self.new()
        self.assertFalse(collector.certify(GEN, 1, 60000, 60000, 60001))
        self.assertEqual(collector.failure, "watermark_sequence")
        collector = self.new()
        self.assertTrue(collector.certify(GEN, 0, 60000, 60000, 60001))
        self.assertFalse(collector.certify(GEN, 0, 59999, 60000, 60002))
        self.assertEqual(collector.failure, "watermark_order")

    def test_expiry_and_no_retrospective_snapshot(self):
        collector = self.new(Limits(2, 4, 4, 60000))
        self.assertEqual(collector.snapshot(G1, 60001).coverage, Coverage())
        self.assertEqual(collector.failure, "capture_expired")
        collector = self.new()
        collector.snapshot(G1, 70000)
        with self.assertRaises(ValueError):
            collector.snapshot(G1, 60000)
        self.assertFalse(self.add(collector, 1, 59000, 69000))
        self.assertEqual(collector.failure, "availability_order")

    def test_invalid_group_and_roster(self):
        with self.assertRaises(ValueError):
            Collector(GEN, [G1, G1], 0)
        with self.assertRaises(ValueError):
            Collector(GEN, [G1, G2], 0, Limits(1, 2, 2, 60000))
        collector = self.new()
        self.assertFalse(self.add(collector, 1, group="f" * 32))
        self.assertEqual(collector.failure, "invalid_group_or_observation")

    def test_invalid_event_time_and_future_availability(self):
        collector = self.new()
        self.assertFalse(self.add(collector, 1, 1002, 1001))
        self.assertEqual(collector.failure, "event_time")
        collector = self.new()
        self.assertTrue(self.add(collector, 1, 50000, 50001))
        self.assertTrue(self.add(collector, 2, 1000, 50002))
        self.assertTrue(collector.certify(GEN, 2, 60000, 60000, 60001))
        row = collector.snapshot(G1, 60002)
        f = features_at(row.cutoff_ms, row.arrivals, row.completions, row.coverage)
        self.assertEqual(f["avg_interarrival_ms"], 49000)

    def test_final_reconciliation_required(self):
        collector = self.new()
        self.assertFalse(collector.eligible)
        self.assertTrue(self.add(collector, 1))
        self.assertTrue(collector.close(GEN, 1, 1002))
        self.assertTrue(collector.eligible)
        self.assertFalse(self.add(collector, 2, received=1003))
        self.assertFalse(collector.eligible)
        collector = self.new()
        self.assertFalse(collector.close(GEN, 1, 1002))
        self.assertEqual(collector.failure, "final_sequence")


if __name__ == "__main__":
    unittest.main()
