"""Bounded, observation-only collector core for one synthetic lab capture.

The trusted producer/coordinator must certify a complete ordered logical stream.
This module does not implement network transport, peer mapping or online inference.
A failed capture is quarantined as a whole, including earlier snapshots.
"""

from dataclasses import dataclass

from .feature_reference import Arrival, Completion, Coverage, integer, previous_window, token


@dataclass(frozen=True)
class Limits:
    max_groups: int = 32
    max_events: int = 4096
    max_events_per_group: int = 512
    max_capture_ms: int = 300000

    def __post_init__(self):
        if not all(integer(value, minimum=1) for value in vars(self).values()):
            raise ValueError("Invalid collector limits")
        if self.max_events_per_group > self.max_events:
            raise ValueError("Per-group limit exceeds total limit")


@dataclass(frozen=True)
class Record:
    sequence: int
    event_id: str
    group: str
    observation: Arrival | Completion
    available_at_ms: int


@dataclass(frozen=True)
class Snapshot:
    generation: str
    group: str
    cutoff_ms: int
    arrivals: tuple[Arrival, ...]
    completions: tuple[Completion, ...]
    coverage: Coverage
    event_ids: tuple[str, ...] = ()


def opaque(value):
    return value is not None and token(value)


class Collector:
    """Single-consumer reference, bounded by a predeclared group roster and limits.

    All calls are serialized by a trusted lab consumer in availability-time order.
    Sequence numbers start at one and are contiguous for both observation kinds.
    No eviction, retries, dynamic group admission or recovery within a generation.
    The caller must discard all rows from any generation with a failure reason.
    """

    def __init__(self, generation, groups, start_ms, limits=None):
        self.limits = Limits() if limits is None else limits
        if not isinstance(self.limits, Limits) or not opaque(generation):
            raise ValueError("Invalid collector generation or limits")
        if not integer(start_ms, maximum=9007199254740991 - self.limits.max_capture_ms):
            raise ValueError("Invalid capture start")
        if not isinstance(groups, (list, tuple)) or not 0 < len(groups) <= self.limits.max_groups:
            raise ValueError("Invalid group roster size")
        if not all(opaque(group) for group in groups) or len(set(groups)) != len(groups):
            raise ValueError("Invalid group roster")
        self.generation = generation
        self.start_ms = start_ms
        self.end_ms = start_ms + self.limits.max_capture_ms
        self._groups = {group: [] for group in groups}
        self._records = []
        self._ids = set()
        self._last_time = start_ms
        self._last_cutoff = start_ms
        self._arrival_watermark = start_ms
        self._completion_watermark = start_ms
        self._watermark_available = None
        self.failure = None
        self.closed = False

    @property
    def event_count(self):
        return len(self._records)

    def _fail(self, reason):
        if self.failure is None:
            self.failure = reason
        return False

    def _advance(self, generation, received_at_ms):
        if self.failure is not None:
            return False
        if self.closed:
            return self._fail("after_close")
        if generation != self.generation:
            return self._fail("generation_mismatch")
        if not integer(received_at_ms) or received_at_ms < max(self._last_time, self._last_cutoff):
            return self._fail("availability_order")
        if received_at_ms > self.end_ms:
            return self._fail("capture_expired")
        self._last_time = received_at_ms
        return True

    def ingest(self, generation, sequence, event_id, group, observation, received_at_ms):
        """Accept one minimized event; availability is first consumer receipt."""
        if not self._advance(generation, received_at_ms):
            return False
        if not integer(sequence, minimum=1) or not opaque(event_id) or not opaque(group):
            return self._fail("invalid_record")
        if group not in self._groups or not isinstance(observation, (Arrival, Completion)):
            return self._fail("invalid_group_or_observation")
        if not self.start_ms <= observation.at_ms <= received_at_ms:
            return self._fail("event_time")

        if sequence <= len(self._records):
            old = self._records[sequence - 1]
            if (old.event_id, old.group, old.observation) == (event_id, group, observation):
                return True  # Exact replay; preserve original availability.
            return self._fail("conflicting_replay")
        if sequence != len(self._records) + 1:
            return self._fail("sequence_gap")
        if event_id in self._ids:
            return self._fail("duplicate_event_id")

        watermark = (self._arrival_watermark if isinstance(observation, Arrival)
                     else self._completion_watermark)
        if observation.at_ms < watermark:
            return self._fail("late_after_watermark")
        if len(self._records) >= self.limits.max_events:
            return self._fail("total_capacity")
        if len(self._groups[group]) >= self.limits.max_events_per_group:
            return self._fail("group_capacity")

        record = Record(sequence, event_id, group, observation, received_at_ms)
        self._records.append(record)
        self._groups[group].append(record)
        self._ids.add(event_id)
        return True

    def certify(self, generation, through_sequence, arrivals_before_ms, completions_before_ms,
                received_at_ms):
        """Record an external completeness assertion, not an inferred watermark.

        The coordinator asserts every eligible event strictly before each frontier
        has reached this consumer. A sequence prefix alone cannot prove this.
        """
        if not self._advance(generation, received_at_ms):
            return False
        if not integer(through_sequence) or through_sequence != len(self._records):
            return self._fail("watermark_sequence")
        if not all(integer(value) for value in (arrivals_before_ms, completions_before_ms)):
            return self._fail("invalid_watermark")
        if not (self._arrival_watermark <= arrivals_before_ms <= received_at_ms
                and self._completion_watermark <= completions_before_ms <= received_at_ms):
            return self._fail("watermark_order")
        self._arrival_watermark = arrivals_before_ms
        self._completion_watermark = completions_before_ms
        self._watermark_available = received_at_ms
        return True

    def report_loss(self):
        """Latch loss/reset/overflow reported by the trusted upstream producer."""
        return self._fail("producer_loss")

    def snapshot(self, group, cutoff_ms):
        """Build forward-only reference input; never backfill an earlier cutoff."""
        if not opaque(group) or group not in self._groups:
            raise ValueError("Unknown snapshot group")
        a10_start, a10_end = previous_window(cutoff_ms, 10000)
        a60_start, a60_end = previous_window(cutoff_ms, 60000)
        if cutoff_ms < max(self._last_time, self._last_cutoff):
            raise ValueError("Retrospective cutoff is not supported")
        self._last_cutoff = cutoff_ms
        if cutoff_ms > self.end_ms:
            self._fail("capture_expired")
        if self.closed or self.failure is not None:
            return Snapshot(self.generation, group, cutoff_ms, (), (), Coverage())

        certified = self._watermark_available is not None and self._watermark_available < cutoff_ms
        coverage = Coverage(
            arrivals_10s=certified and a10_start >= self.start_ms
            and a10_end <= self._arrival_watermark,
            arrivals_60s=certified and a60_start >= self.start_ms
            and a60_end <= self._arrival_watermark,
            completions_60s=certified and a60_start >= self.start_ms
            and a60_end <= self._completion_watermark,
        )
        arrivals, completions, event_ids = [], [], []
        for record in self._groups[group]:
            if record.available_at_ms >= cutoff_ms:
                continue
            event = record.observation
            if isinstance(event, Arrival):
                if ((a10_start <= event.at_ms < a10_end)
                        or (a60_start <= event.at_ms < a60_end)):
                    arrivals.append(event)
                    event_ids.append(record.event_id)
            elif a60_start <= event.at_ms < a60_end:
                completions.append(event)
                event_ids.append(record.event_id)
        return Snapshot(self.generation, group, cutoff_ms, tuple(arrivals), tuple(completions),
                        coverage, tuple(event_ids))

    def close(self, generation, through_sequence, received_at_ms):
        """Close only after the trusted producer's final sequence reconciliation."""
        if not self._advance(generation, received_at_ms):
            return False
        if not integer(through_sequence) or through_sequence != len(self._records):
            return self._fail("final_sequence")
        self.closed = True
        return True

    @property
    def eligible(self):
        """Necessary, not sufficient: external provenance and labels remain required."""
        return self.closed and self.failure is None
