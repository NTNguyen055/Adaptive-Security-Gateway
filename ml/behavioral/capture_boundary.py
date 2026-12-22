"""Lab-only reference for a trusted, serialized worker-to-collector boundary.

No network listener, request handling, labels, or automatic completeness proof.
Worker checkpoints are external attestations, not evidence generated here.
"""

from dataclasses import dataclass, field
from hashlib import sha256
import hmac
from time import time_ns

from .collector_reference import Collector, opaque
from .feature_reference import Arrival, Completion, integer


DOMAINS = {"group": 64, "path": 4096, "ua": 1024}
COMMON = frozenset({"kind", "sequence", "at_ms", "group"})
ARRIVAL_OPTIONAL = frozenset({"uri_token", "ua_token"})
COMPLETION_REQUIRED = COMMON | {"arrival_sequence", "login_outcome"}
COMPLETION_OPTIONAL = frozenset({"status", "request_bytes"})


def scoped_token(key, generation, domain, value):
    """Offline HMAC reference for synthetic byte inputs; not a live Lua provider."""
    if type(key) is not bytes or len(key) != 32 or not opaque(generation):
        raise ValueError("Invalid token scope")
    if type(domain) is not str or domain not in DOMAINS:
        raise ValueError("Invalid token domain")
    if type(value) is not bytes or not 0 < len(value) <= DOMAINS[domain]:
        raise ValueError("Invalid token input")
    prefix = b"asg-behavior-v1\x00" + generation.encode("ascii") + b"\x00"
    message = prefix + domain.encode("ascii") + b"\x00" + value
    return hmac.new(key, message, sha256).hexdigest()[:32]


def epoch_ms():
    return time_ns() // 1000000


@dataclass(frozen=True)
class WorkerCheckpoint:
    """Trusted external assertion for exactly one worker instance and stream prefix.

    The caller must verify producer health, complete delivery, membership, clock
    basis and observation loss before asserting these frontiers. A drained flag
    asserts no more observations will occur in this generation on this worker.
    """

    worker: str
    generation: str
    through_sequence: int
    arrivals_before_ms: int
    completions_before_ms: int
    loss_free: bool
    drained: bool = False


@dataclass
class _Worker:
    sequence: int
    last_event_ms: int
    arrivals_before_ms: int
    completions_before_ms: int
    pending: dict = field(default_factory=dict)
    drained: bool = False


class CaptureBoundary:
    """Reference only: serialized, authenticated caller and fixed worker roster.

    Batches contain contiguous worker-local events; no retry or dynamic admission.
    Actual ingestion time is sampled from a trusted consumer clock. Every failure
    quarantines the complete generation. External transport, clock qualification,
    producer evidence and bounded batch decoding are separate requirements.
    """

    def __init__(self, collector, workers, clock=epoch_ms):
        if not isinstance(collector, Collector) or collector.event_count or collector.closed:
            raise ValueError("Expected fresh collector")
        if collector.failure is not None or not callable(clock):
            raise ValueError("Invalid boundary state")
        limits = collector.limits
        if limits.max_groups > 32 or limits.max_events > 4096 or limits.max_capture_ms > 300000:
            raise ValueError("Collector exceeds reference bounds")
        if not isinstance(workers, (tuple, list)) or not 1 <= len(workers) <= 32:
            raise ValueError("Invalid worker roster size")
        if not all(opaque(worker) for worker in workers) or len(set(workers)) != len(workers):
            raise ValueError("Invalid worker roster")
        self.collector = collector
        self.clock = clock
        start = collector.start_ms
        self._workers = {worker: _Worker(0, start, start, start) for worker in workers}
        self._certified = False
        self.failure = None

    def _fail(self, reason):
        if self.failure is None:
            self.failure = reason
        self.collector.report_loss()
        return False

    def report_loss(self):
        return self._fail("external_loss")

    def _ready(self):
        if self.failure is not None or self.collector.failure is not None:
            return False
        if self.collector.closed:
            return self._fail("after_close")
        return True

    def _now(self):
        try:
            value = self.clock()
        except Exception:
            self._fail("consumer_clock")
            return None
        if not integer(value):
            self._fail("consumer_clock")
            return None
        return value

    def ingest(self, generation, worker, events):
        if not self._ready():
            return False
        if generation != self.collector.generation or not opaque(worker):
            return self._fail("invalid_source")
        state = self._workers.get(worker)
        if state is None or state.drained:
            return self._fail("invalid_worker")
        remaining = self.collector.limits.max_events - self.collector.event_count
        if not isinstance(events, (tuple, list)) or not 1 <= len(events) <= remaining:
            return self._fail("batch_capacity")
        for event in events:
            if not self._ingest_one(worker, state, event):
                return False
        return True

    def _ingest_one(self, worker, state, event):
        if type(event) is not dict or len(event) > 8 or not COMMON <= event.keys():
            return self._fail("invalid_schema")
        kind, sequence, at_ms, group = (event[k] for k in ("kind", "sequence", "at_ms", "group"))
        if not integer(sequence, minimum=1) or sequence != state.sequence + 1:
            return self._fail("worker_sequence")
        if not integer(at_ms, minimum=state.last_event_ms) or not opaque(group):
            return self._fail("event_metadata")
        try:
            if kind == "arrival" and event.keys() <= COMMON | ARRIVAL_OPTIONAL:
                if at_ms < state.arrivals_before_ms:
                    return self._fail("worker_late_arrival")
                observation = Arrival(at_ms, event.get("uri_token"), event.get("ua_token"))
            elif (kind == "completion" and COMPLETION_REQUIRED <= event.keys()
                  and event.keys() <= COMPLETION_REQUIRED | COMPLETION_OPTIONAL):
                if at_ms < state.completions_before_ms:
                    return self._fail("worker_late_completion")
                arrival_sequence = event["arrival_sequence"]
                if not integer(arrival_sequence, minimum=1) or state.pending.get(arrival_sequence) != group:
                    return self._fail("invalid_correlation")
                observation = Completion(at_ms, event.get("status"), event.get("request_bytes"),
                                         event["login_outcome"])
            else:
                return self._fail("invalid_schema")
        except (ValueError, TypeError):
            return self._fail("invalid_observation")

        # Inputs are already opaque/non-sensitive. This is an event ID, not IP hashing.
        identity = f"{self.collector.generation}:{worker}:{sequence}".encode("ascii")
        event_id = sha256(identity).hexdigest()[:32]
        received_at_ms = self._now()
        if received_at_ms is None:
            return False
        if not self.collector.ingest(self.collector.generation, self.collector.event_count + 1,
                                     event_id, group, observation, received_at_ms):
            return self._fail("collector_rejected")
        state.sequence, state.last_event_ms = sequence, at_ms
        if kind == "arrival":
            state.pending[sequence] = group
        else:
            del state.pending[arrival_sequence]
        return True

    def certify(self, checkpoints):
        """Merge explicitly attested worker frontiers; never infer from event counts."""
        if not self._ready():
            return False
        if not isinstance(checkpoints, (tuple, list)) or len(checkpoints) != len(self._workers):
            return self._fail("incomplete_roster")
        now = self._now()
        if now is None:
            return False
        seen = set()
        for checkpoint in checkpoints:
            if not isinstance(checkpoint, WorkerCheckpoint) or not opaque(checkpoint.worker):
                return self._fail("invalid_checkpoint")
            state = self._workers.get(checkpoint.worker)
            if state is None or checkpoint.worker in seen:
                return self._fail("invalid_checkpoint_roster")
            seen.add(checkpoint.worker)
            if (checkpoint.generation != self.collector.generation or checkpoint.loss_free is not True
                    or type(checkpoint.drained) is not bool or (state.drained and not checkpoint.drained)
                    or not integer(checkpoint.through_sequence)
                    or checkpoint.through_sequence != state.sequence):
                return self._fail("checkpoint_state")
            if not (integer(checkpoint.arrivals_before_ms, state.arrivals_before_ms, now)
                    and integer(checkpoint.completions_before_ms, state.completions_before_ms, now)):
                return self._fail("checkpoint_frontier")
            if state.drained and (checkpoint.arrivals_before_ms != state.arrivals_before_ms
                                  or checkpoint.completions_before_ms != state.completions_before_ms):
                return self._fail("drained_frontier_changed")
            if checkpoint.drained and state.pending:
                return self._fail("unreconciled_arrivals")
        if not self.collector.certify(self.collector.generation, self.collector.event_count,
                                      min(c.arrivals_before_ms for c in checkpoints),
                                      min(c.completions_before_ms for c in checkpoints), now):
            return self._fail("collector_certificate_rejected")
        for checkpoint in checkpoints:
            state = self._workers[checkpoint.worker]
            state.arrivals_before_ms = checkpoint.arrivals_before_ms
            state.completions_before_ms = checkpoint.completions_before_ms
            state.drained = checkpoint.drained
        self._certified = True
        return True

    def snapshot(self, group):
        """Use the actual consumer clock, never a historical caller-supplied cutoff."""
        now = self._now()
        if now is None:
            raise ValueError("Invalid snapshot clock")
        try:
            return self.collector.snapshot(group, now)
        except ValueError:
            self._fail("snapshot_rejected")
            raise ValueError("Snapshot rejected") from None

    def close(self):
        if not self._ready():
            return False
        if not self._certified or any(not w.drained or w.pending for w in self._workers.values()):
            return self._fail("missing_final_reconciliation")
        now = self._now()
        if now is None:
            return False
        if not self.collector.close(self.collector.generation, self.collector.event_count, now):
            return self._fail("collector_close_rejected")
        return True

    @property
    def eligible(self):
        return self.failure is None and self._certified and self.collector.eligible
