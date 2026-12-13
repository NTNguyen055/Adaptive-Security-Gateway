"""Offline dependency reconciliation for behavioral-v1 observation prefixes.

This verifies recorded IDs and correlations, not the authenticity, completeness,
clock accuracy or coverage of a capture. No labels, features or admission granted.
Use a complete, separately qualified pre-cutoff consumer prefix, not only selected
window events. Keep historical capture and feature contracts unchanged.
"""

from dataclasses import dataclass
from hashlib import sha256
import re


MAX_MS = 9007199254740991
MAX_EVENTS = 4096
MAX_GROUP_EVENTS = 512
TOKEN = re.compile(r"[0-9a-f]{32}")
META = {"generation", "worker", "event_id", "available_at_ms", "kind", "sequence", "at_ms", "group"}
ARRIVAL_FIELDS = {"uri_token", "ua_token"}
COMPLETION_FIELDS = {"arrival_sequence", "login_outcome", "status", "request_bytes"}


def _require(condition, reason):
    if not condition:
        raise ValueError(reason)


def _opaque(value):
    return type(value) is str and TOKEN.fullmatch(value) is not None


def _integer(value, minimum=0, maximum=MAX_MS):
    return type(value) is int and minimum <= value <= maximum


@dataclass(frozen=True)
class SnapshotDependencies:
    generation: str
    group: str
    cutoff_ms: int
    feature_event_ids: tuple[str, ...]
    dependency_event_ids: tuple[str, ...]
    completion_origin_ids: tuple[str, ...]
    completion_origins_ms: tuple[int, ...]
    support_start_ms: int

    @property
    def completion_count(self):
        return len(self.completion_origins_ms)


def reconcile_dependencies(rows, *, generation, workers, group, cutoff_ms, snapshot_event_ids):
    """Resolve direct window events and original arrivals of selected completions.

    Rows must be the entire ordered consumer prefix strictly before the cutoff,
    including all groups and earlier arrival records. Workers are a separately
    verified fixed roster. Snapshot IDs come from the recorded collector snapshot.
    Payload scalar semantics, actual coverage and final drain must be verified
    separately. Empty prefixes do not prove absence of traffic.
    """
    _require(_opaque(generation) and _opaque(group) and _integer(cutoff_ms, 60000),
             "snapshot_identity")
    _require(type(workers) in (tuple, list) and 1 <= len(workers) <= 32
             and all(_opaque(worker) for worker in workers)
             and len(set(workers)) == len(workers), "worker_roster")
    _require(type(rows) in (tuple, list) and len(rows) <= MAX_EVENTS, "prefix_inventory")
    _require(type(snapshot_event_ids) in (tuple, list) and len(snapshot_event_ids) <= MAX_EVENTS
             and all(_opaque(value) for value in snapshot_event_ids)
             and len(set(snapshot_event_ids)) == len(snapshot_event_ids), "snapshot_inventory")

    end10 = cutoff_ms // 10000 * 10000
    end60 = cutoff_ms // 60000 * 60000
    start60 = end60 - 60000
    sequences = dict.fromkeys(workers, 0)
    last_event = dict.fromkeys(workers, 0)
    previous_available = 0
    arrivals, completed, group_counts, seen = {}, set(), {}, set()
    direct, origin_ids, origin_times = [], [], []

    for row in rows:
        _require(type(row) is dict and META <= row.keys(), "event_schema")
        kind = row["kind"]
        if kind == "arrival":
            _require(row.keys() <= META | ARRIVAL_FIELDS, "event_schema")
        elif kind == "completion":
            _require(META | {"arrival_sequence", "login_outcome"} <= row.keys()
                     and row.keys() <= META | COMPLETION_FIELDS, "event_schema")
        else:
            raise ValueError("event_kind")
        worker, peer = row["worker"], row["group"]
        _require(row["generation"] == generation and _opaque(worker) and worker in sequences
                 and _opaque(peer), "event_scope")
        seq, at, available = row["sequence"], row["at_ms"], row["available_at_ms"]
        _require(_integer(seq, sequences[worker] + 1, sequences[worker] + 1), "worker_sequence")
        _require(_integer(at, last_event[worker])
                 and _integer(available, max(at, previous_available), cutoff_ms - 1),
                 "event_availability")
        event_id = sha256(f"{generation}:{worker}:{seq}".encode("ascii")).hexdigest()[:32]
        _require(row["event_id"] == event_id and event_id not in seen, "event_identity")
        seen.add(event_id)
        group_counts[peer] = group_counts.get(peer, 0) + 1
        _require(len(group_counts) <= 32 and group_counts[peer] <= MAX_GROUP_EVENTS, "group_capacity")
        sequences[worker], last_event[worker], previous_available = seq, at, available

        if kind == "arrival":
            arrivals[(worker, seq)] = (peer, at, event_id)
            if peer == group and (end10 - 10000 <= at < end10 or start60 <= at < end60):
                direct.append(event_id)
            continue

        origin_seq = row["arrival_sequence"]
        _require(_integer(origin_seq, 1, seq - 1), "completion_origin")
        key = (worker, origin_seq)
        origin = arrivals.get(key)
        _require(origin is not None and origin[0] == peer and origin[1] <= at
                 and key not in completed, "completion_origin")
        completed.add(key)
        if peer == group and start60 <= at < end60:
            direct.append(event_id)
            origin_ids.append(origin[2])
            origin_times.append(origin[1])

    _require(tuple(direct) == tuple(snapshot_event_ids), "snapshot_inventory_mismatch")
    # Set union only for dependency membership; preserve one origin time per completion.
    dependencies = set(direct) | set(origin_ids)
    ordered = tuple(row["event_id"] for row in rows if row["event_id"] in dependencies)
    return SnapshotDependencies(generation, group, cutoff_ms, tuple(direct), ordered,
                                tuple(origin_ids), tuple(origin_times),
                                min((start60, *origin_times)))
