"""Offline reference for the P2 window feature contract; synthetic data only.

One caller-certified group, epoch-aligned completed windows, no real identities.
Not a production collector, training pipeline or online inference implementation.
"""

from dataclasses import dataclass
from math import fsum
from statistics import pstdev
import re


FEATURE_NAMES = (
    "requests_per_10s", "requests_per_60s", "avg_interarrival_ms", "interarrival_std_ms",
    "unique_uri_count", "http_4xx_ratio", "http_5xx_ratio", "avg_request_size",
    "user_agent_change_count", "login_failure_count",
)
TOKEN = re.compile(r"[0-9a-f]{32}")
OUTCOMES = frozenset({"not_applicable", "not_admitted", "sync_v3_success", "sync_v3_failure", "unknown"})


def integer(value, minimum=0, maximum=9007199254740991):
    return type(value) is int and minimum <= value <= maximum


def token(value):
    return value is None or (isinstance(value, str) and TOKEN.fullmatch(value) is not None)


@dataclass(frozen=True)
class Arrival:
    at_ms: int
    uri_token: str | None = None
    ua_token: str | None = None

    def __post_init__(self):
        if not integer(self.at_ms) or not token(self.uri_token) or not token(self.ua_token):
            raise ValueError("Invalid arrival observation")


@dataclass(frozen=True)
class Completion:
    at_ms: int
    status: int | None
    request_bytes: int | None
    login_outcome: str

    def __post_init__(self):
        if not integer(self.at_ms):
            raise ValueError("Invalid completion time")
        if self.status is not None and not integer(self.status, 100, 599):
            raise ValueError("Invalid completion status")
        if self.request_bytes is not None and not integer(self.request_bytes, 1):
            raise ValueError("Invalid observed request length")
        if not isinstance(self.login_outcome, str) or self.login_outcome not in OUTCOMES:
            raise ValueError("Invalid login outcome")


@dataclass(frozen=True)
class Coverage:
    """True only for the exact completed window of this feature invocation.

    A collector must certify event-time completeness, loss and reset handling.
    Default False means unknown coverage, never a claim of empty traffic.
    """

    arrivals_10s: bool = False
    arrivals_60s: bool = False
    completions_60s: bool = False

    def __post_init__(self):
        if any(type(value) is not bool for value in vars(self).values()):
            raise ValueError("Invalid coverage flag")


def previous_window(cutoff_ms, width_ms):
    if not integer(cutoff_ms, 60000) or width_ms not in (10000, 60000):
        raise ValueError("Invalid window boundary")
    end = cutoff_ms // width_ms * width_ms
    return end - width_ms, end


def select_window(events, cutoff_ms, width_ms):
    start, end = previous_window(cutoff_ms, width_ms)
    return sorted((event for event in events if start <= event.at_ms < end), key=lambda event: event.at_ms)


def ua_changes(events):
    if not events or any(event.ua_token is None for event in events):
        return None
    # There is no authoritative order for distinct UA tokens at the same timestamp.
    for first, second in zip(events, events[1:]):
        if first.at_ms == second.at_ms and first.ua_token != second.ua_token:
            return None
    return sum(first.ua_token != second.ua_token for first, second in zip(events, events[1:]))


def features_at(cutoff_ms, arrivals, completions, coverage):
    """Compute reference features using only certified previous full windows.

    Caller must supply one group and ensure observation availability by cutoff,
    deduplication and consistent opaque tokens. Current/future events are ignored.
    """
    if not isinstance(coverage, Coverage):
        raise ValueError("Missing coverage contract")
    arrivals = tuple(arrivals)
    completions = tuple(completions)
    if any(not isinstance(event, Arrival) for event in arrivals):
        raise ValueError("Invalid arrival input")
    if any(not isinstance(event, Completion) for event in completions):
        raise ValueError("Invalid completion input")

    a10 = select_window(arrivals, cutoff_ms, 10000)
    a60 = select_window(arrivals, cutoff_ms, 60000)
    c60 = select_window(completions, cutoff_ms, 60000)
    result = dict.fromkeys(FEATURE_NAMES)

    if coverage.arrivals_10s:
        result["requests_per_10s"] = len(a10)
    if coverage.arrivals_60s:
        result["requests_per_60s"] = len(a60)
        intervals = [second.at_ms - first.at_ms for first, second in zip(a60, a60[1:])]
        if intervals:
            result["avg_interarrival_ms"] = fsum(intervals) / len(intervals)
        if len(intervals) >= 2:
            result["interarrival_std_ms"] = pstdev(intervals)
        if all(event.uri_token is not None for event in a60):
            result["unique_uri_count"] = len({event.uri_token for event in a60})
        result["user_agent_change_count"] = ua_changes(a60)

    if coverage.completions_60s:
        if c60 and all(event.status is not None for event in c60):
            result["http_4xx_ratio"] = sum(400 <= event.status < 500 for event in c60) / len(c60)
            result["http_5xx_ratio"] = sum(500 <= event.status < 600 for event in c60) / len(c60)
        if c60 and all(event.request_bytes is not None for event in c60):
            result["avg_request_size"] = fsum(event.request_bytes for event in c60) / len(c60)
        if all(event.login_outcome != "unknown" for event in c60):
            result["login_failure_count"] = sum(event.login_outcome == "sync_v3_failure" for event in c60)

    return result
