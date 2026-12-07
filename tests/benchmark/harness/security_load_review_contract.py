"""Offline review primitives for prospective benign benchmark evidence.

No Docker, network, workload admission, or archive mutation.
"""

import os
import re
from pathlib import Path

from e1_evidence import safe_file
from safety_guards import require
from security_load_plan import PHASES, validate_candidate


VERSION = "ASG-OFFLINE-REVIEW-v2"
COUNTERS = {
    "arrivals": ("nginx_behavior_arrivals_total", {"route": "main"}),
    "2xx": ("nginx_behavior_completions_total", {"route": "main", "status_class": "2xx"}),
    "4xx": ("nginx_behavior_completions_total", {"route": "main", "status_class": "4xx"}),
    "size_samples": ("nginx_behavior_size_samples_total", {"route": "main"}),
    "waf_sqli": ("nginx_security_decisions_total", {"action": "block", "reason": "waf_sqli"}),
    "waf_xss": ("nginx_security_decisions_total", {"action": "block", "reason": "waf_xss"}),
}
ERROR_FAMILY = "nginx_behavior_observation_errors_total"
FAMILIES = {name for name, _ in COUNTERS.values()} | {ERROR_FAMILY}
LINE = re.compile(r"([a-z_]+)\{([^}]*)\}\s+([0-9]+(?:\.0+)?)")
LABEL = re.compile(r'([a-z_]+)="([a-z0-9_]+)"')


def state(value):
    return {"state": "ABSENT" if value is None else
            "PRESENT_ZERO" if value == 0 else "PRESENT_NONZERO", "value": value}


def snapshot(text):
    """Read the bounded ASG exposition subset; never default absent series to zero."""
    require(isinstance(text, str) and len(text) <= 1024 * 1024, "review_metric_budget")
    found = {}
    for line in text.splitlines():
        if not any(line.startswith(name + "{") or line.startswith(name + " ")
                   or line == name for name in FAMILIES):
            continue
        match = LINE.fullmatch(line)
        require(match is not None, "review_metric_shape")
        name, raw_labels, raw_value = match.groups()
        pairs = LABEL.findall(raw_labels)
        require(len(pairs) == len(dict(pairs)) and
                ",".join(f'{k}="{v}"' for k, v in pairs) == raw_labels, "review_metric_labels")
        key = (name, tuple(sorted(pairs)))
        require(key not in found, "review_metric_duplicate")
        found[key] = int(raw_value.split(".")[0])
    return found


def compare_metrics(before, after):
    """Numeric deltas only for matching present series; resets are not deltas."""
    a, b = snapshot(before), snapshot(after)
    rows = {}
    for key, (family, labels) in COUNTERS.items():
        identity = (family, tuple(sorted(labels.items())))
        first, last = a.get(identity), b.get(identity)
        valid = first is not None and last is not None and last >= first
        reason = ("ABSENT_ENDPOINT" if first is None or last is None else
                  "COUNTER_DECREASE" if last < first else "OBSERVED_PAIR")
        rows[key] = {"before": state(first), "after": state(last),
                     "delta": last - first if valid else None, "reason": reason}
    errors_a = {k: v for k, v in a.items() if k[0] == ERROR_FAMILY}
    errors_b = {k: v for k, v in b.items() if k[0] == ERROR_FAMILY}
    # A family sum is comparable only when both label sets are present and identical.
    comparable = bool(errors_a) and errors_a.keys() == errors_b.keys()
    comparable = comparable and all(errors_b[k] >= v for k, v in errors_a.items())
    rows["errors"] = {"before": state(sum(errors_a.values()) if errors_a else None),
                      "after": state(sum(errors_b.values()) if errors_b else None),
                      "delta": sum(errors_b.values()) - sum(errors_a.values()) if comparable else None,
                      "reason": "OBSERVED_PAIR" if comparable else "FAMILY_NOT_COMPARABLE"}
    return {"version": VERSION, "counters": rows, "epoch_verified": False,
            "workload_authorized": False}


def audit_inventory(folder):
    """Classify artifact presence without reading or exporting any raw audit content."""
    path = Path(folder) / "security.events.json.log"
    if not os.path.lexists(path):
        return {"state": "ABSENT", "bytes": None, "audit_verified": False}
    size = safe_file(path).stat().st_size
    return {"state": "EMPTY" if size == 0 else "PRESENT", "bytes": size, "audit_verified": False}


def clock_review(plan, origins, starts, *, capture_start_ms, capture_end_ms):
    """Separate nominal-window assignment from exact-origin validation.

    Inputs must already have been authenticated and reconciled by the caller.
    Output is diagnostic, not a timing acceptance or an execution gate.
    """
    validate_candidate(plan)
    require(plan["cell"] == "E2-L", "review_benign_only")
    require(set(origins) == set(PHASES) and all(type(t) is int for t in origins.values()),
            "review_origin_schema")
    base = origins["before"]
    require(type(capture_start_ms) is int and type(capture_end_ms) is int and
            0 < capture_start_ms <= base < capture_end_ms, "review_capture_bounds")
    require(all(capture_start_ms <= t <= capture_end_ms for t in origins.values()) and
            origins["before"] < origins["event"] < origins["recovery"], "review_origin_order")
    slots = {slot["slot_id"]: slot for slot in plan["slots"]}
    require(isinstance(starts, dict) and all(type(k) is int and k in slots for k in starts),
            "review_start_identity")
    require(all(type(t) is int and capture_start_ms <= t <= capture_end_ms for t in starts.values()),
            "review_start_clock")
    bounds = {phase: {k: base + v for k, v in plan["phase_bounds_ms"][phase].items()}
              for phase in PHASES}
    phases = {}
    for phase in PHASES:
        start, end = bounds[phase]["start_ms"], bounds[phase]["end_ms"]
        keys = {k for k, slot in slots.items() if slot["phase"] == phase}
        actual = {k for k, t in starts.items() if start <= t < end}
        phases[phase] = {"nominal_start_ms": start, "nominal_end_ms": end,
                         "observed_origin_ms": origins[phase], "origin_delta_ms": origins[phase] - start,
                         "planned": len(keys), "started": len(keys & starts.keys()),
                         "started_outside_nominal_phase": len((keys & starts.keys()) - actual),
                         "unexpected_starts_inside_nominal_phase": len(actual - keys)}
    return {"version": VERSION, "phases": phases,
            "exact_origin_mapping": all(p["origin_delta_ms"] == 0 for p in phases.values()),
            "capture_covers_nominal_horizon": bounds["recovery"]["end_ms"] <= capture_end_ms,
            "all_slots_started": set(starts) == set(slots),
            "clock_provenance_verified": False, "temporal_recovery_verified": False,
            "workload_authorized": False}
