"""Offline E2/E3 window evaluation; neither a runner nor an admission API."""

from collections import Counter

from e1_evidence import distribution
from safety_guards import require, validate_run_id
from security_load_evidence import (
    PHASES, classify, collect_events, integer, slot_index, terminal_index, valid_id,
)
from security_load_plan import validate_candidate


WINDOW_MS = 20_000
MIN_MITIGATION_RATIO = 0.20
MIN_RECOVERY_LATENCY_MS = 100
RECOVERY_LATENCY_MULTIPLIER = 2
CONSECUTIVE_WINDOWS = 2


def validate_bounds(plan, bounds, capture_start_ms, capture_end_ms):
    """Require generator-reported phase boundaries in one mapped clock domain.

    The caller must prove clock mapping and provenance independently. Exact
    durations are part of this fixed-duration candidate, not inferred from logs.
    """
    require(integer(capture_start_ms) and integer(capture_end_ms) and
            0 < capture_start_ms < capture_end_ms, "window_capture_clock")
    require(isinstance(bounds, dict) and set(bounds) == set(PHASES), "window_phase_schema")
    previous = None
    for phase in PHASES:
        row = bounds[phase]
        require(isinstance(row, dict) and set(row) == {"start_ms", "end_ms"},
                "window_phase_schema")
        start, end = row["start_ms"], row["end_ms"]
        expected = plan["phase_bounds_ms"][phase]
        require(integer(start) and integer(end) and capture_start_ms <= start < end <= capture_end_ms,
                "window_phase_clock")
        require(end - start == expected["end_ms"] - expected["start_ms"], "window_phase_duration")
        require(previous is None or start == previous, "window_phase_continuity")
        previous = end


def summarize(keys, outcomes, start, end, *, completion_deadline, planned_starts):
    """Assign planned slots to windows; flag actual-start deviations explicitly."""
    counts = Counter()
    latency = []
    last_completion = None
    for key in keys:
        row = outcomes[key]
        counts["scheduled"] += 1
        counts[row["state"]] += 1
        if row["state"] not in {"dropped", "unaccounted"}:
            counts["started"] += 1
            if not start <= row["start_ms"] < end:
                counts["start_outside_window"] += 1
        if row["state"] in {"http", "transport"}:
            completion = row["end_ms"]
            last_completion = completion if last_completion is None else max(last_completion, completion)
            if completion > completion_deadline:
                counts["completion_after_horizon"] += 1
        if row["state"] != "http":
            continue
        counts[row["action"]] += 1
        if row["success"]:
            counts["contract_success"] += 1
            if row["duration_ms"] is None:
                counts["missing_success_latency"] += 1
            else:
                latency.append(row["duration_ms"])
    counts["unexpected_start_in_window"] = sum(
        start <= row["start_ms"] < end and not start <= planned_starts[key] < end
        for key, row in outcomes.items() if "start_ms" in row
    )
    fields = ("scheduled", "started", "http", "transport", "dropped", "unaccounted",
              "unresolved", "start_outside_window", "unexpected_start_in_window",
              "completion_after_horizon", "pass", "block",
              "limit", "reject", "unavailable", "unknown", "contract_success", "missing_success_latency")
    complete = bool(keys) and counts["http"] == len(keys) and not any(counts[name] for name in (
        "start_outside_window", "unexpected_start_in_window", "completion_after_horizon", "unknown",
    ))
    denial = counts["block"] + counts["limit"]
    return {**{key: counts[key] for key in fields}, "complete": complete,
            "success_latency": distribution(latency),
            "policy_mitigation_ratio": denial / counts["started"] if counts["started"] else None,
            "last_completion_ms": last_completion}


def window_series(plan, phase, cohort, bounds, outcomes, *, latency_limit=None):
    origin = bounds[phase]["start_ms"]
    horizon = bounds[phase]["end_ms"]
    offset_origin = plan["phase_bounds_ms"][phase]["start_ms"]
    timing = {row["slot_id"]: row["offset_ms"] for row in plan["timing"]}
    planned_starts = {key: bounds["before"]["start_ms"] + offset for key, offset in timing.items()}
    rows = []
    for start in range(origin, horizon, WINDOW_MS):
        end = min(start + WINDOW_MS, horizon)
        keys = [slot["slot_id"] for slot in plan["slots"]
                if slot["phase"] == phase and slot["cohort"] == cohort and
                start - origin <= timing[slot["slot_id"]] - offset_origin < end - origin]
        row = summarize(keys, outcomes, start, end, completion_deadline=horizon,
                        planned_starts=planned_starts)
        complete = row["complete"] and end - start == WINDOW_MS
        if phase == "recovery":
            eligible = (complete and latency_limit is not None
                        and row["missing_success_latency"] == 0)
            qualified = eligible and legitimate_success(row, latency_limit)
        else:
            eligible = complete
            qualified = eligible and row["policy_mitigation_ratio"] >= MIN_MITIGATION_RATIO
        last = row.pop("last_completion_ms")
        row.update({"window_start_ms": start - origin, "window_end_ms": end - origin,
                    "confirmation_ms": max(end, last or end) - origin,
                    "eligible": eligible, "qualified": qualified})
        rows.append(row)
    return rows


def legitimate_success(row, latency_limit=None):
    latency = row["success_latency"]
    return (row["complete"] and row["contract_success"] == row["scheduled"] == row["pass"]
            and row["missing_success_latency"] == 0 and latency["n"] == row["scheduled"]
            and (latency_limit is None or latency["p95_ms"] <= latency_limit))


def consecutive_result(windows, horizon_ms):
    streak = []
    for row in windows:
        if row["qualified"]:
            streak.append(row)
            if len(streak) == CONSECUTIVE_WINDOWS:
                return {"status": "observed", "first_window_start_ms": streak[0]["window_start_ms"],
                        "confirmation_ms": max(r["confirmation_ms"] for r in streak),
                        "observation_ms": horizon_ms}
        else:
            streak = []
    # Incomplete windows prevent a confident no-event conclusion.
    status = "right_censored" if windows and all(r["eligible"] for r in windows) else "not_evaluable"
    return {"status": status, "first_window_start_ms": None, "confirmation_ms": None,
            "observation_ms": horizon_ms}


def evaluate(plan, run_id, events, terminal_records, *, phase_bounds_ms,
             capture_start_ms, capture_end_ms):
    """Evaluate fixed, predeclared criteria on closed, independently scoped evidence.

    Caller must verify run seals, source/image/fixture identities, native counters,
    actual peers, clock mapping and phase-boundary provenance. No proof of any of
    those gates is produced here. No raw request IDs are exported.
    """
    design_sha = validate_candidate(plan)
    validate_run_id(run_id)
    validate_bounds(plan, phase_bounds_ms, capture_start_ms, capture_end_ms)
    slots = slot_index(plan["cell"], plan["slots"])
    starts, ends, drops = collect_events(events, slots, run_id, capture_start_ms, capture_end_ms)
    terminals = terminal_index(terminal_records, capture_start_ms, capture_end_ms)
    responses = Counter(r["request_id"] for r in ends.values()
                        if r["outcome"] == "http" and valid_id(r["request_id"]))
    outcomes = {}
    for key in slots:
        if key in drops or key not in starts:
            outcomes[key] = {"state": "dropped" if key in drops else "unaccounted"}
            continue
        row = {"state": "unresolved", "start_ms": starts[key]["start_ms"]}
        if key in ends:
            end = ends[key]
            row.update(state=end["outcome"], end_ms=end["end_ms"])
            if end["outcome"] == "http":
                action, _, _ = classify(end, terminals, responses)
                success = end["status"] == 200 and end["html"] and end["marker_present"]
                row.update(action=action, success=success, duration_ms=end["duration_ms"])
        outcomes[key] = row
    before = phase_bounds_ms["before"]
    event = phase_bounds_ms["event"]
    recovery = phase_bounds_ms["recovery"]
    baseline_keys = [key for key, slot in slots.items() if slot["phase"] == "before"]
    offsets = {row["slot_id"]: row["offset_ms"] for row in plan["timing"]}
    planned_starts = {key: before["start_ms"] + offset for key, offset in offsets.items()}
    baseline = summarize(baseline_keys, outcomes, before["start_ms"], before["end_ms"],
                         completion_deadline=before["end_ms"], planned_starts=planned_starts)
    baseline.pop("last_completion_ms")
    baseline_ok = legitimate_success(baseline)
    limit = max(MIN_RECOVERY_LATENCY_MS,
                RECOVERY_LATENCY_MULTIPLIER * baseline["success_latency"]["p95_ms"]) if baseline_ok else None
    recovery_windows = window_series(plan, "recovery", "legitimate", phase_bounds_ms,
                                     outcomes, latency_limit=limit)
    recovery_result = consecutive_result(recovery_windows, recovery["end_ms"] - recovery["start_ms"])
    event_keys = [key for key, slot in slots.items() if slot["cohort"] == "abnormal"]
    event_windows = []
    first = {"status": "not_applicable", "delay_ms": None, "observation_ms": None}
    sustained = {"status": "not_applicable", "confirmation_ms": None}
    if event_keys:
        event_windows = window_series(plan, "event", "abnormal", phase_bounds_ms, outcomes)
        horizon = event["end_ms"] - event["start_ms"]
        sustained = consecutive_result(event_windows, horizon)
        active = [outcomes[key] for key in event_keys if key in starts and
                  event["start_ms"] <= starts[key]["start_ms"] < event["end_ms"]]
        onset = min((r["start_ms"] for r in active), default=None)
        confirmed = [r["end_ms"] for r in active if r["state"] == "http" and
                     r["action"] in {"limit", "block"} and r["end_ms"] <= event["end_ms"]]
        if onset is not None:
            observed = event["end_ms"] - onset
            first = {"status": "observed" if confirmed else
                     ("right_censored" if all(r["eligible"] for r in event_windows) else "not_evaluable"),
                     "delay_ms": min(confirmed) - onset if confirmed else None,
                     "observation_ms": observed}
        else:
            first = {"status": "not_evaluable", "delay_ms": None, "observation_ms": None}
    # No absolute timestamps or request identifiers in the export.
    jitter = [abs(row["start_ms"] - before["start_ms"] - offsets[key]) for key, row in starts.items()]
    return {"kind": "security_load_window_review_candidate", "design_sha256": design_sha,
            "cell": plan["cell"], "repetition": plan["repetition"], "run_id": run_id,
            "before": baseline, "before_reference_eligible": baseline_ok,
            "recovery_latency_limit_ms": limit, "recovery_windows": recovery_windows,
            "recovery": recovery_result, "event_windows": event_windows,
            "first_mitigation": first, "sustained_mitigation": sustained,
            "max_absolute_start_jitter_ms": max(jitter, default=None),
            "clock_mapping_verified": False, "topology_verified": False,
            "native_counters_verified": False, "experimental_validity": "pending_review",
            "workload_authorized": False}
