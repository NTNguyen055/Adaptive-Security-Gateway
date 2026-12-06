"""Offline bridge for E2/E3 native accounting and scientific review.

No subprocess, Docker, network, scheduler or live execution authority. The caller
must independently verify closed capture, native producer identity, seals, clock
mapping and actual topology. Do not synthesize native records from client events.
"""

from collections import Counter

from safety_guards import require, validate_run_id
from security_load_evidence import PHASES, bounded, reconcile
from security_load_plan import validate_candidate
from security_load_windows import evaluate


COUNTERS = ("iterations", "http_reqs", "dropped_iterations")
MAX_POINTS = 100_000


def native_counts(points, run_id, design_sha):
    """Read k6 Point records; future producer must set these fixed identity tags.

    Count only raw unit Counter increments. Unrelated metric points are ignored.
    Native drops are phase counts, never evidence of a particular dropped slot.
    """
    counts = {phase: Counter() for phase in PHASES}
    for row in bounded(points, MAX_POINTS):
        require(row.get("type") in {"Point", "Metric"}, "load_native_record_type")
        if row["type"] != "Point" or row.get("metric") not in COUNTERS:
            continue
        data = row.get("data")
        require(isinstance(data, dict), "load_native_data")
        tags = data.get("tags")
        require(isinstance(tags, dict), "load_native_tags")
        phase = tags.get("scenario")
        require(phase in PHASES and tags.get("run_id") == run_id and
                tags.get("design_sha256") == design_sha and tags.get("arm") == "B",
                "load_native_identity")
        value = data.get("value")
        require(type(value) in (int, float) and value == 1, "load_native_increment")
        counts[phase][row["metric"]] += 1
    return {phase: {name: values[name] for name in COUNTERS}
            for phase, values in counts.items()}


def compare_counts(groups, native):
    """Keep native count consistency distinct from complete load delivery."""
    result = {}
    for phase in PHASES:
        totals = Counter()
        for group in groups:
            if group["phase"] == phase:
                totals.update({name: group[name] for name in (
                    "scheduled", "started", "http", "transport", "unresolved",
                    "dropped_observed", "unaccounted_slots",
                )})
        completed = totals["http"] + totals["transport"]
        count = native[phase]
        issues = []
        if count["iterations"] != completed:
            issues.append("iteration_count_mismatch")
        if count["http_reqs"] != completed:
            issues.append("http_request_count_mismatch")
        if count["dropped_iterations"] != totals["dropped_observed"]:
            issues.append("drop_count_or_slot_attribution_unverified")
        if totals["scheduled"] != totals["started"] + count["dropped_iterations"]:
            issues.append("offered_count_mismatch")
        if totals["unresolved"]:
            issues.append("unresolved_attempts")
        if totals["unaccounted_slots"]:
            issues.append("unaccounted_slots")
        result[phase] = {"client": dict(totals), "native": count, "issues": issues,
                         "counts_consistent": not issues}
    return result


def replay(plan, run_id, events, terminal_records, points, *, phase_bounds_ms,
           capture_start_ms, capture_end_ms, generator_exit_code):
    """Produce a minimized candidate; adverse HTTP outcomes remain observations."""
    design_sha = validate_candidate(plan)
    validate_run_id(run_id)
    require(type(generator_exit_code) is int, "load_generator_exit_code")
    # Reuse identical materialized inputs for both evaluators (including iterators).
    events = bounded(events, 2 * plan["planned_attempts"])
    terminal_records = bounded(terminal_records, 20_000)
    capture = {"capture_start_ms": capture_start_ms, "capture_end_ms": capture_end_ms}
    accounting = reconcile(plan["cell"], run_id, plan["slots"], events, terminal_records, **capture)
    windows = evaluate(plan, run_id, events, terminal_records,
                       phase_bounds_ms=phase_bounds_ms, **capture)
    require(accounting["schedule_sha256"] == plan["slot_sha256"], "load_replay_schedule")
    native = compare_counts(accounting["groups"], native_counts(points, run_id, design_sha))
    consistent = all(row["counts_consistent"] for row in native.values())
    complete = (generator_exit_code == 0 and consistent and accounting["full_offered_load"])
    # These are arithmetic observations, NOT claims about native source provenance.
    return {"kind": "security_load_replay_candidate", "design_sha256": design_sha,
            "cell": plan["cell"], "repetition": plan["repetition"], "run_id": run_id,
            "generator_exit_code": generator_exit_code, "accounting": accounting,
            "windows": windows, "native_comparison": native,
            "native_count_consistency": consistent, "full_load_candidate": complete,
            "decision_coverage_complete": accounting["http_decision_coverage_complete"],
            "native_source_verified": False, "clock_mapping_verified": False,
            "topology_verified": False, "runtime_ownership_verified": False,
            "experimental_validity": "pending_review", "workload_authorized": False}
