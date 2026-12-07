"""Offline E1 outcome reconciliation; no HTTP, Docker actions or launch authorization."""

from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import stat

from main_plan import PHASE_SECONDS, VERSION, selected_pair
from safety_guards import MIB, require, validate_run_id


BENCHMARK_ROOT = Path(__file__).resolve().parents[1]
TRACE_SHA = "0ba37d5b8117bc568aa5b63d995c10e24801758d175bd78365e7915048a60579"
FIXTURE_SHA = "6f85ed0e3c21e4b76e4c6b5a565a4e91e2f6afde11031e460a381191fea4b2f7"
PHASES = {"warmup": 60, "measurement": 120}
TIMINGS = {"duration", "blocked", "connecting", "tls_handshaking", "sending", "waiting", "receiving"}
COMMON = {"schema", "run_id", "arm", "scenario", "cohort", "trace_version", "seed", "fixture_id",
          "label", "started_index", "planned_slot_id", "route_id", "method", "expected_status",
          "marker_contract", "event", "start_ms"}
TERMINAL = {"http_start_ms", "end_ms", "wall_ms", "outcome", "status", "observed_status", "error_code",
            "html", "marker_present", "contract_success", "protocol", "tls_version", "timings_ms"}
COUNTERS = {"http_reqs", "iterations", "dropped_iterations", "checks"}


def trace():
    raw = (BENCHMARK_ROOT / "k6/e1_schedule.json").read_bytes().replace(b"\r\n", b"\n")
    require(hashlib.sha256(raw).hexdigest() == TRACE_SHA, "schedule_changed")
    return json.loads(raw)


def safe_file(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and not getattr(info, "st_file_attributes", 0) & 0x400, "evidence_file_invalid")
    require(info.st_size < 128 * MIB, "evidence_budget")
    return path


def json_lines(path):
    """Do not silently discard malformed or truncated records."""
    with safe_file(path).open(encoding="utf-8") as handle:
        for line in handle:
            require(line.endswith("\n"), "unterminated_record")
            record = json.loads(line)
            require(isinstance(record, dict), "invalid_record")
            yield record


def numeric(value):
    return type(value) in (int, float) and 0 <= value <= 2**63 - 1 and math.isfinite(value)


def distribution(values):
    numbers = sorted(v for v in values if numeric(v))
    n = len(numbers)
    def rank(q):
        return numbers[math.ceil(q * n) - 1] if n else None
    return {"n": n, "mean_ms": sum(numbers) / n if n else None,
            "p50_ms": rank(.50), "p95_ms": rank(.95), "p99_ms": rank(.99),
            "max_ms": numbers[-1] if n else None, "p95_low_resolution": n < 20,
            "p99_low_resolution": n < 100, "estimator": "nearest_rank"}


def validate_record(row, arm, run_id, schedule):
    event = row.get("event")
    require(event in {"attempt_start", "attempt_end"}, "unknown_attempt_event")
    require(set(row) == COMMON | ({"scenario_start_ms"} if event == "attempt_start" else TERMINAL),
            "attempt_schema_mismatch")
    phase, index = row["cohort"], row["started_index"]
    require(phase in PHASES and type(index) is int and 0 <= index < len(schedule[phase]), "attempt_index")
    route = schedule[phase][index]
    expected = {"schema": 1, "run_id": run_id, "arm": arm, "scenario": "E1",
                "trace_version": schedule["version"], "seed": schedule["seed"], "fixture_id": "asg-synthetic-v1",
                "label": "benign", "planned_slot_id": None, "route_id": route, "method": "GET",
                "expected_status": 200, "marker_contract": route + "-v1"}
    require(all(row[k] == v for k, v in expected.items()), "attempt_identity_mismatch")
    require(type(row["start_ms"]) is int and row["start_ms"] > 0, "attempt_clock")
    if event == "attempt_start":
        require(type(row["scenario_start_ms"]) is int and row["scenario_start_ms"] > 0, "scenario_clock")
    else:
        require(row["outcome"] in {"http", "transport"}, "attempt_outcome")
        http = row["outcome"] == "http"
        status = row["status"]
        require((http and type(status) is int and 100 <= status <= 599) or
                (not http and status is None), "attempt_status")
        require(all(type(row[k]) is bool for k in ("html", "marker_present", "contract_success")),
                "attempt_flags")
        require(row["contract_success"] == (http and status == 200 and row["html"] and row["marker_present"]),
                "success_contract_mismatch")
        require(row["protocol"] in (None, "HTTP/1.0", "HTTP/1.1", "HTTP/2.0") and
                row["tls_version"] in (None, "tls1.0", "tls1.1", "tls1.2", "tls1.3"), "transport_metadata")
        for k in ("observed_status", "error_code"):
            require(row[k] is None or (type(row[k]) is int and 0 <= row[k] <= 100000), "numeric_metadata")
        require(all(type(row[k]) is int for k in ("http_start_ms", "end_ms")), "attempt_clock")
        require(row["http_start_ms"] >= row["start_ms"], "attempt_clock")
        elapsed = row["end_ms"] - row["http_start_ms"]
        require(row["wall_ms"] == (elapsed if elapsed >= 0 else None), "wall_time_mismatch")
        timings = row["timings_ms"]
        require(isinstance(timings, dict) and set(timings) == TIMINGS and
                all(v is None or numeric(v) for v in timings.values()), "timing_schema")
    return phase, index


def collect_attempts(events, arm, run_id, *, schedule=None):
    require(arm in ("A", "B"), "invalid_arm")
    validate_run_id(run_id)
    schedule = trace() if schedule is None else schedule
    starts, ends = {}, {}
    header = None
    for row in events:
        if row.get("event") == "schedule":
            # setup() emits the full schedule object, not just its version string.
            expected = {"event": "schedule", "run_id": run_id, "arm": arm, "trace": schedule,
                        "fixture_id": "asg-synthetic-v1", "fixture_sha256": FIXTURE_SHA,
                        "label": "benign", "schema": 1}
            require(header is None and json.dumps(row, sort_keys=True) == json.dumps(expected, sort_keys=True),
                    "schedule_header_mismatch")
            header = row
            continue
        key = validate_record(row, arm, run_id, schedule)
        target = starts if row["event"] == "attempt_start" else ends
        require(key not in target, "duplicate_attempt_record")
        target[key] = row
    require(header is not None, "schedule_header_missing")
    require(set(ends) <= set(starts), "orphan_terminal_record")
    for key, end in ends.items():
        require(all(end[k] == starts[key][k] for k in COMMON - {"event"}), "attempt_pair_mismatch")
    return starts, ends


def metric_counts(points, arm, run_id, *, version="E1-MAIN-v1"):
    totals = {phase: Counter() for phase in PHASES}
    for row in points:
        require(row.get("type") in {"Metric", "Point"}, "unknown_metric_record")
        if row["type"] != "Point" or row.get("metric") not in COUNTERS:
            continue
        data = row["data"]
        tags = data["tags"]
        require(isinstance(tags, dict) and tags.get("scenario") in PHASES and tags.get("arm") == arm
                and tags.get("run_id") == run_id and tags.get("trace") == version, "metric_identity")
        value = data["value"]
        require(numeric(value) and value == int(value), "counter_value")
        metric = row["metric"]
        if metric == "checks":
            require(value in (0, 1) and tags.get("check") == "route_contract", "check_identity")
            totals[tags["scenario"]]["checks_passed"] += int(value)
            value = 1
        totals[tags["scenario"]][metric] += int(value)
    return totals


def summarize_phase(phase, starts, ends, counters, *, scheduled=None):
    n = PHASES[phase] if scheduled is None else scheduled
    seconds = PHASE_SECONDS[phase]
    started = [r for (p, _), r in starts.items() if p == phase]
    terminal = [r for (p, _), r in ends.items() if p == phase]
    http = [r for r in terminal if r["outcome"] == "http"]
    success = [r for r in http if r["contract_success"]]
    transport = [r for r in terminal if r["outcome"] == "transport"]
    drop = counters["dropped_iterations"]
    unresolved = len(started) - len(terminal)
    gap = n - len(started) - drop
    issues = []
    if gap:
        issues.append("scheduler_accounting_mismatch")
    if unresolved:
        issues.append("unresolved_attempts")
    if counters["http_reqs"] != len(terminal) or counters["iterations"] != len(terminal):
        issues.append("native_counter_mismatch")
    if counters["checks"] != len(terminal) or counters["checks_passed"] != len(success):
        issues.append("native_check_mismatch")
    if any(r["protocol"] != "HTTP/1.1" for r in http):
        issues.append("unexpected_http_protocol")
    if any(r["wall_ms"] is None or r["timings_ms"]["duration"] is None for r in http):
        issues.append("missing_http_latency")
    def stats(rows):
        return {"http_duration": distribution(r["timings_ms"]["duration"] for r in rows),
                "wall": distribution(r["wall_ms"] for r in rows)}
    return {"scheduled": n, "started": len(started), "dropped_observed": drop,
            "unaccounted_slots": gap, "http": len(http), "transport": len(transport),
            "unresolved": unresolved, "successful": len(success), "nonconforming_http": len(http)-len(success),
            "offered_rps": n/seconds, "started_rps": len(started)/seconds,
            "http_rps": len(http)/seconds, "goodput_rps": len(success)/seconds,
            "offered_success_ratio": len(success)/n,
            "started_success_ratio": len(success)/len(started) if started else None,
            "drop_ratio_observed": drop/n, "transport_ratio": len(transport)/len(started) if started else None,
            "unresolved_ratio": unresolved/len(started) if started else None,
            "status_counts": dict(Counter(str(r["status"]) for r in http)),
            "started_route_counts": dict(Counter(r["route_id"] for r in started)),
            "native_counters": dict(counters), "successful_latency": stats(success),
            "complete_http_latency": stats(http), "transport_latency": stats(transport),
            "successful_latency_by_route": {route: stats([r for r in success if r["route_id"] == route])
                                            for route in ("R01", "R02", "R03")},
            "accounting_issues": issues, "full_offered_load": not issues and drop == 0 and len(started) == n}


def reconcile(events, points, arm, run_id, *, exit_code):
    """Candidate client evidence only; not experiment validity or authorization."""
    starts, ends = collect_attempts(events, arm, run_id)
    counts = metric_counts(points, arm, run_id)
    phases = {p: summarize_phase(p, starts, ends, counts[p]) for p in PHASES}
    return {"schema": 1, "kind": "client_accounting_candidate", "arm": arm, "run_id": run_id,
            "generator_exit_code": exit_code, "schedule_sha256": TRACE_SHA, "fixture_sha256": FIXTURE_SHA,
            "phases": phases, "client_accounting_complete": exit_code == 0 and
            all(not p["accounting_issues"] for p in phases.values()),
            "intended_load_delivered": exit_code == 0 and all(p["full_offered_load"] for p in phases.values()),
            "experiment_validity": "not_evaluated", "workload_authorized": False}


def reconcile_main(events, points, arm, run_id, *, pair_id, exit_code):
    """Offline main accounting bound to a predeclared pair, not an execution API."""
    pair = selected_pair(pair_id)
    schedule = pair["schedule"]
    starts, ends = collect_attempts(events, arm, run_id, schedule=schedule)
    counts = metric_counts(points, arm, run_id, version=VERSION)
    phases = {phase: summarize_phase(phase, starts, ends, counts[phase],
                                    scheduled=len(schedule[phase])) for phase in PHASES}
    return {"schema": 1, "kind": "main_client_accounting_candidate", "arm": arm,
            "run_id": run_id, "pair_id": pair_id, "level": pair["level"],
            "seed": schedule["seed"], "generator_exit_code": exit_code,
            "schedule_sha256": pair["schedule_sha256"], "fixture_sha256": FIXTURE_SHA,
            "phases": phases, "client_accounting_complete": exit_code == 0 and
            all(not p["accounting_issues"] for p in phases.values()),
            "intended_load_delivered": exit_code == 0 and
            all(p["full_offered_load"] for p in phases.values()),
            "experiment_validity": "not_evaluated", "workload_authorized": False}
