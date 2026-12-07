"""Offline E2/E3 cohort accounting; no target, generator or execution authority."""

from collections import Counter, defaultdict
from datetime import datetime
import hashlib
import json

from e1_evidence import distribution, numeric
from safety_guards import ROUTES, require, validate_run_id
from waf_live_contract import ACCESS_FIELDS, REQUEST_ID, valid_risk


PHASES = ("before", "event", "recovery")
LABELS = {"legitimate": "benign", "abnormal": "abnormal"}
CELLS = {"E2-L", "E3-F", "E3-M-S", "E3-M-D"}
POLICY_REASONS = frozenset({
    "ip_blacklist_manual", "ip_blacklist_auto", "ip_blacklist_cached", "ip_blacklist",
    "waf_sqli", "waf_xss", "brute_force_attack", "jwt_alg_attack", "jwt_replay",
    "jwt_missing", "jwt_invalid", "rate_limit_hard", "rate_limit_burst",
    "redis_rate_exceeded", "bad_bot_scanner", "bad_bot_headless", "xff_spoof",
    "xff_chain_abuse", "xff_malformed", "xff_private_chain", "geo_block",
    "risk_limit", "risk_block",
})
ACTIONS = {"pass", "limit", "block", "reject", "unavailable", "not_evaluated"}
SLOT_FIELDS = {"slot_id", "phase", "cohort", "label", "route_id", "peer_group"}
EVENT_FIELDS = {"event", "run_id", "slot_id"}
END_FIELDS = {"end_ms", "outcome", "status", "request_id", "html",
              "marker_present", "duration_ms"}
# Parser limits only. These are NOT live attempt or resource authorizations.
MAX_SLOTS = 10000
MAX_TERMINALS = 20000


def bounded(rows, limit):
    result = []
    for row in rows:
        require(len(result) < limit and isinstance(row, dict), "load_record_budget_or_shape")
        result.append(row)
    return result


def integer(value):
    return type(value) is int and value >= 0


def valid_id(value):
    return isinstance(value, str) and REQUEST_ID.fullmatch(value) is not None


def slot_index(cell, slots):
    require(cell in CELLS, "load_cell")
    rows = bounded(slots, MAX_SLOTS)
    require(bool(rows), "load_empty_schedule")
    index = {}
    previous = -1
    for row in rows:
        require(set(row) == SLOT_FIELDS, "load_slot_schema")
        key = row["slot_id"]
        require(integer(key) and key == len(index), "load_slot_identity")
        phase, cohort = row["phase"], row["cohort"]
        require(phase in PHASES and cohort in LABELS, "load_phase_cohort")
        require(PHASES.index(phase) >= previous, "load_phase_order")
        previous = PHASES.index(phase)
        require(row["label"] == LABELS[cohort] and row["route_id"] in ROUTES,
                "load_label_route")
        require(row["peer_group"] in {"P1", "P2"}, "load_peer_group")
        require(cohort != "abnormal" or phase == "event", "load_abnormal_phase")
        if cell == "E2-L":
            require(cohort == "legitimate", "load_burst_label")
        if cell != "E3-M-D":
            require(row["peer_group"] == "P1", "load_shared_peer_plan")
        else:
            require(row["peer_group"] == ("P1" if cohort == "legitimate" else "P2"),
                    "load_distinct_peer_plan")
        index[key] = row.copy()
    require({r["phase"] for r in rows} == set(PHASES), "load_phase_missing")
    for phase in ("before", "recovery"):
        require(any(r["phase"] == phase and r["cohort"] == "legitimate" for r in rows),
                "load_legitimate_reference_missing")
    event_cohorts = {r["cohort"] for r in rows if r["phase"] == "event"}
    expected = {"legitimate"} if cell == "E2-L" else {"abnormal"}
    if cell in {"E3-M-S", "E3-M-D"}:
        expected.add("legitimate")
    require(event_cohorts == expected, "load_event_cohort_missing")
    return index


def collect_events(events, index, run_id, start_ms, end_ms):
    starts, ends, drops = {}, {}, set()
    for row in bounded(events, 2 * MAX_SLOTS):
        kind, key = row.get("event"), row.get("slot_id")
        require(row.get("run_id") == run_id and integer(key) and key in index,
                "load_event_identity")
        if kind == "attempt_start":
            require(set(row) == EVENT_FIELDS | {"start_ms"}, "load_start_schema")
            require(key not in starts and key not in drops, "load_duplicate_start")
            require(integer(row["start_ms"]) and start_ms <= row["start_ms"] <= end_ms,
                    "load_start_clock")
            starts[key] = row
        elif kind == "attempt_end":
            require(set(row) == EVENT_FIELDS | END_FIELDS, "load_end_schema")
            require(key not in ends, "load_duplicate_end")
            require(integer(row["end_ms"]) and start_ms <= row["end_ms"] <= end_ms,
                    "load_end_clock")
            http = row["outcome"] == "http"
            require(http or row["outcome"] == "transport", "load_outcome")
            status = row["status"]
            require((http and type(status) is int and 100 <= status <= 599) or
                    (not http and status is None), "load_status")
            require(type(row["html"]) is bool and type(row["marker_present"]) is bool,
                    "load_marker_flags")
            require(row["request_id"] is None or isinstance(row["request_id"], str),
                    "load_response_id_type")
            require(row["duration_ms"] is None or numeric(row["duration_ms"]),
                    "load_latency")
            if not http:
                require(row["request_id"] is None and not row["html"] and
                        not row["marker_present"], "load_transport_metadata")
            ends[key] = row
        elif kind == "dropped":
            require(set(row) == EVENT_FIELDS, "load_drop_schema")
            require(key not in starts and key not in drops, "load_duplicate_drop")
            drops.add(key)
        else:
            require(False, "load_event_kind")
    require(set(ends) <= set(starts), "load_orphan_end")
    require(all(ends[k]["end_ms"] >= starts[k]["start_ms"] for k in ends),
            "load_clock_order")
    return starts, ends, drops


def terminal_index(records, start_ms, end_ms):
    result = defaultdict(list)
    for row in bounded(records, MAX_TERMINALS):
        require(set(row) == ACCESS_FIELDS and row["schema_version"] == 3,
                "load_terminal_schema")
        require(valid_id(row["request_id"]), "load_terminal_id")
        require(type(row["status"]) is int and 100 <= row["status"] <= 599 and
                row["action"] in ACTIONS, "load_terminal_status_action")
        require(row["risk_state"] in {"final", "partial", "not_evaluated", "unavailable"},
                "load_risk_state")
        require(valid_risk(row["risk_score"]) if row["risk_state"] in {"final", "partial"}
                else row["risk_score"] is None, "load_risk_score")
        try:
            stamp = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
            require(stamp.tzinfo is not None, "load_terminal_timezone")
            ms = int(stamp.timestamp() * 1000)
        except (AttributeError, ValueError, OverflowError, OSError):
            require(False, "load_terminal_clock")
        # Nginx time_iso8601 has one-second resolution. The complete capture
        # must still be bounded and independently identified by the caller.
        require(start_ms // 1000 * 1000 <= ms <= end_ms, "load_terminal_outside_capture")
        result[row["request_id"]].append(row)
    return result


def classify(response, records, response_counts):
    rid = response["request_id"]
    if not valid_id(rid):
        return "unknown", "response_id_missing_or_invalid", None
    if response_counts[rid] != 1:
        return "unknown", "duplicate_response_id", None
    matches = records.get(rid, [])
    if len(matches) != 1:
        reason = "terminal_missing" if not matches else "duplicate_terminal_id"
        return "unknown", reason, None
    row = matches[0]
    if (row["status"] != response["status"] or row["method"] != "GET" or
            row["route_class"] != "main"):
        return "unknown", "terminal_contract_mismatch", None
    action, status = row["action"], row["status"]
    source, reason = row["decision_source"], row["reason"]
    if source == "security_policy":
        if action == "pass" and reason == "none":
            return "pass", "none", rid
        if ((action == "limit" and status == 429) or (action == "block" and status == 403)):
            if reason in POLICY_REASONS and row["upstream_time_seconds"] in ("", "-"):
                return action, reason, rid
    if action == "unavailable" and status == 503 and source in {
            "fault_guard", "login_accounting", "waf_inspection"}:
        return "unavailable", "infrastructure", rid
    if action == "reject" and source == "waf_inspection" and status in {400, 413, 415, 431}:
        return "reject", "inspection", rid
    if source in {"fault_guard", "login_accounting"} and (
            (action == "limit" and status == 429) or (action == "block" and status == 403)):
        return "unknown", "guard_denial_requires_review", rid
    return "unknown", "decision_unconfirmed", rid


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def reconcile(cell, run_id, slots, events, terminal_records, *, capture_start_ms, capture_end_ms):
    """Aggregate only; independent schedule and closed run capture are caller inputs.

    Does not verify actual peer identity, phase timing, native k6 counters,
    image/fixture identity, seal, recovery criteria or execution approval.
    """
    validate_run_id(run_id)
    require(integer(capture_start_ms) and integer(capture_end_ms) and
            0 < capture_start_ms < capture_end_ms, "load_capture_clock")
    index = slot_index(cell, slots)
    starts, ends, drops = collect_events(events, index, run_id, capture_start_ms, capture_end_ms)
    terminals = terminal_index(terminal_records, capture_start_ms, capture_end_ms)
    response_counts = Counter(r["request_id"] for r in ends.values()
                              if r["outcome"] == "http" and valid_id(r["request_id"]))
    groups = defaultdict(Counter)
    reasons = defaultdict(Counter)
    statuses = defaultdict(Counter)
    latencies = defaultdict(list)
    matched = set()
    for key, slot in index.items():
        group = (slot["phase"], slot["cohort"], slot["peer_group"])
        counts = groups[group]
        counts["scheduled"] += 1
        if key in drops:
            counts["dropped_observed"] += 1
        elif key not in starts:
            counts["unaccounted_slots"] += 1
        else:
            counts["started"] += 1
            if key not in ends:
                counts["unresolved"] += 1
                continue
            response = ends[key]
            if response["outcome"] == "transport":
                counts["transport"] += 1
                continue
            counts["http"] += 1
            statuses[group][str(response["status"])] += 1
            success = response["status"] == 200 and response["html"] and response["marker_present"]
            counts["contract_success" if success else "nonconforming_http"] += 1
            if success:
                if response["duration_ms"] is None:
                    counts["missing_success_latency"] += 1
                else:
                    latencies[group].append(response["duration_ms"])
            action, reason, rid = classify(response, terminals, response_counts)
            counts[action] += 1
            reasons[group][reason] += 1
            if rid is not None:
                counts["terminal_joined"] += 1
                matched.add(rid)
            else:
                counts["terminal_unjoined"] += 1
            if success and action in {"block", "limit", "reject", "unavailable"}:
                require(False, "load_conflicting_success_and_decision")
    reports = []
    fields = ("scheduled", "started", "dropped_observed", "unaccounted_slots", "unresolved",
              "transport", "http", "contract_success", "nonconforming_http", "pass", "limit",
              "block", "reject", "unavailable", "unknown", "missing_success_latency",
              "terminal_joined", "terminal_unjoined")
    ordered_groups = sorted(groups.items(), key=lambda item: (PHASES.index(item[0][0]), item[0][1:]))
    for group, counts in ordered_groups:
        phase, cohort, peer = group
        row = {field: counts[field] for field in fields}
        denial = counts["limit"] + counts["block"]
        row.update({"phase": phase, "cohort": cohort, "label": LABELS[cohort], "planned_peer_group": peer,
                    "status_counts": dict(statuses[group]), "decision_reasons": dict(reasons[group]),
                    "success_latency": distribution(latencies[group]),
                    "legitimate_success_ratio": ratio(counts["contract_success"], counts["scheduled"])
                    if cohort == "legitimate" else None,
                    "legitimate_policy_rejection_ratio": ratio(denial, counts["started"])
                    if cohort == "legitimate" else None,
                    "abnormal_mitigation_ratio": ratio(denial, counts["started"])
                    if cohort == "abnormal" else None})
        reports.append(row)
    schedule_bytes = json.dumps(list(index.values()), sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {"kind": "security_load_offline_accounting_candidate", "schema": 1, "cell": cell,
            "run_id": run_id, "schedule_sha256": hashlib.sha256(schedule_bytes).hexdigest(),
            "groups": reports, "unmatched_terminal_records": sum(len(rows) for rid, rows in terminals.items()
                                                                   if rid not in matched),
            "duplicate_terminal_ids": sum(len(rows) > 1 for rows in terminals.values()),
            "slot_accounting_complete": all(not r["unaccounted_slots"] and not r["unresolved"]
                                            for r in reports),
            "full_offered_load": all(not r["dropped_observed"] and not r["unaccounted_slots"] and
                                     not r["unresolved"] for r in reports),
            "http_correlation_complete": bool(response_counts) and
            all(not r["terminal_unjoined"] for r in reports),
            "http_decision_coverage_complete": bool(response_counts) and
            all(not r["unknown"] for r in reports),
            "topology_verified": False, "native_counters_verified": False,
            "experimental_validity": "pending_review", "workload_authorized": False}
