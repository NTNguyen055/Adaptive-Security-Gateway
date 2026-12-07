"""Bounded Group B live-control contract; no Docker, network or filesystem mutation."""

import ipaddress
import json
import math
import re
from collections import Counter

from e1_evidence import json_lines, safe_file
from safety_guards import require


CASES = (
    ("LIVE-01", "benign", 200, "none"),
    ("LIVE-02", "WAF-101", 403, "waf_sqli"),
    ("LIVE-03", "WAF-1021", 403, "waf_sqli"),
    ("LIVE-04", "WAF-117", 403, "waf_xss"),
    ("LIVE-05", "benign", 200, "none"),
)
PRIVACY_MARKER = "ASGLivePrivacy20261204"
REQUEST_ID = re.compile(r"[a-f0-9]{32}")
ACCESS_FIELDS = frozenset({
    "schema_version", "timestamp", "request_id", "method", "route_class", "status",
    "action", "reason", "risk_score", "risk_state", "decision_source",
    "request_time_seconds", "upstream_time_seconds", "ua_class",
})
AUDIT_FIELDS = frozenset({
    "schema_version", "timestamp", "request_id", "source_ip", "event", "route_class",
    "method", "action", "status", "risk_score", "ban_issued_by_event",
})
REPUTATION_FIELDS = frozenset({"risk", "legacy_ban", "authorized_ban", "manual_ban"})


def read_json(path):
    return json.loads(safe_file(path).read_text(encoding="utf-8"))


def valid_risk(value):
    return type(value) in (int, float) and math.isfinite(value) and 0 <= value <= 100


def valid_ip(value):
    try:
        return isinstance(value, str) and bool(ipaddress.ip_address(value))
    except ValueError:
        return False


def decision_counts(text):
    """Only the two bounded WAF terminal counters; reject duplicates or malformed values."""
    result = {}
    for line in text.splitlines():
        if not line.startswith("nginx_security_decisions_total{"):
            continue
        match = re.fullmatch(r"nginx_security_decisions_total\{([^}]*)\}\s+([0-9]+(?:\.0+)?)", line)
        require(match is not None, "live_metric_shape")
        labels = re.findall(r'([a-z_]+)="([a-z_]+)"', match[1])
        require(len(labels) == 2 and set(dict(labels)) == {"action", "reason"}
                and ",".join(f'{k}="{v}"' for k, v in labels) == match[1], "live_metric_labels")
        action, reason = dict(labels)["action"], dict(labels)["reason"]
        if action == "block" and reason in ("waf_sqli", "waf_xss"):
            require(reason not in result, "live_metric_duplicate")
            result[reason] = int(match[2].split(".")[0])
    return {reason: result.get(reason, 0) for reason in ("waf_sqli", "waf_xss")}


def behavior_counts(text):
    """Health checks can add 2xx observations; only WAF 4xx is exact in this lab."""
    series = {"arrivals": ("arrivals", {"route": "main"}),
              "2xx": ("completions", {"route": "main", "status_class": "2xx"}),
              "4xx": ("completions", {"route": "main", "status_class": "4xx"}),
              "size_samples": ("size_samples", {"route": "main"})}
    result = {name: 0 for name in (*series, "errors")}
    seen = set()
    for line in text.splitlines():
        if not line.startswith("nginx_behavior_"):
            continue
        match = re.fullmatch(r"nginx_behavior_([a-z_]+)_total\{([^}]*)\}\s+([0-9]+(?:\.0+)?)", line)
        require(match is not None, "live_behavior_metric_shape")
        metric, labels, value = match.groups()
        pairs = re.findall(r'([a-z_]+)="([a-z0-9_]+)"', labels)
        require(len(pairs) == len(dict(pairs)) and ",".join(f'{k}="{v}"' for k, v in pairs) == labels,
                "live_behavior_metric_labels")
        key = (metric, tuple(sorted(pairs)))
        require(key not in seen, "live_behavior_metric_duplicate")
        seen.add(key)
        count = int(value.split(".")[0])
        if metric == "observation_errors":
            result["errors"] += count
        for name, (expected_metric, expected_labels) in series.items():
            if metric == expected_metric and dict(pairs) == expected_labels:
                result[name] = count
    return result


def evaluate(folder, server_sha256, epoch):
    """Reconcile actual response IDs with closed telemetry, audit, metrics and Redis evidence."""
    rows = list(json_lines(folder / "live-responses.jsonl"))
    access = list(json_lines(folder / "security.v2.json.log"))
    audit = list(json_lines(folder / "security.events.json.log"))
    require(len(rows) == len(CASES), "live_case_count")
    require(all(set(r) == ACCESS_FIELDS and r["schema_version"] == 3 for r in access),
            "live_access_schema")
    require(all(set(r) == AUDIT_FIELDS and r["schema_version"] == 1 for r in audit),
            "live_audit_schema")
    for name in ("security.v2.json.log", "security.events.json.log",
                 "metrics-before.prom", "metrics-after.prom"):
        require(PRIVACY_MARKER not in safe_file(folder / name).read_text(encoding="utf-8"),
                "live_privacy_marker_exposed")
    counts = Counter(r["request_id"] for r in access)
    by_id = {r["request_id"]: r for r in access}
    audit_counts = Counter(r["request_id"] for r in audit)
    audit_by_id = {r["request_id"]: r for r in audit}
    request_ids = set()
    expected_audit = set()
    for row, (case_id, source_id, status, reason) in zip(rows, CASES):
        require(set(row) == {"case_id", "source_id", "status", "request_id",
                            "server_sha256", "tls_version"}, "live_response_schema")
        rid = row["request_id"]
        require(isinstance(rid, str) and REQUEST_ID.fullmatch(rid) is not None
                and rid not in request_ids, "live_response_identity")
        request_ids.add(rid)
        require(row["case_id"] == case_id and row["source_id"] == source_id
                and row["status"] == status and row["server_sha256"] == server_sha256
                and row["tls_version"] in ("TLSv1.2", "TLSv1.3"), "live_response_contract")
        require(counts[rid] == 1, "live_terminal_accounting")
        record = by_id[rid]
        require(record["status"] == status and record["reason"] == reason
                and record["method"] == "GET" and record["route_class"] == "main"
                and record["action"] == ("pass" if status == 200 else "block")
                and record["decision_source"] == "security_policy"
                and record["risk_state"] == "final" and valid_risk(record["risk_score"]),
                "live_terminal_contract")
        if status == 403:
            expected_audit.add(rid)
            require(
                record["upstream_time_seconds"] in ("", "-"),
                "live_block_reached_upstream",
            )
            require(audit_counts[rid] == 1, "live_audit_accounting")
            event = audit_by_id[rid]
            require(event["event"] == reason and event["status"] == 403
                    and event["action"] == "request_blocked" and event["method"] == "GET"
                    and event["route_class"] == "main" and event["ban_issued_by_event"] is False
                    and valid_ip(event["source_ip"]) and event["risk_score"] == record["risk_score"],
                    "live_audit_contract")
        else:
            timing = record["upstream_time_seconds"]

            require(
                isinstance(timing, str)
                and re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", timing) is not None,
                "live_benign_upstream_unverified",
            )
            require(audit_counts[rid] == 0, "live_benign_audit")
    require(set(audit_counts) == expected_audit, "live_unexpected_audit_event")
    metrics_before = safe_file(folder / "metrics-before.prom").read_text(encoding="utf-8")
    metrics_after = safe_file(folder / "metrics-after.prom").read_text(encoding="utf-8")
    before = decision_counts(metrics_before)
    after = decision_counts(metrics_after)
    delta = {reason: after[reason] - before[reason] for reason in before}
    require(delta == {"waf_sqli": 2, "waf_xss": 1}, "live_metric_delta")
    behavior_before = behavior_counts(metrics_before)
    behavior_after = behavior_counts(metrics_after)
    behavior = {key: behavior_after[key] - behavior_before[key] for key in behavior_before}
    require(behavior["arrivals"] >= 5 and behavior["2xx"] >= 2 and behavior["4xx"] == 3
            and behavior["size_samples"] >= 5 and behavior["errors"] == 0,
            "live_behavior_metric_delta")
    for phase in ("before", "after"):
        state = read_json(folder / f"reputation-{phase}.json")
        require(set(state) == {"redis_epoch", "counts"} and state["redis_epoch"] == epoch
                and set(state["counts"]) == REPUTATION_FIELDS
                and all(type(n) is int and n == 0 for n in state["counts"].values()),
                "live_reputation_contract")
    return {"kind": "waf_live_control_report", "accepted": True, "cases": 5,
            "benign_passed": 2, "sqli_blocked": 2, "xss_blocked": 1,
            "terminal_joined": 5, "audit_joined": 3, "metric_delta": delta,
            "privacy_schema_and_marker": "PASS", "persistent_reputation_keys": 0,
            "behavior_metric_delta": behavior,
            "workload_authorized": False}
