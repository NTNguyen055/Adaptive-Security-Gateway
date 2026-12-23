"""Contracts for 03.12 and 01.8. No Grafana writes or notification routes."""
from datetime import datetime, timezone
import json
import sys

if __package__:
    from .events import REASONS
else:
    from events import REASONS

UIDS = {"asg-security-overview", "asg-traffic-performance", "asg-rule-based-detections",
        "asg-ml-adaptive-detections", "asg-infrastructure-services"}
ACTIONS = {key[0] for key in REASONS}
ALL_REASONS = set().union(*REASONS.values())
SERVICES = {"gateway", "django", "redis", "mysql", "ml", "website", "host", "monitoring"}
GROUPS = {
    "bad_bot": {"bad_bot_scanner", "bad_bot_headless"},
    "brute_force": {"brute_force_attack"},
    "ip_blacklist": {v for v in ALL_REASONS if v.startswith("ip_blacklist")},
    "sql_injection": {"waf_sqli"}, "xss": {"waf_xss"}, "geo": {"geo_block"},
}


def event_target(action=None, reason=None):
    expr = '{service_name="asg-gateway",schema="security_v3"} | json'
    if action is not None:
        if action not in ACTIONS:
            raise ValueError("Unknown action")
        expr += f' | action="{action}"'
    if reason is not None:
        choices = GROUPS.get(reason, {reason})
        if not choices or not choices <= ALL_REASONS:
            raise ValueError("Unknown reason")
        expr += ' | reason=~"^(' + "|".join(sorted(choices)) + ')$"'
    return dict(refId="A", datasource={"type": "loki", "uid": "asg-events"},
                expr=expr, queryType="range", direction="backward", maxLines=50)


def alert_options():
    return dict(alertInstanceLabelFilter='{project="asg"}', dashboardAlerts=False,
                maxItems=20, sortOrder=1, showInstances=True, showOptions="current",
                stateFilter=dict(firing=True, pending=True, noData=True, error=True, normal=False))


def alert_panel(report):
    """Panel body for P1.3. Use only a freshly verified inventory, never a saved green state."""
    state = report.get("status")
    if state in ("Active alerts", "No active alerts"):
        return dict(type="alertlist", title="Active Alerts", options=alert_options())
    message = "Not configured" if state == "Not configured" else "Unknown"
    return dict(type="text", title="Active Alerts", options={"mode": "markdown", "content": message})


def readiness(payload, now=None):
    """Summarize a Grafana rules API response without printing rule or instance content."""
    now = now or datetime.now(timezone.utc)
    result = {"status": "Unknown", "configured": 0, "active": 0, "invalid": 0}
    try:
        if payload["status"] != "success":
            return result
        groups = payload["data"]["groups"]
        if not isinstance(groups, list):
            return result
        for group in groups:
            if not isinstance(group["rules"], list):
                return result
            for rule in group["rules"]:
                labels = rule.get("labels") or {}
                if labels.get("project") != "asg" or rule.get("type") == "recording":
                    continue
                result["configured"] += 1
                annotations = rule.get("annotations") or {}
                state = rule.get("state")
                if state in ("firing", "pending", "alerting"):
                    result["active"] += 1
                evaluated = datetime.fromisoformat(rule["lastEvaluation"].replace("Z", "+00:00"))
                panel = str(annotations.get("__panelId__", ""))
                if (labels.get("service") not in SERVICES or int(group["interval"]) <= 0
                        or labels.get("severity") not in ("warning", "critical")
                        or annotations.get("__dashboardUid__") not in UIDS
                        or not panel.isdecimal() or int(panel) < 1
                        or rule.get("health") != "ok" or rule.get("isPaused")
                        or state not in ("inactive", "firing", "pending", "alerting")
                        or not 0 <= (now - evaluated).total_seconds() <= 3 * int(group["interval"])):
                    result["invalid"] += 1
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
        return result
    if not result["configured"]:
        result["status"] = "Not configured"
    elif result["active"]:
        result["status"] = "Active alerts"
    elif not result["invalid"]:
        result["status"] = "No active alerts"
    return result


if __name__ == "__main__":
    try:
        report = readiness(json.load(sys.stdin))
    except (ValueError, RecursionError):
        report = readiness({})
    print(json.dumps(report))
    if report["status"] == "Unknown" or report["invalid"]:
        sys.exit(1)
