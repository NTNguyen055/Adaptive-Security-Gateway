"""Generate opt-in Grafana file provisioning. Never read or embed a real token."""
import json, os, re
from design import RULES

CONTACT = "ASG Telegram"
ROUTE = dict(receiver=CONTACT, group_by=["project", "service", "severity"],
             group_wait="30s", group_interval="5m", repeat_interval="4h")


OPERATIONS = {k: v for k, v in RULES.items() if k not in {"BlockBurst", "PredictionFailures"}}


def route_for(severity):
    return dict(ROUTE, repeat_interval="1h" if severity == "critical" else "4h")


def rule(name, spec):
    uid = spec["datasource"]
    # A failed health check has value 0. Count matching series, not their values.
    query = "count(" + spec["expr"] + ") or vector(0)"
    a = dict(refId="A", datasourceUid=uid, relativeTimeRange={"from": 600, "to": 0},
             model=dict(refId="A", expr=query, instant=True, range=False,
                        datasource=dict(type="prometheus", uid=uid), intervalMs=15000, maxDataPoints=40))
    b = dict(refId="B", datasourceUid="__expr__", relativeTimeRange={"from": 0, "to": 0},
             model=dict(refId="B", type="threshold", expression="A",
                        datasource=dict(type="__expr__", uid="__expr__"),
                        conditions=[dict(type="query", evaluator=dict(type="gt", params=[0]),
                                         operator=dict(type="and"), query=dict(params=["B"]),
                                         reducer=dict(type="last", params=[]))]))
    return dict(uid="asg-"+name.lower(), title=name, condition="B", data=[a, b],
                noDataState="KeepLast", execErrState="Error", labels=spec["labels"],
                annotations=spec["annotations"], notification_settings=route_for(spec["labels"]["severity"]), **{"for": spec["for"]})


def profile(chat):
    if not re.fullmatch(r"-?[1-9][0-9]*", chat):
        raise ValueError("Invalid recipient")
    receiver = dict(uid="asg-telegram", type="telegram", disableResolveMessage=False,
                    settings=dict(bottoken="$ASG_TELEGRAM_TOKEN", chatid=chat,
                                  parse_mode="None", message=MESSAGE))
    return dict(apiVersion=1, contactPoints=[dict(orgId=1, name=CONTACT, receivers=[receiver])],
                groups=[dict(orgId=1, name="asg-production", folder="ASG Alerts", interval="30s",
                             rules=[rule(k, v) for k, v in OPERATIONS.items()])])


MESSAGE = """ASG | {{ .GroupLabels.service }} | {{ .GroupLabels.severity }}
{{ range .Alerts.Firing }}FIRING: {{ .Labels.alertname }} - {{ .Annotations.summary }}
{{ end }}{{ range .Alerts.Resolved }}RESOLVED: {{ .Labels.alertname }}
{{ end }}"""


if __name__ == "__main__":
    print(json.dumps(profile(os.environ["ASG_TELEGRAM_CHAT"]), indent=2))
