"""Offline rule design. No provisioning or notification side effects."""
import json

PAGES = ["asg-security-overview", "asg-traffic-performance", "asg-rule-based-detections",
         "asg-ml-adaptive-detections", "asg-infrastructure-services"]
RULES = {}
JOB = 'job="adaptive_security_gateway"'
UP = 'up{' + JOB + '}'
LIVE = f'({UP} == 1 and (time() - timestamp({UP}) < 45))'
WEB = 'asg:website:health{job="asg_health"}'
SERVICES = 'asg:service:health{job="asg_health"}'


def add(name, expr, minutes, service, page, panel, summary, critical=False, source="health"):
    RULES[name] = dict(datasource="asg-" + source, alert=name, expr=expr, **{"for": f"{minutes}m"},
                       labels=dict(project="asg", service=service, severity="critical" if critical else "warning"),
                       annotations=dict(__dashboardUid__=PAGES[page-1], __panelId__=str(panel), summary=summary))


add("WebsiteDown", WEB + " == 0", 3, "website", 1, 1, "Public health check failed. Check HTTPS and dependencies.", True, "website")
add("ProbeMissing", f"absent({WEB})", 3, "monitoring", 1, 1, "Check probe freshness and delivery.", source="website")
add("GatewayScrapeLost", f"absent({LIVE})", 2, "monitoring", 5, 10, "Check the gateway scrape and target.", source="prometheus")
add("HealthIncomplete", f"absent({SERVICES}) or count({SERVICES}) < 5 or min({SERVICES}) < 0",
    5, "monitoring", 5, 1, "Check collector freshness and unknown services.")
for service in ("gateway", "django", "mysql", "redis", "ml"):
    add(service.title()+"Down", SERVICES[:-1] + f',service="{service}"}} == 0', 3,
        service, 5, 1, f"Check {service} health and recent deployments.", service in ("gateway", "django", "mysql"))
for metric, limit, minutes, panel in [("cpu", 85, 10, 2), ("memory", 85, 10, 3), ("disk_used", 80, 15, 4)]:
    add(metric.title().replace("_", "")+"High", f'asg:host:{metric}_percent{{job="asg_health"}} >= {limit}',
        minutes, "host", 5, panel, f"Inspect {metric} usage above {limit}%.")


def total(metric, labels=""):
    return f"sum(increase({metric}{{{JOB}{labels}}}[10m]))"


def traffic(name, condition, service, page, panel, summary):
    add(name, f"({condition}) and on() {LIVE} and on() (sum_over_time({UP}[10m]) >= 36)",
        2, service, page, panel, summary, source="prometheus")


app = ',traffic_class="application"'
requests = total("asg_http_requests_total", app)
errors = total("asg_http_requests_total", app + ',status=~"5.."')
traffic("ServerErrors", f"{errors} >= 5 and {errors} / ({requests} >= 20) >= 0.05",
        "gateway", 2, 4, "Check application 5xx and upstream status.")
blocks = total("nginx_security_decisions_total", ',action="block"')
traffic("BlockBurst", f"{blocks} >= 20", "gateway", 3, 10, "Review block reasons and security events.")
calls = total("asg_ml_predict_total")
failed = total("asg_ml_predict_total", ',result=~"timeout|transport_error|http_error|invalid_response"')
traffic("PredictionFailures", f"{failed} >= 5 and {failed} / ({calls} >= 20) >= 0.20",
        "ml", 4, 108, "Check prediction errors and timeouts.")


if __name__ == "__main__":
    print(json.dumps(list(RULES.values()), indent=2))
