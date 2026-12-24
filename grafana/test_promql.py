"""Evaluate provisioned queries with promtool in an offline container."""
import json
import subprocess
from generate import dashboards, series, HTTP, SEC, ML, APP, UP

panels = {}
checks = []


def render(expr, duration="1m", seconds=60):
    return expr.replace("$__range_s", str(seconds)).replace("$__range", duration)


for path, spec in dashboards():
    assert json.loads(path.read_text(encoding="utf-8")) == spec
optional = list(dashboards(["health", "website", "events"], {"status": "Active alerts"}))
queries = {}
for path, spec in optional:
    for panel in spec["panels"] + [p for row in spec["panels"] for p in row.get("panels", [])]:
        for target in panel.get("targets", []):
            if target["datasource"]["type"] != "prometheus":
                continue
            expr = render(target["expr"])
            assert "or vector(0)" not in expr and "job=" in expr
            assert target["instant"] == (panel["type"] != "timeseries")
            panels.setdefault(panel["title"], target["expr"])
            queries[panel["title"], target["refId"]] = target["expr"]
            checks.append({"expr": expr, "eval_time": "1m", "exp_samples": []})


def fixture(name, inputs, expected, up="1 1 1 1 1"):
    results = []
    for title, value in expected.items():
        samples = [] if value is None else [{"labels": "{}", "value": value}]
        results.append(dict(expr=render(panels[title]), eval_time="1m", exp_samples=samples))
    return dict(name=name, interval="15s", promql_expr_test=results, input_series=[
        dict(series=k, values=v) for k, v in {UP: up, **inputs}.items()])


def block(reason):
    return series(SEC, f'action="block",reason="{reason}"')


zero = "0 0 0 0 0"
one = "0 0 0 1 1"
app = series(HTTP, APP + ',status="200"')
tests = [
    dict(name="all targets without scrape", interval="15s", promql_expr_test=checks),
    fixture("EC2 reasons after zero baseline", {
        block("bad_bot_scanner"): "0 0 2 2 3", block("geo_block"): one,
        block("ip_blacklist"): zero, block("brute_force_attack"): zero,
    }, {"Bad Bot": 3, "Geo Blocking": 1, "Brute Force": 0, "IP Blacklist": 0,
        "Blocked Requests": 4, "Security Interventions": 4, "Scrape Coverage": 1}),
    fixture("mutually exclusive reasons", {
        block(k): one for k in ("ip_blacklist", "ip_blacklist_manual", "ip_blacklist_auto",
                                "ip_blacklist_cached", "brute_force_attack", "xff_spoof", "bad_bot_headless")
    }, {"IP Blacklist": 4, "Brute Force": 1, "Bad Bot": 1, "Geo Blocking": None}),
    fixture("reset within window", {block("geo_block"): "0 0 2 0 1"},
            {"Geo Blocking": 3, "Series with Resets": 1}),
    fixture("one late sample cannot establish increase", {block("geo_block"): "_ _ _ _ 1"},
            {"Geo Blocking": None, "Missing Zero Baseline": 1}),
    fixture("first positive sample alongside existing series", {
        block("bad_bot_scanner"): "_ _ 2 2 3", block("geo_block"): "_ _ _ 1 1",
        block("brute_force_attack"): zero,
    }, {"Missing Zero Baseline": 2, "Blocks Since Reset": 4}),
    fixture("only probes and no evaluations", {
        app: zero, series(HTTP, APP + ',status="403"'): zero,
        series(HTTP, 'traffic_class="metrics",status="200"'): "0 0 1 2 3",
        series(ML, 'mode="shadow",outcome="fallback",fallback="true"'): zero,
    }, {"Total Application Requests": 0, "Metrics Requests": 3, "HTTP 2xx / 3xx": None, "Fallback Rate": None}),
    fixture("status percentages", {
        app: "0 0 4 4 4", series(HTTP, APP + ',status="503"'): one,
        series(HTTP, APP + ',status="403"'): one, series(HTTP, APP + ',status="302"'): "0 0 2 2 2",
        series(SEC, 'action="unavailable",reason="gateway_unavailable"'): one,
        block("geo_block"): one,
    }, {"Total Application Requests": 8, "HTTP 2xx / 3xx": .5, "Client Error Rate": .125,
        "Server Error Rate": .125, "Security Interventions": 1}),
    fixture("low sample size", {series("asg_http_request_duration_seconds_count", APP): one},
            {"Response Time — P95": -1}),
    fixture("shadow only denominator", {
        series(ML, 'mode="shadow",outcome="anomaly"'): one,
        series(ML, 'mode="shadow",outcome="benign"'): "0 0 3 3 3",
        series(ML, 'mode="shadow",outcome="fallback"'): one,
        series(ML, 'mode="enforce",outcome="block"'): "0 0 3 3 3",
    }, {"Anomaly Rate": .25, "Fallback Rate": .125}),
    fixture("scrape failed", {app: one}, {"Gateway Scrape": 0, "Total Application Requests": None,
            "Scrape Coverage": 0.75}, "1 1 1 1 0"),
    fixture("stale target", {app: one}, {"Gateway Scrape": None, "Total Application Requests": None}, "1 _ _ _ _"),
    fixture("shadow only and timeout is a subset", {
        series(ML, 'mode="shadow",outcome="anomaly",fallback="false"'): one,
        series(ML, 'mode="enforce",outcome="anomaly",fallback="false"'): one,
        series("asg_ml_predict_total", 'result="timeout"'): one,
        series("asg_ml_predict_total", 'result="http_error"'): one,
        series("asg_ml_predict_total", 'result="abstention"'): one,
    }, {"Shadow Anomalies": 1, "Prediction Failures": 2, "Timeouts": 1, "Abstentions": 1}),
]

def labeled(title, ref, labels, value, at="1m"):
    return dict(expr=render(queries[title, ref]), eval_time=at,
                exp_samples=[dict(labels=labels, value=value)])


tests.append(dict(name="redirects and late legacy series", interval="15s", input_series=[
    dict(series=UP, values="1x4"), dict(series=app, values=zero),
    dict(series=series(HTTP, APP + ',status="301"'), values="0 0 4 4 4"),
    dict(series=series(HTTP, APP + ',status="403"'), values=one),
    dict(series=series("nginx_http_requests_total", 'status="301"'), values="_ _ 4 4 4"),
    dict(series=series("nginx_http_requests_total", 'status="403"'), values="_ _ _ 1 1")],
    promql_expr_test=[labeled("HTTP 2xx / 3xx", "A", "{}", 0),
                      labeled("HTTP 2xx / 3xx", "B", "{}", .8),
                      labeled("Client Error Rate", "A", "{}", .2),
                      labeled("HTTP Counter Reconciliation", "A", "{}", 5),
                      labeled("HTTP Counter Reconciliation", "B", "{}", 5)]))
tests.append(dict(name="partial history without failed scrapes", interval="15s",
    input_series=[dict(series=UP, values="_ _ _ 1 1")],
    promql_expr_test=[labeled("Monitoring Health", "C", '{job="adaptive_security_gateway"}', .5),
                      labeled("Monitoring Health", "F", '{job="adaptive_security_gateway"}', 1)]))
tests.append(dict(name="independent probe when gateway down", interval="15s", input_series=[
    dict(series=UP, values=zero),
    dict(series='asg:website:health{job="asg_health"}', values=zero)],
    promql_expr_test=[labeled("Website Availability", "A", 'asg:website:health{job="asg_health"}', 0)]))
tests.append(dict(name="adaptive final action excludes rule", interval="15s", input_series=[
    dict(series=UP, values="1x20"),
    dict(series=series("asg_ml_mode"), values="2x20"),
    dict(series=series("asg_final_decisions_total", 'source="adaptive",action="block"'), values="0+1x20"),
    dict(series=series("asg_final_decisions_total", 'source="rule",action="block"'), values="0+2x20")],
    promql_expr_test=[labeled("Adaptive Security Actions", "A", '{action="block"}', 4, at="5m")]))
for duration, seconds in (("30m", 1800), ("6h", 21600), ("24h", 86400)):
    intervals = seconds // 15
    checks_at_end = []
    for title, expected in (("Scrape Coverage", 1), ("Bad Bot", 3), ("Geo Blocking", 1),
                            ("Security Interventions", 4), ("Missing Zero Baseline", 0)):
        query = render(panels[title], duration, seconds)
        checks_at_end.append(dict(expr=query, eval_time=duration,
                                  exp_samples=[{"labels": "{}", "value": expected}]))
    tests.append(dict(name="full coverage " + duration, interval="15s",
                      input_series=[dict(series=UP, values=f"1x{intervals}"),
                                    dict(series=block("bad_bot_scanner"), values=f"0x{intervals-2} 2 3"),
                                    dict(series=block("geo_block"), values=f"0x{intervals-1} 1")],
                      promql_expr_test=checks_at_end))

print(f"Testing {len(checks)} targets and {len(tests)-1} scenarios", flush=True)
subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", "--pull", "never",
                "--entrypoint", "/bin/sh", "prom/prometheus:v3.4.2", "-ec",
                "cat >/tmp/test.yml && promtool test rules /tmp/test.yml"],
               input=json.dumps({"tests": tests}).encode(), check=True, timeout=90)
