"""Generate ASG dashboards. Only enable optional sources after staging verification."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent / "dashboards"
sys.path.insert(0, str(ROOT.parents[1]))
from monitoring.events import panels as events
from monitoring.rds import rds

PAGES = [
    ("asg-overview", "asg-security-overview", "System Overview"),
    ("asg-traffic-performance", "asg-traffic-performance", "Traffic & Performance"),
    ("asg-rule-based-detections", "asg-rule-based-detections", "Security Monitoring"),
    ("asg-ml-adaptive-detections", "asg-ml-adaptive-detections", "ML & Adaptive Security"),
    ("asg-infrastructure-services", "asg-infrastructure-services", "Infrastructure & Services"),
]
DS = {"type": "prometheus", "uid": "asg-prometheus"}
HOST = dict(DS, uid="asg-health")
WEB = dict(DS, uid="asg-website")
HTTP = "asg_http_requests_total"
LAT = "asg_http_request_duration_seconds"
SEC = "nginx_security_decisions_total"
ML = "nginx_ml_decisions_total"
APP = 'traffic_class="application"'
ACTIONS = 'action=~"block|limit|reject"'
RATE = "suffix:req/min"
EST = " Estimated over the selected range. Increases before the first scrape may be missed."
HEALTH = {"-1": ("Unknown", "gray"), "0": ("Down", "red"), "1": ("Healthy", "green")}


def series(name, labels=""):
    return name + '{job="adaptive_security_gateway"' + ("," + labels if labels else "") + "}"


UP = series("up")
FRESH = f"min({UP}) == 1 and (time() - min(timestamp({UP}))) < 45"
MODE = "max(" + series("asg_ml_mode") + ")"
COVER = f"clamp_max(min(sum_over_time({UP}[$__range])) / ($__range_s / 15), 1)"


def aggregate(name, labels="", group="", rate=False):
    fn, window = ("rate", "5m") if rate else ("increase", "$__range")
    by = f" by ({group}) " if group else ""
    expr = f"sum{by}({fn}({series(name, labels)}[{window}]))"
    return expr + " * 60" if rate else expr


def ratio(num, denom):
    return f"({num}) / (({denom}) > 0)"


def mapping(values):
    return [dict(type="value", options={str(k): dict(text=t, color=c) for k, (t, c) in values.items()})]


def override(p, field, **properties):
    p["fieldConfig"]["overrides"].append(dict(matcher=dict(id="byName", options=field),
        properties=[dict(id=k, value=v) for k, v in properties.items()]))


def panel(title, desc, expr, unit="short", *, chart=False, bars=False, source=DS,
          digits=None, states=None, gate=True, empty="No data"):
    kind = "timeseries" if chart else "bargauge" if bars else "stat"
    defaults = dict(unit=unit, noValue=empty, color=dict(mode="fixed", fixedColor="text"))
    if digits is not None:
        defaults["decimals"] = digits
    if states:
        defaults["mappings"] = mapping(states)
    if title in ("HTTP 5xx Rate", "Server Error Rate"):
        defaults.update(color=dict(mode="thresholds"), thresholds=dict(mode="absolute", steps=[
            dict(value=None, color="text"), dict(value=0.000001, color="orange"), dict(value=1, color="red")]))
    if chart:
        defaults.update(color=dict(mode="palette-classic"), min=0,
                        custom=dict(drawStyle="line", lineWidth=2, fillOpacity=5, spanNulls=False,
                                    showPoints="auto", pointSize=3))
        options = dict(legend=dict(displayMode="list", placement="bottom", showLegend=True),
                       tooltip=dict(mode="multi", sort="desc"))
    else:
        options = dict(reduceOptions=dict(values=False, calcs=["last"], fields=""),
                       textMode="auto", graphMode="none", colorMode="value", justifyMode="center")
        if bars:
            defaults.update(min=0, color=dict(mode="fixed", fixedColor="blue"))
            options.update(orientation="horizontal", displayMode="basic", showUnfilled=False, namePlacement="left", text=dict(valueSize=22, titleSize=14))
    targets = []
    queries = expr if isinstance(expr, list) else [("", expr)]
    for i, (label, query) in enumerate(queries):
        if gate and source == DS:
            query = f"({query}) and on() ({FRESH})"
        targets.append(dict(datasource=source, expr=query, legendFormat=label, refId=chr(65+i),
                            instant=not chart, range=chart))
    return dict(title=title, description=desc, type=kind, datasource=source,
                targets=targets, fieldConfig=dict(defaults=defaults, overrides=[]), options=options)


def link(p, page, number, filters=""):
    url = f"/d/{PAGES[page-1][1]}" + "?from=${__from}&to=${__to}&timezone=${__timezone}"
    p.setdefault("links", []).append(dict(title=f"Open {page:02}.{number} · {PAGES[page-1][2]}",
        url=url+f"&viewPanel={number}"+filters, targetBlank=False))
    return p


def page(num):
    _, uid, title = PAGES[num-1]
    labels = ["Overview", "Traffic", "Security", "ML", "Infrastructure"]
    links = [dict(type="link", title=f"{i:02} · {labels[i-1]}", url=f"/d/{dest}" + "?timezone=${__timezone}",
                  keepTime=True, targetBlank=False) for i, (_, dest, name) in enumerate(PAGES, 1) if dest != uid]
    annotation = dict(name="ASG deployments", type="tags", tags=["asg-deploy"], enable=True, hide=True,
                      datasource={"type": "grafana", "uid": "-- Grafana --"}, iconColor="#8E8E8E")
    return dict(uid=uid, id=None, title=f"ASG · {num:02} · {title}", version=3, schemaVersion=41,
                editable=False, tags=["adaptive-security-gateway", "monitoring"], timezone="browser",
                time={"from": "now-6h", "to": "now"}, refresh="30s", graphTooltip=1, links=links,
                annotations={"list": [annotation]}, templating={"list": []}, panels=[])


def row(d, *items, height=4, widths=None):
    y = max((p["gridPos"]["y"] + p["gridPos"]["h"] for p in d["panels"]), default=0)
    x = 0
    for p, w in zip(items, widths or [24 // len(items)] * len(items), strict=True):
        p.update(id=len(d["panels"])+1, gridPos=dict(x=x, w=w, y=y, h=height))
        d["panels"].append(p)
        x += w
    assert x == 24


def diagnostics(d, *items):
    y = max(p["gridPos"]["y"] + p["gridPos"]["h"] for p in d["panels"])
    for i, p in enumerate(items):
        p.update(id=101+i, gridPos=dict(x=12*(i % 2), w=12, y=y+1+8*(i//2), h=8))
    d["panels"].append(dict(type="row", title="Diagnostics", id=100, collapsed=True,
                            gridPos=dict(x=0, y=y, w=24, h=1), panels=list(items)))


def count(title, desc, name, labels=""):
    return panel(title, desc + EST, aggregate(name, labels), digits=0)


def trend(title, desc, name, group, labels=""):
    return panel(title, desc+" Rolling five-minute rate.", [("{{"+group+"}}",
        aggregate(name, labels, group, True))], RATE, chart=True)


def quantile(metric, q, labels=""):
    buckets = series(metric+"_bucket", labels)
    samples = aggregate(metric+"_count", labels, rate=True)
    return (f"1000 * histogram_quantile({q/100}, sum by (le) (rate({buckets}[5m]))) "
            f"and on() (({samples}) > 0)")


def latency(title, metric, desc, labels="", qs=(50, 95)):
    samples = f"sum(increase({series(metric+'_count', labels)}[5m]))"
    p = panel(title, desc+" Rolling five minutes. Percentiles are estimates. Check sample count in the tooltip.",
              [(f"P{q}", quantile(metric, q, labels)) for q in qs] +
              [("Samples", samples), ("Low sample size", f"({samples}) < 20")], "ms", chart=True)
    for key in ("Samples", "Low sample size"):
        override(p, key, unit="short", decimals=0,
                 **{"custom.hideFrom": dict(viz=True, legend=True, tooltip=False)})
    return p


def message(title, desc, text="Not configured"):
    return dict(title=title, description=desc, type="text", options=dict(mode="markdown", content=text))


def app_status(pattern, rate=False):
    return aggregate(HTTP, APP + f',status=~"{pattern}"', rate=rate)


def overview(alerts):
    d = page(1)
    services = 'asg:services:healthy{job="asg_health"}'
    unhealthy = 'asg:service:health{job="asg_health"} < 1'
    web = panel("Website Availability", "Public HTTPS /health/ checks Django, database and cache. "
                "Homepage rendering and booking flows are not tested.",
                'asg:website:health{job="asg_health"}', states=HEALTH, source=WEB, empty="Unknown")
    health = panel("Service Health", "Healthy out of five. Open Service Status for affected names.",
                   [("Healthy", services), ("{{service}}", unhealthy)], "short",
                   source=HOST, empty="Unknown", digits=0, states=HEALTH)
    override(health, "Healthy", mappings=mapping({k: (f"{k} / 5", "green" if k == 5 else "orange")
                                                  for k in range(6)}))
    health["options"]["textMode"] = "value_and_name"
    rate = aggregate(HTTP, APP, rate=True)
    errors = app_status("5..", True)
    p95 = quantile(LAT, 95, APP)
    n = f"sum(increase({series(LAT+'_count', APP)}[5m]))"
    row(d, link(web, 5, 1), link(health, 5, 1),
        link(panel("Request Rate", "Application requests per minute over five minutes.", rate, RATE, digits=2), 2, 5), height=3)
    row(d,
        link(panel("HTTP 5xx Rate", "Application 5xx / all application requests over five minutes.",
                   ratio(errors, rate), "percentunit", digits=2), 2, 6),
        link(panel("Response Time — P95", "Five-minute application P95. Fewer than 20 samples is provisional.",
                   f"(({p95}) and on() ({n} >= 20)) or (({n} > 0 and {n} < 20) * 0 - 1)",
                   "ms", states={-1: ("Low sample size", "orange")}, empty="No recent samples"), 2, 7),
        link(count("Security Interventions", "Final blocks, limits and inspection rejections. Excludes unavailable.",
                   SEC, ACTIONS), 3, 10), height=3)
    traffic = panel("Traffic Overview", "Application requests include redirects, bots and static assets. "
                    "5xx is a subset. A gap may mean missing telemetry.",
                    [("All requests", rate), ("Server errors", errors)], RATE, chart=True)
    override(traffic, "Server errors", color=dict(mode="fixed", fixedColor="red"))
    alert = events.alert_panel(alerts)
    alert["description"] = "ASG alerts only. Rule inventory must be verified before enabling this list."
    row(d, link(traffic, 2, 5), alert, height=9, widths=[16, 8])
    return d


def traffic():
    d = page(2)
    total = aggregate(HTTP, APP)
    responses = panel("HTTP 2xx / 3xx", "Separate shares of application responses. 3xx includes redirects "
                      "and 304. For availability use the HTTPS probe on Overview."+EST,
                      [(code, ratio(app_status(code[0]+".."), total)) for code in ("2xx", "3xx")],
                      "percentunit", digits=1, empty="N/A")
    responses["options"]["textMode"] = "value_and_name"
    row(d, link(count("Total Application Requests", "Excludes metrics, health and other traffic. "
                      "Check Monitoring Health for partial coverage.", HTTP, APP), 5, 10),
        responses,
        link(panel("Client Error Rate", "4xx / application requests including policy responses."+EST,
                   ratio(app_status("4.."), total), "percentunit", digits=1), 3, 10),
        link(panel("Server Error Rate", "5xx / application requests."+EST,
                   ratio(app_status("5.."), total), "percentunit", digits=1), 5, 1), widths=[6, 8, 5, 5])
    codes = panel("HTTP Status Breakdown", "Application responses by status. Investigate 403/429 in Security "
                  "and 503 in Services."+EST, [("HTTP {{status}}", aggregate(HTTP, APP, "status")+" > 0")],
                  bars=True, digits=0)
    row(d, panel("Request Rate Over Time", "Application only. See Diagnostics for internal traffic.",
                 [("Application", aggregate(HTTP, APP, rate=True))], RATE, chart=True),
        link(link(codes, 3, 10), 5, 1), height=8)
    paired = panel("Gateway & Backend Latency", "P95 on the same eligible proxied requests over five minutes. "
                   "Gateway includes backend time. Do not subtract percentiles.",
                   [(label, quantile("asg_proxied_request_duration_seconds", 95, f'phase="{phase}"'))
                    for label, phase in (("Gateway end-to-end", "total"), ("Backend", "upstream"))],
                   "ms", chart=True)
    row(d, latency("Response Time — P50/P95/P99", LAT, "Application response time.", APP, (50, 95, 99)),
        link(paired, 5, 1), height=8)
    diagnostics(d, trend("Traffic by Class", "Each request belongs to one class.", HTTP, "traffic_class"),
        panel("HTTP Counter Reconciliation", "Current cumulative counts across all traffic classes. "
              "Legacy series can start above zero, so rates may miss the first request. "
              "Compare after worker sync. Restarts reset counters. Do not add these lines.",
              [("Legacy", f"sum({series('nginx_http_requests_total')})"),
               ("All classes", f"sum({series(HTTP)})")], chart=True, digits=0),
        count("Metrics Requests", "Internal scrapes.", HTTP, 'traffic_class="metrics"'),
        count("Latency Samples", "Application observations.", LAT+"_count", APP))
    return d


REASONS = [
    ("Bad Bot", "bad_bot"), ("Brute Force", "brute_force"), ("IP Blacklist", "ip_blacklist"),
    ("SQL Injection", "sql_injection"), ("Cross-Site Scripting", "xss"), ("Geo Blocking", "geo"),
]


def event_table(d):
    target = events.event_target()
    for key, choices in (("action", events.ACTIONS), ("reason", events.ALL_REASONS)):
        d["templating"]["list"].append(dict(name=key, label="Event "+key, type="custom",
            query=",".join(sorted(choices)), multi=True, includeAll=True, allValue=".*",
            current=dict(text="All", value="$__all"), options=[]))
        target["expr"] += ' | '+key+'=~"^($'+'{'+key+':regex})$"'
    p = dict(title="Recent Security Events", type="table", datasource=target["datasource"], targets=[target],
        description="Newest 50 filtered logged decisions only. Coverage differs from counters. Filters affect this table only.",
        options=dict(showHeader=True, sortBy=[dict(displayName="Time", desc=True)]),
        fieldConfig=dict(defaults={}, overrides=[]), transformations=[
            dict(id="extractFields", options=dict(source="Line", format="json", replace=True, keepTime=True)),
            dict(id="filterFieldsByName", options=dict(include=dict(names=["Time","reason","action","status","route_class"]))),
            dict(id="organize", options=dict(indexByName=dict(Time=0, reason=1, action=2, status=3, route_class=4),
                 renameByName=dict(reason="Reason", action="Action", status="HTTP", route_class="Route")))])
    override(p, "Time", unit="dateTimeAsLocal")
    link(p, 3, 12, "&var-action=All&var-reason=All")
    p["links"][0]["title"] = "Clear event filters"
    return p


def security():
    d = page(3)
    row(d, *(link(count(title, desc, SEC, f'action="{key}"'), 3, 12,
                  "&var-action="+key+"&var-reason=All") for title, key, desc in [
        ("Blocked Requests", "block", "Final blocks, including adaptive actions. Not every HTTP 403 is a block."),
        ("Rate-Limited Requests", "limit", "Final rate limits from any policy source."),
        ("Inspection Rejections", "reject", "Input validation rejected the request.")]))
    cards, groups = [], []
    for title, slug in REASONS:
        choices = sorted(events.GROUPS[slug])
        groups.append((title, "|".join(choices)))
        cards.append(link(count(title, "Final reason for an intervention. Do not add to action totals.",
                                SEC, ACTIONS+',reason=~"'+"|".join(choices)+'"'), 3, 12,
                          "&var-action=All"+"".join("&var-reason="+v for v in choices)))
    row(d, *cards[:3], height=3)
    row(d, *cards[3:], height=3)
    groups += [("JWT", "jwt_.*"), ("Forwarded address", "xff_.*"),
               ("Rate limit", "rate_limit_.*|redis_rate_exceeded"), ("Risk", "risk_block|risk_limit"),
               ("Inspection", "inspection_.*")]
    # Partition only active reasons. Each reason maps to one group.
    raw = aggregate(SEC, ACTIONS, "reason")
    grouped = raw
    for label, regex in groups:
        grouped = f'label_replace({grouped}, "category", "{label}", "reason", "{regex}")'
    grouped = f'label_replace({grouped}, "category", "Other", "category", "^$")'
    row(d, link(trend("Security Actions Over Time", "Unavailable is separate from interventions.", SEC, "action"), 5, 1),
        panel("Security Reasons Breakdown", "One reason per intervention. Excludes unavailable."+EST,
              [("{{category}}", f"sum by (category) ({grouped}) > 0")], bars=True, digits=0), height=8)
    row(d, event_table(d), height=10)
    risk = series("nginx_security_risk_score_bucket")
    diagnostics(d, panel("Risk Score", "Final observed risk scores on a scale of 0 to 100.",
        [(f"P{q}", f"histogram_quantile({q/100}, sum by (le) (rate({risk}[5m])))") for q in (50,95)], chart=True),
        panel("Series with Resets", "Series with at least one reset during the range.",
              f"sum(resets({series(SEC)}[$__range]) > bool 0)", digits=0),
        panel("Blocks Since Reset", "Current cumulative count. Do not add to range estimates.",
              'sum('+series(SEC, 'action="block"')+')', digits=0),
        panel("Missing Zero Baseline", "New series first seen above zero. Range totals may undercount.",
              f"sum(((min_over_time({series(SEC)}[$__range]) > bool 0) and {series(SEC)}) "
              f"unless {series(SEC)} offset $__range) or (0 * count({series(SEC)}))", digits=0))
    return d


def ml():
    d = page(4)
    shadow = 'mode="shadow",outcome="anomaly"'
    eligible = 'mode="shadow",outcome=~"anomaly|benign"'
    fallback = 'outcome="fallback"'
    row(d, link(panel("ML Service Health", "Latest model version and readiness check.",
                'asg:service:health{job="asg_health",service="ml"}', source=HOST, states=HEALTH, empty="Unknown"), 5, 1),
        panel("Operating Mode", "Mode at the end of the selected range. Shadow observes only.", MODE,
              states={0: ("Off","gray"), 1: ("Shadow","blue"), 2: ("Enforce","orange")}),
        count("ML Evaluations", "One outcome per evaluation. Cached verdicts may be reused. "
              "Zero evaluations leaves rates undefined. Check ML Service Health separately.", ML), height=3)
    row(d,
        panel("Anomaly Rate", "Shadow only. Anomalies / (anomalies + benign). Not an attack rate."+EST,
              ratio(aggregate(ML, shadow), aggregate(ML, eligible)), "percentunit", digits=1, empty="N/A"),
        link(panel("Fallback Rate", "Fallback outcomes / all evaluations across modes. Not an outage count."+EST,
              ratio(aggregate(ML, fallback), aggregate(ML)), "percentunit", digits=1, empty="N/A"), 4, 103),
        height=3)
    row(d, panel("ML Decision Breakdown", "Historical modes and outcomes."+EST,
              [("{{mode}} · {{outcome}}", aggregate(ML, group="mode,outcome")+" > 0")], bars=True, digits=0),
        latency("Inference Latency — P50/P95", "asg_ml_predict_duration_seconds",
                "Client time for completed predict calls, including failures."), height=8)
    adaptive = aggregate("asg_final_decisions_total", 'source="adaptive"', "action", True)
    row(d, link(panel("Adaptive Security Actions", "Final actions attributable to ML only. Shadow is monitor only. "
            "Off is disabled. Earlier Enforce actions remain visible.",
            [("{{action}}", f"({adaptive}) and on() (({MODE} == 2) or (sum({adaptive}) > 0))"),
             ("Monitor only", f"({MODE} == 1) * 0"), ("Disabled", f"{MODE} == 0")],
            RATE, chart=True), 3, 10), height=7)
    predict = "asg_ml_predict_total"
    diagnostics(d, trend("Cache Lookups", "A hit can reuse a prior verdict.", "asg_ml_cache_lookups_total", "result"),
        trend("Prediction Results", "Completed calls only.", predict, "result"),
        trend("Fallback Reasons", "Prior errors may affect several evaluations.", "asg_ml_fallback_total", "reason"),
        trend("Refresh Scheduling", "Skipped refreshes are not failures.", "asg_ml_refresh_total", "result"),
        trend("Refresh Errors", "Errors by stage.", "asg_ml_refresh_errors_total", "stage"),
        panel("Isolation Forest Score", "Scores may repeat across cache hits.",
              [(f"P{q}", f"histogram_quantile({q/100}, sum by (le) (rate({series('nginx_ml_if_score_bucket')}[5m])))")
               for q in (50,95)], chart=True),
        count("Shadow Anomalies", "Observed only.", ML, shadow),
        count("Prediction Failures", "Includes timeouts. Excludes abstention.", predict,
              'result=~"timeout|transport_error|http_error|invalid_response"'),
        count("Timeouts", "Subset of prediction failures.", predict, 'result="timeout"'),
        count("Abstentions", "Model declined to decide.", predict, 'result="abstention"'))
    return d


def host(name, labels=""):
    return name+'{job="asg_health"'+labels+'}'


def table(title, desc, columns, source=HOST, key="service"):
    p = panel(title, desc, [(name, query) for name, query, _ in columns], source=source, gate=False)
    p.update(type="table", options=dict(showHeader=True))
    names = {key: key.title()}
    for target, (name, _, unit) in zip(p["targets"], columns):
        target["format"] = "table"
        names["Value #"+target["refId"]] = name
        if len(columns) == 1:
            names["Value"] = name
        override(p, name, unit=unit)
    p["transformations"] = [
        dict(id="merge", options={}),
        dict(id="organize", options=dict(excludeByName={"Time": True}, renameByName=names))]
    return p


def infrastructure():
    d = page(5)
    health = table("Service Status", "Gateway, Django, Redis, MySQL and ML. Unknown indicates missing evidence.",
                   [("Status", "max by(service) ("+host("asg:service:health")+")", "short")])
    override(health, "Status", mappings=mapping(HEALTH), **{"custom.cellOptions": {"type":"color-text"}})
    cpu = panel("CPU Utilization", "Busy share of all host cores over one minute.",
                [("CPU", host("asg:host:cpu_percent"))], "percent", source=HOST, chart=True)
    memory = panel("Memory Utilization", "Host usage based on available memory.",
                   [("Used", host("asg:host:memory_percent")),
                    ("Available", host("node_memory_MemAvailable_bytes")+" and on(job,instance) "+host("asg:host:memory_percent"))],
                   "percent", source=HOST, chart=True)
    override(memory, "Available", unit="bytes", **{"custom.axisPlacement":"right"})
    row(d, health, cpu, memory, height=8)
    disk = panel("Disk Usage", "Root includes Docker storage. Count the filesystem once.",
        [("Root used", host("asg:host:disk_used_percent")),
         ("Available", host("node_filesystem_avail_bytes", ',mountpoint="/"')+" and on(job,instance) "+host("asg:host:disk_used_percent"))],
        "percent", source=HOST, bars=True)
    override(disk, "Root used", max=100)
    override(disk, "Available", unit="bytes")
    disk["fieldConfig"]["defaults"]["fieldMinMax"] = True
    network = panel("Network Traffic", "Primary interface ens5 only. Docker bridges excluded.",
        [("Received", host("asg:host:receive_bytes_per_second")), ("Sent", host("asg:host:transmit_bytes_per_second"))],
        "Bps", source=HOST, chart=True)
    row(d, disk, network, height=7, widths=[8,16])

    def container(metric):
        return "max by(service) ("+host(metric)+" and on(job,instance,service) "+host("asg:container:fresh")+")"

    row(d, table("Container Resource Usage", "CPU in cores. A missing limit can mean no explicit limit.", [
        ("CPU", container("asg:container:cpu_cores"), "suffix: cores"),
        ("CPU limit", container("asg_container_cpu_limit_cores"), "suffix: cores"),
        ("Working set", container("asg:container:memory_working_set_bytes"), "bytes"),
        ("RAM limit", container("asg_container_memory_limit_bytes"), "bytes")]),
        table("Container Restarts", "Restarts of the current container. Recreation replaces the counter.", [
        ("Restarts", container("asg:container:restart_count"), "short"),
        ("Started", container("asg_container_started_timestamp_seconds")+" * 1000", "dateTimeAsLocal"),
        ("Recreated (5m)", container("asg:container:recreations_5m"), "short")]), height=9)
    redis = panel("Redis Performance", "Mean command execution time over five minutes. Memory excludes "
                  "non-evictable overhead. Connections are current clients.",
                  [("{{command}}", host("asg:redis:command_mean_seconds")+" * 1000"),
                   ("Memory", host("asg:redis:memory_percent")), ("Clients", host("asg:redis:connected_clients"))],
                  "ms", source=HOST, chart=True)
    override(redis, "Memory", unit="percent", **{"custom.axisPlacement":"right"})
    override(redis, "Clients", unit="short", **{"custom.axisPlacement":"right"})
    db = panel("MySQL Performance", "RDS CloudWatch. One-minute average connections and storage I/O "
               "latency when operations occurred. Not SQL query duration.", [], "ms", source=rds.DS, chart=True)
    db["targets"] = rds.targets()
    override(db, "Connections", unit="short", **{"custom.axisPlacement":"right"})
    row(d, redis, db, height=8)
    monitor = table("Monitoring Health", "Gateway Prometheus target. UP does not establish website availability. "
                    "Coverage counts successful scrapes against the full 15-second schedule. "
                    "Success uses recorded attempts only. Missing history can lower coverage even with 100% success.", [
        ("Scrape", UP+" and (time() - timestamp("+UP+") < 45)", "short"),
        ("Age", "time() - timestamp("+UP+")", "s"),
        ("Coverage", f"clamp_max(sum_over_time({UP}[$__range]) / ($__range_s / 15), 1)", "percentunit"),
        ("Duration", series("scrape_duration_seconds")+" * 1000", "ms"),
        ("Errors", "increase("+series("nginx_metric_errors_total")+"[$__range])", "short"),
        ("Success", f"avg_over_time({UP}[$__range])", "percentunit")], DS, "instance")
    monitor["transformations"][-1]["options"]["excludeByName"]["job"] = True
    override(monitor, "Scrape", mappings=mapping({0:("Down","red"),1:("UP","green")}))
    override(monitor, "Coverage", decimals=2, color=dict(mode="thresholds"),
             thresholds=dict(mode="absolute", steps=[dict(value=None, color="orange"), dict(value=1, color="green")]),
             **{"custom.cellOptions": dict(type="color-text")})
    row(d, monitor, height=6)
    diagnostics(d, panel("Gateway Scrape", "Last scrape state, omitted after 45 seconds.",
        f"min({UP}) and (time() - min(timestamp({UP}))) < 45", gate=False, states=HEALTH),
        panel("Scrape Coverage", "Successful scrapes / scheduled scrapes.", COVER, "percentunit", gate=False),
        panel("Scrape Samples", "Series returned per scrape.", [("Samples", series("scrape_samples_scraped")),
            ("Series added", series("scrape_series_added"))], chart=True, gate=False),
        panel("Telemetry Errors", "Gateway metric recording errors over five minutes.",
              [("Errors", aggregate("nginx_metric_errors_total", rate=True))], "suffix:errors/min", chart=True))
    return d


def dashboards(enabled=(), alerts=None):
    pages = [overview(alerts or {"status":"Not configured"}), traffic(), security(), ml(), infrastructure()]
    optional = {"asg-health":"health", "asg-website":"website", "asg-events":"events"}
    for (filename, uid, _), d in zip(PAGES, pages, strict=True):
        assert d["uid"] == uid
        for p in d["panels"]:
            key = optional.get(p.get("datasource", {}).get("uid"))
            if key and key not in enabled:
                replacement = message(p["title"], p["description"])
                replacement.update({k:p[k] for k in ("id","gridPos","links") if k in p})
                p.clear()
                p.update(replacement)
            if d is pages[2] and "events" not in enabled and "links" in p and p["id"] != 10:
                p.pop("links")
        if d is pages[2] and "events" not in enabled:
            d["templating"]["list"] = []
        if d is pages[4] and "health" not in enabled:
            # Keep operational panels first until the independent host TSDB is available.
            cards = d["panels"][:8]
            for i, card in enumerate(cards):
                widths = [6, 6, 6, 6] if i < 4 else [5, 7, 6, 6]
                card["gridPos"] = dict(x=sum(widths[:i%4]), y=14+3*(i//4), w=widths[i%4], h=3)
            db, monitor, diag = d["panels"][8:]
            monitor["gridPos"] = dict(x=0, y=0, w=24, h=5)
            db["gridPos"] = dict(x=0, y=5, w=24, h=9)
            diag["gridPos"]["y"] = 20
            d["panels"] = [monitor, db, *cards, diag]
        yield ROOT / (filename+".json"), d


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--enable", action="append", choices=["health", "website", "events"], default=[])
    parser.add_argument("--alert-inventory", action="store_true", help="Read verified rules JSON from stdin")
    parser.add_argument("--output", type=Path, help="Separate staging directory for optional sources")
    args = parser.parse_args()
    alerts = events.readiness(json.load(sys.stdin)) if args.alert_inventory else None
    if alerts and alerts.get("invalid"):
        alerts = {"status": "Unknown"}
    for path, dashboard in dashboards(args.enable, alerts):
        if args.output:
            path = args.output / path.name
            if not args.check:
                args.output.mkdir(parents=True, exist_ok=True)
        rendered = (json.dumps(dashboard, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        if args.check:
            if path.read_bytes() != rendered:
                raise SystemExit(f"Regenerate {path.name} (UTF-8, LF) with python grafana/generate.py")
        else:
            path.write_bytes(rendered)
        print(path.name, sum(p["type"] != "row" for p in dashboard["panels"]), "primary panels")
