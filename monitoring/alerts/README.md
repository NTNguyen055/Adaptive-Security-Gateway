# ASG alert design (P1.6.1)

Run python -B monitoring/alerts/design.py to inspect the offline catalog and python -B monitoring/alerts/check.py to test with local promtool in Docker. No files are provisioned. Evaluate every 15 seconds per datasource. Filtering PromQL returns a series when active, including zero for a failed health check. For Grafana conversion test series presence, never compare the raw failure value to a positive threshold. Treat datasource errors as separate monitoring incidents.

On 2026-12-24 at 04:45 UTC only 367 of 1440 scheduled gateway samples were recorded. Observed peaks were 58.36% CPU, 31.30% memory and 47.29% disk. Approximately five application requests, one intervention and zero predictions are insufficient to learn normal traffic. These thresholds are provisional. Replay seven complete days including a deployment and review missed incidents before paging.

- Website and dependency failures wait three minutes to tolerate restarts. Missing probe evidence waits three minutes after freshness expires. Unknown services trigger a collector warning after five minutes. The website probe covers /health/ only.
- CPU and memory at 85% for ten minutes require persistent pressure. Disk at 80% for fifteen minutes leaves about 7.6 GiB on the current volume.
- Traffic rules need a fresh scrape and 36 successful samples out of 40 scheduled. Use a rolling ten-minute window and hold two minutes. HTTP requires five estimated server errors, twenty application requests and 5% errors. ML requires five failed predictions, twenty calls and 20% failures. Cache misses, abstentions and shadow anomalies do not qualify. Twenty blocks warrant investigation only. No automatic mitigation.
- Low-volume failures may escape traffic rules. Keep the independent probe and service checks. Defer latency and anomaly alerts until representative samples exist.
- During integration group by project and service, suppress duplicate dependency notifications during a confirmed website outage, and send recovery once. Validate datasource outages, panel links and routing before enabling Active Alerts. No routes or credentials in this catalog.
