# ASG operations dashboards

Start on **01 · System Overview**. Use the panel links to keep incident time bounds and timezone. The navigation bar links all five dashboards. The default window is six hours and refresh is every 30 seconds. Deployment annotations use the Grafana tag `asg-deploy`. An annotation must actually be recorded for a marker to appear.

| Dashboard | UID | Primary panels | Investigation |
|---|---|---:|---|
| 01 · System Overview | asg-security-overview | 8 | Check external availability, service health, application rate, 5xx, P95 and interventions |
| 02 · Traffic & Performance | asg-traffic-performance | 8 | Compare HTTP status, application latency and paired upstream timings |
| 03 · Security Monitoring | asg-rule-based-detections | 12 | Separate terminal actions from reasons, then inspect logged events |
| 04 · ML & Adaptive Security | asg-ml-adaptive-detections | 8 | Compare observed anomalies, fallback and actual enforcement |
| 05 · Infrastructure & Services | asg-infrastructure-services | 10 | Check service dependencies, host, containers, Redis, RDS and scrape coverage |

The numeric suffix in the [plan](../docs/observability/P1_DASHBOARD_PLAN.md) is the panel ID. ID 100 is a collapsed Diagnostics row on pages 02–05. IDs from 101 onwards are diagnostic panels.

## Provisioning and source availability

The five checked-in JSON files target the existing Gateway Prometheus and provisioned CloudWatch datasource. Grafana still requires working IAM credentials for RDS. The base layout has 33 query panels and 13 explicit **Not configured** states. On 05, monitoring and RDS appear before the unavailable sources. Missing series on connected panels can appear as **No data**. Never read a missing result as a successful check. Check **05 Monitoring Health** before using range estimates. **Coverage** divides successful scrapes by expected 15-second slots across the selected range. **Success** divides successful scrapes by recorded attempts. A recently started collector can show 100% success with partial coverage. Compare the last 15 minutes with six hours and inspect scrape age before diagnosing an outage.

On **02**, read 2xx and 3xx separately. Four redirects and one denied request yield 0% 2xx, 80% 3xx and 20% 4xx. Check the independent HTTPS probe on 01 for availability. Diagnostics compares cumulative counter snapshots across all traffic classes. A legacy series can first appear above zero, so its rate may omit the first request. Compare after worker synchronization and account for restarts. Use the classified series for range estimates.

On **04**, N/A can indicate missing telemetry or an empty denominator. Check scrape freshness, ML Service Health, mode and evaluation count before interpreting anomaly and fallback rates.

```sh
python -B grafana/generate.py
python -B grafana/generate.py --check
python -B grafana/test_dashboards.py
python -B grafana/test_promql.py
```

The last command uses the local prom/prometheus:v3.4.2 Docker image with networking disabled. Python 3.10+ is required. Edit the generator, then regenerate UTF-8 LF files. Jenkins validates the checked-in profile and tests both layouts.

Build a separate staging directory **outside the provisioned directory** for optional sources. Enable each independently after verification.

```sh
python -B grafana/generate.py --enable health --enable website --enable events --output /tmp/asg-staging
```

- **health** needs a separate Prometheus datasource UID `asg-health` with the [host recording rules](../monitoring/health/README.md). Use one monitored host per datasource. Validate freshness, then test failed checks and loss of the exporter.
- **website** needs an independent Prometheus UID `asg-website`. Since P1.4 the scheduled probe uses HTTPS /health/ and checks database and cache readiness. It does not verify homepage rendering. Keep all external probes outside benchmark runs. See the [release profile](../monitoring/release/README.md).
- **events** needs [Loki](../monitoring/events/README.md) UID `asg-events`. Check ownership, rotation, restart offsets and retention first. Action and reason filters affect only the 50 latest logged events. Use Clear event filters to reset. The event table is a filtered sample of logged decisions.
- **alerts** uses verified Grafana rule inventory. Supply a fresh, complete rules API response on stdin with `--alert-inventory`. This selects a live alert list when ready. Recheck inventory on configuration changes. No notification route or rule is created.

Rendering optional JSON does not activate a collector or register a datasource. Mount only one profile at a time. Restore the checked-in files to roll back. Keep the benchmark Prometheus target unchanged.

## Interpretation

HTTP uses application requests only. A 403 is not necessarily a policy block. Security reasons and actions describe the same decisions. Fallback counts evaluations, not service outages. The Shadow anomaly ratio excludes fallback. The adaptive panel uses final source, not model verdicts. Counts are per-series increases rounded for display. Rates and latency use five-minute windows. Fewer than 20 estimated observations triggers a provisional low-sample indicator. Validate thresholds under representative load.

## Previous links

Dashboard UIDs survive regeneration. Update old panel bookmarks and rule annotations before switching. The following map groups related P0 IDs. Some former details are now tooltip values or grouped series.

| Old page and IDs | New destination |
|---|---|
| All · 1–3 | Intro moved to descriptions. Scrape state and coverage moved to 05.10 and 05.101–102 |
| 01 · 4–14 | 02.1–6 and 02.101–103. Combined rejection percentage retired |
| 01 · 15–18 | 02.7 and 02.102/104. Proxy timings are now 02.8 |
| 03 · 4–9 | 01.6, 03.102, 03.1–3 and 03.10 |
| 03 · 10–13, 16–17 | 03.4–6, 03.9 and 03.7–8 |
| 03 · 14–15, 18–23 | 03.11 grouped reasons and 03.10 actions |
| 03 · 24–27 | 03.101, 03.103–104. Separate sample chart retired |
| 04 · 4–9, 13, 21 | 04.2–6, 04.107. Actual adaptive interventions are 04.8 |
| 04 · 10–12, 14–20, 22–26 | 04.101–105 and 04.108–110 |
| 04 · 27–30 | 04.7 and 04.106. Inference samples in tooltip |

The [P1.2.6 report](../docs/observability/P1_2_6_REGRESSION.md) records the original WP4 fingerprint failure. Commit a15acd0 restored the pinned Compose bytes. RISK_DECAY_ENABLED and RISK_DECAY_FACTOR remain legacy settings for benchmark compatibility. The request-scoped risk engine does not consume them.
