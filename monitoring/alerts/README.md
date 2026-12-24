# ASG alert design (P1.6.1)

Run python -B monitoring/alerts/design.py to inspect the offline catalog and python -B monitoring/alerts/check.py to test with local promtool in Docker. No files are provisioned. Evaluate every 15 seconds per datasource. Filtering PromQL returns a series when active, including zero for a failed health check. For Grafana conversion test series presence, never compare the raw failure value to a positive threshold. Treat datasource errors as separate monitoring incidents.

On 2026-12-24 at 04:45 UTC only 367 of 1440 scheduled gateway samples were recorded. Observed peaks were 58.36% CPU, 31.30% memory and 47.29% disk. Approximately five application requests, one intervention and zero predictions are insufficient to learn normal traffic. These thresholds are provisional. Replay seven complete days including a deployment and review missed incidents before paging.

- Website and dependency failures wait three minutes to tolerate restarts. Missing probe evidence waits three minutes after freshness expires. Unknown services trigger a collector warning after five minutes. The website probe covers /health/ only.
- CPU and memory at 85% for ten minutes require persistent pressure. Disk at 80% for fifteen minutes leaves about 7.6 GiB on the current volume.
- Traffic rules need a fresh scrape and 36 successful samples out of 40 scheduled. Use a rolling ten-minute window and hold two minutes. HTTP requires five estimated server errors, twenty application requests and 5% errors. ML requires five failed predictions, twenty calls and 20% failures. Cache misses, abstentions and shadow anomalies do not qualify. Twenty blocks warrant investigation only. No automatic mitigation.
- Low-volume failures may escape traffic rules. Keep the independent probe and service checks. Defer latency and anomaly alerts until representative samples exist.
- During integration group by project and service, suppress duplicate dependency notifications during a confirmed website outage, and send recovery once. Validate datasource outages, panel links and routing before enabling Active Alerts. No routes or credentials in this catalog.

## Operations Telegram (P1.6.2)

Production uses the existing Grafana database and API-managed rules in folder ASG Alerts, group asg-production. Do not also mount file provisioning for these UIDs. Back up the Grafana volume before migration. The contact point stores its own copy of the bot credential. Rotating the private EC2 file alone does not update Grafana.

The generator is a reference profile for an isolated instance. Run python -B monitoring/alerts/check_grafana.py with the pinned image cached to verify provisioning offline. Never commit rendered recipients. setup_telegram.py verifies a recipient interactively on the host. Keep its output file outside Git with mode 0600.

13 rules evaluate every 30 seconds. BlockBurst and PredictionFailures stay dashboard-only. Each filtered PromQL condition becomes a count above zero so an explicit service value of zero can fire. Missing health data has dedicated rules. Notifications group by project, service and severity. Wait 30 seconds, batch changes every five minutes and repeat after one hour for critical or four hours for warning. Recovery is enabled. Different services may still notify independently. No global policy changes or automatic remediation.

Check Alerting > Alert rules and Contact points in Grafana. The full release profile renders the live Overview list. Other profiles retain the placeholder. A successful send does not establish human acknowledgement.

## CD acceptance

Run python -B monitoring/alerts/check_delivery.py with Docker and the cached Grafana and python:3.12-slim images. The lab uses a temporary database volume, a loopback webhook and synthetic math conditions. It recreates Grafana before raising two test alerts. Each fingerprint should produce one firing and one resolved delivery within the test window. Grafana includes alert name and folder in its direct-routing group key, so distinct rules may notify independently even with identical service and severity. This test does not exercise the production repeat intervals.

The full health + website + events profile requires the 13 API-managed rules and ASG Telegram contact point in the retained Grafana database. The Jenkins post-deployment verifier checks the live alert list, rule definitions, routes, recovery flag and recent evaluation health through the existing Viewer. A pending or firing rule can be healthy. Missing configuration fails verification. The verifier never provisions a second receiver or restores lost data. Preserve grafana_data and its encryption key during upgrades. On a new host restore the database before using this profile. Never delete volumes during rollback.
