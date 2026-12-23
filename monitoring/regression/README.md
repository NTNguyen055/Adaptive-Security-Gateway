# Local observability regression

Run manually from the repository root with Python 3.11+, Git history containing c7fd80b, Docker Linux cgroup v2 and the local images named in measure.py and the health smoke tests. Use a dedicated test machine. No registry pulls, public ports, production volumes or live benchmark traffic. Run one measurement at a time. Keep Python assertions enabled.

```sh
python -B monitoring/regression/measure.py
python -B monitoring/regression/website.py
docker run --rm --pull never --network none --read-only --tmpfs /tmp -v "${PWD}/monitoring:/src/monitoring:ro" python:3.12-slim python -B /src/monitoring/regression/checkpoint.py
```

- The full run emits JSON lines in A/B/C/B/A order and takes several minutes. A uses main #15, B uses the working tree and C adds monitoring. Use --quick for a short C smoke without Redis rate readiness, --monitor-only for the complete C window or --gateways-only for B/A. Temporary files under this directory are removed on normal exit. The harness stops only its own containers.
- Stats are [CPU percent of one core, working set MiB]. CPU percentages in cpu_percent cover the whole trial including idle time. Latency arrays are nearest-rank p50, p95, p99 in milliseconds. Do not compare C average Gateway CPU with A/B active CPU. Check event counts, missed scrapes, rule health, timings and series before interpreting results.
- website.py accepts --openssl PATH. It measures client thread CPU against a temporary local certificate and a static HTTPS response. It excludes process startup, DNS, remote server and production network costs.
- Run checkpoint.py only inside the disposable container. It creates temporary Linux ownership fixtures, starts multiple reader processes with UID/GID 65532:101 and verifies restart offsets. It does not rotate real logs or reboot the host.

See the [measurement report](../../docs/observability/P1_2_6_REGRESSION.md) for comparability limits and the separate ASG-Benchmark source check.
