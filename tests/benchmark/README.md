# ASG benchmark lab

Status: no-load State Preparation, E1 contract/inspection and client evidence
preflight accepted locally. Live resource collectors, TLS policy, workload runner
and pilot are not yet accepted. No workload authorization is granted by this README.

## Layout

```text
tests/benchmark/
  README.md   # entry point and lab constraints
  harness/    # Python implementation and operator entry points
  unit/       # Python regression tests and pure JavaScript contract test
  k6/         # workload, deterministic schedule and generator configuration
  docs/       # benchmark protocol, technical contracts and runbooks
```

Keep new functional Python modules in `harness/`, tests in `unit/`, and
technical Markdown in `docs/`. Retain the root README as the navigation entry point.
The harness uses flat imports within its directory (also used by the fixture
payload transferred to Django); set PYTHONPATH only for the offline test command.

- [Benchmark protocol](docs/BENCHMARK_PROTOCOL.md)
- [Safety guards](docs/SAFETY_GUARDS.md)
- [State preparation](docs/STATE_PREPARATION.md)
- [Runtime inspection](docs/RUNTIME_INSPECTION.md)
- [Fresh state acceptance](docs/FRESH_STATE_ACCEPTANCE.md)
- [E1 workload](docs/E1_WORKLOAD.md)
- [E1 evidence](docs/E1_EVIDENCE.md)

## Local offline verification

From the repository root in Git Bash:

```bash
PYTHONPATH=tests/benchmark/harness PYTHONDONTWRITEBYTECODE=1 \
    python -m unittest discover -s tests/benchmark/unit -p 'test_*.py' -v

k6 run --no-usage-report \
    --config tests/benchmark/k6/k6-local-config.json \
    tests/benchmark/unit/test_e1_contract.js

PYTHONDONTWRITEBYTECODE=1 python tests/benchmark/harness/pilot_preflight.py
```

Run with no inherited workload, proxy or Compose overrides. Expected: 103 Python
unit tests, 13 JavaScript contract tests, and read-only A/B inspection. None of
these commands starts Docker containers or sends HTTP workload.

## Scope and isolation

- Project name: `asg-benchmark`. Do not merge these Compose files with development or production.
- No fixed container names, no shared development volumes, no host networking or Docker socket.
- A uses the direct override, HTTP on `127.0.0.1:18000`; B uses the gateway profile,
  HTTPS on `127.0.0.1:18443`. Never start A and B together. Use reviewed run-specific state preparation
  and preserve existing volumes. The B configuration does not publish the app port.
- Backend, Redis and MySQL service names/aliases match the existing images. Network
  allocation is automatic; verify no overlapping subnets and metrics ACL at runtime.
- The bridge isolates Compose projects, not all outbound Internet access. Telegram
  credentials are blank, S3 and dotenv are disabled. Do not use external targets.
- Optional Prometheus (B observability experiments only) uses `127.0.0.1:19090`.
  No Grafana in the lab. Primary A/B comparison uses identical host-side collection.
- The existing Windows log lifecycle task targets the development project/container,
  not the benchmark gateway. Lab file logs need explicit size monitoring and stop
  criteria before sustained load. Docker JSON log rotation does not bound file logs.
- MySQL starts with a new database and migrations; no development data imports.
  The canonical synthetic fixture and no-load fresh A/B state preparation are accepted.
  General repeated-run orchestration is still pending.
- Policy values observed in the local inventory are reproduced. Other policy values
  are taken from reference configuration/defaults; verify them before protocol freeze.
  No claim of identical policy across unverified flags.
- Images are local candidates with pull disabled; verify their full IDs before use.
  This is not independent source-to-image verification.
- TLS uses the existing image's short-lived self-signed certificate. `curl -k` is
  allowed for loopback readiness only. Freeze TLS verification/connection reuse
  and protocol in the measurement protocol. The direct HTTP arm is initially GET-only;
  Secure cookies and CSRF must not be disabled to make authenticated flows work.
- No load generation until isolation, synthetic fixtures, protocol and safety gates pass.

## Prepare (Git Bash at repository root)

```bash
python tests/benchmark/harness/init_env.py

git check-ignore .env.benchmark.local

bench=(docker compose -p asg-benchmark --env-file .env.benchmark.local -f docker-compose.benchmark.yml)
direct=("${bench[@]}" -f docker-compose.benchmark.direct.yml)

"${bench[@]}" --profile gateway --profile monitoring config --quiet
"${direct[@]}" config --quiet
"${bench[@]}" --profile gateway --profile monitoring config --services
```

Do not print rendered Compose config (it contains lab credentials). Avoid exported
`BENCH_*` variables overriding the generated file; inspect names only if needed.
Check ports 18000, 18443, 19090 and Docker context before starting. Do not run on
remote Docker contexts. Verify image IDs using `docker image inspect` and record
resource settings, then obtain runtime acceptance in a separate step.

## Runtime and evidence

The architecture candidate was established at source checkpoint
`9a0479fa02410eb159851bc3b783261709e22259`. The accepted fresh state adapter
is a one-time no-load test, not a repeated-run launcher. Do not rerun it against
retained accepted-run containers without reviewing ownership and replacement.
Do not use manual Compose down/up recipes as a substitute for the guarded runner.

Keep raw experiment outputs and credentials outside Git (D:/ASG-Benchmark).
Preserve previous receipts, markers, checksums and named volumes. Do not prune,
flush Redis or run `down -v` against development. Run live workload only after
resource, TLS, runtime and evidence gates are integrated and explicitly approved.
