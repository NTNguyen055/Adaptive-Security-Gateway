# ASG benchmark lab — architecture candidate

Status: P0.7.1.2b draft, runtime acceptance pending.
Source checkpoint: `9a0479fa02410eb159851bc3b783261709e22259`.
This is not a production deployment or a frozen performance protocol.

## Scope and isolation

- Project name: `asg-benchmark`. Do not merge these Compose files with development or production.
- No fixed container names, no shared development volumes, no host networking or Docker socket.
- A uses the direct override, HTTP on `127.0.0.1:18000`; B uses the gateway profile,
  HTTPS on `127.0.0.1:18443`. Never start A and B together. Use `down` without `-v`
  between groups. The B configuration does not publish the app port.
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
  Representative synthetic fixtures and state reset between repetitions are pending.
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
python tests/benchmark/init_env.py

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

## Planned readiness only (after preflight review)

Group B: `"${bench[@]}" --profile gateway up -d --no-build --pull never --wait --wait-timeout 240 db redis app gateway`.
Group A: stop/remove the benchmark containers via `"${bench[@]}" --profile gateway --profile monitoring down` (no `-v`), then
`"${direct[@]}" up -d --no-build --pull never --wait --wait-timeout 240 db redis app`.

Run only the requested arm. Use `curl -k https://127.0.0.1:18443/health/` for B and
`curl http://127.0.0.1:18000/health/` for A. A's published port must not be present
in B, and B's published port must not be present in A. Compare live container IDs,
network membership, mount names and DNS with development before accepting isolation.
These are readiness checks, not performance samples. Stop the development stack
before formal measurement; schedule handling and state restoration must be recorded.

Cleanup is project-scoped and does not delete named volumes by default. No global
prune, FLUSHALL or FLUSHDB against development. Never run `down -v` on development.
Use an explicit reviewed benchmark-only reset protocol before measurements.
Keep raw experiment outputs and credentials outside Git (for example D:/ASG-Benchmark).
