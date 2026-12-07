# E1 workload candidate

Scope: P0.7.1.4c, protocol v0.5, L2 pilot only. This package does not authorize live
HTTP requests. P0.7.1.4d–f must supply the collector, evidence manifest and guarded runner.
Do not run `e1_workload.js` using `k6 run` yet. The execution latch is not a security boundary.

## Schedule

`e1_contract.js` implements the candidate E1-MAIN-v1 trace with seed 20261203, LCG32
and Fisher-Yates on 18 consecutive ten-request blocks. `e1_schedule.json` is the
versioned reference trace; both arms use the same file. Its normalized LF SHA-256 is
`0ba37d5b8117bc568aa5b63d995c10e24801758d175bd78365e7915048a60579`.
The script checks the parsed trace against the deterministic generator at init.

| Cohort | Duration | R01 | R02 | R03 | Slots |
| --- | ---: | ---: | ---: | ---: | ---: |
| Warm-up | 60s | 30 | 18 | 12 | 60 |
| Measurement | 120s | 60 | 36 | 24 | 120 |
| Total | 180s | 90 | 54 | 36 | 180 |

Two constant-arrival-rate scenarios, each at 1 iteration/s with four fixed VUs,
15s graceful stop and a 10s HTTP request timeout. BENCH-EXEC-13 candidate correction:
executor admission durations are 59.5s/119.5s, closing 500ms before the next nominal
out-of-budget tick, while nominal cohort windows remain 60s/120s and budgets 60/120.
Rate and goodput denominators remain nominal windows; actual admission durations
are separately recorded. Measurement starts at t=60s;
late warm-up completions remain in warm-up. The future runner must enforce the 30s
idle period, 240s watchdog, settle period and all resource limits. No L1/L3 or main
runs in this package. No sleep in the arrival-rate loop. Each started iteration
selects one of three exact GET targets from the arm-specific loopback allowlist.
A started index is not a confirmed scheduled-slot identity. If drops occur, preserve
k6 dropped_iterations and realized trace; do not assign fabricated routes to drops.

## Outcomes and privacy

Records: `schedule`, `attempt_start`, `attempt_end`, schema 1. Pair by run_id, cohort,
started_index. A start lacking an end remains unresolved until reconciliation.
A complete HTTP response is distinct from transport failure, even for 403/429/503.
Business success is 200 + text/html + route marker. Protocol mismatch aborts after
recording the outcome. Request spec rejection aborts the full test before HTTP. Native k6 checks/status classification are secondary metrics.
Record numeric timings, HTTP protocol, TLS version, status and bounded error code;
never export body, cookies, arbitrary headers or raw error message from these records.
The raw k6 engine logs/output still require local restriction and privacy review.
Date.now wall time is a candidate millisecond timer; validate against runner clock.
No explicit retry or redirect; internal Go transport behavior needs pilot verification.

The marker candidates are the maintenance-validated Synthetic / Synthetic Specialty /
Tìm kiếm lịch hẹn strings. Verify exact rendering and fixed UA in the pilot. TLS
verification is enabled; do not bypass it. GODEBUG=http2client=0 is a candidate launch
setting; negotiated HTTP/1.1 must be verified. Certificate trust, fingerprint, effective
options, output paths, generator binary hash, absence of proxies and the runtime marker
must be checked by the runner. A/B comparison is end-to-end HTTP vs HTTPS, not WAF-only.

## Local offline verification

Use the existing k6 installation. From repository root, with no inherited K6_*, proxy,
BENCH_* or COMPOSE_* overrides, run the pure contract test (no HTTP imports):

```bash
k6 run --no-usage-report \
  --config tests/benchmark/k6/k6-local-config.json \
  tests/benchmark/unit/test_e1_contract.js
```

Expected `E1 CONTRACT: 13/13 PASS`, one iteration and no HTTP requests. Stop if any
unexpected output destination is configured. Node alternative: from the unit directory,
`node --experimental-default-type=module -e "import test from './test_e1_contract.js'; test();"`.

Inspect the workload configuration without executing it, using a dummy run ID:

```bash
k6 inspect \
  --env ASG_E1_ARM=A \
  --env ASG_E1_RUN_ID=20261203T000000Z-0123456789abcdef \
  tests/benchmark/k6/e1_workload.js
```

Repeat with B. Use explicit `--env` arguments for inspection rather than inherited
system environment variables. Do not set the execution
latch in this checkpoint. Review two scenarios, fixed VUs, duration, rate and TLS.

Offline tests do not prove effective option enforcement, true timing, certificate
verification, no retries at transport layer or complete raw evidence. Integrate the
accepted fresh-state adapter rather than running it as-is to launch workloads: it
stops its runtime and reports workload_authorized=false. Future batches must validate
ownership of stopped containers from prior accepted runs before replacing them.

See [Pilot recovery and scheduler gate](PILOT_RUNNER.md#recovered-predecessor-and-scheduler-gate)
for the required native zero-HTTP scheduler probe before the next pilot.
