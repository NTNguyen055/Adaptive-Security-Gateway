# P0.7.3 — E1 L2 Performance Pilot Acceptance

- Review date: 2026-12-05 (GMT+7).
- Batch: `20261205T043026Z-e90d6a3f96864184`.
- Technical verdict: **PASS WITH LIMITATIONS** (pilot only).
- Evidence closure: local seals verified; independent backup and restore verification pending.
- Main workload authorization: **false**.

## 1. Scope and provenance

LOCAL synthetic, benign, read-only E1 workload; ML not enabled. Arm A accesses
Django directly over HTTP; Arm B accesses Django through the Rule-Based OpenResty
Gateway over HTTPS. No media, authenticated flow or attack workload is included.

| Identity | Value |
| --- | --- |
| A run | `20261205T043045Z-33d08bfad7894ee9` |
| B run | `20261205T043541Z-ad17ea71fb014855` |
| App (both arms) | `adaptive-security-app:benchmark-static-v3` |
| App image ID | `sha256:779a86cee7a090a3f42dabb4292ae1322b407efa0343262a91614706972d66ea` |
| App source revision | `82cfbbb2797110583b8affe4cbcc9016afc73153` |
| Gateway (B only) | `adaptive-security-gateway:benchmark-waf-v2` |
| Gateway image ID | `sha256:00337adb9644f51e6a39b1c747b7eedb4733b0baa59cc22ff0556acc39b89d64` |
| Gateway source revision | `a6bee40328e5dc839e855d2e90899fbc086fdd2f` |
| MySQL image ID (both) | `sha256:a81d043930e51745522bd5c430961cf8286f0a23f0a9a2a6e0108f7ea71b0902` |
| Redis image ID (both) | `sha256:7b1753b4c5ad8458906c272a8132b8c15f5557b000379eb115fb239706a384b7` |
| Fixture SHA-256 | `6f85ed0e3c21e4b76e4c6b5a565a4e91e2f6afde11031e460a381191fea4b2f7` |
| Pilot schedule SHA-256 | `0ba37d5b8117bc568aa5b63d995c10e24801758d175bd78365e7915048a60579` |
| Protocol v0.5 SHA-256 (LF-normalized) | `ba4ef78286c8740214d90c03ef312787e96e79894a3e9eae640ecb232cebd74e` |
| Rate and windows | 1 RPS; 60 s warm-up; 120 s measurement |

Review basis: operator-supplied preflight, execution, sealed-evidence extraction,
resource/telemetry extraction and final direct fixture cross-report check. This is
an external derived review, not a rewrite of the sealed batch. Raw local files were
not independently accessed by the reviewer.

## 2. Client performance (measurement only)

Both arms delivered 120/120 scheduled measurement requests with HTTP 200 and
contract success; goodput 1 RPS; no drops, transport failures, nonconforming HTTP,
unresolved or unaccounted slots. Including warm-up, 360/360 requests succeeded
across the pair. Warm-up is excluded from latency comparisons.

| HTTP duration metric | A (ms) | B (ms) | B - A (ms) | Relative change |
| --- | ---: | ---: | ---: | ---: |
| Mean | 34.8291 | 45.4357 | 10.6067 | +30.45% |
| p50 | 35.9092 | 43.4322 | 7.5230 | +20.95% |
| p95 | 57.1011 | 122.9433 | 65.8422 | +115.31% |
| p99 | 110.5163 | 165.7250 | 55.2087 | +49.96% |
| Max | 132.5045 | 187.3086 | 54.8041 | +41.36% |

| Wall metric | A (ms) | B (ms) | B - A (ms) |
| --- | ---: | ---: | ---: |
| Mean | 35.8417 | 45.9917 | 10.1500 |
| p50 | 37 | 44 | 7 |
| p95 | 59 | 123 | 64 |
| p99 | 112 | 166 | 54 |
| Max | 133 | 187 | 54 |

| Route | n/arm | Mean HTTP A (ms) | Mean HTTP B (ms) |
| --- | ---: | ---: | ---: |
| R01 | 60 | 42.52253 | 57.05506 |
| R02 | 36 | 39.91101 | 47.04553 |
| R03 | 24 | 7.97251 | 13.97271 |

Nearest-rank percentiles; route-level p99 has low resolution. One pilot pair is
not a stable estimate of the latency distribution or a statistical significance
claim. The observed p95 increase deserves attention in independent repetitions,
not detector tuning after a single run.

## 3. Resource and telemetry review

45/45 valid resource records per arm; 24 selected measurement samples per arm.
No rejected samples or warnings. Mean collection duration A/B: 2.290/2.352 s;
maximum sample gap 5.047 s for both. Observer-only overhead was not measured.

| Service | Mean CPU A (%) | Mean CPU B (%) | Mean memory A (MiB) | Mean memory B (MiB) |
| --- | ---: | ---: | ---: | ---: |
| App | 4.260 | 6.885 | 116.175 | 109.925 |
| MySQL | 1.866 | 1.869 | 438.054 | 435.258 |
| Redis | 2.795 | 3.405 | 6.775 | 4.087 |
| Gateway | N/A | 0.799 | N/A | 13.103 |
| Sum of means | 8.921 | 12.958 | 561.004 | 562.373 |

Gateway observed maxima: CPU 3.4%, memory 13.32 MiB. Minimum Windows available
memory A/B: 1869/1750 MiB; VM available memory: 2552.88/2515.21 MiB.
Docker CPU percentages are not whole-host utilization. Sums of container sample
means exclude other processes; differences are not causal estimates of WAF cost.

Gateway aggregate evidence: 180 terminal records, all `main`, HTTP 200, action
`pass`, reason `none`; zero schema mismatches and duplicate request IDs; zero audit
records; SQLi/XSS decision counter deltas zero; behavior arrivals, 2xx and size
sample deltas each 180; 4xx and error deltas zero. Aggregate correspondence is
consistent with the benign cohort. Exact request-ID joining to k6 was not shown.
This does not establish attack-detection quality or per-client ML feature quality.

## 4. Acceptance and evidence preservation

| Check | Status |
| --- | --- |
| Activation targeted regression | 20/20 PASS (0.403 s) |
| Read-only admission, candidate identities, TLS | PASS |
| Batch and A/B SHA-256 seals | PASS (operator verification) |
| Canonical fixture projection before/after | PASS |
| Client report fixture digest vs FIXTURE_SHA | PASS for A and B |
| Distinct Redis epochs | PASS |
| Client accounting and intended load | PASS |
| Resource safety and sampled observations | PASS within observed scope |
| Gateway aggregate telemetry | PASS |
| Development restoration and exact container IDs | PASS |
| Independent backup and restore | PASS |

The apparent missing character in an earlier pasted fixture digest was not a
mismatch in the two actual client-report.json files, as the final direct check
against FIXTURE_SHA passed. Do not alter the original transcript or sealed files.

Preserve the original batch at `D:/ASG-Benchmark/20261205T043026Z-e90d6a3f96864184/`.
Keep its `validity: pending_review` and `workload_authorized: false` fields intact.
A separate review and backup receipt may record subsequent acceptance. Verify the
batch and both arm seals on an independent owner-controlled backup and a restored
copy before main execution. Do not retire predecessor volumes or delete evidence.
Hashes prove consistency with a seal, not independently signed authenticity.

## 5. Limitations and disposition

- One sequential A-then-B pair; fixed low offered rate; synthetic data; local host.
- HTTP vs HTTPS and Gateway/security pipeline differences are part of the treatment;
  HTTP duration excludes connection establishment, so report wall time as well.
- No maximum throughput, saturation, attack-under-load, production or ML claims.
- Aggregate telemetry only; observer effect not isolated; no full privacy proof.
- Retain FE-07, LOG-03 and WAF residual findings under existing scoped dispositions.
- Pilot results remain separate from main statistics; no retries to hide adverse results.

## 6. Next: E1 main design (candidate, not yet frozen or authorized)

Use `tests/benchmark/docs/BENCHMARK_PROTOCOL.md` v0.5, sections 10.4, 10.5,
11.2 and 11.6. Do not edit the hash-locked protocol in place. The planned main
experiment is 3 levels x 3 independent matched pairs x 2 arms = 18 runs, with
60 s warm-up and 120 s measurement in each run.

| Level | RPS | Warm-up/run | Measurement/run | R01/R02/R03 measured |
| --- | ---: | ---: | ---: | --- |
| L1 | 0.5 | 30 | 60 | 30/18/12 |
| L2 | 1 | 60 | 120 | 60/36/24 |
| L3 | 2 | 120 | 240 | 120/72/48 |

Protocol illustrative pair order (candidate, owner review and overall order freeze
required): L1 AB/BA/AB; L2 BA/AB/BA; L3 AB/BA/AB. Distinct predeclared seeds across
pairs, same frozen trace within each pair. Total planned measurement 2520 requests;
warm-up 1260; 3780 scheduled requests in total. These are not executed counts.

Current source supports only E1 L2 pilot and a fixed 180-slot trace. Main purpose,
other levels, parameterized evidence contracts, and BA order require a reviewed
implementation. Preserve pilot behavior, historical receipts, exact loopback
allowlist, identity/TLS guards, fresh-state checks, resource and attempt budgets,
stop behavior, and explicit authorization. No main launch until backup/restore,
main runner regression, owner-reviewed protocol freeze and admission are satisfied.
