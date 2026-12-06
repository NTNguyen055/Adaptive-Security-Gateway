# P0.7.3 — E1 Main Performance Acceptance

- Review date: 2026-12-06 (GMT+7).
- Disposition: **ACCEPTED WITH LIMITATIONS — descriptive matched-pair analysis**.
- Original export experimental_validity: pending_review (unchanged).
- Scope: LOCAL synthetic benign workload; no workload authorization.
- Supersedes the pending quantitative review in `P0_7_E1_MAIN_PERFORMANCE_REVIEW_2026-12-06.md`.

## 1. Research objective and design

Compare direct Django (A, HTTP) with the Rule-Based OpenResty Gateway plus Django
(B, HTTPS). Both treatments retain Django application security. This is an
end-to-end architectural comparison, not an isolated estimate of WAF or TLS cost.

The frozen E1-MAIN-v1 design uses R01 `/`, R02 `/userappointment/` and R03
`/User_SearchAppointment/`, with 50/30/20 proportions, deterministic matched
schedules, 60 s warm-up and 120 s measurement per run. Three matched pairs per
load level; alternate AB/BA ordering according to the original design. Each
comparison pair has both arms completed. Pilot and interrupted pairs are excluded
from main statistics, not erased from evidence.

| Load | Rate (RPS) | Pairs | Runs | Warm-up slots | Measurement slots |
| --- | ---: | ---: | ---: | ---: | ---: |
| L1 | 0.5 | 3 | 6 | 180 | 360 |
| L2 | 1 | 3 | 6 | 360 | 720 |
| L3 | 2 | 3 | 6 | 720 | 1440 |
| Total | — | 9 | 18 | 1260 | 2520 |

## 2. Evidence and provenance

Sources: operator-reported local evidence replay and the supplied detailed
`E1_MAIN_REVIEW_20261206.json`. Reviewer verified the export byte hash and
recomputed comparisons from all 18 records. The D:/E: archives themselves were
not directly accessed. Local archive verification remains operator-reported.

| Identity | Value |
| --- | --- |
| Main design SHA-256 | `d2c190461bfbe26c2cadf76ad0ef1f20d6485a7f95866dc9d6b14afe2957915d` |
| Native k6 SHA-256 | `6b68dbae8de12ae761da8722f1a182ee3ff47fe68e829b89e74a2796ded83fcb` |
| App image ID | `sha256:779a86cee7a090a3f42dabb4292ae1322b407efa0343262a91614706972d66ea` |
| Gateway image ID | `sha256:00337adb9644f51e6a39b1c747b7eedb4733b0baa59cc22ff0556acc39b89d64` |
| Fixture SHA-256 | `6f85ed0e3c21e4b76e4c6b5a565a4e91e2f6afde11031e460a381191fea4b2f7` |
| Consolidation script SHA-256 | `47837c94ba08367e9daceef65861597e4c295360d24747c578665c93764e5ef2` |
| Export path | `D:/ASG-Benchmark/E1_MAIN_REVIEW_20261206.json` |
| Export SHA-256 (reviewer verified) | `42484aa80fc3d4841fbbc1d2ba7f0c948d5fecedbf123785bf99af9e6e6f253f` |
| Final segment seal SHA-256 | `9a5f463bae9600aea072df81e84be9fd24e9ac85e5d5e62f90f2307d648f0a98` |

| Batch ID | Retained pairs | Runs | Integrity type |
| --- | --- | ---: | --- |
| `20261205T080625Z-c1048de5b39d4ede` | L1-P1, L2-P1, L3-P1 | 6 | Recovery inventory + child seals |
| `20261205T091453Z-02d755340b054e0a` | L2-P2, L3-P2 | 4 | Recovery inventory + child seals |
| `20261205T100839Z-9f4ca4c40d124e14` | L1-P2 | 2 | Segment and child seals |
| `20261205T103038Z-9209110e9e1e47bc` | L3-P3 | 2 | Segment and child seals |
| `20261206T051052Z-1b07149ddc774be3` | L1-P3 | 2 | Segment and child seals |
| `20261206T052942Z-7448adfc492e461d` | L2-P3 | 2 | Segment and child seals |

Local replay reported PASS for all six archives and their USB copies and for
all 18 client/runtime records. The script checks frozen design, exact comparison
index, source transition, run seals, canonical fixture, schedule digest, unique
Redis epochs and chronological run boundaries. Development restoration and USB
restore verification were reported successful in final segment/recovery receipts.
Integrity verification is not proof of long-term durability or authenticity.

## 3. Observed reliability and goodput

| Outcome | Warm-up | Measurement | Combined |
| --- | ---: | ---: | ---: |
| Scheduled | 1260 | 2520 | 3780 |
| Started | 1260 | 2520 | 3780 |
| Completed HTTP | 1260 | 2520 | 3780 |
| Contract-successful | 1260 | 2520 | 3780 |
| Transport failures | 0 | 0 | 0 |
| Nonconforming HTTP | 0 | 0 | 0 |
| Unresolved | 0 | 0 | 0 |
| Dropped observed | 0 | 0 | 0 |
| Unaccounted slots | 0 | 0 | 0 |

The exact schedule and complete successful accounting imply the following
measurement-only values (180 s combined warm-up/measurement per arm/run,
120 s denominator for measurement goodput per run).

| Level | Successful measurement A / B | Goodput A / B (RPS) |
| --- | ---: | ---: |
| L1 | 180 / 180 | 0.5 / 0.5 |
| L2 | 360 / 360 | 1 / 1 |
| L3 | 720 / 720 | 2 / 2 |

Observed success rate is 100% in the retained comparison runs. This does not
include historical aborted or excluded attempts. It is not an availability SLA,
maximum throughput estimate, or proof of zero false positives in other traffic.

## 4. Quantitative review

Primary analysis uses successful measurement responses only. All 18 retained runs
have complete client accounting, native HTTP/iteration/check consistency, expected
route proportions, exit code zero and matched schedule identity. Totals were
recomputed from individual records. No pilot/warm-up observations are pooled.
Per-level summaries are medians of three run-level values; deltas and relative
changes are medians of matched B-A and 100*(B-A)/A respectively, not differences
or ratios of marginal medians. Ranges are observed min/max, not confidence intervals.

### 4.1 HTTP duration and wall latency by run (ms)

| Pair | Arm | n | HTTP mean | p50 | p95 | p99 | Max | Wall mean | p50 | p95 | p99 | Max |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| L1-P1 | A | 60 | 34.484 | 36.053 | 50.522 | 115.122 | 115.122 | 35.483 | 37.000 | 51.000 | 118.000 | 118.000 |
| L1-P1 | B | 60 | 46.567 | 43.670 | 83.840 | 173.075 | 173.075 | 47.583 | 45.000 | 84.000 | 174.000 | 174.000 |
| L1-P2 | A | 60 | 34.989 | 34.278 | 81.285 | 136.315 | 136.315 | 36.117 | 36.000 | 82.000 | 137.000 | 137.000 |
| L1-P2 | B | 60 | 46.841 | 45.143 | 118.495 | 212.037 | 212.037 | 47.767 | 46.000 | 119.000 | 212.000 | 212.000 |
| L1-P3 | A | 60 | 34.441 | 34.813 | 52.904 | 119.137 | 119.137 | 35.317 | 36.000 | 54.000 | 121.000 | 121.000 |
| L1-P3 | B | 60 | 46.117 | 45.581 | 108.336 | 168.127 | 168.127 | 47.150 | 47.000 | 108.000 | 168.000 | 168.000 |
| L2-P1 | A | 120 | 35.651 | 35.823 | 47.883 | 142.300 | 215.877 | 36.608 | 37.000 | 49.000 | 144.000 | 218.000 |
| L2-P1 | B | 120 | 43.111 | 38.151 | 100.395 | 182.739 | 199.037 | 43.683 | 39.000 | 101.000 | 183.000 | 200.000 |
| L2-P2 | A | 120 | 36.085 | 35.527 | 78.376 | 139.479 | 141.179 | 37.275 | 37.000 | 79.000 | 142.000 | 142.000 |
| L2-P2 | B | 120 | 41.222 | 35.911 | 108.299 | 171.703 | 181.499 | 41.833 | 37.000 | 108.000 | 172.000 | 182.000 |
| L2-P3 | A | 120 | 34.351 | 34.761 | 77.033 | 109.340 | 137.170 | 35.383 | 36.000 | 78.000 | 111.000 | 139.000 |
| L2-P3 | B | 120 | 43.144 | 43.132 | 101.613 | 154.696 | 160.944 | 43.650 | 43.000 | 102.000 | 155.000 | 161.000 |
| L3-P1 | A | 240 | 32.162 | 33.541 | 47.748 | 121.948 | 135.566 | 32.471 | 34.000 | 47.000 | 122.000 | 136.000 |
| L3-P1 | B | 240 | 39.010 | 35.714 | 68.172 | 163.295 | 199.879 | 39.354 | 36.000 | 68.000 | 163.000 | 200.000 |
| L3-P2 | A | 240 | 31.289 | 32.505 | 44.904 | 91.128 | 144.427 | 31.704 | 33.000 | 45.000 | 92.000 | 144.000 |
| L3-P2 | B | 240 | 37.240 | 35.742 | 60.104 | 154.793 | 191.376 | 37.767 | 36.000 | 60.000 | 156.000 | 192.000 |
| L3-P3 | A | 240 | 32.626 | 33.171 | 53.917 | 122.842 | 132.899 | 33.038 | 34.000 | 54.000 | 123.000 | 134.000 |
| L3-P3 | B | 240 | 40.540 | 35.773 | 95.288 | 175.138 | 371.473 | 41.062 | 36.000 | 96.000 | 175.000 | 372.000 |

### 4.2 Paired latency summaries (ms)

| Level | Metric | A median | B median | Median B-A | Delta range | Median relative | Relative range |
| --- | --- | ---: | ---: | ---: | --- | ---: | --- |
| L1 | http_duration mean_ms | 34.484 | 46.567 | +11.852 | [+11.675, +12.083] | +33.90% | [+33.87%, +35.04%] |
| L1 | http_duration p50_ms | 34.813 | 45.143 | +10.768 | [+7.616, +10.865] | +30.93% | [+21.12%, +31.70%] |
| L1 | http_duration p95_ms | 52.904 | 108.336 | +37.210 | [+33.319, +55.431] | +65.95% | [+45.78%, +104.78%] |
| L1 | http_duration p99_ms | 119.137 | 173.075 | +57.953 | [+48.990, +75.722] | +50.34% | [+41.12%, +55.55%] |
| L1 | wall mean_ms | 35.483 | 47.583 | +11.833 | [+11.650, +12.100] | +33.51% | [+32.26%, +34.10%] |
| L1 | wall p50_ms | 36.000 | 46.000 | +10.000 | [+8.000, +11.000] | +27.78% | [+21.62%, +30.56%] |
| L1 | wall p95_ms | 54.000 | 108.000 | +37.000 | [+33.000, +54.000] | +64.71% | [+45.12%, +100.00%] |
| L1 | wall p99_ms | 121.000 | 174.000 | +56.000 | [+47.000, +75.000] | +47.46% | [+38.84%, +54.74%] |
| L2 | http_duration mean_ms | 35.651 | 43.111 | +7.460 | [+5.137, +8.793] | +20.92% | [+14.24%, +25.60%] |
| L2 | http_duration p50_ms | 35.527 | 38.151 | +2.328 | [+0.384, +8.371] | +6.50% | [+1.08%, +24.08%] |
| L2 | http_duration p95_ms | 77.033 | 101.613 | +29.923 | [+24.579, +52.512] | +38.18% | [+31.91%, +109.67%] |
| L2 | http_duration p99_ms | 139.479 | 171.703 | +40.439 | [+32.224, +45.355] | +28.42% | [+23.10%, +41.48%] |
| L2 | wall mean_ms | 36.608 | 43.650 | +7.075 | [+4.558, +8.267] | +19.33% | [+12.23%, +23.36%] |
| L2 | wall p50_ms | 37.000 | 39.000 | +2.000 | [+0.000, +7.000] | +5.41% | [+0.00%, +19.44%] |
| L2 | wall p95_ms | 78.000 | 102.000 | +29.000 | [+24.000, +52.000] | +36.71% | [+30.77%, +106.12%] |
| L2 | wall p99_ms | 142.000 | 172.000 | +39.000 | [+30.000, +44.000] | +27.08% | [+21.13%, +39.64%] |
| L3 | http_duration mean_ms | 32.162 | 39.010 | +6.848 | [+5.951, +7.914] | +21.29% | [+19.02%, +24.26%] |
| L3 | http_duration p50_ms | 33.171 | 35.742 | +2.602 | [+2.173, +3.237] | +7.85% | [+6.48%, +9.96%] |
| L3 | http_duration p95_ms | 47.748 | 68.172 | +20.424 | [+15.200, +41.371] | +42.78% | [+33.85%, +76.73%] |
| L3 | http_duration p99_ms | 121.948 | 163.295 | +52.296 | [+41.348, +63.665] | +42.57% | [+33.91%, +69.86%] |
| L3 | wall mean_ms | 32.471 | 39.354 | +6.883 | [+6.062, +8.025] | +21.20% | [+19.12%, +24.29%] |
| L3 | wall p50_ms | 34.000 | 36.000 | +2.000 | [+2.000, +3.000] | +5.88% | [+5.88%, +9.09%] |
| L3 | wall p95_ms | 47.000 | 68.000 | +21.000 | [+15.000, +42.000] | +44.68% | [+33.33%, +77.78%] |
| L3 | wall p99_ms | 122.000 | 163.000 | +52.000 | [+41.000, +64.000] | +42.28% | [+33.61%, +69.57%] |

B has higher mean HTTP duration and p95 in all nine pairs. p99 at L1 is
low-resolution (60 samples per arm); route-level tails can be low-resolution
at higher levels as well. HTTP duration excludes connection establishment/TLS;
wall latency includes the broader client interval. No isolated TLS/WAF causal
cost or capacity limit is established.

### 4.3 Resource usage by run

Sum of per-service measurement-window means; approximate window, 24 samples per run.
Docker CPU percentages are additive across containers, not host utilization.

| Pair | Arm | CPU sum (%) | RAM sum (MiB) | Gateway CPU (%) | Gateway RAM (MiB) |
| --- | --- | ---: | ---: | ---: | ---: |
| L1-P1 | A | 6.483 | 551.099 | N/A | N/A |
| L1-P1 | B | 7.577 | 562.835 | 0.934 | 12.067 |
| L1-P2 | A | 5.303 | 552.380 | N/A | N/A |
| L1-P2 | B | 10.819 | 565.432 | 1.093 | 11.755 |
| L1-P3 | A | 4.672 | 554.993 | N/A | N/A |
| L1-P3 | B | 11.457 | 562.293 | 1.112 | 11.805 |
| L2-P1 | A | 7.282 | 551.476 | N/A | N/A |
| L2-P1 | B | 13.656 | 563.858 | 0.669 | 12.309 |
| L2-P2 | A | 8.437 | 554.724 | N/A | N/A |
| L2-P2 | B | 12.593 | 562.067 | 0.926 | 12.161 |
| L2-P3 | A | 6.854 | 551.057 | N/A | N/A |
| L2-P3 | B | 9.363 | 561.208 | 1.403 | 12.130 |
| L3-P1 | A | 9.382 | 551.277 | N/A | N/A |
| L3-P1 | B | 16.332 | 563.896 | 1.015 | 12.572 |
| L3-P2 | A | 8.335 | 551.828 | N/A | N/A |
| L3-P2 | B | 15.840 | 563.417 | 0.954 | 12.414 |
| L3-P3 | A | 9.847 | 551.653 | N/A | N/A |
| L3-P3 | B | 17.440 | 562.226 | 1.157 | 12.272 |

| Level | Metric | A median | B median | Median B-A | Delta range | Median relative | Relative range |
| --- | --- | ---: | ---: | ---: | --- | ---: | --- |
| L1 | cpu_percent | 5.303 | 10.819 | +5.516 | [+1.094, +6.785] | +104.01% | [+16.87%, +145.21%] |
| L1 | ram_mib | 552.380 | 562.835 | +11.736 | [+7.300, +13.052] | +2.13% | [+1.32%, +2.36%] |
| L2 | cpu_percent | 7.282 | 12.593 | +4.156 | [+2.510, +6.375] | +49.26% | [+36.62%, +87.54%] |
| L2 | ram_mib | 551.476 | 562.067 | +10.151 | [+7.343, +12.383] | +1.84% | [+1.32%, +2.25%] |
| L3 | cpu_percent | 9.382 | 16.332 | +7.504 | [+6.951, +7.593] | +77.12% | [+74.09%, +90.03%] |
| L3 | ram_mib | 551.653 | 563.417 | +11.589 | [+10.573, +12.619] | +2.10% | [+1.92%, +2.29%] |

CPU differences are percentage points. Do not sum service maxima or infer
Prometheus/Grafana overhead from these A/B treatments.

### 4.4 Resource sampling and telemetry

- 810/810 valid resource records, 432 measurement-window samples; zero missing,
  rejected or warning samples in the retained runs.
- Maximum sample gap 5.062 s; maximum collection duration 3.656 s.
- Minimum sampled Windows RAM 1493 MiB (L1-P3/A); minimum VM RAM 2467.324 MiB.
  The Windows value is below the admission floor, but the continuous watchdog
  has a different threshold; the export does not locate that minimum in a phase.
  It does not establish a preflight violation. No guard relaxation is implied.
- Maximum recorded start jitter 7 ms. Redis observed eviction/error deltas both zero.
- B: 1890 terminal records, 1890 main HTTP200/pass/none; zero unexpected access
  schemas and duplicate IDs. Zero captured audit records and schema errors.
- B behavioral summary: 1890 arrivals, 1890 2xx, 1890 size samples; reported
  4xx/errors/WAF SQLi/WAF XSS deltas zero. Metric helpers default absent series
  to zero, so those zero deltas are not proof that zero-valued series existed.
- Aggregate correlation only for E1. No per-request client/Gateway join.

## 5. Deviations and limitations

- Original batch: resource sampling timeout (`stale_sample`) during L2-P2/B.
  Preserve both attempts of that pair; use the later complete pair instead.
- Continuation: Windows available RAM 1516 MiB, below the 1536 MiB admission
  floor at idle of L1-P2/A; VM RAM was 2622.59 MiB. Preserve both attempts of
  that pair; use the later complete pair instead. No threshold relaxation.
- First and second recovery restored Development and archived partial batches.
- Remaining pairs executed as separate segments with independent admission,
  restoration and backup. Reboot occurred between L3-P3 and L1-P3, not within
  a retained pair. Host cache, resource pressure and elapsed time may confound
  cross-repetition comparisons.
- Docker MemTotal changed from 4107382784 to 4107378688 bytes (-4096 bytes),
  CPUs remained 2. Capacity revision changed only two harness files and was
  accepted by 272 existing + 11 revision tests. The final two pairs used the
  revised contract. This is a documented near-equivalence judgment, not proof
  of identical host state. No change to images or resource safety thresholds.
- Three independent pairs per level support descriptive comparisons only;
  low sample counts make p99 especially uncertain. Single LOCAL synthetic
  environment and low-rate workload limit external validity.
- Report architecture-level overhead, not isolated detector, TLS or observer
  cost. E1 does not establish flood mitigation, NAT fairness or ML quality.

## 6. Acceptance and next actions

E1 quantitative review is accepted with limitations. The nine matched pairs
support descriptive architecture overhead and reliable delivery at the measured
rates only. Preserve the original export and all sealed/excluded archives.
No further E1 rerun is required to populate these tables. This is reviewer
disposition, not a mutation of the historical JSON or final owner sign-off.
P0.7.4 E2/E3, P0.7.5 matched monitoring comparison, P0.7.6 and P0.8 remain open.
