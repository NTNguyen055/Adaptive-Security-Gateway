# P0.7.5 — Monitoring Overhead Acceptance (WP4.5)

- Review date: 2026-12-06 (GMT+7; batch IDs and runtime times are UTC).
- Disposition: **ACCEPTED WITH LIMITATIONS — descriptive matched-pair comparison.**
- Original runner disposition: `PAIR_CANDIDATE_COMPLETE`, `experimental_validity: pending_review`,
  `monitoring_overhead_evaluated: false` (unchanged in all three sealed batches).
- Scope: LOCAL synthetic benign workload only; no workload authorization.

## 1. Design and provenance

ASG-MONITORING-v1 compares Group B with external Prometheus OFF and ON. Built-in
Gateway security, logging and telemetry remain enabled in both treatments. The
measured treatment includes incremental scrape/storage and ON-specific API/TSDB
acquisition, not the isolated cost of the Prometheus process or built-in observer.
Each run uses the corresponding E1 L2 schedule at 1 RPS, 60 s warm-up, 120 s
measurement and 25 s settle. Three pairs: OFF/ON, ON/OFF, OFF/ON. The two pre-start
failures are excluded from measurement statistics, not deleted from evidence.

Design SHA-256: `beba0e283f985c88899d63af925e108041d968a5a7bd06c995461dad1c439d93`.
Frozen VM capacity: 4,107,378,688 bytes, 2 CPUs. Same canonical synthetic fixture
and pinned application, Gateway, database, Redis and Prometheus image identities
as reported by the runner. No production traffic or real user data.

The reviewer read the three operator-supplied console files and recomputed the
statistics from their JSON. Local and USB archive seals, runtime ownership and
restoration are operator-reported; raw D:/E: archives were not independently read.
File hashes below identify the received console files, not archive manifests.

| Pair | Console file | Received file SHA-256 |
| --- | --- | --- |
| MON-P1 | `Pasted text(20261206-155513).txt` | `538e4dfa0279eb46cb1faeac15e60855b0dfad1e5ae2a2e30e019aa3986d6537` |
| MON-P2 | `Pasted text(20261206-162414).txt` | `0d05124d76ff18397b7a09dba980a72e904cd19e746939c6ffa86a04f0a69d5d` |
| MON-P3 | `Pasted text(20261206-164439).txt` | `27a2a093a821a38f3f1d9d8ef749f302b112e22c4aaf856f72887fa7e20e022f` |

| Pair | Batch | Seal SHA-256 | Order |
| --- | --- | --- | --- |
| MON-P1 | `20261206T153646Z-ff60b34f523b4c66` | `4f69d863d08eea66a4b0f492a2648cc5ae8702e0b505f1fd3dd847e4fa886ae7` | OFF → ON |
| MON-P2 | `20261206T160945Z-1c6975e6f38d44dc` | `a91fc641022d89274093f737ca53e7deeeb40a40fde30058e504e0b4944d6aa4` | ON → OFF |
| MON-P3 | `20261206T162829Z-b0502838dec34257` | `9d489e0d3b7d6e78647dcd97d2fc4e7d57070eef0c5844e32eab1fbb7dcfc6b0` | OFF → ON |

| Pair | Treatment | Run ID | Schedule SHA-256 |
| --- | --- | --- | --- |
| MON-P1 | OFF | `20261206T153714Z-09a715469f1549d5` | `b5c4d5bc371053b160df221c74c7771f1a760a3d2c297fdedbfd3f4394327bf3` |
| MON-P1 | ON | `20261206T154307Z-893893777dbb4254` | `b5c4d5bc371053b160df221c74c7771f1a760a3d2c297fdedbfd3f4394327bf3` |
| MON-P2 | ON | `20261206T161014Z-5048f3d69b78432e` | `329c02849e06930ec048589ccaab06b7b0550f04f576501a9eb80384c7f3055d` |
| MON-P2 | OFF | `20261206T161640Z-be3cdc9bc82a4614` | `329c02849e06930ec048589ccaab06b7b0550f04f576501a9eb80384c7f3055d` |
| MON-P3 | OFF | `20261206T162859Z-dff2e5a3916c4a5b` | `62c37137fd7a203248039c1019e2d5a7231434842dd7a520f5ea4f93981dc3e8` |
| MON-P3 | ON | `20261206T163454Z-322f44cd8b8f45e6` | `62c37137fd7a203248039c1019e2d5a7231434842dd7a520f5ea4f93981dc3e8` |

Matched-context fingerprints agree within each pair; P1 differs from P2/P3:

- P1: `898b008e656783573c559be125984edad2d6ee86e48ea2da3aab470d5a3daf42`.
- P2/P3: `1ff2f9f54a480e61d684a7ff4acf207cf2e8d63df0c02f5df7f7b1cee8a6cd30`.

This limits cross-pair comparability. Do not infer the precise cause of the
fingerprint difference from the summary alone. Each pair retains its own
context. No changes to historical runner sources or evidence are needed.

## 2. Accounting and latency

All six runs reported accounting complete, full offered load and runtime verified.
Each has 60/60 warm-up and 120/120 measurement successes, 120 measurement HTTP 200,
zero measurement transport errors/drops, and 180 terminal main HTTP 200/pass/none
records. Total: 1,080/1,080 successful (360 warm-up, 720 measurement), 180 per run.
Goodput is 1 RPS for every measurement. Terminal consistency is aggregate, not
request-level correlation. No adverse HTTP outcome is reported in these runs.

| Pair | Treatment | HTTP mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) |
| --- | --- | ---: | ---: | ---: | ---: |
| MON-P1 | OFF | 54.632 | 38.620 | 208.552 | 298.181 |
| MON-P1 | ON | 60.579 | 40.639 | 226.173 | 331.786 |
| MON-P2 | OFF | 50.687 | 38.382 | 191.925 | 265.957 |
| MON-P2 | ON | 56.889 | 41.489 | 216.953 | 310.736 |
| MON-P3 | OFF | 51.389 | 38.987 | 179.022 | 268.810 |
| MON-P3 | ON | 56.221 | 38.678 | 190.135 | 304.361 |

## 3. Resource and scrape evidence

All six runs: 48/48 valid resource records, 24 measurement samples, zero warnings.
Total: 288 valid records, 144 measurement samples. Idle timing passed with six
samples per run. All collection maxima are below 5 s; watchdog freshness remains
15 s. Reported resource windows use client scenario origin and approximate host
wall clock, not verified cross-source clock provenance.

| Pair | Treatment | CPU sum of means (%) | RAM sum of means (MiB) | Max acquisition (s) | Max window gap (s) | Min Windows available (MiB) | Min VM available (MiB) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| MON-P1 | OFF | 11.647 | 566.441 | 2.484 | 5.058 | 1665 | 2484.184 |
| MON-P1 | ON | 10.736 | 581.204 | 2.360 | 5.043 | 1469 | 2478.469 |
| MON-P2 | OFF | 7.665 | 563.129 | 2.328 | 5.054 | 2020 | 2521.770 |
| MON-P2 | ON | 13.333 | 581.204 | 2.391 | 5.056 | 1762 | 2479.406 |
| MON-P3 | OFF | 9.481 | 561.888 | 2.328 | 5.060 | 1715 | 2489.129 |
| MON-P3 | ON | 15.093 | 579.230 | 2.360 | 5.055 | 1754 | 2471.668 |

### Per-service measurement means

| Pair | Treatment | Service | Docker CPU (%) | RAM (MiB) |
| --- | --- | --- | ---: | ---: |
| MON-P1 | OFF | app | 6.727 | 112.704 |
| MON-P1 | OFF | db | 1.907 | 437.496 |
| MON-P1 | OFF | gateway | 0.593 | 12.170 |
| MON-P1 | OFF | redis | 2.421 | 4.071 |
| MON-P1 | ON | app | 5.281 | 110.237 |
| MON-P1 | ON | db | 1.800 | 436.837 |
| MON-P1 | ON | gateway | 1.539 | 12.183 |
| MON-P1 | ON | prometheus | 0.606 | 17.940 |
| MON-P1 | ON | redis | 1.511 | 4.005 |
| MON-P2 | OFF | app | 2.381 | 109.900 |
| MON-P2 | OFF | db | 2.510 | 436.917 |
| MON-P2 | OFF | gateway | 0.828 | 12.106 |
| MON-P2 | OFF | redis | 1.945 | 4.206 |
| MON-P2 | ON | app | 7.113 | 110.721 |
| MON-P2 | ON | db | 1.693 | 436.817 |
| MON-P2 | ON | gateway | 0.774 | 12.164 |
| MON-P2 | ON | prometheus | 1.542 | 17.465 |
| MON-P2 | ON | redis | 2.212 | 4.037 |
| MON-P3 | OFF | app | 2.638 | 110.138 |
| MON-P3 | OFF | db | 2.136 | 435.529 |
| MON-P3 | OFF | gateway | 1.102 | 12.150 |
| MON-P3 | OFF | redis | 3.605 | 4.071 |
| MON-P3 | ON | app | 8.265 | 110.517 |
| MON-P3 | ON | db | 1.619 | 435.208 |
| MON-P3 | ON | gateway | 0.839 | 12.250 |
| MON-P3 | ON | prometheus | 1.117 | 17.191 |
| MON-P3 | ON | redis | 3.253 | 4.063 |

CPU figures are sums of Docker per-container mean percentages, not physical
host utilization. RAM figures are sums of container means, not full VM memory.
P1 ON minimum Windows available memory is 1,469 MiB, below the 1,536 MiB admission
floor. The timestamp/phase of the minimum is unknown from the summary; this is
not evidence of an admission violation. Runtime safety thresholds differ.

| Pair ON | Distinct measurement scrapes | Maximum observed gap (s) | Before / post-drain | TSDB observed max (bytes) | Minimum coverage |
| --- | ---: | ---: | --- | ---: | --- |
| MON-P1 | 8 | 15.001609 | Yes / Yes | 24071 | PASS |
| MON-P2 | 8 | 15.000032 | Yes / Yes | 24070 | PASS |
| MON-P3 | 8 | 15.000498 | Yes / Yes | 24049 | PASS |

OFF scrape and TSDB observations are null, not zero. The 24 observed distinct
measurement scrapes across three ON runs meet the minimum, not continuous
coverage. TSDB observed sizes are short-run observations, not a retention or disk
capacity estimate. API polling and TSDB measurement add ON-specific cost.

## 4. Paired estimates

For each pair compute ON minus OFF. Relative latency difference is
100 * (ON - OFF) / OFF per pair. Report median and range across three paired
values, not the difference of marginal medians and not pooled percentiles.

| Metric | P1 | P2 | P3 | Median | Minimum | Maximum |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| mean latency (ms) | +5.948 | +6.202 | +4.832 | +5.948 | +4.832 | +6.202 |
| mean latency relative (%) | +10.887 | +12.236 | +9.402 | +10.887 | +9.402 | +12.236 |
| p50 latency (ms) | +2.019 | +3.107 | -0.309 | +2.019 | -0.309 | +3.107 |
| p50 latency relative (%) | +5.228 | +8.095 | -0.793 | +5.228 | -0.793 | +8.095 |
| p95 latency (ms) | +17.621 | +25.028 | +11.113 | +17.621 | +11.113 | +25.028 |
| p95 latency relative (%) | +8.449 | +13.041 | +6.208 | +8.449 | +6.208 | +13.041 |
| p99 latency (ms) | +33.605 | +44.779 | +35.551 | +35.551 | +33.605 | +44.779 |
| p99 latency relative (%) | +11.270 | +16.837 | +13.225 | +13.225 | +11.270 | +16.837 |
| Goodput (RPS) | +0.000 | +0.000 | +0.000 | +0.000 | +0.000 | +0.000 |
| CPU (percentage points) | -0.911 | +5.668 | +5.612 | +5.612 | -0.911 | +5.668 |
| RAM (MiB) | +14.763 | +18.075 | +17.342 | +17.342 | +14.763 | +18.075 |

Mean, p95 and p99 latency increase in all three pairs; p50 increases in two and
decreases slightly in P3. Goodput is unchanged at the offered rate; not a
capacity limit. RAM increases in all pairs. CPU is mixed (one negative and two
positive differences); do not interpret negative P1 as a CPU saving caused by
Prometheus. The direct Prometheus mean footprint is 0.606–1.542 Docker CPU % and
17.191–17.940 MiB RAM. Differences include the behavior of other services.

## 5. Deviations and continuity

| Failed batch | Disposition | Recovery receipt seal |
| --- | --- | --- |
| `20261206T143323Z-b47aebe718d64cc8` | Missing APP_V3_COMMAND import; pre-start recovery; P3 owner retained | `1adfd5142097e672c068519425bf6b27dc8ecba9433b4b98fabf3dd516a2f071` |
| `20261206T145420Z-7f2428c7533e4045` | Stale idle sample (11.297 s); TLS probe only; new owner adopted | `c69e25ba7dec908c48be571d09e93e1412190d882c3afd4171d102ad1a53e595` |

Collector v2 overlaps full runtime verification with acquisition and uses a final
running-ID fence. It retains full phase-boundary checks and 15 s freshness;
observation timing differs from v1 and does not prove continuous identity. All six
successful runs used v2. The earlier failed sample is not a controlled speedup
comparison. Local tests reported 86/86 monitoring after remediation plus 18/18
continuation tests (104 targeted cases across these runs; not one new full CI).

Epoch history independently compared from supplied JSON: 41 → 43 → 45 distinct,
ordered prefixes preserved, exactly two new epochs per successful pair. P2 final
core owner is OFF; Prometheus owner remains ON. P3 final owner is ON for both.
All three summaries report restoration PASS, owner verified, USB verified and
marker retired. The final sealed batch is `20261206T162829Z-b0502838dec34257`;
final core and Prometheus run `20261206T163454Z-322f44cd8b8f45e6`.

## 6. Acceptance and boundaries

WP4.1–WP4.5 accepted for the measured LOCAL benign profile. The experiment
estimates incremental external monitoring cost under 1 RPS on this system,
with three paired observations, unbalanced order (2 OFF-first, 1 ON-first),
shared host, different cross-pair context fingerprints and approximate clock
alignment. No statistical significance, production SLA, saturation throughput,
continuous scrape coverage or request-level terminal join is established.
The original console flags and seals remain unchanged. E3 main and temporal
recovery are still unevaluated. This review does not authorize new workload,
modify source, deploy production or grant Baseline Ready.
