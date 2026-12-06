# P0.7.4 — E2-L P1 Scoped Experimental Acceptance

- Review date: 2026-12-06 (GMT+7).
- Disposition: **ACCEPTED WITH LIMITATIONS — planned-slot cohorts only**.
- Original sealed run disposition: `INCOMPLETE / e2_phase_clock_mapping` (unchanged).
- Scope: local synthetic benign workload, Group B, Rule-Based Gateway.
- Workload authorization: false. This review is not an execution receipt.

## 1. Provenance and evidence

Results below derive from the operator's local console output of the closed-clock
review. The reviewer inspected the review implementation and its corresponding
runner source, but has not independently accessed the D: or E: archive bytes.
The local reviewer reported verification of both archives and source identities.

| Identity | Value |
| --- | --- |
| Batch | `20261206T090331Z-e8addae05cc74136` |
| Run | `20261206T090349Z-8b89d6b506df42c9` |
| Design SHA-256 | `977f38c676f15728b44c30fc4cfcdd36de47031813b170c7e96c921b7f4d72fd` |
| Slot SHA-256 | `3d546d91bf47fe0f71706b7fe92fe16308c734af5c3e116239b9948107d90de6` |
| Batch seal SHA-256 | `50db3e2d86f15a805df5fd490a79f04b1a190a06626306a5fbb3940f97144372` |
| Runner SHA-256 | `98e0f447f5659812a2a6cbd6342ee89ad5cc261ab5b37978fe0d5a6f5a70c31d` |
| JS SHA-256 | `0e98da189bac00d83817aa74ba87b964dd2222647e9949e9c2317928f49dacef` |
| Review script SHA-256 | `8d872dcaeb9afe7dd0a2cde9ccca6959b39e10072106e733b5884785f2ecb5d4` |

Original execution reported successful Development restoration, USB verification,
and marker retirement. No historical seal, timestamp, or summary is changed by
this acceptance. The two earlier prelaunch denials (native option mismatch and
Windows memory floor) remain recovery evidence, not measured repetitions.

## 2. Planned-slot workload accounting

| Metric | Before | Event | Recovery | Total |
| --- | ---: | ---: | ---: | ---: |
| Scheduled / started / completed HTTP | 30 | 60 | 60 | 150 |
| HTTP 200 + HTML + expected marker | 30 | 60 | 60 | 150 |
| Confirmed terminal pass | 30 | 60 | 60 | 150 |
| Joined terminal records | 30 | 60 | 60 | 150 |
| Policy limit / block | 0 | 0 | 0 | 0 |
| Reject / unavailable / unknown | 0 | 0 | 0 | 0 |
| Nonconforming HTTP / transport | 0 | 0 | 0 | 0 |
| Dropped / unresolved / unaccounted | 0 | 0 | 0 | 0 |

Each phase has matching native iterations and HTTP request counts, zero native
dropped iterations, and an empty native comparison issues list. No duplicate or
unmatched terminal records were reported. All three cohorts have observed
legitimate success ratio 1.0 and observed legitimate policy rejection ratio 0.0.
The offline accounting object retains `native_counters_verified=false`;
separate native comparison establishes consistency within the reviewed data,
not a new live authorization or independent runtime attestation.

## 3. Descriptive latency (successful HTTP duration)

| Metric (ms) | Before (n=30) | Event (n=60) | Recovery (n=60) |
| --- | ---: | ---: | ---: |
| Mean | 48.052980 | 34.011232 | 43.865632 |
| p50 | 43.9900 | 34.2761 | 40.6362 |
| p95 | 146.9078 | 54.1963 | 93.1093 |
| p99 | 239.7715 | 130.7725 | 176.3966 |
| Max | 239.7715 | 130.7725 | 176.3966 |

Nearest-rank estimator. p99 is low-resolution for every phase; it equals the
maximum in these samples. Event mean and p95 are lower than Before in this
run, but this does not establish causality or a performance improvement from
increased load. Cache state, connection behavior, host variability and small
samples may confound the comparison. These are planned cohorts, not verified
actual-time recovery windows. One repetition is not a replicated estimate.

## 4. Clock deviation and disposition

| Phase | Origin deviation (ms) | Max absolute own-origin jitter (ms) |
| --- | ---: | ---: |
| Before | 0 | 1 |
| Event | 0 | 2 |
| Recovery | +1 | 1 |

The original exact-origin equality failed. The independent exit clause passed:
nominal recovery end minus observed generator exit was 906 ms, within its
existing 1000 ms allowance. Capture covered the nominal end, generator exit
code was 0, and each phase had a unique origin. Gateway clock probes use coarse
seconds and do not establish per-request synchronization. Do not repair
historical clocks or retroactively relax acceptance thresholds.

For future work, distinguish observed per-phase origins from the nominal
schedule. Predefine timing admissibility and boundary handling independently of
observed outcomes before approving a revised experimental contract. Keep the
original run disposition and separately label derived cohort results. No
revised tolerance or recovery-time result is approved here.

## 5. Acceptance boundaries and remaining work

| Scope | Disposition |
| --- | --- |
| E2-L P1 planned-slot request accounting | Accepted |
| Native/client count consistency | Accepted |
| Request-level terminal decision coverage | Accepted |
| Observed benign availability and collateral | Accepted |
| Descriptive planned-cohort latency | Accepted |
| Exact time-window recovery | Not evaluable under original contract |
| Abnormal mitigation / HTTP 429 qualification | Not demonstrated by this run |
| Actual peer topology | Not verified |
| E2-L repetitions 2 and 3 | Not performed in supplied evidence |
| E3-F, E3-M-S, conditional E3-M-D | Not evaluated |
| Resource/telemetry quality | Separate archive review pending |
| Monitoring on/off overhead | Not measured by this run |
| P0.7.4 / P0.7 / P0 final acceptance | Pending |

Zero observed collateral is not a population false-positive rate, SLA, or
proof of general attack resistance. A benign cohort has no abnormal mitigation
denominator. No rate-limit trigger, capacity bound, or distinct-peer conclusion
follows from HTTP 200 results alone.

## 6. Next research work

Reuse the sealed E2-L resource/metrics evidence to assess sampling coverage and
telemetry consistency without generating traffic. Finish E1 quantitative paired
analysis using the existing minimized export `E1_MAIN_REVIEW_20261206.json`.
Do not conflate E1 A/B architectural overhead with monitoring on/off overhead.
Keep the original scenario matrix and all missing evidence visible in the
consolidated report. A scope change requires explicit owner disposition and
cannot be represented as completion of the original experimental plan.
