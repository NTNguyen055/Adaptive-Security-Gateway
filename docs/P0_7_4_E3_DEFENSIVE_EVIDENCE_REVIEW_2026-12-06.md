# P0.7.4 — E3 Defensive Evidence Review

- Review date: 2026-12-06 (GMT+7).
- Disposition: **HISTORICAL DEFENSIVE EVIDENCE REVIEWED; E3 MAIN NOT EVALUATED.**
- Repository reviewed read-only at `2a4a14647ffc68e8bfb556631a295966bad60438`.
- This review is not execution authorization and does not change the scenario matrix.

## 1. Source and evidence hierarchy

The reviewer read the committed reports below, not the underlying raw Jenkins,
Docker or D:/E: artifacts. Historical results retain their original revision,
fixture, runtime and acceptance scope. Do not sum overlapping suites or transfer
CI acceptance to a later source revision.

| Source (relative to repository) | Evidence type |
| --- | --- |
| `docs/P0_2_SECURITY_ACCEPTANCE_2026-11-21.md`, sections 4–6 | Historical login/NAT/ban/shadow and Redis tests |
| `docs/P0_5_SECURITY_ACCEPTANCE_2026-11-27.md`, sections 5–7, 9 | Historical unit and HTTPS fault/terminal contracts |
| `docs/P0_6_SECURITY_ACCEPTANCE_2026-12-02.md`, sections 3–6 | Historical WAF regression and privacy/terminal evidence |
| `docs/P0_7_WAF_EVALUATION_ACCEPTANCE_2026-12-04.md`, sections 3, 5, 7–9 | Held-out detector and live functional enforcement |
| `docs/P0_7_4_E2_L_REPEATABILITY_ACCEPTANCE_2026-12-06.md` | Three observed benign repetitions |

Read-only reference: https://github.com/NTNguyen055/Adaptive-Security-Gateway/tree/2a4a14647ffc68e8bfb556631a295966bad60438/docs

## 2. Independent WAF content evidence

The P0.7.2 v2 contextual holdout contains 120 rows: 60 benign and 60 attack.
Ground truth derives from fixture labels rather than WAF decisions.

| Metric | Held-out v2 result |
| --- | ---: |
| TP / TN | 48 / 60 |
| FP / FN | 0 / 12 |
| Accuracy | 90.00% |
| Precision | 100.00% |
| Recall | 80.00% |
| F1 | 88.89% |
| Observed FPR | 0/60 (0%) |
| SQLi recall | 36/40 (90%) |
| XSS recall | 12/20 (60%) |

The 144-row known regression after remediation and P0.6 89-row final detection
regression are not independent holdouts. P0.6 reports 197/197 mandatory checks
across nine invocations, with diagnostics separate. Preserve WAF-EVAL-02 and
WAF-EVAL-03 as residual findings; no tuning on held-out v2. Content detection
recall does not quantify HTTP Flood mitigation.

## 3. Functional defensive behavior

| Control | Historical observed result | What it does not establish |
| --- | --- | --- |
| P0.7.2 live WAF | 5 joined controls: 2 benign pass, 3 WAF blocks; 3 audit events | Load-dependent mitigation, unseen attack recall |
| P0.5 HTTPS Fault Lab | 17/17 cases; 12 terminal observability checks in CI | General under-load or production behavior |
| P0.5 rate-only fault case | Preserved HTTP 429/limit with terminal attribution in isolated historical test | E3 sustained mitigation or current candidate 429 qualification |
| P0.5 local/Redis limiter contracts | 5/5 and 7/7 unit cases in historical CI suite | Measured capacity or live rate-limit curve |
| P0.2 authorized ban and blacklist | 10/10 and 13/13 historical live checks | Automatic attack attribution or mixed-peer collateral |
| P0.2 correlator | Shadow-only observation; automatic issuance disabled | Verified attack or automatic ban |
| E2-L benign repeatability | 450/450 contract success; 0 observed policy rejection | Abnormal mitigation or simultaneous benign/abnormal collateral |

All HTTP outcomes require decision provenance. Infrastructure unavailability,
transport failures, unknowns or missing evidence are not successful mitigation.
No 429 observation in the benign E2-L runs; historical 429 fault evidence is
not a replacement for current E3 qualification. A passing WAF content fixture
is not evidence that a behavioral detector can distinguish abnormal load.

## 4. Original E3 matrix and gaps

| Cell | Status | Missing evidence |
| --- | --- | --- |
| E3-F | NOT EVALUATED | Labeled live abnormal cohort outcomes and timing |
| E3-M-S | NOT EVALUATED | Simultaneous labeled cohorts with verified shared peer |
| E3-M-D | CONDITIONAL / NOT EVALUATED | Verified distinct peer topology and matched cohorts |

No new E3 experiment is conducted by this review. Abnormal mitigation ratio,
mitigation delay, sustained effect, mixed-load legitimate rejection and temporal
recovery remain not evaluable for E3. Do not substitute WAF recall, historical
unit tests, E2 benign outcomes or synthetic offline evaluator tests. E3 remains
open under the existing plan; owner approval is required for any later scope
change. The historical review subtask can close independently.

## 5. Next parallel work: P0.7.5 Monitoring Overhead

The committed benchmark protocol requires a matched Group B comparison with
external Prometheus OFF/ON, built-in instrumentation and security policy held
constant. Existing compose has a separate monitoring profile; committed scrape
config has 15 s interval and 5 s timeout, internal Gateway metrics target on
port 9145. Pinned Prometheus image and local runtime availability still require
verification. Use fresh run-specific Prometheus storage when ON; do not reuse
Development storage. Verify actual successful scrapes, including post-drain,
within the relevant epoch. Compare equivalent windows and include the separate
Prometheus resource footprint. Keep resource watchdog and lifecycle safeguards.

Proposed treatment design: same E1 L2 benign reference workload and fixture,
three independent matched ON/OFF pairs, predeclared order; use per-pair ON minus
OFF differences and descriptive median/min/max. No new measurement is claimed;
no source changes or workload execution are authorized by this document.
