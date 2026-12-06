# P0.7.4 — E2-L Nominal Recovery & E3 Evidence Admission Review

- Evidence date: 2026-12-06 (GMT+7).
- Disposition: **WP-A ACCEPTED WITH LIMITATIONS; WP-B OFFLINE REVIEW COMPLETE; LIVE E3 OPEN.**
- Scope: review of existing evidence only; no workload execution or repository changes.

## 1. Evidence identity

- Console export SHA-256: `310cdd8cd9ea7c0a24c09aedfb8ee45d92a0b9926e3a5f5d989d3bb26f519a49`.
- Recovery review script SHA-256: `7132609788a650215dc1d6de5b52e0d05b77a49b234ff1d84b403342719da751`.
- Local operator reported verified archives on D: and E: for all three repetitions.
- Reviewer parsed the supplied console export, checked arithmetic, windows and flags; raw archives
  were not independently accessed by the reviewer.

| Rep | Batch ID | Run ID | Historical result |
| --- | --- | --- | --- |
| 1 | `20261206T090331Z-e8addae05cc74136` | `20261206T090349Z-8b89d6b506df42c9` | INCOMPLETE |
| 2 | `20261206T111129Z-234bbd1f79154b47` | `20261206T111147Z-4fe11ad790384677` | ACCOUNTING_COMPLETE |
| 3 | `20261206T112712Z-6fc553c4505a4019` | `20261206T112732Z-7e8ddeee37224647` | ACCOUNTING_COMPLETE |

Archive seals:

- P1: `50db3e2d86f15a805df5fd490a79f04b1a190a06626306a5fbb3940f97144372`.
- P2: `0f5f4af7a068cff117ab6ea11b063271dc449c9d8d4c99f6f4d2df823c1f198f`.
- P3: `00f0bb42628bcdb5106889ed9c9946be15bd192056b5d0933329cf61d5dbabf4`.

## 2. Nominal recovery results

Threshold: max(100 ms, 2 × before p95). Two consecutive qualified 20 s windows are
required for confirmation; each window has 10 legitimate requests. The confirmation
time is measured relative to the nominal recovery origin, not an attack onset.

| Rep | Before p95 (ms) | Limit (ms) | Recovery max (ms) | Qualified | Success | Confirmation (s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| P1 | 146.9078 | 293.8156 | 176.3966 | 6/6 | 60/60 | 40 |
| P2 | 158.0174 | 316.0348 | 217.5728 | 6/6 | 60/60 | 40 |
| P3 | 159.1402 | 318.2804 | 173.6756 | 6/6 | 60/60 | 40 |

| Window (s) | P1 p95 (ms) | P2 p95 (ms) | P3 p95 (ms) |
| --- | ---: | ---: | ---: |
| 0–20 | 93.1093 | 56.5325 | 48.5169 |
| 20–40 | 56.1199 | 61.9809 | 76.7250 |
| 40–60 | 125.4201 | 123.7138 | 137.8619 |
| 60–80 | 176.3966 | 217.5728 | 173.6756 |
| 80–100 | 45.9887 | 57.3811 | 50.6898 |
| 100–120 | 58.3070 | 56.3074 | 56.2902 |

All 18 windows were complete, eligible and qualified; 180/180 scheduled recovery
requests were started, completed and passed. All reported transport, drop, missing,
unknown, cross-window and after-horizon counts were zero. Native counts were consistent.
Nearest-rank p95 and p99 equal maximum for n=10; do not infer precise tail quantiles.
The 180 observations are part of the existing 450 E2-L requests, not new measurements.

## 3. Clock and interpretation

| Rep | Before origin delta (ms) | Event delta | Recovery delta | Exact mapping | Max jitter (ms) |
| --- | ---: | ---: | ---: | --- | ---: |
| P1 | 0 | 0 | 1 | False | 2 |
| P2 | 0 | 0 | 0 | True | 2 |
| P3 | 0 | 1 | 1 | False | 2 |

The first two windows qualify in every run, beginning at nominal offset 0 and
confirmed at 40 s. This is a descriptive recovery criterion after a legitimate burst;
there is no demonstrated attack recovery delay, causal service disruption or verified
cross-source temporal mapping. All `temporal_recovery_verified` flags remain false.
P1 retains its historical INCOMPLETE result and scoped planned-cohort acceptance.
No archive timestamps, seals or original dispositions are modified.

## 4. WP-B — Offline decision/evidence qualification

Reviewed four existing modules and their synthetic unit tests:

| Module | Evidence responsibility |
| --- | --- |
| `security_load_plan.py` | Frozen candidate design equality; independent labels |
| `security_load_evidence.py` | Client-terminal join, status and decision provenance |
| `security_load_windows.py` | Nominal windows, censoring and recovery semantics |
| `security_load_replay.py` | Native count consistency and aggregate review |

Executed 60/60 existing synthetic tests in 0.914 s in a reconstructed sandbox
using the four original module/test pairs and dependencies from
`benchmark-identity-transition-source.zip`. This is a local reviewer execution,
not 60 additional distinct tests or a rerun of the final Windows repository.
No new HTTP workload, Docker operations or attack generator were executed.

Decision provenance distinguishes confirmed policy block/limit from upstream HTTP
errors, infrastructure unavailability and unknown decisions. Missing, duplicate
or mismatched request IDs cannot be treated as confirmed mitigation. Planned peer
labels alone do not verify actual network topology. Native arithmetic alone does
not verify producer identity or clock alignment.

## 5. WP-C — Required independent recorded E3 evidence

The existing historical report `P0_7_4_E3_DEFENSIVE_EVIDENCE_REVIEW_2026-12-06.md`
does not contain a main E3 trace. E2 nominal recovery cannot substitute for E3.
For any independently collected, authorized defensive lab trace, retain these
items locally and export minimized review results only:

| Evidence category | Minimum content |
| --- | --- |
| Identity | Closed run ID, design, revision, config/image/fixture fingerprints and seals |
| Ground truth | Independently assigned cohort labels, never inferred from decisions |
| Client and terminal | Scoped request IDs, outcomes, terminal schema-v3 decision provenance |
| Native | Original native counters and capture/producer identity |
| Timing | Nominal and observed boundaries, clock provenance, capture horizon |
| Peer topology | Actual shared/distinct-peer evidence, anonymized in export |
| Lifecycle | Runtime ownership, resource samples, restoration and deviations |

Use the existing offline replay pipeline only for matching trace schemas and
designs. Do not reconstruct missing native counters, label from HTTP status,
or assert topology from planned peer names. Preserve raw evidence privately;
do not export raw IPs, credentials, payloads or restricted audit content.

| Scenario | Disposition |
| --- | --- |
| E3-F | NOT EVALUATED — recorded main evidence absent |
| E3-M-S | NOT EVALUATED — mixed cohort and actual shared-peer evidence absent |
| E3-M-D | CONDITIONAL / NOT EVALUATED — distinct-peer proof absent |

Mitigation, collateral, first/sustained mitigation and E3 temporal recovery remain
not evaluable. Synthetic tests establish evaluator behavior, not gateway effectiveness.

## 6. E4/E5 scope review

Read-only source: `tests/benchmark/docs/BENCHMARK_PROTOCOL.md` at
`2a4a14647ffc68e8bfb556631a295966bad60438`, sections 8.4, 10.6, 11.

- E4-B: bot-like behavior is not covered by E2-L; separate behavior and UA signatures.
  No new evidence supplied; optional E4 scope must be explicitly recorded.
- E4-L: optional login abuse; V3 login accounting disabled in the candidate.
  Missing login feature coverage must remain missing; no claim of live E4-L.
- E5: protocol explicitly permits scoped P0.5/P0.6 dependency-fault evidence.
  The historical defensive review reports 17/17 HTTPS Fault Lab cases. This
  supports scoped functional fault behavior, not load-dependent recovery.
  No new fault injection is required for that historical claim.

## 7. Final status and next action

WP-A is accepted within the nominal-client-window scope. WP-B offline evaluator
review is complete, not live qualification. WP-C needs independent recorded E3
evidence; no E3 main result is claimed. E4/E5 scope is documented; owner decision
on optional coverage remains open. P0.7.4 final acceptance and P0.8 remain open.
Do not repeat E2-L, E1 or Monitoring measurements for these missing claims.
No change to the frozen design or scope is approved by this report.

This addendum supplements the E2-L repeatability and E3 historical evidence reports.
Update the P0.7.6 consolidated report and master plan after the remaining disposition
is explicitly agreed, rather than overwriting original reports.
