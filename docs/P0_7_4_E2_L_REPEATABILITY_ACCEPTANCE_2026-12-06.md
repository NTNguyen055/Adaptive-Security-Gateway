# P0.7.4 — E2-L Repeatability Acceptance

- Review date: 2026-12-06 (GMT+7).
- Disposition: **ACCEPTED WITH LIMITATIONS — planned-cohort benign repeatability.**
- Scope: three LOCAL synthetic benign repetitions, Group B, Rule-Based Gateway.
- No workload authorization; historical seals and dispositions remain unchanged.

## 1. Provenance and method

This review consolidates the operator-supplied P1 closed-clock review and P2/P3 native
runner summaries. It supplements, rather than overwrites, `P0_7_4_E2_L_P1_ACCEPTANCE_2026-12-06.md`.
The reviewer has not independently accessed the D:/E: archive bytes. Local lifecycle,
seal and USB verification are operator-reported.

| Repetition | Batch ID | Run ID | Original result |
| --- | --- | --- | --- |
| P1 | `20261206T090331Z-e8addae05cc74136` | `20261206T090349Z-8b89d6b506df42c9` | INCOMPLETE: e2_phase_clock_mapping |
| P2 | `20261206T111129Z-234bbd1f79154b47` | `20261206T111147Z-4fe11ad790384677` | ACCOUNTING_COMPLETE |
| P3 | `20261206T112712Z-6fc553c4505a4019` | `20261206T112732Z-7e8ddeee37224647` | ACCOUNTING_COMPLETE |

| Repetition | Design SHA-256 | Batch seal SHA-256 |
| --- | --- | --- |
| P1 | `977f38c676f15728b44c30fc4cfcdd36de47031813b170c7e96c921b7f4d72fd` | `50db3e2d86f15a805df5fd490a79f04b1a190a06626306a5fbb3940f97144372` |
| P2 | `c38b486db0f397edfee1f1b0ef7a51e6191d4e8fbaac6bddbd4667042eb68ab0` | `0f5f4af7a068cff117ab6ea11b063271dc449c9d8d4c99f6f4d2df823c1f198f` |
| P3 | `1745a1164f63755f072ff26c31a514da45c1b5cadc39b698995d76b51d6cc104` | `00f0bb42628bcdb5106889ed9c9946be15bd192056b5d0933329cf61d5dbabf4` |

P2 and P3 use the prospective v2 review runner; packaged runner SHA-256:
`76da08eb52188edb922b21802e70ad24da5e46d3f79c654e7d97a6f764880a19`.
P2 operator checksum and targeted regression: 5 files matched; 17/17 tests passed.
Cumulative targeted test passes across prior checkpoints: 168; not a count of unique
tests or a new full regression. P3 is a new experimental repetition, not a unit test.

Each run has 30 before, 60 event and 60 recovery slots across the same nominal
60/20/120 s phases, with independent canonical schedule identities. The earlier
prelaunch denials are not measured repetitions. No pilot or E1 requests are pooled.

## 2. Request accounting

| Measure | P1 | P2 | P3 | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| Scheduled / started / HTTP / contract success | 150 | 150 | 150 | 450 |
| Confirmed pass / terminal joined | 150 | 150 | 150 | 450 |
| Limit / block / reject / unavailable / unknown | 0 | 0 | 0 | 0 |
| Transport / nonconforming / dropped | 0 | 0 | 0 | 0 |
| Unresolved / unaccounted / terminal unjoined | 0 | 0 | 0 | 0 |

Observed legitimate success = 450/450 (100%); observed legitimate policy rejection
= 0/450 (0%). All three runs report matching native/client counts. These are
sample-specific descriptive outcomes, not population FPR, throughput capacity or SLA.

## 3. Descriptive successful HTTP duration (ms)

| Phase | Repetition | n | Mean | p50 | p95 | p99 / max |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Before | P1 | 30 | 48.0530 | 43.9900 | 146.9078 | 239.7715 |
| Before | P2 | 30 | 47.0016 | 45.2099 | 158.0174 | 226.4548 |
| Before | P3 | 30 | 48.2804 | 45.2802 | 159.1402 | 181.0309 |
| Event | P1 | 60 | 34.0112 | 34.2761 | 54.1963 | 130.7725 |
| Event | P2 | 60 | 50.7887 | 35.6465 | 131.1924 | 387.8616 |
| Event | P3 | 60 | 39.2729 | 35.0685 | 92.1591 | 261.4080 |
| Recovery | P1 | 60 | 43.8656 | 40.6362 | 93.1093 | 176.3966 |
| Recovery | P2 | 60 | 44.7444 | 44.7435 | 61.9809 | 217.5728 |
| Recovery | P3 | 60 | 43.3257 | 44.2625 | 76.7250 | 173.6756 |

| Phase | Median run mean [min, max] | Median run p50 | Median run p95 [min, max] | Largest max |
| --- | ---: | ---: | ---: | ---: |
| Before | 48.0530 [47.0016, 48.2804] | 45.2099 | 158.0174 [146.9078, 159.1402] | 239.7715 |
| Event | 39.2729 [34.0112, 50.7887] | 35.0685 | 92.1591 [54.1963, 131.1924] | 387.8616 |
| Recovery | 43.8656 [43.3257, 44.7444] | 44.2625 | 76.7250 [61.9809, 93.1093] | 217.5728 |

Nearest-rank percentiles are calculated per run; medians are across three run
statistics, not pooled percentiles. All p99 estimates are low-resolution. Event
latency varies substantially; retain every repetition, including P2 maximum
387.8616 ms. No causal attribution to a particular module or host factor.

## 4. Clock, telemetry and lifecycle

| Check | P1 | P2 | P3 |
| --- | --- | --- | --- |
| Origins (before/event/recovery), deviation ms | 0/0/+1 | 0/0/0 | 0/+1/+1 |
| Starts outside nominal phase | 0 | 0 | 0 |
| Nominal horizon covered | Yes | Yes | Yes |
| Nominal end minus observed exit (ms) | 906 | 901 | 901 |
| Original exit clause | Pass | Pass | Pass |
| Development restoration / USB / marker retirement | Pass | Pass | Pass |
| Audit source | EMPTY, post-closure receipt | EMPTY, prospective receipt | EMPTY, prospective receipt |

Contract v2 retains the 1 ms deviation and request accounting in P3 without
changing timestamps or retroactively revising P1. Full clock provenance, temporal
recovery and actual peer topology remain unverified. OBS-01 is resolved only for
prospective metadata receipts; no raw audit archive or rotation completeness claim.
P1 original archive still lacks the audit artifact. OBS-02 is resolved within
the new review pipeline: before counters are absent; arrivals, 2xx and size
samples each report after=150 per run; all strict deltas remain null. Counter
epoch continuity, zero WAF deltas and zero observation errors are not verified.

P1 resource quality is covered separately by the observability report. P2/P3
summaries report successful admission and closure but do not contain detailed
CPU/RAM sampling statistics. Do not extrapolate P1 resource use to those runs.

## 5. Acceptance and next steps

| Scope | Disposition |
| --- | --- |
| E2-L planned-cohort repeatability | Accepted with limitations, 3/3 |
| WP2 prospective integration | Accepted in observed P2/P3 scope |
| Full temporal recovery and peer topology | Not verified |
| E3 abnormal/mixed-load mitigation | Not evaluated by these benign runs |
| P0.7.5 Monitoring ON/OFF | Pending |
| P0.7.6 / P0.8 | Pending |

Retain the E3 candidate matrix and gaps. Historical defensive evidence is
reviewed separately in `P0_7_4_E3_DEFENSIVE_EVIDENCE_REVIEW_2026-12-06.md`.
A scope change or deferral requires explicit owner disposition; no automatic
promotion of P0.7.4, P0.7 or P0 to full PASS. No new E2-L run is needed solely
to reproduce the already observed cohort results.
