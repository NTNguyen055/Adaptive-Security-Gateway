# P0.7.5 — Observability Quality Review (E2-L P1)

- Date: 2026-12-06 (GMT+7).
- Disposition: **ACCEPTED WITH LIMITATIONS — resource and observed telemetry quality only**.
- Monitoring ON/OFF overhead: **NOT EVALUATED**.
- Original E2-L run disposition: `INCOMPLETE / e2_phase_clock_mapping` (unchanged).
- Workload authorization: false.

## 1. Evidence provenance

| Identity | Value |
| --- | --- |
| Batch | `20261206T090331Z-e8addae05cc74136` |
| Run | `20261206T090349Z-8b89d6b506df42c9` |
| Original seal | `50db3e2d86f15a805df5fd490a79f04b1a190a06626306a5fbb3940f97144372` |
| E2 runner SHA-256 | `98e0f447f5659812a2a6cbd6342ee89ad5cc261ab5b37978fe0d5a6f5a70c31d` |
| Lifecycle SHA-256 | `e50bdb5460f8b13685440093608499e222996d3fde0c8464e81b25973804ad7e` |

This review uses the operator-reported local closed-clock, resource-quality and telemetry-completion
JSON outputs. Both local and USB archives were reported verified. The reviewer did not independently
access the raw archives on D: and E:. No historical seal, source or evidence was modified.

See `P0_7_4_E2_L_P1_ACCEPTANCE_2026-12-06.md` for planned-cohort accounting and timing limitations.

## 2. Resource collection quality

| Metric | Observed |
| --- | ---: |
| Records / valid records | 49 / 49 |
| Idle / launch gate / workload-drain / settle | 6 / 1 / 40 / 2 |
| Missing / rejected / warning samples | 0 / 0 / 0 |
| Sample gap mean / min / max (s) | 4.993 / 2.813 / 5.125 |
| Collection duration mean / min / max (s) | 2.314 / 2.093 / 2.406 |
| Windows available RAM mean / min / max (MiB) | 1927.27 / 1679.00 / 2078.00 |
| VM available RAM mean / min / max (MiB) | 2568.65 / 2551.63 / 2599.30 |

The observed collection cadence is approximately five seconds. No missing, rejected or warning
samples were reported. The minimum host available RAM is only 143 MiB above the 1536 MiB admission
floor; this is not a guarantee of future headroom or long-duration stability.

### Service resource usage (40 workload/drain samples per service)

| Service | Mean CPU (%) | Min CPU (%) | Max CPU (%) | Mean RAM (MiB) | Min RAM (MiB) | Max RAM (MiB) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| app | 5.612 | 0.05 | 33.57 | 112.9725 | 111.5 | 125.7 |
| db | 1.605 | 0.84 | 3.33 | 437.675 | 437.5 | 437.8 |
| gateway | 0.7745 | 0.02 | 3.54 | 11.708 | 10.75 | 12.16 |
| redis | 1.709 | 0.60 | 11.63 | 4.080825 | 3.816 | 4.277 |
| Sum of means | 9.7005 | — | — | 566.436325 | — | — |

These are Docker service statistics over the workload/drain cohort, not independently verified
actual-time recovery windows. Docker CPU sums are not host CPU utilization. Container RAM sums
exclude other processes, VM overhead and k6. Collection duration is elapsed sampling time, not
CPU time or a measurement of monitoring-induced overhead.

## 3. Telemetry evidence inventory

| Evidence | Present | Bytes |
| --- | --- | ---: |
| `security.v2.json.log` | Yes | 52050 |
| `security.events.json.log` | No | N/A |
| `metrics-before.prom` | Yes | 810 |
| `metrics-after.prom` | Yes | 2324 |

The reviewed E2 runner inherits `LiveQualification.after_stop()`. That method copies the terminal
log, but does not copy the audit log. This is consistent with the absent audit artifact and the
previous E1 helper `FileNotFoundError`. Absence does not prove zero audit events or audit failure.

## 4. Counter coverage and consistency

| Counter | Before | After | Disposition |
| --- | --- | --- | --- |
| Main arrivals | Series absent | 150 | Observed after-count consistent |
| Main 2xx completions | Series absent | 150 | Observed after-count consistent |
| Main size samples | Series absent | 150 | Observed after-count consistent |
| Main 4xx completions | Series absent | Parser reports 0 | No positive 4xx reported; not a measured zero delta |
| Observation errors | Family absent | Family absent | Not evaluable |
| WAF SQLi/XSS block counters | Family absent | Family absent | Not evaluable |

The three positive after-counts agree with 150 native HTTP requests, 150 successful application
responses and 150 joined terminal records, as reported in the closed-clock review. This is
aggregate metric consistency, not request-level correlation of Prometheus metrics.

Source review: `waf_live_contract.py:49-64` defaults missing WAF decision series to zero;
`behavior_counts()` at lines 67-93 initializes results to zero and matches specific label sets.
Do not interpret those defaults as observed zero counters. Before-series absence is preserved;
strict numeric before-to-after deltas are not claimed without an established initialization contract.
The supplied family-presence check counts matching exposition prefixes, not all possible labels.

## 5. Acceptance boundaries

| Scope | Disposition |
| --- | --- |
| E2-L P1 resource sampling completeness and cadence | Accepted, observed run only |
| Terminal request-ID correlation | Accepted, 150/150 (prior closed-clock review) |
| Three positive behavioral after-counts | Accepted, aggregate consistency only |
| Audit event accounting and audit privacy review for E2-L | Not evaluable: artifact absent |
| Zero observation errors / WAF counter deltas | Not evaluable: series absent |
| Monitoring ON/OFF overhead | Not evaluated |
| P0.7.5 overall | Partial acceptance; open |

## 6. Follow-up requirements

1. Future capture contracts must distinguish missing, empty and present evidence. Collect audit
   artifacts only in restricted evidence storage with the existing access/privacy controls; do not
   use raw audit records as ML inputs or commit them to Git.
2. Future metric reviews must distinguish absent label series from numeric zero. Establish and
   test counter initialization semantics before treating absent before-series as zero.
3. Retain the original E2-L P1 clock disposition. Any revised prospective timing contract must
   preserve observed timestamps, document boundaries and test the revision before new measurements.
4. Monitoring overhead requires a matched comparison with monitoring state as the treatment and
   other experimental factors held constant. E1 A/B compares architectures, not monitoring state.
5. E2-L additional repetitions, E3 effectiveness, monitoring overhead and final acceptance remain
   open under the existing research scope. Do not promote the whole P0 phase to PASS from this report.

No new live workload, unit-test execution or changes to Gateway policy are required to record this
scoped review. Further experimental work requires its own admissible evidence.
