# P0.7.4 — Security under Load & Collateral: Design and Admission Contract

- Date: 2026-12-06 (GMT+7).
- Status: **DESIGN CANDIDATE — NOT EXECUTION AUTHORIZATION**.
- Reference: `tests/benchmark/docs/BENCHMARK_PROTOCOL.md`, sections 4, 6, 8.4,
  9.5, 10.6 and 11; `docs/Ke_hoach_tong_the_ASG_ML.md`, section III.4.
- Scope: isolated LOCAL synthetic Rule-Based Gateway B; ML off.

## 1. Research purpose

Provide a labeled security/collateral reference for future ML comparison. E1
already establishes normal HTTP low-load reliability. Do not repeat E1 or WAF
held-out evaluation as a substitute for measuring E2/E3. Preserve detector and
risk policies, fixture and candidate images; do not tune using main results.

## 2. Minimal experimental matrix (candidate)

| Cell | Scenario | Key question | Independent label |
| --- | --- | --- | --- |
| E2-L | Legitimate transient burst | Legitimate task success and policy limiting | Benign intent |
| E3-F | Controlled synthetic abnormal load | Confirmed mitigation and service outcomes | Abnormal intent |
| E3-M-S | Mixed cohorts, shared actual peer | Legitimate collateral under a shared identity | Benign / abnormal by cohort |
| E3-M-D | Mixed cohorts, distinct verified peers | Comparison with isolated peer identities | Benign / abnormal by cohort |

E3-M-D is conditional on real isolated distinct peers and verified routing.
Do not substitute forged XFF or multiple k6 VUs for separate TCP peers. If the
lab cannot support that topology safely, explicitly mark it not evaluated and
record the implication for NAT comparisons. E4-B/E4-L require separate scope
review; E4-L is optional and V3 login accounting remains disabled. E5 uses
existing scoped fault evidence where applicable. No new live fault injection
or changes to Development/production are authorized by this design.

Use R01–R03 read-only routes and comparable benign request shapes where
appropriate. No credentials, external targets, exploit payloads or mutation.
Ground truth is established by the generator schedule and scenario intent;
status codes, WAF output, risk score and limiter decisions are not labels.

## 3. Requirements before a scenario freeze

The protocol does not freeze E2/E3 rates, burst duration, mixed cohort ratios,
recovery thresholds or attempt budgets. E1's exact 0.5/1/2 RPS authorization is
not transferable. Review actual B policy and runtime configuration (including
Redis and local limiter scope, shared-memory state, reputation decay, ML-off
flags) using read-only source/receipts. The original protocol's candidate
150/60s global and 105/60s per-IP+URI budgets are policy values, not backend
capacity or guaranteed behavior. Do not change them to achieve a desired result.

Define a finite per-cell schedule, fixed origins, explicit cohort labels,
maximum scheduled attempts/concurrency/time, bounded recovery horizon, safety
stop conditions, drain, expected inventory and approved repetitions *before*
execution. A lightweight qualification probe must validate containment,
correlation, actual peer identity and evidence quality before main runs.
Require owner approval of the concrete frozen design. No automated load
escalation, external endpoints, retries or implicit reauthorization.

## 4. Measurement and correlation contract

Use a single continuous before/event/recovery timeline within a run. Fresh
Redis and process state before the run, no reset between its phases. Record
actual phase boundaries and client start/completion times. Preserve run order,
phase, label, cohort, route and verified peer-group identity in local evidence.

Before live workload authorization, verify `X-Request-ID` is present, unique
and matches schema-v3 terminal records on relevant response paths including
early exits. Join only by verified IDs within run boundaries; missing or
duplicate IDs are unknown, not inferred by time/status. Preserve 5 s log flush
allowance and bounded settling. Export only minimized aggregates and scoped
identifiers; never raw IP, credential, header/body or restricted audit content.

| Measure | Numerator / denominator or definition |
| --- | --- |
| Legitimate success | Contract-correct benign responses / scheduled benign slots |
| Legitimate policy rejection | Confirmed benign block or limit / started benign attempts |
| Abnormal mitigation | Confirmed abnormal block or limit / started abnormal attempts |
| Allowed abnormal | Confirmed pass; report upstream reach separately if verified |
| Mitigation delay | Actual event onset to first confirmed intended mitigation |
| Sustained mitigation | Predeclared criterion and consecutive observation windows |
| Recovery delay | Actual event end to predeclared consecutive legitimate success/latency windows |
| Unknown outcomes | Uncorrelated, missing, unresolved or incomplete evidence |

Zero denominators yield NA. Separate 403/429/503, actual action, reason,
decision source and business outcome. An infrastructure 503 is not mitigation.
A policy rejection of benign burst traffic is collateral, not automatically a
WAF false positive. Do not count an upstream pass as business success or infer
upstream reach from pass alone. Report transport/drop/unknown counts separately.
Right-censor recovery not observed before the approved horizon; no forced reset
counted as recovery. Declare exact success, latency and sustained-effect
thresholds before observing main outcomes.

## 5. Reliability and evidence requirements

Reuse the segmented E1 lifecycle where compatible, with a scenario-specific
admission contract, separate budget and evidence schema. Keep the existing
Windows/VM memory floors (1536/768 MiB), 5 s sampling cadence and 15 s freshness
limit, disk limits and ownership checks. Do not change them after denial.
Prefer independent short bounded segments with restoration and backup before
another authorization; retain uninterrupted phases inside each scenario.
Collector/ownership failure is an invalid or incomplete observation, not a
successful enforcement result. Preserve partial evidence and stop safely.

The E1 consolidation replay and accepted capacity revision are historical
provenance, not new workload approval. E2/E3 must have their own source/config/
image identities, resource bounds, schedule digest, recovery and approval
receipts. No changes to the existing E1 artifacts or sealed evidence.

## 6. Implementation work package

1. Read-only review actual policy, topology and terminal request-ID correlation
   contract. Record unknowns before declaring E2/E3 feasible.
2. Specify and review the finite scenario schedule, labels, phase accounting,
   endpoint allowlist, safety budgets and frozen acceptance criteria.
3. Reuse existing state/ownership/resource/evidence lifecycle. Implement a
   separate cohort-aware reconciler with positive and negative tests; reject
   missing/duplicate IDs, mixed identities, wrong budgets and unsafe targets.
4. Qualify the scenario in isolation with explicit approval and preserve
   qualification evidence apart from main results; only then run approved
   bounded cells and report all valid, adverse and invalid observations.
5. Export minimized comparison data, report collateral/mitigation/recovery
   by cohort and topology. Keep E3 labels independent from rule decisions.

No implementation, live scenario qualification or workload has been executed
as part of this document. Concrete parameters and final topology remain open.

## 7. Link to P0.7.5 and ML

Use the E1 export for telemetry quality and existing resource measurements.
P0.7.5 still needs a matched B monitoring-on/off comparison with a frozen
observation profile. The existing E1 A/B comparison cannot isolate monitoring
or observer cost. Do not use aggregate Prometheus series as per-client ML
features; independent labels, event-time availability, privacy-preserving
collector, missingness and leakage-safe window design remain P2 tasks.

Completion requires actual E2/E3 evidence or explicitly approved documented
limitations, P0.7.5 evidence and final consolidation. This candidate contract
neither closes P0.7 nor permits workload execution.
