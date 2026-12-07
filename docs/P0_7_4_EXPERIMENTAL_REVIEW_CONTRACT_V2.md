# P0.7.4 — Prospective experimental review contract v2

- Version: `ASG-OFFLINE-REVIEW-v2`.
- Date: 2026-12-06.
- Scope: offline evidence interpretation for benign benchmarking; no execution authority.
- Historical E2-L P1 disposition: `INCOMPLETE / e2_phase_clock_mapping` (unchanged).

## 1. Baseline and rationale

The sealed E2-L P1 cohort report contains 150/150 successful requests and 150/150 terminal
joins. The recovery scenario origin differs from the nominal origin by +1 ms. The original
exact-origin guard failed. Resource samples were complete (49/49). The audit artifact is
absent; three behavioral after-counts agree with 150 requests, but their before-series are
absent. Refer to the E2-L P1 acceptance and P0.7.5 observability review reports.

No historic archive, source fingerprint, schedule, policy, resource floor or original
acceptance decision is changed by this work package.

## 2. Offline interface

`tests/benchmark/harness/security_load_review_contract.py` provides:

- `clock_review(plan, origins, starts, capture_start_ms=..., capture_end_ms=...)`:
  validates a canonical E2-L candidate and reports observed phase origins, nominal half-open
  boundaries, deviations and cross-phase start counts. The caller must already have
  authenticated and reconciled the source records; this interface does not prove clock provenance,
  completion, generator identity, recovery timing or workload authorization. No new tolerance
  is introduced. The exact-origin result remains visible. Missing starts remain missing.
- `compare_metrics(before, after)`: parses the bounded ASG counter exposition subset and
  distinguishes `ABSENT`, `PRESENT_ZERO`, `PRESENT_NONZERO`. A numeric difference is reported
  only for two present matching series with nondecreasing values. For error-family sums, the
  label sets must match and no member may decrease. Epoch continuity is not independently
  verified. This is not a general Prometheus parser.
- `audit_inventory(folder)`: reports `ABSENT`, `EMPTY` or `PRESENT` and byte size without
  reading raw audit contents. Presence alone does not prove audit correctness, completeness
  or privacy. A missing artifact must never become an invented empty file.

The 13 unit tests exercise synthetic evidence, including boundary crossings, missing starts,
+1 ms origin deviation, missing and zero counters, duplicate series, malformed counters, counter decrease, label identity and audit presence. They are not live results.

## 3. Integration requirements (open)

Before any future live experiment, keep the nominal schedule separate from observed generator
origins and raw request timestamps. Predeclare how clock provenance, timestamp resolution,
window membership, completion horizons and uncertainty will be verified. Do not accept recovery
based solely on nominal-window assignment or a near-equal clock. Preserve original records.

For OBS-01, capture the audit artifact from the owned Gateway after a verified flush and stop,
only into a restricted evidence location with verified access and backup controls. Record an
explicit capture receipt with status, size, source identity and digest; a missing or failed
capture is not an empty audit. Export minimized aggregates only. Never put raw source IPs or
restricted audit contents into Git, thesis appendices or ML datasets. The actual capture hook
and access controls have not been implemented or tested by this offline package.

For OBS-02, integrate presence-aware analysis into the prospective reviewer without modifying
historical `waf_live_contract.py`. Prove metric epoch continuity and initialization semantics
separately before claiming a delta from an absent baseline. Keep reset and missingness explicit.

## 4. Remaining scientific work and monitoring comparison proposal

- E2-L: P1 planned-cohort scope accepted with limitations. P2/P3 and exact recovery remain open.
- E3: no live abnormal-load effectiveness, mitigation delay or distinct-peer result is established.
  Existing held-out WAF and fault tests are separate defensive evidence, not a substitute for E3.
- P0.7.5: observed telemetry/resource quality accepted with limitations; matched overhead open.

Proposed monitoring treatment (requires prospective approval and safe lifecycle integration):
compare Group B with the external Prometheus monitoring profile OFF versus ON under the same
benign E1 L2 reference workload. Internal Gateway telemetry, audit policy, resource watchdog,
application, security configuration, fixture, TLS, images and collection cadence remain unchanged.
Use three matched pairs with documented balanced-as-possible order, fresh comparable state,
verified monitoring state and identical paired request schedules. Record scrape configuration,
actual scrape health and Prometheus resource usage. Measure app/Gateway latency, goodput,
container CPU/RAM and Prometheus's incremental resource footprint. Report within-pair ON minus
OFF differences, median and range; do not pool E1 A/B architecture differences into this analysis.
Record all failed and interrupted runs and distinguish measurement gaps from zero values.

This is a proposed protocol, not a new frozen design, a runner, or evidence that the ON treatment
fits the current Windows/VM capacity. Keep existing safety thresholds and abort conditions.

## 5. Disposition

Offline review contract: implemented and synthetic-tested. Live timing correction, audit capture,
future benign repetitions, E3 effectiveness and monitoring overhead: open. P0.7.6 and P0.8 remain
pending. No workload is authorized and no overall P0 PASS is implied.
