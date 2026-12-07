# P0.7.4.2b — Bounded E2/E3 scenario candidate

- Date: 2026-12-06 (GMT+7).
- Status: **OFFLINE DESIGN CANDIDATE — NOT LIVE FREEZE OR EXECUTION AUTHORIZATION**.
- Reference: `P0_7_4_SECURITY_UNDER_LOAD_DESIGN_2026-12-06.md` and
  `BENCHMARK_PROTOCOL.md`, sections 8.4, 9.5, 10.6 and 11.
- Source review: `2a4a14647ffc68e8bfb556631a295966bad60438`.
- Implementation: `security_load_plan.py` / `test_security_load_plan.py`.

## 1. Scope and unchanged baseline

Group B only, synthetic read-only traffic in the isolated LOCAL benchmark lab.
Use the E1 qualified App Static v3 and Gateway WAF v2, same canonical fixture,
Redis/MySQL identities, and the stored policy configuration reviewed at this
checkpoint. No live operation is authorized by this document. All E1 evidence
remains immutable. The stopped App currently has the historical A binding;
Group B readiness must remove that direct exposure through the existing
reviewed preparation lifecycle and verify actual ownership.

Use R01/R02/R03, GET only, comparable user agent and response contract, no
credentials or mutation, no external targets, no forwarded-IP fabrication.
The rate-only implementation is evaluated, not tuned. The event cohort labels
are scripted intent, not labels derived from policy decisions. The design
is a policy-boundary test, not a saturation or DDoS capacity demonstration.

## 2. Proposed workload parameters

| Cell | Before | Event | Recovery | Scheduled slots/run |
| --- | --- | --- | --- | ---: |
| E2-L | 60s / 0.5 benign RPS | 20s / 3 benign RPS | 120s / 0.5 benign RPS | 150 |
| E3-F | 60s / 0.5 benign RPS | 60s / 3 abnormal RPS | 120s / 0.5 benign RPS | 270 |
| E3-M-S | 60s / 0.5 benign RPS | 60s / 0.5 benign + 2.5 abnormal RPS | 120s / 0.5 benign RPS | 270 |
| E3-M-D | 60s / 0.5 benign RPS | Same as E3-M-S | 120s / 0.5 benign RPS | 270 |

Each cell has three planned independent repetitions. E3-M-D is conditional on
qualified actual distinct peers. Nine runs / 2,070 slots are planned without
that conditional cell; twelve runs / 2,880 slots with it. The offline plan
contains all twelve candidates, not a list authorized for execution.

The E2 transient event is shorter than E3. Intent and duration differ; do not
interpret an outcome difference as proof that the Gateway recognized intent.
E3-F has no concurrent legitimate event cohort, so event-phase collateral is
not estimable there. E3 mixed cells use the same deterministic route and timing
schedules per repetition, with only planned peer-group mapping different.
Their route mix is exactly 50/30/20 per phase/cohort in complete blocks of ten.
Schedules are deterministic using SHA-256 ordering; no dynamic escalation.

Aggregate event rate is capped at 3 scheduled RPS. The reviewed Redis limit
is 150 per 60s by peer and 105 per 60s by peer/URI, but those are not a forecast
of outcomes. Other guards, actual timing and state can influence decisions.
Absence of mitigation is reportable; never increase the rate after observing
results just to obtain a preferred result. The local L1 limiter is not a
capacity test. No guaranteed 429 is asserted.

Proposed order if all cells qualify: P1 L, F, S, D; P2 F, L, D, S; P3 L, F, S, D
(where L=E2-L, F=E3-F, S=E3-M-S, D=E3-M-D). Omit D only with documented owner
disposition and record the remaining order. The plan inventory order is not
a live execution-order contract; the integrated manifest must bind the order.
Each scenario resets before the entire run, not between its three phases.

## 3. Observation and recovery criteria (candidate)

- Client success: HTTP 200, HTML and route marker, independent of policy action.
- Policy rejection: confirmed security-policy block/limit only, with exact ID
  correlation and decision provenance. Separate fault guard/inspection/unknown.
- Abnormal mitigation: confirmed policy block/limit divided by started abnormal
  attempts. Benign rejection is collateral, not automatically detector FPR.
- First mitigation delay: actual abnormal-phase onset to first confirmed
  abnormal mitigation completion. No event observed -> right-censored at the
  actual observation horizon; E2 mitigation delay is not applicable.
- Sustained mitigation candidate: at least 20% confirmed policy mitigation in
  each of two consecutive complete 20s event windows, with full accounting and
  decision coverage. Report first qualifying window and confirmation time;
  report not observed if criterion fails. This is a descriptive threshold, not
  a mandatory security PASS target, and must be owner-approved before use.
- Recovery: compare legitimate outcome to the same run's before phase. Require
  complete before-phase accounting, 100% benign success, no unknown decisions,
  and latency coverage. If the reference fails, recovery is not evaluable.
  Require two consecutive complete 20s recovery windows with 100% legitimate
  success, no unknowns/drops/unresolved/transport, and successful HTTP-duration
  p95 <= max(100 ms, 2 x before-phase p95). This proposed criterion is not an
  application SLA. Report window start and confirmation end separately, relative
  to actual event end. Use nearest-rank p95; with 10 requests per window it
  equals the maximum, so explicitly flag low-resolution tail estimates.
- Use half-open windows and actual verified phase boundaries. Assign attempts
  to their planned phase/slot only after checking actual start time and clock
  mapping; cross-boundary/jitter deviations remain visible. Report right-censored
  recovery if not observed within 120s; no forced state reset as recovery.
- Native counters, all terminal correlations, resource samples and identity
  must be verified separately. Missing evidence is not zero and not success.

These criteria are proposed before main observations. The plan module does not
implement the window evaluator. Thresholds and recovery rules must be bound into
the eventual approved manifest and tested before live use.

## 4. Qualification and safety admission still required

Keep E1 resource memory floors, watchdog freshness, disk/USB and ownership
checks unchanged. Candidate per-run generator cap: at most 4 concurrent VUs
in total, no dynamic increase, 10s request timeout, zero redirects/retries,
15s bounded drain, 10s settle and at least 5s terminal flush coverage. The
integrated runner must enforce total rather than per-generator limits; its
scenario-specific wall-time watchdog must cover the longer 240s timeline
without relaxing resource checks. Proposed absolute generator deadline 260s;
resource watchdog and lifecycle shutdown deadlines must be explicitly verified.

Do not transfer E1 launch authority. Bind actual source, image IDs, fixture,
capacity contract, TLS/target allowlist, phase/timing and schedule hashes,
criteria, generator identities, native counters, resource policy, topology,
execution order, state ownership and output budget to a new freeze receipt.
Qualification must demonstrate valid 200/429 response-to-terminal correlation
if 429 is observed, actual peer-group identity, and reliable event-time mapping.
If a required outcome path is not observed, report the coverage limitation;
no automatic escalation. Prove that separate peers are actually distinct and
that same-peer cohorts really share identity. For topology comparisons keep
client execution architecture comparable; if it differs, identify the
confounding treatment or do not make a causal peer-isolation claim.

Prefer one independently sealed scenario per segment. On denial or resource
abort, preserve evidence, restore Development according to reviewed lifecycle,
and do not retry automatically. No new live fault injection. Do not send
traffic using this offline module; it has no HTTP, Docker or generator API.

## 5. Offline implementation boundary

`candidate()` produces immutable-by-digest slot metadata plus a separate
planned timing table. `validate_candidate()` rejects edited designs by
recomputing canonical content. `inventory()` prints design and slot digests.
These hashes identify candidate content; they are not owner signatures or
execution authorization. `slot_index()` validates compatibility with the
existing cohort evidence module. Actual timing, peers, native counters,
recovery windows and live lifecycle are not implemented in this package.

The ten new offline tests cover all 12 candidates, exact counts and durations,
route mix, timing bounds, mixed-cell equivalence, repeatability, invalid cell
and repetition, tampering, and non-authorizing inventory. Synthetic tests do
not establish live validity. All parameters in this file are design decisions
proposed for review, not measured results or changes to Gateway policy.
