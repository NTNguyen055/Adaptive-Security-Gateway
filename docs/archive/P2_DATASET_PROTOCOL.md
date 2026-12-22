# P2 — Dataset Protocol & Independent Ground Truth

- Protocol version: `1.0-draft`
- Feature schema: `behavioral-v1` (existing ten-feature reference)
- Date: 2026-12-10 (Asia/Ho_Chi_Minh)
- Status: DESIGN ACCEPTED — P2.2 scoped technical acceptance; P2.3–P2.5 pending
- Target repository path: `docs/P2_DATASET_PROTOCOL.md`
- Source reviewed: `3bf8ef9f9dbf52a7306a24dda4f9a80b8db003fa` (`develop`)
- Qualified runtime baseline (recorded): `70875e7d0894b053255bf800cfc94444193fd0a7`
- Baseline tag: `v0.2.0-rule-based-refined`
- Historical comparator: `v0.1.0-rule-based-baseline`

## 1. Purpose and scope

Build a reproducible, privacy-minimized dataset for supervised binary classification
of observed Layer 7 behavioral activity in an isolated research environment.
A model score estimates membership in the defined controlled abuse class, not
identity, intent, exploit success, universal maliciousness or ban authority.
The model complements mandatory Rule-Based controls; it cannot override them.
Persistent IP reputation is not reintroduced.

P2.1 freezes the data protocol; P2.2 implements bounded grouping and collection;
P2.3 captures observations; P2.4 verifies feature parity; P2.5 versions and splits
actual data. P2.6 is optional. This document is the initial protocol and dataset
card skeleton, not an acceptance report or a traffic execution authorization.
No public or production target, patient records, production backups, credentials,
raw restricted audit logs or native error logs are permitted as training inputs.

## 2. Source review and inherited contract

| Source at reviewed revision | Finding |
| --- | --- |
| `docs/P0_6_SECURITY_ACCEPTANCE_2026-12-02.md`, section 8 | Behavioral Telemetry Contract v1, six observed pipelines, fixed windows and missingness |
| `nginx/lua/behavior_observer.lua` | Aggregate counters only, request-local context, trusted sync-v3 accounting, best-effort observation |
| `tests/behavioral/feature_reference.py` | Offline reference for one caller-certified group, not a live collector |
| `tests/behavioral/test_feature_reference.py` | 13 test methods for values, boundaries, coverage, missingness, ordering and invalid input |
| `docs/P0_9_RESEARCH_ACCEPTANCE_2026-12-10.md` | Preserve ten features; ground truth independent; no production release claim |
| `docs/Ke_hoach_tong_the_ASG_ML.md` v3.1 | P2 gates, research schedule, no mandatory public dataset |

The source paths above identify the historical reviewed revision. After P2.2,
the three Python reference modules move to `ml/behavioral/`; their test
modules remain in `tests/behavioral/`. This package migration changes imports
and provenance paths only, not the behavioral-v1 feature contract.

The observer covers `main`, `admin`, `login`, `dologin`, `static`, `media`
access pipelines. Pre-access termination, subrequests, exact health endpoint,
internal metrics, HTTP-to-HTTPS redirect and some context-replacing internal
redirects are outside certified coverage. Completion means log-phase observation,
not successful client receipt. Aggregate Prometheus counters cannot establish
per-group event-time windows or exact completeness. Maximum configured observer
label combinations are 67; no client identifiers are metric labels.

Feature reference accepts synthetic opaque 32-hex tokens and caller-supplied
coverage. It does not implement availability filtering, token generation, group
verification, loss detection, watermark or deduplication. P2 must supply these.
Prior test evidence is not rerun or upgraded by this source review.

## 3. Dataset sources and workload categories

Primary source: approved synthetic lab clients interacting with an isolated
runtime at the refined baseline, with synthetic fixtures and recorded baseline
policy. Gateway-observed data, not hand-authored feature vectors, forms the main
dataset. Existing reference fixtures remain unit-test data only. Public datasets
are optional external validation only if rights, provenance, feature semantics,
window timing and labels can be verified; otherwise do not import them.

| Category | Binary label | Scope |
| --- | --- | --- |
| `normal` | 0 | Ordinary synthetic application use, diverse sessions and asset requests |
| `legitimate_burst` | 0 | Authorized benign concurrency and burst activity |
| `controlled_abuse` | 1 | Approved synthetic behavioral-abuse scenarios in isolated lab only |
| `login_abuse` | 1 | Optional controlled synthetic scenario, only if real sync-v3 provenance is qualified |
| `ambiguous` | null | Mixed attribution, transition, unconfirmed activity or incomplete label evidence |

Category membership is assigned independently of request rate, status, risk or
policy. Benign errors and denials remain benign when independently confirmed.
A blocked abuse scenario remains positive when independent evidence confirms its
activity. No claims about all SQLi/XSS/JWT attacks or low-and-slow abuse follow from
this behavioral dataset. Existing WAF residuals remain separate.

Vary benign and controlled scenario families, client profiles, run seeds and
fixtures without making a single route, source or implementation synonymous with
a label. Keep baseline configuration and protocol fixed for main comparisons.
Optional altered conditions are separate robustness strata, not pooled silently.
No execution recipe or live workload authorization is provided in this protocol.

## 4. Independent ground truth

A control-plane manifest declares scenario family, run ID, independent source
lineage, synthetic actor/group assignment, intended category, authorized lab
scope, planned interval and seed. A separate execution record confirms actual
activity and interval, independent of Gateway decisions. Planned schedules alone
do not establish truth. Record whether an attempt was actually emitted; do not
infer exploit success or intent from response outcomes.

The label join is offline using verified group mapping and run/time provenance.
The collector and inference path must not consume scenario labels or manifest
classification. Labels and lineage metadata never enter the model matrix.
Use `label=0` for confirmed benign activity, `label=1` for confirmed controlled
abuse and `label=null` for ambiguous or unconfirmed attribution. A group must
have independently attributable activity and one class throughout the supporting
observation intervals and at prediction cutoff. Exclude warm-up, transition,
post-scenario cooldown and mixed-class shared-peer windows from the primary binary
set; record reasons and counts, retain only minimized records for separate review.
Completion events from an earlier arrival must also have compatible provenance;
if attribution crosses a scenario boundary, quarantine the affected row.
A quality failure does not relabel traffic. Retain separate ground-truth and
measurement-quality states. No request/window rows created from absent evidence.

Prediction task: classify ongoing observed behavior at cutoff `t` from only past
available observations. This is not a future-attack forecast. Labels describe
confirmed class at cutoff, not a future interval or the current HTTP response.
Stable-scenario primary evaluation may overstate transition detection; report
excluded transitions and measure onset/delay separately in P5 if feasible.

## 5. Grouping and privacy requirements for P2.2

Preferred initial grouping: canonical peer at the trusted Gateway boundary,
provided the isolated lab can distinguish synthetic sources. A peer is not a
person. Never trust arbitrary client-supplied X-Forwarded-For. If topology merges
opposing classes, quarantine mixed groups and correct the lab mapping; do not
fabricate per-client observations. Verified session grouping is an alternative
only if it exists consistently at inference time; document changed semantics.
Generator actor IDs are independent label metadata, not runtime group keys.

Use scoped, keyed opaque tokens for group/path/UA equality as needed, with domain
separation and controlled key lifetime. No plain hash of low-entropy identities.
Rotation must not silently split a certified window; invalidate crossing windows
or establish a documented consistent scope. Normalized path equality excludes
query; UA equality is not raw UA export. Tokens are pseudonymous, not anonymous.
Keep secrets out of Git, datasets and manifests. Only permitted metadata crosses
the collector boundary. No IP, raw URI/query, UA, cookie, Authorization, JWT,
credential, payload, clinical identifiers or raw session identifiers in datasets.

Proposed retention: restricted minimized event data and label mapping only through
feature qualification and thesis reproducibility review; set a concrete deletion
date and owner before capture. Retain versioned feature artifacts and aggregate
reports as authorized. Do not commit raw events, secrets or mapping to Git.
Access limited to the project owner and explicitly authorized reviewers.
P2.2 must define hard bounds on memory, groups, entries and age; non-blocking
best-effort behavior, overflow/loss reporting, deduplication, reset detection,
watermark and backpressure. Observer failure must not weaken mandatory controls.

## 6. Event and row schema (logical, not implementation)

| Record | Required fields / meaning |
| --- | --- |
| Run manifest | `run_id`, `scenario_family`, `source_lineage_id`, seed, fixture/config/source/image versions, authorization, planned and actual intervals, execution evidence digest |
| Arrival | opaque `event_id`, `group_token`, `event_time_ms`, `available_at_ms`, `uri_token`, `ua_token` |
| Completion | opaque `event_id`, `group_token`, `event_time_ms`, `available_at_ms`, status (or null), request bytes (or null), login outcome; correlation provenance if needed |
| Coverage | exact group and window bounds, arrival-10s/arrival-60s/completion-60s flags, reset/loss/late/overflow indicators |
| Feature row | row ID, run/group lineage reference, `cutoff_ms`, exact window bounds, ten feature values, coverage/quality metadata, independent label and label evidence reference |

Event IDs are opaque, scoped and suitable for replay deduplication. Availability
is the actual time an event can be consumed by the intended feature computation,
not a retrospective timestamp copied from event time. Capture producer generation,
clock basis and precision in provenance. Metadata listed above is not a predictor.
Only `FEATURE_NAMES` in canonical order is allowed into X. No run ID, timestamps,
source identity, seed, category, label, coverage flags, current response, WAF/JWT
verdict, risk, action, ban state or policy configuration as model inputs.

## 7. Feature extraction and cutoff

Retain the exact existing names and order. For width `w` in {10000, 60000} ms:

`end = floor(t / w) * w`; window is `[end - w, end)`.

Use integer epoch milliseconds, event time for window membership and only events
available strictly before prediction cutoff. Treat equality conservatively as
unavailable. Do not move boundaries to include late data. Certified windows must
have collector evidence of completeness by cutoff; otherwise set coverage false.
Post-cutoff arrivals of old events may be tracked for diagnostics, not used to
retroactively improve a feature row. Clock uncertainty invalidates certification
when availability or window membership cannot be established. A completion may
originate from a different arrival window. No current request outcome is used.

| Feature in canonical order | Source | Missingness / semantics |
| --- | --- | --- |
| `requests_per_10s` | Arrival 10s | Count, null if uncertified |
| `requests_per_60s` | Arrival 60s | Count, null if uncertified |
| `avg_interarrival_ms` | Arrival 60s | Mean of adjacent intervals; at least two arrivals |
| `interarrival_std_ms` | Arrival 60s | Population SD; at least two intervals |
| `unique_uri_count` | Arrival 60s | Distinct normalized path tokens; null on missing token |
| `http_4xx_ratio` | Completion 60s | 4xx / all completions; null if empty or unknown status |
| `http_5xx_ratio` | Completion 60s | 5xx / all completions; null if empty or unknown status |
| `avg_request_size` | Completion 60s | Nginx observed request length; null if empty or missing size |
| `user_agent_change_count` | Arrival 60s | Adjacent UA transitions; null if empty, missing token or ambiguous tie |
| `login_failure_count` | Completion 60s | Trusted sync-v3 failures; null on unknown login outcome |

All features depending on uncertified coverage are null, independently for each
window type. Certified empty counts may be zero; undefined means/ratios are null.
A single valid UA token has zero transitions. HTTP denial is not login failure.
Do not fill null with zero or silently drop every sparse benign row. Missingness
statistics and eligibility policy must be declared before final holdout.

Candidate offline snapshot cadence: one row per active group per 10 seconds,
with a fixed, recorded cutoff offset qualified in P2.2/P2.3 for availability and
freshness. Do not assume a 10-second schedule proves coverage or choose an offset
after seeing test performance. Distinct snapshots can reuse the same completed
60-second window; treat them as dependent observations. At P4 verify equivalent
cutoff and feature semantics for request-time inference. The actual cutoff offset
and capacity limits are open pending a bounded collector pilot.

## 8. Split, model input and evaluation

Preassign disjoint independent source lineages, run families/instances as feasible,
and seeds to chronological train, validation and locked test batches. Never split
random rows from a capture. Keep all rows sharing a source lineage or related
capture group in one partition, even if tokens rotate. Record lineage explicitly.
Use independent source instances of both classes in every partition; retain
legitimate bursts in each. Hold out scenario variants where feasible to estimate
generalization. The same broad category may appear in each partition.

Target split approximately 60/20/20 by independent run blocks, not necessarily
rows; adjust before capture if needed for both classes and diversity. Do not claim
statistical sufficiency from total row count; report independent run/source counts,
class balance, coverage and uncertainty. Pilot data is development-only; no pilot
reuse in locked test. Choose sample targets from pilot quality and runtime budget,
not a fixed unsupported quota. Test data is not used to tune sampling or design.

At boundaries purge rows whose feature support, completion provenance, group
lineage or event IDs intersect another partition. A 60-second gap alone does not
prove no overlap if events cross boundaries or late completions exist. Verify
actual event dependencies, fresh observation lifecycle and group disjointness.
Record split membership and content digests; freeze test before P3 tuning. If a
holdout is opened for tuning, retire its independent status and collect a new one.

Fit any imputation/scaling/resampling only on train (within training folds where
applicable). Select model and decision threshold on validation; use locked test
for final independent evaluation. Report confusion matrix, precision, recall, F1,
FPR and PR-AUC when meaningful, plus benign-burst results and quality exclusions.
Report native class proportions; test prevalence is not deployment prevalence.
Primary model retains ten features. Recommended optional ablation compares the
six arrival-only features under identical splits, to assess policy dependence of
four historical completion features. Avoid using detector decisions as labels.

## 9. Dataset card (populate from actual evidence in P2.5)

| Field | Status at P2.1 |
| --- | --- |
| Dataset ID/version | TBD; protocol 1.0-draft |
| Intended use | Controlled Layer 7 behavioral classification research |
| Sources/rights | Synthetic lab, owner authorization pending; no external data selected |
| Runtime/config/image and capture period | Pending run manifest |
| Grouping, token scope, cutoff, bounds | Pending P2.2 pilot |
| Samples, independent runs and class counts | Not collected |
| Coverage, nulls, exclusions and loss | Not measured |
| Train/validation/test digests | Not created |
| Retention/deletion date and access owner | Pending before capture |
| Limitations | Synthetic domain, policy-conditioned completions, observable scope, grouping ambiguity, correlated windows |

## 10. Acceptance gates

| Gate | Evidence required |
| --- | --- |
| P2.1 | Reviewed source, protocol approved, independent label rules, privacy scope, split/quality strategy, dataset card skeleton |
| P2.2 | Verified grouping, bounded state, dedup/reset/overflow/late-event handling, coverage and enforcement isolation |
| P2.3 | Authorized isolated capture, provenance, actual label evidence, explicit losses and privacy review |
| P2.4 | Canonical 10-feature schema; reference parity, boundary/null/order/availability tests, repeatable extraction |
| P2.5 | Dataset card populated, versioned artifacts, audited disjoint split, locked holdout, sufficient independent evidence |
| P2.6 | Optional offline comparator, if time and data permit |

P2.1 status is DESIGN PROPOSED; no claim of Dataset Ready, test execution, trained
model or new runtime release. Source review found `develop` at the recorded commit;
remote feature branch returned 404. Local branch state and latest CI artifacts were
not verified. No repository mutation was performed. Concrete collector limits,
cutoff offset, sample counts, retention deadline and login scenario eligibility are
not yet frozen; these are prerequisites to capture, not grounds for inventing data.

## 11. Methodological references

- Scikit-learn, Common pitfalls and recommended practices:
  https://scikit-learn.org/stable/common_pitfalls.html
- Scikit-learn, Cross-validation: evaluating estimator performance:
  https://scikit-learn.org/stable/modules/cross_validation.html
- Pendlebury et al., TESSERACT: Eliminating Experimental Bias in Malware
  Classification across Space and Time, USENIX Security 2019:
  https://www.usenix.org/conference/usenixsecurity19/presentation/pendlebury
  (methodological analogy, not direct evidence for this Layer 7 dataset).
