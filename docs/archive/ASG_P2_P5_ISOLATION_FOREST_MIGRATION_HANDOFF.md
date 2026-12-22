# Adaptive Security Gateway — Isolation Forest Migration & Codex Handoff

- Date: 2026-12-16 (Asia/Ho_Chi_Minh)
- Status: OWNER-SELECTED RESEARCH DIRECTION; implementation and acceptance pending.
- Scope: P2–P5, benign-only training for behavioral novelty detection.
- Original supervised HTTP Flood evaluation remains unfulfilled.
- This document is a proposed protocol transition, not a dataset/model acceptance
  receipt or authorization for traffic generation.
- Repository: `D:/Projects/Adaptive-Security-Gateway`
- Research artifacts: `D:/ASG-Benchmark/P2.3`
- Last reported branch: `feature/p2-dataset-feature-engineering`

## 1. Decision and research questions

The owner agrees to investigate Isolation Forest in place of the originally
planned supervised Random Forest classifier because independently qualified ASG
positive evidence is unavailable. Confirm that the advisor accepts this change
before treating the revised scope as the formal graduation-project scope. Do
not assume that advisor approval has already been obtained.

Keep the existing thesis title, Rule-Based Security and OpenResty architecture.
Replace the binary classifier objective with behavioral novelty detection:
learn a reference distribution from independently qualified legitimate behavior
and generate an auxiliary anomaly signal. An anomaly is not a confirmed attack.
Isolation Forest is not a Random Forest classifier and does not output an
attack probability.

Revised research questions:

- RQ1: Can the existing Rule-Based Gateway provide reproducible security
  decisions and collect valid behavioral observations?
- RQ2: Can Isolation Forest characterize qualified benign behavior, including
  legitimate bursts, and expose deviations on separate exploratory evidence?
- RQ3: Can an auxiliary anomaly signal be integrated safely into the Gateway,
  with controlled false alarms, measured overhead and reliable fallback?

The original question about supervised separation of real HTTP Flood from
legitimate bursts is not answered by benign-only experiments. Preserve it as
an open limitation. If independently verified positive evidence becomes
available, it can support a separately authorized evaluation without changing
the previously locked test or its results.

## 2. Baseline and evidence inventory

Reported status (not independently revalidated on the current laptop):

| Component | Disposition |
| --- | --- |
| P0 / P0.9 Rule-Based baseline | Completed historical scope |
| P1 cloud deployment | Completed historical scope |
| Behavioral Collector; behavioral-v1; reference modules | Existing |
| Research runtime requalification V2 | Historical SCOPED PASS |
| Acquisition V3.1; Reconciliation V2; Segmented Storage V1 | Existing, scoped qualification |
| FDC-01 | Two benign sessions reported; sufficiency and admission not established |
| FDC-02 | SCOPED PASS on two benign sessions (owner-reported) |
| FDC-03 | OPEN — originally required positive evidence unavailable |
| FDC-04 | SCOPED PASS on two benign sessions (owner-reported) |
| FDC-05 / FDC-06 | Pending |
| Formal P3 / P4 / P5 | Pending |

Never promote pilot fixtures, earlier quarantined rows, checksum matches or
synthetic data to independent validated training observations. The two latest
benign sessions and their detailed receipts must be reviewed locally before
deciding their eligibility; they may be development-only. No historical label,
review record or existing dataset is silently changed.

Local discovery priorities:

- `AGENTS.md`, applicable nested agent instructions and git status.
- `docs/P2_DATASET_PROTOCOL.md`
- `docs/P2_HYBRID_DATASET_PROTOCOL_ADDENDUM.md`
- `docs/Ke_hoach_tong_the_ASG_ML.md`
- `ml/behavioral/feature_reference.py`, `collector_reference.py`,
  `label_reference.py`, `snapshot_dependencies.py`, `dataset_row.py`,
  `model_input.py`, `split_contract.py`, where present.
- Existing test suites and latest FDC-01/02/04 code, manifests, receipts, reports,
  and admission decisions in the local repository and research directory.
- Existing research tools including
  `requalify_research_runtime_v2.py`,
  `acquire_internal_benign_control_v3_1.py`,
  `reconcile_independent_evidence_v2.py`,
  `store_segmented_evidence_v1.py`, and their current successors.
- `DS_R02_INTERNAL_INDEPENDENT_EVIDENCE_CONTRACT.md` and
  `DS_R02_CAPTURE_DATASET_SUFFICIENCY_DESIGN.md`, if present.

Use actual current paths and hashes, not guesses. A historical HEAD or runtime
receipt does not prove the current state. The parent protocol and historical
source manifests may be hash-pinned: keep them immutable. New protocol text
must be versioned separately, with a clear precedence statement limited to
the explicitly approved research objective and acceptance scope.

## 3. Revised P2 — Dataset & Feature Engineering

### P2-IF-00: Protocol migration (immediate)

Propose a new versioned addendum, for example
`docs/P2_ISOLATION_FOREST_PROTOCOL_ADDENDUM.md`. Do not overwrite the historical
parent protocol or rewrite historical acceptance evidence. Update the overall
roadmap through a reviewed diff. Explicitly record that original positive
source qualification remains OPEN and that the revised benign-only admission
gate does not require a positive training class. Keep source-specific authorization,
independent attribution, coverage, privacy, feature parity and independence
requirements intact. Review the revised scope with the owner and advisor.

Distinguish these statuses:

- `BENIGN_NOVELTY_DATASET_READY`: revised scope qualified, not a two-class dataset.
- `SUPERVISED_HTTP_FLOOD_DATASET_READY`: remains false.
- `POSITIVE_ATTACK_EVALUATION_AVAILABLE`: remains false unless independently
  qualified evidence is subsequently admitted.

These are proposed status names; implement in line with existing conventions,
not by setting flags manually. An unmet mandatory gate remains OPEN.

### FDC-01: Formal benign acquisition

Reuse qualified local harnesses; prioritize real legitimate application sessions
within an isolated Research Lab with synthetic application records. Cover ordinary
public navigation, valid authentication/logout, user, doctor and admin navigation,
normal authorized transactions and legitimate bursts. A controlled permission
denial during legitimate usage is not automatically malicious. Record scenario
family as metadata, never a model feature. Do not increase traffic solely to
reach row counts, nor assume higher host RAM validates a larger capture profile.

Collect independent evidence across genuinely distinct experimental blocks with
different sessions, actors/fixtures as appropriate, and time periods; document
shared dependencies, state resets and carryover. Preserve intended variation
without mixing production, clinical data or unapproved sources.

### FDC-02: Independent evidence qualification

Reuse actual execution records, independent client journal, trusted pseudonymous
group attribution, capture observations, availability/loss/lifecycle records,
receipt bindings and SHA-256 provenance. Verify both missing events and observed
events, not only successful request/response pairs. Require independently reviewed
coverage and source-specific capture capacity on admitted data. Do not infer
ground truth from HTTP status, Risk Score, LIMIT or BLOCK. Unconfirmed/mixed or
incomplete evidence stays quarantined; no retrospective fabrication.

### FDC-03: Original positive evidence

Keep the original finding OPEN, with disposition
`PRIMARY_POSITIVE_EVIDENCE_MISSING` (or existing exact status convention).
It is no longer a prerequisite for the revised benign-only training gate after
scope approval, but remains required for any empirical claim of HTTP Flood
detection effectiveness. Existing CICIDS2017/CSE-CIC-IDS2018 materials remain
exploratory until independently source-qualified and feature-equivalent. Do
not admit external positives just to manufacture a two-class dataset. Do not
generate a positive label from a rule verdict or anomaly score.

### FDC-04: Formal feature engineering

Validate the canonical behavioral-v1 vector unchanged. Preserve completed
epoch-aligned windows, half-open support, real availability before cutoff,
coverage certification, reference arithmetic, completion origin dependencies
and null semantics. Avoid training on a different feature implementation from
runtime inference.

| Feature | Proposed initial model policy |
| --- | --- |
| requests_per_10s | Core candidate |
| requests_per_60s | Core candidate |
| avg_interarrival_ms | Conditional on valid interval count |
| interarrival_std_ms | Conditional on valid interval count; canonical pstdev |
| unique_uri_count | Candidate after parity and token-semantics review |
| http_4xx_ratio | Defer; strong policy/response dependency |
| http_5xx_ratio | Defer; strong response/environment dependency |
| avg_request_size | Conditional on native size parity |
| user_agent_change_count | Initially excluded; identity/domain leakage review |
| login_failure_count | Defer; requires qualified outcome semantics |

Keep all ten columns in the canonical contract. Begin with a two-count-feature
development reference and compare the four arrival features only where valid,
using a predeclared common eligible cohort for fair comparison. The initial
feature policy is a proposal, not an empirical feature-selection result. Analyze
missingness by feature and scenario, zero versus unknown, quantiles, correlation
and temporal dependence. Do not turn undefined interarrival statistics into
zero or use future events. If a required feature is invalid, abstain/quarantine
for that model profile and report coverage; report how exclusions affect sparse
normal traffic and legitimate bursts. Any optional imputation/preprocessing
must be reviewed, fitted on train only, frozen and mirrored at inference.
Never silently replace a missing value with a convenient number.

### FDC-05: Dataset admission and independent split

Create a benign-only admitted manifest and freeze the membership/split by
independent block lineage; no raw identities or scenario IDs in X. Keep overlapping
windows and related source/actor/run/state histories within one partition;
exclude temporal boundary overlap and carryover where independence cannot
be established. Use a chronological holdout where feasible. Document block
assignment and any shared dependencies before model development.

Planning target: 30 genuinely independent benign blocks (18 train, 6 validation,
6 locked test; approximately 60/20/20). Each partition should cover ordinary
benign and legitimate burst behavior. This is a scheduling estimate, not proof
of enough samples or statistical precision. Two sessions alone do not support
a formal acceptance. Assess coverage and sufficiency on development data;
expand prospectively when needed. Predeclare the acceptable false-alert budget
and uncertainty criteria with the owner/advisor before inspecting the final
holdout. For example, zero false-alarm blocks out of six independent benign
blocks still gives a one-sided 95% binomial upper bound of about 39.3%;
do not claim reliability from a small zero-error sample.

Freeze test membership, hashes, group lineage and access before fitting or
selecting models. The test must not inform preprocessing, selection, thresholds
or iterative debugging. If the design changes after accessing it, preserve the
old result and collect a new independent holdout, not a selectively modified test.

### FDC-06: Scoped final acceptance

Deliver admitted data, quarantine and scope dispositions, immutable manifests
and hashes, feature/quality reports, independent split manifest, privacy and
retention record, Dataset Card, reproducibility metadata and residual findings.
Record revised dataset version distinct from the original supervised objective.
Declare ready only when revised requirements pass; otherwise allow clearly
marked development-only P3 work and leave formal P2 acceptance pending.

## 4. P3 — Isolation Forest & Model Qualification

1. Use qualified benign train blocks only for fitting. Start with a small CPU
   baseline using the installed compatible scikit-learn version, pinned seeds and
   bounded workers. A reproducible initial configuration may use 100 estimators,
   max_samples="auto", max_features=1.0 and contamination="auto"; this is a
   development baseline, not a tuned final model. Do not treat contamination
   as an observed real attack prevalence.
2. Validate candidate feature subsets on development partitions only. Compare
   with the existing rate-only baseline; freeze comparable eligibility and
   evaluation conditions. Do not optimize solely for zero benign alarms,
   which an always-normal detector can trivially achieve.
3. Use a clear score convention, e.g. anomaly_score = -model.score_samples(X),
   where larger means more unusual. Define one convention for offline and
   serving. Record versions, feature order, preprocessing, model digest and
   score orientation. Neither raw score nor transformed score is a calibrated
   probability of an attack.
4. Calibrate the operating threshold from independent benign validation blocks
   against a predeclared false-alert budget and uncertainty requirement. Avoid
   letting one long recording dominate validation statistics; report both
   window-level and block-level behavior. Freeze any thresholds and model
   selection before locked test scoring. Missing/invalid input must abstain.
5. A separately versioned, offline simulated challenge set or already recorded
   qualified anomalous evidence may probe expected signal behavior; fixtures
   prove mechanics only, not real attack detection. Do not tune using the final
   locked test or call simulated precision/recall real-world attack metrics.
6. Report qualified benign false-alert rates and denominators, by normal/burst
   stratum and independent block; score distributions, coverage/abstention,
   variability across development blocks/seeds, and uncertainty respecting
   within-block dependence. If there is no genuine labeled positive class,
   real attack Recall, Precision for attack alerts, F1, ROC-AUC and PR-AUC are
   unavailable; report N/A, not zero or an invented estimate.

Outputs: reproducible training and scoring tools, model package, Model Card,
feature order/schema, preprocessing/threshold metadata, dependency lock,
training/validation receipts, frozen evaluation plan and model checksum.
A model fitted on only the current two pilot sessions is DEVELOPMENT_ONLY,
not a qualified production model.

## 5. P4 — Adaptive Security Integration

Keep Rule-Based Security authoritative. Preserve existing decisions and all
mandatory controls, including rate limiting, authorization and WAF.

- OFF: existing behavior unchanged.
- SHADOW: validate features and infer asynchronously/bounded where supported;
  emit pseudonymous anomaly telemetry for comparison, with no changes to
  enforcement, persistent bans or risk decisions.
- ENFORCE: future conditional research scope only. Do not enable based solely
  on a benign-trained model or simulated metrics. Require an approved fusion
  policy and qualified evidence of incremental security benefit, acceptable
  false alarms and fallback safety. No anomaly-only permanent ban.

Define schema and score compatibility, model identity, inference latency budget,
queue/timeout behavior, unavailable model and stale model fallback, invalid
feature abstention, privacy and artifact integrity. Inference/resource failure
must not bypass existing Rule-Based protections. Test OFF/SHADOW decision parity,
degraded dependencies, malformed inputs and regression. Do not deploy to the
production environment merely to show integration. A lab SHADOW prototype can
be an explicitly scoped P4 acceptance even if ENFORCE remains deferred.

## 6. P5 — Experimental Evaluation

Use the same eligible independent test blocks for paired comparisons wherever
appropriate. Preserve evaluation scope and avoid source-dependent confounds.

| Evaluation | Evidence / permissible claim |
| --- | --- |
| Rule-Based regression | Existing decisions remain correct within verified tests |
| Benign normal / legitimate burst | False-alert rate, coverage, score distributions |
| Rate-only versus Isolation Forest | Compare benign false-alert behavior, score/alert profiles; no superiority claim about attack detection without positives |
| Rule-Based versus SHADOW integration | Verdict parity, cost and reliability of extra inference |
| Offline simulated challenge | Method behavior on explicitly simulated data only |
| Real HTTP Flood detection | Not evaluated without independently qualified positive evidence |
| Runtime cost | Inference/request latency (p50/p95/p99 as supported), throughput, CPU/RAM, timeouts, fallback/abstention |
| Scientific limitations | Single lab/domain, finite blocks, dependence, missing positives, drift, policy-sensitive features |

Report window-level false alerts with counts and group-level false-alert
incidence with uncertainty appropriate to independent blocks. Distinguish
alerts from enforced false positives: SHADOW does not block requests.
Do not claim that a model lowers actual blocking rates when it cannot alter
decisions in SHADOW. A two-class evaluation is an optional future extension,
not a fabricated requirement satisfied with synthetic fixtures.

## 7. Execution boundaries and retention

The approved research environment is local, isolated and separate from
production; last reported Compose project `asg-ml-research`, network
`asg-ml-research_lab` (Internal=true), services db, redis, app, gateway.
Verify current isolation/scope only when necessary; reuse unchanged receipts.
No production traffic, external targets, exposure changes, bypass of guards,
unapproved load generation, credential/raw payload export or real patient data.
Capture ordinary approved application usage only. Keep existing bounded capture
limits unless separately justified and qualified. Resources reported available
are now greater than 8 GB; measure current available RAM before any heavy task.

Previously agreed deletion deadline: 2027-01-31 23:59:59 ICT
(2027-01-31T16:59:59Z). Confirm it remains valid for new artifacts, comply with
access limits and document deletion of sensitive research evidence. Do not
extend retention silently. Keep raw evidence outside Git. Do not commit, push,
merge, reset, clean or alter remote GitHub. Preserve worktree and evidence.
Follow actual AGENTS.md instructions and ask for approval where required.
For existing files, show path, proposed diff, reason and technical impact;
the owner controls changes. New files must use project formatting standards.
Do not spend time repeating unrelated readiness checks.

## 8. First Codex task — copy or reference this section verbatim

Continue the Adaptive-Security-Gateway graduation project locally. Read this
entire handoff, applicable AGENTS.md and relevant current repository/artifacts.
The owner selected the Isolation Forest research direction; the academic scope
approval and formal readiness must be recorded separately.

Start P2-IF-00 and FDC-01/02/04 consolidated work:
- Conduct a targeted read-only review of current branch/worktree, latest two
  benign-session receipts, reference contracts and latest acquisition tools.
  Report which evidence is admitted, scoped, quarantined or unknown. Do not
  infer a missing positive class or sufficient training rows from PASS.
- Propose the new versioned Isolation Forest protocol addendum and roadmap
  changes, preserving the historical pinned protocol and all original evidence.
  Show exact proposed file paths/diffs for owner review.
- Identify how to extend/reuse the existing benign acquisition and admission
  pipeline for diverse independent legitimate sessions. Use the existing
  reference implementations; avoid a redesign, repeated two-request smoke
  checks or new generic utilities where the current ones suffice.
- After approval, implement only necessary local/development changes and
  targeted tests within authorized scope; gather actual evidence and document
  the remaining consolidated acceptance gates. Never fabricate data or
  certification. Start P3 formal training only when revised dataset admission
  meets its gates; exploratory P3 integration can be DEVELOPMENT_ONLY.

Return: observed current state and evidence paths, precise modifications,
targeted test results and limitations, next executable action, and one clear
decision on whether revised P2 is ready. Do not mark the original FDC-03
as PASS, or mark real attack detection as evaluated. Do not edit GitHub.

## 9. References for method implementation

- Scikit-learn, Novelty and Outlier Detection:
  https://scikit-learn.org/stable/modules/outlier_detection.html
- Scikit-learn, IsolationForest API:
  https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html
- Scikit-learn, Cross-validation (grouped data):
  https://scikit-learn.org/stable/modules/cross_validation.html
- Scikit-learn, Common pitfalls and recommended practices:
  https://scikit-learn.org/stable/common_pitfalls.html

Consult documentation matching the locally installed package version. The
proposal has not been run against the current Codex workspace or new benign
sessions. No source code, GitHub repository, or research artifact has been
modified by this handoff.
