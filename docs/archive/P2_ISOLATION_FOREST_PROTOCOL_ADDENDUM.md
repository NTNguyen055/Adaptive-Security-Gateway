# P2-IF-00 — Isolation Forest Protocol Addendum

- Version: `1.2-isolation-forest-draft`
- Date: 2026-12-16 (ICT)
- Status: owner approved P2-IF-00 for local implementation on 2026-12-16. Advisor scope approval pending.
- Feature schema: `behavioral-v1`
- References: [Parent protocol](P2_DATASET_PROTOCOL.md), [Hybrid addendum](P2_HYBRID_DATASET_PROTOCOL_ADDENDUM.md), [Migration handoff](ASG_P2_P5_ISOLATION_FOREST_MIGRATION_HANDOFF.md)

## 1. Scope and precedence

After owner review and advisor confirmation, apply this addendum to the P2–P5
benign novelty objective, dataset acceptance criteria and evaluation claims. The
parent protocol and hybrid addendum govern the original supervised scope and
supply the evidence, privacy and split invariants. P0, P0.9 and P1 acceptance
records retain their historical scope.

Fit Isolation Forest on independently qualified benign ASG behavior, with
ordinary usage and legitimate bursts represented. Its score expresses behavioral
novelty. Record academic scope approval, collection authorization, observation
admission and formal P2 acceptance separately.

FDC-03 remains `OPEN — PRIMARY_POSITIVE_EVIDENCE_MISSING`. After scope approval,
a positive class is outside the benign training gate. Independently qualified
positive evidence remains necessary for empirical HTTP Flood detection claims
and attack Precision, Recall, F1, ROC-AUC or PR-AUC. Record those metrics as
unavailable in the absence of that evidence. Previously surveyed external
sources retain their recorded exploratory or quarantined dispositions.

## 2. Collection and evidence review

| Gate | Current scope | Required for the revised dataset |
| --- | --- | --- |
| FDC-01 | PARTIAL; two formal normal-session candidates with shared fixture lineage | Predeclare isolated lab sources, approved synthetic fixtures, normal and legitimate-burst variants, role scopes, reset and carryover. Record attempted sessions and actual execution, including missing responses. Confirm access and retention for new evidence. |
| FDC-02 | V1 technical matching only; V2 scoped actor attribution and coverage | Bind original execution records, client journal, independent actor/group witness, minimized live/final exports and runtime identity by digest. Audit omissions, availability, clocks, closure, loss and source-specific capacity. Quarantine observations with unresolved attribution or coverage. |
| FDC-04 | SCOPED PASS for 10/10 reference features on both recorded sessions | Verify the canonical vector, exact dependencies and parity for every candidate cohort. Report missingness, exclusions and coverage by scenario. |
| FDC-05 | OPEN | Admit qualified benign observations in a versioned manifest, validate actual dependencies and freeze independent train/validation/test membership. |
| FDC-06 | OPEN | Record scope approval, dataset card, provenance, privacy/retention, quality, sufficiency, split freeze and residual findings. |

Start subsequent acquisition design from the V2 runner and its independent
witness and reconciliation. Its current scenario is fixed to one authenticated
normal session. The diversity pilot provides public navigation templates and a
finding about fixed-schedule confounding. Qualify an ordinary public flow and
representative legitimate bursts before extending to user, doctor and admin
flows and normal authorized transactions. Verify scope and runtime epoch for
each acquisition. Retain the one-group, 64-event, 300-second capture profile
until source-specific qualification supports another profile. Confirm the
deletion deadline of 2027-01-31 23:59:59 ICT for new evidence before collecting.

The formal session manifests are research candidates with
`confirmed_training_label=null` and `dataset_eligible=false`. The eight public
diversity pilot vectors are development-only. The V1 formal candidate lacks
independent attribution and coverage. The V2 review applies to its recorded
window and clock samples. Keep originals immutable outside Git and record new
admission decisions separately. The existing segmented store supports its
qualified historical manifest. Keep formal V2 bundles in their digest-bound
format and extend segmented support by version if needed.

## 3. Feature and split contracts

Keep all ten canonical columns, completed epoch-aligned half-open windows,
pre-cutoff availability, coverage certification, completion origins and null
semantics. Reuse the `ml/behavioral` references for technical row review.
Ground truth derives from independently verified activity and attribution.
HTTP status, Risk Score and policy actions are insufficient to determine it.

The initial development profile uses `requests_per_10s` and `requests_per_60s`.
Compare the four arrival timing/count features on a predeclared common eligible
cohort when both interarrival statistics are valid. Review URI token semantics
and native request-size parity before adding those features. Defer completion
ratios and login outcomes pending review of policy dependence and provenance.
Exclude user-agent changes from initial profiles. Abstain on invalid required
inputs and report cohort coverage and sparse-traffic exclusions. Fit approved
preprocessing on train only and mirror it at inference.

Plan by independent block, with normal behavior and legitimate bursts in each
partition. Preassign chronological blocks, record source, actor, fixture and
state lineage and keep shared dependencies in one partition. Verify actual
event support and completion origins at boundaries. The 18/6/6 allocation is
a planning estimate. Establish sufficiency using independent units, population
coverage and a predeclared false-alert budget and uncertainty criterion.

`split_contract.validate_plan()` implements the supervised two-class rule
and validates the plan only. Implement a versioned benign plan contract with
shared type and lineage checks as appropriate. FDC-05 also requires a reviewed
admission manifest, actual dependency audit and locked test membership/content
hashes. Freeze test membership and access before P3 training and model selection.
Retire a holdout used for development and collect a new independent one if
the design changes after test access.

## 4. Acceptance decisions

FDC-06 may record `BENIGN_NOVELTY_DATASET_READY` when revised scope,
FDC-01/02/04/05, sufficiency, privacy and reproducibility are evidenced.
Formal P2 stays OPEN until then. Exploratory P3 work is `DEVELOPMENT_ONLY`.
Track supervised HTTP Flood dataset readiness and positive attack evaluation
availability independently. Both remain false for the reviewed evidence.

P3 fits benign train blocks, calibrates on independent benign validation blocks
and evaluates the frozen model and threshold on locked test. Record an explicit
score convention with larger values meaning more unusual behavior. P4 targets
OFF and SHADOW with decision parity, bounded inference and tested fallback.
Rule-Based remains authoritative. ENFORCE is deferred pending separate evidence
and policy approval. P5 compares benign false alerts, abstention and cost,
including independent block uncertainty, normal and burst strata, a rate-only
baseline and OFF/SHADOW parity.

## FDC-05 precollected holdout disposition

Use the preregistered 29 synthetic blocks test-07 through test-35 as the
prospective holdout for the replacement development cohort. The holdout captures
predate the replacement train and validation captures. This is a specific
exception to collecting train, validation and test in that order. The held-out
membership, slots, strata and false-alert budget carry forward from their
original registration. No model or threshold has been selected using this
holdout. Custodial review of its evidence is confined to coverage, attribution,
timing, provenance and dependency checks.

Collect replacement train before replacement validation. Verify that the new
blocks are chronologically disjoint from the precollected holdout, share no
actual cross-partition dependencies, and match the registered benign workflows.
Protect the holdout with role-tested read ACLs before formal admission or P3.
Any exposure for fitting, profile selection or calibration retires the holdout
for confirmatory use. Report the capture order and the scoped lab population
with any later evaluation.
