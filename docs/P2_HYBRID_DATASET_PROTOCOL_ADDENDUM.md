# P2 — Hybrid Dataset Strategy & Protocol Addendum

- Version: `1.1-hybrid-draft`
- Date: 2026-12-15 (Asia/Ho_Chi_Minh)
- Target repository path: `docs/P2_HYBRID_DATASET_PROTOCOL_ADDENDUM.md`
- Parent: `docs/P2_DATASET_PROTOCOL.md` (`1.0-draft`)
- Status: strategy selected by owner; proposed protocol addendum; Dataset Ready NOT ACHIEVED.
- This is a research design and evidence review, not a workload execution authorization.

## 1. Research decision and scope

Use the isolated ASG research environment as the primary candidate source of native
`behavioral-v1` observations. Preserve public datasets as complementary research
evidence. External data can enter a quantitative evaluation or training partition
only after source-specific admission and feature-equivalence review. Do not pool
external positives with exclusively internal negatives or vice versa. Record
source strata and evaluate domain shift separately. No public or production target,
real clinical data, credentials, raw restricted audit logs or native error logs are
permitted as research inputs. Mandatory security controls remain unchanged.

Primary question: whether a supervised classifier of independently confirmed
controlled Layer 7 behavioral activity adds value to a rate-only baseline, with
legitimate bursts considered separately. Classification is not a claim about
intent, exploit success, all attack families or permission to enforce a ban.

## 2. Source review and version boundaries

Read-only review on `feature/p2-dataset-feature-engineering` returned these Git
blob identifiers. They are not runtime attestation or a branch commit identifier.

| Path | Git blob SHA |
| --- | --- |
| `docs/P2_DATASET_PROTOCOL.md` | `67bca2f3fee233c5c8b81b116d0f039528feafd8` |
| `docs/Ke_hoach_tong_the_ASG_ML.md` | `eb7b07f3fc1bc82706b19d81348cd2669879f7ac` |
| `ml/behavioral/feature_reference.py` | `41dcc94998d1193a071d0fb93d4591d0dfdb7da8` |
| `ml/behavioral/model_input.py` | `9123d06b9547207273fc36b4ce7577462e9af3a3` |
| `ml/behavioral/label_reference.py` | `ab2f106bb57daf73011c9029c33f364fa651b3c3` |
| `ml/behavioral/split_contract.py` | `827db9c25ac78ffaaa7398c3afff740d67c66f4d` |

Historical source and runtime approvals remain scoped to their recorded revisions
and epochs. The branch review does not verify local changes, current containers,
current isolation, or current authorization. Revalidate only affected assumptions
when a dependency or runtime epoch changes. Do not silently transfer historical
benign-only scope or readiness receipts to a positive source.

## 3. Public source disposition

Evidence below is from reported local runs; raw public captures and all generated
windows were not independently re-read for this addendum.

| Source | Recorded evidence | Disposition |
| --- | --- | --- |
| HTTP-GET CCE | Exploratory HTTP log qualification | Exploratory only |
| CICIDS2017 Friday | 149,676 uniquely interval-linked request candidates; 1,667 windows | Exploratory only |
| CSE-CIC-IDS2018 host logs | 7,065 sampled syslog-pattern lines; zero access-pattern matches | Not admitted for HTTP behavioral features |
| CSE-CIC-IDS2018 GoldenEye selected capture | 27,793 request frames; 27,778 target-directed in scenario interval | Exploratory candidate only |
| CSE-CIC-IDS2018 HOIC selected capture | 43 request frames; 5 target-directed in scenario interval | Not admitted; selected capture only |

CICIDS2017 Friday has 21 DDoS-containing bins, all mixed with BENIGN; one DDoS
client token; 100% UA missingness for DDoS-labeled candidates versus 542/53,712
BENIGN candidates. The two deferred elephant pairs cover 2,879,715 TCP packets;
HTTP coverage is uncertified. Source-label association is not ground truth admission.
Two CSE-CIC-IDS2018 derived captures preserve complete-record prefixes and exclude
one incomplete trailing record each; preserve original sources and checksums.
Scenario time alignment alone cannot assign class or certify coverage.

No new public acquisition is planned unless it resolves a documented research
question and has a justified resource budget and admission path. Keep existing
public evidence unchanged; no public rows are admitted by this decision.

## 4. Feature policy

Retain all ten features in `behavioral-v1`, in canonical order, with their existing
semantics. The reference computes population standard deviation (`pstdev`), not
sample standard deviation, requiring at least two intervals. Correct previous
exploratory descriptions that claimed the contrary; no runtime formula change.

| Feature | Initial model research policy |
| --- | --- |
| `requests_per_10s` | Core arrival candidate |
| `requests_per_60s` | Core arrival candidate |
| `avg_interarrival_ms` | Core arrival candidate |
| `interarrival_std_ms` | Core arrival candidate |
| `unique_uri_count` | Conditional on token semantics and quality |
| `http_4xx_ratio` | Conditional on historical completion parity |
| `http_5xx_ratio` | Conditional on historical completion parity |
| `avg_request_size` | Conditional on native request length parity |
| `user_agent_change_count` | Excluded from initial candidate model; retain in contract |
| `login_failure_count` | Conditional on qualified sync-v3 login outcome evidence |

The canonical vector remains ten features. Candidate four-feature selection occurs
only after strict ten-feature validation; it is not a replacement schema or a
change to `model_input.py`. Freeze the selection policy before holdout evaluation.
A native ten-feature comparator is optional only after all additional features
qualify; compare under identical admitted splits. UA missingness indicators and
quality flags are diagnostics, not predictors. Any imputation is fitted on train
only. The public exploratory proxy schema is distinct: observed-only counts,
dissector timing, different availability and coverage; no direct substitution.

Use the parent protocol's completed epoch-aligned half-open windows, actual
availability strictly before cutoff, caller-certified coverage and null semantics.
A certified empty count can be zero; unknown coverage cannot. No future event,
current response, detector decision, risk score, scenario ID or source ID enters X.

## 5. Existing internal evidence and readiness disposition

Previously recorded local review artifacts:
`DS_R02_PRIMARY_POSITIVE_SOURCE_DISPOSITION.json`,
`ASG-P2-INTERNAL-POS-001-source-dossier.json`,
`P2_QUARANTINED_DATASET_INVENTORY.json`,
`DS_R02_INTERNAL_INDEPENDENT_EVIDENCE_CONTRACT.md`, and
`DS_R02_CAPTURE_DATASET_SUFFICIENCY_DESIGN.md`.

The benign development control records two request/response pairs, four events
and one feature snapshot. The recorded disposition identifies ambiguous independent
attribution under time/status matching and uncertified independent coverage.
Owner declaration is not independent verification of actual execution. The
inventory contains zero confirmed positive and zero confirmed negative rows.
The positive-source dossier is a draft, not actual positive evidence. Preserve the
existing scope restrictions and evidence; no relabeling or promotion by this addendum.

The previously recorded readiness epoch is historical. Confirm local HEAD and
research runtime status, and reuse unchanged qualifying evidence if applicable.
A stopped runtime is not itself a failed historical test. Do not start it or run
workloads merely to complete this review. A changed epoch needs targeted review.

## 6. Admission, labels and independent split

Retain `normal=0`, `legitimate_burst=0`, `controlled_abuse=1`, optional
`login_abuse=1` only with qualified provenance, and ambiguous/unconfirmed=null.
Require actual independent execution evidence, a verified trusted group mapping,
source rights/scope, stable class across feature support and cutoff, compatible
completion origins, independent coverage and availability, and native feature
parity. Do not use only planned intervals, traffic intensity or decisions as labels.
Quarantine mixed or transitional windows under the existing stable-class policy.
Keep quality and ground truth distinct; quality failure does not change class.

Preassign independent source/group lineages and seeds to chronological partitions;
keep related observations together even if identifiers rotate. Each partition must
contain both classes plus normal and legitimate burst groups. Approximately 60/20/20
by independent blocks is a planning target, not evidence of sufficient sample size.
Do not use artificial oversampling, overlapping windows, repeated requests, or
additional seeds alone to claim independent evidence. Use train/validation for
learning curves and uncertainty review; reserve a locked independent test. Retain
pilot evidence for development only. Verify actual dependencies and partition
membership separately from the existing `validate_plan` structural checks.

## 7. Remaining work and stop conditions

| Gate | Required evidence / action | Current state |
| --- | --- | --- |
| H1 Strategy | Owner-selected Hybrid; document source roles and feature policy | Design selected; addendum proposed |
| H2 Readiness | Local revision, current runtime/epoch status, source-specific scope and retention | OPEN; historical evidence available |
| H3 Source qualification | Existing actual independent evidence for both classes; attribution, coverage and privacy | OPEN; positive source missing |
| H4 Feature engineering | Admitted native observations, cutoff/coverage and reference parity | OPEN |
| H5 Dataset admission | Actual labels, class/group sufficiency, chronological disjoint split, locked holdout | OPEN |
| H6 P2 acceptance | Dataset card, hashes, residuals and CI evidence as applicable | OPEN |

If no independently verifiable positive source is available, stop formal admission;
record the limitation rather than fabricate positives or change the definition of a
positive. A separate methodological or integration demonstration on synthetic unit
fixtures is not scientific model evaluation and must not be called Dataset Ready.
Any changed experimental scope requires explicit review before further work.

## 8. Dataset card and acceptance state

- Dataset version: pending; no training matrix or locked test created.
- Access: project owner and explicitly authorized reviewers; no raw data or keys in Git.
- Retention/deletion deadline: 2027-01-31 23:59:59 Asia/Ho_Chi_Minh
  (2027-01-31T16:59:59Z), owner-managed.
- Source-specific scope and retention must be recorded before new collection.
- No transfer of authorization from historical benign or policy-misuse scopes.
- Ground truth verified: false for dataset-level acceptance.
- Coverage independently certified: false for dataset-level acceptance.
- Independent blocks certified: false.
- Dataset eligible: false. P2 Dataset Ready: false. P3 Model Ready: false.
- Public capture residuals and internal attribution/coverage findings remain open.

This addendum complements, rather than replaces, the parent protocol. All parent
safety, privacy, cutoff, independent-label and admission requirements remain in
force. Where the source strategy and initial feature-selection policy differ, this
addendum states the proposed updated research scope, not an acceptance result.
