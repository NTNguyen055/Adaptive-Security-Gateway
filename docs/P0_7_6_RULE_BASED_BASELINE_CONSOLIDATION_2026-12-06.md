# P0.7.6 — Rule-Based Security Benchmark Consolidation

- Review date: 2026-12-06 (GMT+7).
- Disposition: **CONSOLIDATION COMPLETE; SCOPED LOCAL ACCEPTANCE WITH FINDINGS.**
- P0.7 full experimental scope remains partially open (E3 main and temporal recovery).
- P0.8 baseline versioning/CI/owner acceptance is open; Baseline Ready is not granted.
- No new workload authorization, production deployment, source mutation or archive resealing.

## 1. Evidence map

All paths in this section are relative to `docs/`. Prior reports retain their
original source, image and runtime identities. This report consolidates results,
not raw historical archives or independent new runs. The E1 export and monitoring
console JSON were recomputed offline. D:/E: verification is operator-reported.

| Work item | Evidence reference | Disposition |
| --- | --- | --- |
| P0.7.1 Protocol/pilot | `P0_7_E1_L2_PILOT_ACCEPTANCE_2026-12-05.md` | Scoped technical acceptance; pilot not main |
| P0.7.2 Detector/enforcement | `P0_7_WAF_EVALUATION_ACCEPTANCE_2026-12-04.md` | Accepted with findings |
| P0.7.2 App candidate | `P0_7_APP_CANDIDATE_ACCEPTANCE_2026-12-05_REQUALIFIED.md` | Scoped v3 requalification; FE-07 open |
| P0.7.3 E1 main | `P0_7_E1_MAIN_PERFORMANCE_ACCEPTANCE_2026-12-06.md` | Accepted with limitations |
| P0.7.4 E2-L | `P0_7_4_E2_L_REPEATABILITY_ACCEPTANCE_2026-12-06.md` | Planned-cohort acceptance only |
| P0.7.4 E3 | `P0_7_4_E3_DEFENSIVE_EVIDENCE_REVIEW_2026-12-06.md` | Historical review complete; main E3 not evaluated |
| P0.7.5 Observability | `P0_7_5_OBSERVABILITY_QUALITY_REVIEW_2026-12-06.md` | Scoped evidence quality; WP1/WP2 supersede missingness handling |
| P0.7.5 Monitoring | `P0_7_5_MONITORING_OVERHEAD_ACCEPTANCE_2026-12-06.md` | Accepted with limitations, six runs |
| P0.7.6 Consolidation | This report | Complete within supplied evidence |
| P0.8 | Final source/CI/config/version/owner review | OPEN |

## 2. Quantitative Rule-Based reference

### 2.1. Detection and functional enforcement

The independent contextual WAF v2 holdout has 120 rows, TP=48, TN=60, FP=0,
FN=12. Accuracy 90%, precision 100%, recall 80%, F1 88.89%, observed FPR 0/60.
SQLi recall 36/40 (90%); XSS recall 12/20 (60%). Known-corpus regression is not
independent generalization evidence. Five historical live functional controls
show two benign passes and three WAF blocks. Do not treat content-detector recall
as behavioral HTTP Flood recall or a claim about production false-positive rates.

### 2.2. E1 architecture overhead

18 runs, nine complete matched A/B pairs across 0.5, 1 and 2 RPS. A is direct
Django over HTTP; B is OpenResty Gateway plus Django over HTTPS. 3,780/3,780
successful requests (1,260 warm-up, 2,520 measurement). No pilot or interrupted
pair is included. This measures architecture-level cost, not isolated WAF cost.

| Rate | Median paired mean latency B-A (ms) | Median paired p95 B-A (ms) | Median paired CPU B-A (pp) | Median paired RAM B-A (MiB) |
| --- | ---: | ---: | ---: | ---: |
| 0.5 RPS | +11.852 | +37.210 | +5.516 | +11.736 |
| 1 RPS | +7.460 | +29.923 | +4.156 | +10.151 |
| 2 RPS | +6.848 | +20.424 | +7.504 | +11.589 |

Mean and p95 are higher in B in all nine pairs. This does not establish saturation
capacity, isolation of TLS/security module costs or a production SLA.

### 2.3. E2-L legitimate burst repeatability

Three repetitions, 450/450 contract successes and terminal joins; no observed
policy rejection, transport failure or dropped iteration. P1 original disposition
INCOMPLETE is retained because of exact clock mapping. Its planned-cohort evidence
is accepted separately. Contract v2 preserves clock drift in P2/P3. Temporal
recovery and full clock provenance remain unverified. This is benign-only evidence,
not collateral rejection under mixed abnormal traffic.

### 2.4. E3 and remaining scope

E3-F, E3-M-S and conditional E3-M-D main remain NOT EVALUATED. Historical WAF,
rate-limiter unit/fault, login/NAT, authorized-ban and Redis/fault evidence supports
functional correctness within those scopes only. Do not substitute historical HTTP
429, WAF holdout or E2-L success for abnormal mitigation ratios, detection delay,
recovery time or mixed-peer collateral. E4/E5 historical functional evidence is
not a new main experiment or a claim of future ML/adaptive effectiveness.

### 2.5. External monitoring incremental overhead

Six runs, three matched pairs at E1 L2 (1 RPS); 1,080/1,080 successes
(360 warm-up, 720 measurement); 288/288 valid resource records, 144 measurement
samples. Paired ON-OFF median mean latency +5.948 ms (+10.89%), p95 +17.621 ms,
p99 +35.551 ms, CPU +5.612 percentage points, RAM +17.342 MiB. Goodput unchanged.
Mean/p95/p99 and RAM increase in all three pairs; CPU direction varies.
All three ON runs meet observed scrape minimum (8 measurement scrapes each).
ON-specific API/TSDB acquisition is part of treatment; observer-only cost,
continuous coverage and request-level join are not established. P1 context hash
differs from P2/P3; preserve the within-pair analysis and report this limitation.

E1, E2-L and monitoring contribute 27 observed main runs and 5,310 successful
requests in total. This is a bookkeeping sum across distinct designs, not a
pooled performance statistic, independent sample size or attack detection metric.

## 3. Data quality, privacy and research implications

- Terminal outcomes require explicit provenance, not status-only inference.
- Metrics presence, zero, nonzero and missing are distinct; incomparable epochs
  do not produce deltas. E2-L presence-aware analysis preserves nulls.
- Metadata-only audit receipts do not establish complete audit coverage or
  rotation. Raw restricted audit/native logs are excluded from ML ingestion.
- Aggregate Prometheus counts are not per-client feature vectors. No online
  collector/model/training dataset or adaptive enforcement is established here.
- Baseline evidence supports future comparison of legitimate availability,
  performance and resource costs, including the trade-off relevant to RQ3.
  ML/adaptive efficacy and causal comparison remain future research questions.

## 4. Reproducibility inventory and final runtime handoff

| Item | Reference |
| --- | --- |
| Last reviewed committed source (not final candidate) | `2a4a14647ffc68e8bfb556631a295966bad60438` |
| App source FE-06 | `82cfbbb2797110583b8affe4cbcc9016afc73153` |
| Benchmark App image | `sha256:779a86cee7a090a3f42dabb4292ae1322b407efa0343262a91614706972d66ea` |
| Benchmark Gateway image | `sha256:00337adb9644f51e6a39b1c747b7eedb4733b0baa59cc22ff0556acc39b89d64` |
| Database image | `sha256:a81d043930e51745522bd5c430961cf8286f0a23f0a9a2a6e0108f7ea71b0902` |
| Redis image | `sha256:7b1753b4c5ad8458906c272a8132b8c15f5557b000379eb115fb239706a384b7` |
| Prometheus image | `sha256:3b1d5be5c3eef4f027665ddaa3b1a7de8a58d96a0a6de5dd45629afd267ecaf0` |
| Canonical fixture SHA-256 | `6f85ed0e3c21e4b76e4c6b5a565a4e91e2f6afde11031e460a381191fea4b2f7` |
| Monitoring design SHA-256 | `beba0e283f985c88899d63af925e108041d968a5a7bd06c995461dad1c439d93` |
| Final MON-P3 batch | `20261206T162829Z-b0502838dec34257` |
| Final MON-P3 owner | `20261206T163454Z-322f44cd8b8f45e6` |
| Final seal SHA-256 | `9d489e0d3b7d6e78647dcd97d2fc4e7d57070eef0c5844e32eab1fbb7dcfc6b0` |
| Final epoch inventory | 45 unique Redis epochs, historical prefixes preserved |

Keep sealed evidence outside Git, retain source/checksum manifests and recovery
receipts. Benchmark images are qualified LOCAL candidates, not final production
images. Original pre-start/idle failures, resource watchdog stops, capacity
revision and historical INCOMPLETE dispositions remain part of the record.
The two MON-P1 failures were recovered; no measurement from them was counted.

## 5. Remaining findings and disposition for P0.8

| Finding or gap | Proposed disposition (owner decision required where applicable) |
| --- | --- |
| WAF-EVAL-02/03: 4 SQLi and 8 XSS holdout false negatives | Retain as residual; do not tune locked holdout |
| FE-07 uploaded-media serving | Excluded from benchmark; keep open for deployment |
| LOG-03 native error context | Bounded logging/restricted access; retain privacy risk and no ML ingestion |
| EXP-01 clock provenance/temporal recovery | Planned-cohort review accepted; temporal claims open |
| OBS-01 audit completeness/rotation | Metadata receipt scope only; no complete audit assurance |
| OBS-02 presence-aware comparison | Resolved for review pipeline; collector/ML use still needs validation |
| E3 main, mixed-traffic mitigation | Not evaluated; do not mark full P0.7.4 complete |
| Resource/monitoring generalization | Single host and fixed offered rates; no production sizing claim |
| Final CI/source/image lineage | P0.8 mandatory; historical CI is not acceptance of new revision |

No new empirical evidence here justifies changing security thresholds. Owner
residual acceptance and scope decisions remain explicit, not presumed.

## 6. P0.8 entry plan

Start final source and CI wiring review now; it does not require pretending E3
was completed. Do not mark Baseline Ready before closing or explicitly reviewing
all applicable acceptance gates and reporting the remaining research gaps.

| Gate | Required evidence |
| --- | --- |
| P0.8.1 | Local source inventory, final CI wiring, unit/isolated/manual coverage and skip review; no unsafe live benchmark in automatic CI |
| P0.8.2 | New Jenkins build at exact frozen candidate SHA, PR checks, source/image identity, artifact integrity and skip reasons |
| P0.8.3 | Consolidated P0.1–P0.7 report, non-secret config manifest, rollback and privacy, explicit owner review of residuals/gaps |
| P0.8.4 | Approved commit/tag and feature/develop/main workflow; no production deployment inferred |

Do not rebuild or rerun accepted E1/E2/monitoring batches just to update docs.
Review CI changes and run only the coverage required at the final revision.
The owner's current local plan may differ from the previously reviewed remote
version; inspect the current file before applying any plan update. Keep source
changes and documentation traceable, avoid staging raw evidence or secrets.
