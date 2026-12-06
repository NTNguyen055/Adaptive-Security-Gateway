# P0.7.3 — E1 Main Performance Review

- Review date: 2026-12-06 (GMT+7).
- Status: **EXECUTION AND EVIDENCE REPLAY ACCEPTED; FINAL ANALYSIS PENDING**.
- Scope: LOCAL synthetic, read-only, benign HTTP workload; ML disabled.
- Workload authorization: false.

## 1. Research objective and design

Compare direct Django (A, HTTP) with the Rule-Based OpenResty Gateway plus Django
(B, HTTPS). Both treatments retain Django application security. This is an
end-to-end architectural comparison, not an isolated estimate of WAF or TLS cost.

The frozen E1-MAIN-v1 design uses R01 `/`, R02 `/userappointment/` and R03
`/User_SearchAppointment/`, with 50/30/20 proportions, deterministic matched
schedules, 60 s warm-up and 120 s measurement per run. Three matched pairs per
load level; alternate AB/BA ordering according to the original design. Each
comparison pair has both arms completed. Pilot and interrupted pairs are excluded
from main statistics, not erased from evidence.

| Load | Rate (RPS) | Pairs | Runs | Warm-up slots | Measurement slots |
| --- | ---: | ---: | ---: | ---: | ---: |
| L1 | 0.5 | 3 | 6 | 180 | 360 |
| L2 | 1 | 3 | 6 | 360 | 720 |
| L3 | 2 | 3 | 6 | 720 | 1440 |
| Total | — | 9 | 18 | 1260 | 2520 |

## 2. Evidence and provenance

Source of observed results: operator-supplied console output of the local
`asg_e1_consolidate_20261206.py` run, dated 2026-12-06. Reviewer has inspected
that script but has not received the detailed JSON export or directly accessed
local sealed evidence. PASS below means the operator's execution/replay result,
not an independently repeated experiment by the reviewer.

| Identity | Value |
| --- | --- |
| Main design SHA-256 | `d2c190461bfbe26c2cadf76ad0ef1f20d6485a7f95866dc9d6b14afe2957915d` |
| Native k6 SHA-256 | `6b68dbae8de12ae761da8722f1a182ee3ff47fe68e829b89e74a2796ded83fcb` |
| App image ID | `sha256:779a86cee7a090a3f42dabb4292ae1322b407efa0343262a91614706972d66ea` |
| Gateway image ID | `sha256:00337adb9644f51e6a39b1c747b7eedb4733b0baa59cc22ff0556acc39b89d64` |
| Fixture SHA-256 | `6f85ed0e3c21e4b76e4c6b5a565a4e91e2f6afde11031e460a381191fea4b2f7` |
| Consolidation script SHA-256 | `47837c94ba08367e9daceef65861597e4c295360d24747c578665c93764e5ef2` |
| Export path | `D:/ASG-Benchmark/E1_MAIN_REVIEW_20261206.json` |
| Export SHA-256 (operator reported) | `42484aa80fc3d4841fbbc1d2ba7f0c948d5fecedbf123785bf99af9e6e6f253f` |
| Final segment seal SHA-256 | `9a5f463bae9600aea072df81e84be9fd24e9ac85e5d5e62f90f2307d648f0a98` |

| Batch ID | Retained pairs | Runs | Integrity type |
| --- | --- | ---: | --- |
| `20261205T080625Z-c1048de5b39d4ede` | L1-P1, L2-P1, L3-P1 | 6 | Recovery inventory + child seals |
| `20261205T091453Z-02d755340b054e0a` | L2-P2, L3-P2 | 4 | Recovery inventory + child seals |
| `20261205T100839Z-9f4ca4c40d124e14` | L1-P2 | 2 | Segment and child seals |
| `20261205T103038Z-9209110e9e1e47bc` | L3-P3 | 2 | Segment and child seals |
| `20261206T051052Z-1b07149ddc774be3` | L1-P3 | 2 | Segment and child seals |
| `20261206T052942Z-7448adfc492e461d` | L2-P3 | 2 | Segment and child seals |

Local replay reported PASS for all six archives and their USB copies and for
all 18 client/runtime records. The script checks frozen design, exact comparison
index, source transition, run seals, canonical fixture, schedule digest, unique
Redis epochs and chronological run boundaries. Development restoration and USB
restore verification were reported successful in final segment/recovery receipts.
Integrity verification is not proof of long-term durability or authenticity.

## 3. Observed reliability and goodput

| Outcome | Warm-up | Measurement | Combined |
| --- | ---: | ---: | ---: |
| Scheduled | 1260 | 2520 | 3780 |
| Started | 1260 | 2520 | 3780 |
| Completed HTTP | 1260 | 2520 | 3780 |
| Contract-successful | 1260 | 2520 | 3780 |
| Transport failures | 0 | 0 | 0 |
| Nonconforming HTTP | 0 | 0 | 0 |
| Unresolved | 0 | 0 | 0 |
| Dropped observed | 0 | 0 | 0 |
| Unaccounted slots | 0 | 0 | 0 |

The exact schedule and complete successful accounting imply the following
measurement-only values (180 s combined warm-up/measurement per arm/run,
120 s denominator for measurement goodput per run).

| Level | Successful measurement A / B | Goodput A / B (RPS) |
| --- | ---: | ---: |
| L1 | 180 / 180 | 0.5 / 0.5 |
| L2 | 360 / 360 | 1 / 1 |
| L3 | 720 / 720 | 2 / 2 |

Observed success rate is 100% in the retained comparison runs. This does not
include historical aborted or excluded attempts. It is not an availability SLA,
maximum throughput estimate, or proof of zero false positives in other traffic.

## 4. Final quantitative analysis — pending detailed export

The export contains per-run `report`, `resources`, `start_jitter_ms` and
`gateway` (B only) summaries. Its bytes and digest must be checked before review.
Use successful measurement responses for primary latency statistics; do not pool
warm-up or pilot. For each run extract sample count, mean, p50, p95, p99 and max
of HTTP duration and client wall time, plus actual start jitter. Compare matched
pairs using B minus A (ms) and 100*(B-A)/A when A is nonzero. Report the median
and min/max of the three pair differences per level, and each run's metrics.
Do not claim independent request-level replication or strong significance.

For resource comparisons use per-run measurement samples and per-service CPU
and memory means; compare summed means over the same sampled services in each
arm, and report Gateway direct usage separately. Do not sum service peaks.
Docker CPU percentages are not host utilization. The export uses an approximate
launch+60 to launch+180 s window and excludes samples crossing boundaries.
Report actual sample counts, missing/rejected samples, gaps and collection cost.
Redis evictions/error deltas and memory refer to the valid sampled interval.

For B compare terminal records and behavioral arrival/completion/size counts
with the in-scope client totals. Report decision counts, schema errors, duplicate
IDs, audit counts and observer errors. These comparisons are aggregate only;
absence of per-request joins limits enforcement/coverage claims. A telemetry is
not applicable. No numerical latency, CPU, RAM, jitter or telemetry conclusion
is supplied until the detailed JSON has been reviewed. Missing is not zero.

## 5. Deviations and limitations

- Original batch: resource sampling timeout (`stale_sample`) during L2-P2/B.
  Preserve both attempts of that pair; use the later complete pair instead.
- Continuation: Windows available RAM 1516 MiB, below the 1536 MiB admission
  floor at idle of L1-P2/A; VM RAM was 2622.59 MiB. Preserve both attempts of
  that pair; use the later complete pair instead. No threshold relaxation.
- First and second recovery restored Development and archived partial batches.
- Remaining pairs executed as separate segments with independent admission,
  restoration and backup. Reboot occurred between L3-P3 and L1-P3, not within
  a retained pair. Host cache, resource pressure and elapsed time may confound
  cross-repetition comparisons.
- Docker MemTotal changed from 4107382784 to 4107378688 bytes (-4096 bytes),
  CPUs remained 2. Capacity revision changed only two harness files and was
  accepted by 272 existing + 11 revision tests. The final two pairs used the
  revised contract. This is a documented near-equivalence judgment, not proof
  of identical host state. No change to images or resource safety thresholds.
- Three independent pairs per level support descriptive comparisons only;
  low sample counts make p99 especially uncertain. Single LOCAL synthetic
  environment and low-rate workload limit external validity.
- Report architecture-level overhead, not isolated detector, TLS or observer
  cost. E1 does not establish flood mitigation, NAT fairness or ML quality.

## 6. Disposition and remaining P0.7 work

E1 execution, archive/USB replay and request reliability are accepted on the
reported evidence. Final E1 experimental validity remains pending quantitative
review of the detailed export. Do not launch further E1 traffic solely to
complete this report. P0.7.4 requires bounded E2/E3 collateral/security work;
P0.7.5 requires telemetry quality review and a separate monitoring comparison;
P0.7.6 integrates these results, then P0.8 freezes the baseline. No claim of
full P0.7 acceptance, production readiness or trained ML model is made here.
