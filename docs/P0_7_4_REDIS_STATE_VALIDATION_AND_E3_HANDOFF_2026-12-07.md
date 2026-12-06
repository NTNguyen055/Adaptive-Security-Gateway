# P0.7.4 — Redis Functional State Acceptance & E3 Evidence Handoff

- Review date: 2026-12-07.
- Disposition: WP-C.2a FUNCTIONAL STATE ACCEPTED; main E3 evidence remains OPEN.
- Evidence basis: operator-supplied Local console output and reviewer inspection of the delivered scripts.

## 1. Identity and environment

| Item | Value |
| --- | --- |
| Reviewed source revision | `2a4a14647ffc68e8bfb556631a295966bad60438` |
| Source | `nginx/lua/rate_limit_redis.lua` |
| Source SHA-256 (LF) | `9a2cf20b73b0ee9c84c1ea7d104f011ed6318917f1da71117bf73424cce64b39` |
| Embedded Lua SHA-256 | `72de747963a4b6836d8e46e90a045b0f20d0d31843c3c2f75921ee596bea3db5` |
| Delivered script SHA-256 | `076edf8015bbfe11359e1270c3d4a4ece074c529e8e2527e78e97968cc0cda9f` |
| Lab name | `asg-redis-state-dcedbf18217c47afb806b5bec3500c06` |
| Result | `FUNCTIONAL_STATE_PASS` |

The reviewer independently checked the delivered script hash and inspected its implementation.
The console source and embedded-script digests are operator-reported. The reviewer did not
access the operator's Docker daemon or raw Local evidence. The script verifies normalized
working source equality to the pinned Git revision, extracts the embedded Lua primitive,
and starts a disposable Redis instance with network none, TCP disabled, a Unix socket,
read-only root filesystem and temporary storage. No HTTP workload is generated.

## 2. Functional results

| Assertion | Expected | Observed |
| --- | --- | --- |
| fresh_database | 0 | 0 |
| fixture_seed_count | 3 | 3 |
| first_transition_count | 2 | 2 |
| expired_and_boundary_removed | 2 | 2 |
| expired_member_absent | Empty | Empty |
| boundary_member_absent | Empty | Empty |
| retained_member | 940001 | 940001 |
| same_timestamp_unique_member | 3 | 3 |
| sequence_value | 2 | 2 |
| distinct_key_starts_independent | 1 | 1 |
| separate_scope_starts_independent | 1 | 1 |
| primary_state_preserved | 3 | 3 |
| other_state_preserved | 1 | 1 |
| primary_zset_ttl_in_range | True | True |
| primary_sequence_ttl_in_range | True | True |
| other_zset_ttl_in_range | True | True |
| other_sequence_ttl_in_range | True | True |
| scope_zset_ttl_in_range | True | True |
| scope_sequence_ttl_in_range | True | True |
| logical_window_expiry | 1 | 1 |
| distinct_key_unchanged_after_expiry | 1 | 1 |
| separate_scope_unchanged_after_expiry | 1 | 1 |

All 22 assertions passed. They are assertions within one functional execution,
not 22 independent experiments. `cleanup_verified=true` means the script inspected
its owned container and the removal command succeeded. The script does not perform
a separate post-removal inspect. No further cleanup test is necessary absent a failure.

## 3. Scope and limitations

The actual Redis primitive correctly removed expired/boundary fixture members,
retained the valid member, distinguished same-timestamp insertions, preserved key-level
isolation and configured TTLs. Advancing logical fixture time verified window pruning.
It did not observe natural expiration of all keys after elapsed wall-clock TTL.

This does not verify the complete HTTP admission pipeline, actual peer mapping,
concurrent multi-client behavior, mitigation ratio, collateral rejection, time to first
mitigation, resource pressure under abnormal load, or attack recovery. The output
explicitly retains `http_requests=0`, `e3_main_evaluated=false` and
`workload_authorized=false`. Do not add these assertions to HTTP request totals.
No baseline threshold, original scenario design or historical receipt is changed.

## 4. Main E3 evidence handoff

Prior archive discovery found one E3-M-S scheduler candidate on both Local and USB
(`20261206T073852Z-14c3a6be23e94fe8`), but no complete main HTTP trace. Do not
repeat archive discovery, E2-L, monitoring or Redis functional tests for this gap.

The next input is independently recorded defensive evidence from an authorized isolated
lab evaluation. Preserve originals privately. The existing offline intake script
`asg_e3_recorded_evidence_review.py` accepts the following exact bundle inventory:

| File | Purpose |
| --- | --- |
| `design.json` | Canonical E3 candidate identity and independent cohort assignment |
| `review-context.json` | Observed run/capture metadata |
| `request-outcomes.jsonl` | Original client outcomes |
| `security.v2.json.log` | Original terminal records, matching the evaluator schema |
| `k6-raw.jsonl` | Original native evidence |
| `SHA256SUMS` | Digests of exactly the five input files above |

The context schema contains exactly `evidence_kind`, `run_id`, `phase_bounds_ms`,
`capture_start_ms`, `capture_end_ms` and `generator_exit_code`. Values must be derived
from actual recorded evidence, not inferred or fabricated. The separately retained
manifest digest is an input to the review, not a digest created to legitimize unknown data.

For an already recorded compatible bundle, the read-only replay invocation is:

```bash
PYTHONPATH=tests/benchmark/harness \
PYTHONDONTWRITEBYTECODE=1 \
python D:/ASG-Benchmark/asg_e3_recorded_evidence_review.py \
  --bundle "$E3_BUNDLE" \
  --manifest-sha256 "$E3_MANIFEST_SHA256"
```

Both shell variables must refer to real independently retained evidence. Do not run
this command with an empty or fabricated bundle. No new workload is generated.
The intake script verifies the five input digests and runs offline replay, but does not
verify independent labels, provenance, clock mapping, actual topology or resource evidence.
Those require separate supporting receipts for the same run. Share aggregate/minimized
results only; keep raw IPs, credentials, request payloads and restricted logs private.

## 5. Acceptance matrix

| Item | Status |
| --- | --- |
| E2-L planned-cohort accounting | Accepted, 450/450 |
| E2-L nominal recovery review | Accepted with limitations, 18/18 windows |
| E3 offline evaluator qualification | Completed within synthetic scope |
| E3 evidence inventory | Completed; no complete main trace found |
| Redis state functional validation | Accepted, 22/22 |
| E3-F main effectiveness | NOT EVALUATED |
| E3-M-S mixed cohort effectiveness | NOT EVALUATED |
| E3-M-D distinct-peer effectiveness | CONDITIONAL / NOT EVALUATED |
| P0.7.4 final acceptance | OPEN |
| P0.8 | Deferred at owner's request |

The decision to stop additional peripheral tests prevents scope creep; it does not
waive any E3 criterion. If independent evidence cannot be obtained, only an explicit
owner-approved scope revision can close the remaining gate with E3 marked not evaluated.
Until that decision or valid evidence exists, retain P0.7.4 OPEN. No production or
benchmark workload is authorized by this report.
