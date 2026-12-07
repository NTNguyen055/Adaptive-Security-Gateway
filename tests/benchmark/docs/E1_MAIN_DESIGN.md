# E1 main experiment — deterministic design candidate

Date: 2026-12-05 (GMT+7). Scope: LOCAL synthetic, benign GET-only E1.

Status: **native workload/scheduler and evidence candidate; main execution NOT authorized**.
The existing E1 L2 pilot and its evidence remain separate. The hash-locked
`BENCHMARK_PROTOCOL.md` v0.5, base Compose, pilot workload, safety guards and
historical receipt format are unchanged. This document supplements, not replaces,
the protocol. It does not constitute final source/image/config freeze.

## 1. Accepted pilot evidence and backup

- Batch: `20261205T043026Z-e90d6a3f96864184`.
- Pilot technical acceptance: 360/360 HTTP 200; all client, resource, aggregate
  telemetry and fixture checks reviewed. See the pilot acceptance report.
- Owner-reported backup transcript: D: on Disk 0; USB E: on Disk 1; original,
  backup and temporary restored copies of batch and arm seals verified.
- Original: `D:/ASG-Benchmark/20261205T043026Z-e90d6a3f96864184`.
- Backup: `E:/ASG-Backup/20261205T043026Z-e90d6a3f96864184`.
- Batch seal SHA-256: `a25e59afc856452095b10b59de5c2e6359031a4f05f230879185e48feaf08df4`.
- Independent backup and restore accepted on the reported local evidence. This is
  a review record, not a machine-issued authorization or an authenticity proof.
  Retain the original and backup; do not modify sealed manifests. Storage access
  control, ongoing retention and separate-media custody remain owner duties.

## 2. Design candidate

| Level | RPS | Warm-up slots | Measurement slots | Repetitions per arm |
| --- | ---: | ---: | ---: | ---: |
| L1 | 0.5 | 30 | 60 | 3 |
| L2 | 1 | 60 | 120 | 3 |
| L3 | 2 | 120 | 240 | 3 |

Warm-up: 60 s; measurement: 120 s. Three blocks with rotated level order,
9 contiguous matched pairs, 18 sequential runs. Planned 1260 warm-up and 2520
measurement requests across both arms. No pilot observations in main statistics.

| Sequence | Pair | Order | Seed | Canonical schedule SHA-256 |
| ---: | --- | --- | ---: | --- |
| 1 | L1-P1 | AB | 2026120511 | `e7df742cb78ab19f69d39fedf9a766881cfb39ea4417cb8d163c3361d0f750f4` |
| 2 | L2-P1 | BA | 2026120521 | `b5c4d5bc371053b160df221c74c7771f1a760a3d2c297fdedbfd3f4394327bf3` |
| 3 | L3-P1 | AB | 2026120531 | `051a5df5b907b644b8da6b93c2e115082ba58f3753a3c3f1a92dcc49cbbc6b8a` |
| 4 | L2-P2 | AB | 2026120522 | `329c02849e06930ec048589ccaab06b7b0550f04f576501a9eb80384c7f3055d` |
| 5 | L3-P2 | BA | 2026120532 | `e05471389c6ae5db944fef29f458dee07149f3c6c7d099f3ad5e21d1e1268e62` |
| 6 | L1-P2 | BA | 2026120512 | `9c2bd12858f2acc3f3af97314312c4a7e948bc86159e673905e1fb51deaed033` |
| 7 | L3-P3 | AB | 2026120533 | `9fdac7b44c104436f138a481fdd083cb2f1a6c3281ba415f8348b4be5dba5090` |
| 8 | L1-P3 | AB | 2026120513 | `977b2891ac77c37655662805766f8b4193108f4639a43b58b394a03587bd0975` |
| 9 | L2-P3 | BA | 2026120523 | `62c37137fd7a203248039c1019e2d5a7231434842dd7a520f5ea4f93981dc3e8` |

There are five AB and four BA pairs. Both arms in a pair use the same schedule.
Each ten-slot block contains five R01, three R02 and two R03 entries. Ordering
uses SHA-256 of version, seed, phase, block and index, with index tie-break;
no dependence on Python random-library implementation. Seed choices and block
rotation are design decisions declared before main results, subject to owner review.
The digest covers sorted-key compact JSON followed by a single LF, not the
pretty-printed stdout representation. Canonical design SHA-256:
`d2c190461bfbe26c2cadf76ad0ef1f20d6485a7f95866dc9d6b14afe2957915d`.

## 3. Implementation and verification

- `harness/main_plan.py`: deterministic pair selection, schedule generation and
  canonical design verification; no Docker, HTTP, file writes or subprocesses.
- `harness/e1_evidence.py`: separate `reconcile_main` entry, pair/seed/route binding,
  actual planned phase sizes; RPS denominators are seconds, not slot counts.
  The default historical pilot schedule and output schema remain unchanged.
- `unit/test_main_plan.py`: positive and negative synthetic contracts, including
  both arms/all levels, seed and trace identity, dropped and missing slots, and
  preservation of the disabled main-purpose safety guard.

From repository root:

```bash
PYTHONPATH=tests/benchmark/harness PYTHONDONTWRITEBYTECODE=1 \
python -m unittest discover -s tests/benchmark/unit -p 'test_*.py'
```

Expected suite inventory after the native/evidence patch: 254 tests (236 prior + 18 new).
The offline suite does not prove actual scheduler delivery or experimental validity.

## 4. Native main contract and scheduler verification

The historical Pilot scripts and source hashes are unchanged. New files:

- `k6/e1_main_contract.js`: independently regenerates all nine Python schedules
  via SHA-256 ordering and supplies shared native executor options.
- `k6/e1_main_workload.js`: benign GET workload candidate using the reviewed
  Pilot route/classification contract. `MAIN_EXECUTION_ENABLED = false` blocks
  setup and each iteration; no CLI or environment override enables it.
- `k6/e1_main_scheduler.js`: zero-HTTP probe with no `k6/http` import. Uses the
  same schedule and executor options, with `observeSlot` replacing `sendE1`.
- `harness/main_native.py`: verifies pinned native sources, executable and
  inherited environment; checks scheduler and workload effective options by
  native `k6 inspect` for both arms at each representative level; then runs
  the zero-HTTP probes sequentially and seals their evidence.

| Level | k6 rate/timeUnit | Warm-up admission | Measurement admission | Expected slots |
| --- | --- | --- | --- | --- |
| L1 | 1 / 2s | 59s | 119s | 30 + 60 |
| L2 | 1 / 1s | 59.5s | 119.5s | 60 + 120 |
| L3 | 2 / 1s | 59.75s | 119.75s | 120 + 240 |

The windows use half-interval closure, preserving nominal phase durations of
60/120 s. For zero-HTTP qualification, the maximum absolute arrival jitter
and phase-offset error must not exceed half the scheduled interval (1000,
500, 250 ms respectively). This is a new candidate scheduler-quality criterion
chosen before observing native results, not a latency SLA. It must not be
relaxed after failure without an explicitly reviewed protocol revision.
Probe counts total 630 iterations and must have zero dropped iterations and
zero HTTP/nonzero network-byte points. Each phase checks its complete ordered
route/slot inventory, scenario origin and native iteration counts. The probes
are not live workload delivery evidence; resource pressure during actual HTTP
execution may differ.

Run once from the repository root on the pinned Windows installation:

```bash
PYTHONDONTWRITEBYTECODE=1 python tests/benchmark/harness/main_native.py \
  --verify-scheduler
```

This command creates a new sealed evidence directory under the approved root.
It does not start/stop Docker containers, change the Windows scheduled task,
connect to Redis, read/change the USB backup, or send HTTP. It uses the shared
exclusive marker, fixed 240-second watchdog per probe, no automatic retries,
and checks `STOP-PILOT`. Existing generator processes cause denial. On error,
if no k6 process remains and a partial failure seal succeeds, the marker may be
released; otherwise it is retained for operator recovery. Never remove the
marker manually to bypass a denial. Three probes are required, including L2
because this uses a new trace and script. The success receipt remains
`workload_authorized: false`. To verify the existing receipt without rerunning
native probes, use `--verify-receipt <batch-id>`.

## 5. Main evidence layout and budgets

`evidence_manifest.process_client_evidence(..., pair_id=...)` now emits the main
client report and draft manifest bound to pair, repetition, seed, level and
schedule digest. Omitting `pair_id` preserves the historical Pilot interface
and manifest. A draft is never a runtime or validity receipt.

For complete main trees, the candidate layout is `<batch>/<pair-id>/<arm>/`.
All 18 run directories must be sealed under the unchanged 128 MiB per-run
budget. `main_client_index()` validates each child's seal, draft/report identity,
exact pair/arm inventory and distinct run IDs, producing the ordered client
index; it does not prove actual chronological execution or recompute raw client
reports. `seal_main_batch()` and `verify_main_batch_seal()` check that index
and use the separate 4 GiB batch limit. Historical `seal()` and `verify_seal()`
still use the 128 MiB cap. No global cap increase. This complete-tree helper is
not suitable for partial/aborted batches; their archive/recovery contract remains
part of the integrated runner work. All evidence stays outside Git.

Offline verification: 254 Python tests passed on the reconstructed source;
JavaScript schedules matched Python for all nine pairs, options checked for
18 pair/arm combinations using Node.js. Native k6 execution, actual filesystem
and runtime acceptance on Windows remain pending. The ZIP omitted the historical
schedule; the offline copy reconstructed it and checked the existing pinned hash.
No change to the repository's historical schedule is included in this patch.

## 6. Native qualification and reviewed main execution candidate (2026-12-05)

Owner-provided Windows transcript: 254/254 local regression tests passed.
Native scheduler batch `20261205T072508Z-fb767bc1cfbe4a2a` reported 630/630
zero-HTTP iterations (30+60, 60+120, 120+240) and max absolute jitter of
1, 1 and 2 ms for L1/L2/L3 respectively. These are zero-HTTP observations,
not live arrival guarantees. Preserve the original locked workload, scheduler
and receipt. The new `k6/e1_main_live.js` differs from the qualified workload
only in its execution latch and introductory comment; verify that exact
transformation and inspect all 18 native pair/arm configurations before launch.

Pilot batch `20261205T043026Z-e90d6a3f96864184` has an owner-verified independent
backup on USB E: (Disk 1; D: on Disk 0), including restore verification. Its
batch seal SHA-256 is
`a25e59afc856452095b10b59de5c2e6359031a4f05f230879185e48feaf08df4`.
Keep the USB connected for main admission. Verify both the original and backup
root/A/B seals and the original pinned batch digest. Disk renumbering or missing
USB is a denial, not grounds to bypass the gate. No fresh backup or native
scheduler run is needed if these exact receipts remain intact.

The main runner reuses the Pilot lifecycle and exact approved App/Gateway IDs,
reference fixture, per-run fresh Redis/Gateway volumes, TLS, resource watchdog,
fixed 4+4 VUs, timeout/drain, sequential execution and Development restoration.
The main-specific plan validator accepts only the frozen E1 L1/L2/L3 shape;
the original `validate_plan()` still denies main and `--approve-pilot` remains
single L2 AB only. `MAIN_EXECUTION_POLICY_ENABLED` is an implementation policy,
not permission to run without explicit operator approval. No attack, ML, remote
or production execution is authorized. The JS latch is a convenience, not a
security boundary; never invoke `e1_main_live.js` directly.

The read-only admission computes a candidate freeze digest over the fixed design,
sealed scheduler and backup receipts, exact stopped Pilot predecessor, approved
images, TLS/trust, native tool identity, harness/k6/protocol/Compose fingerprints
and a private environment fingerprint. The pinned original protocol is unchanged;
this document defines the main execution supplement. The digest deliberately
excludes volatile resource samples; those are rechecked before execution. The
private `.env.benchmark.local` digest is retained only in restricted local
preflight evidence (not printed separately); never publish raw preflight files.
Require 9 GiB free on the evidence drive as the 5 GiB safety floor plus the 4 GiB
batch reservation. No change to existing per-run/runtime stop thresholds.

From the repository root, after regression PASS and with USB attached:

```bash
PYTHONDONTWRITEBYTECODE=1 python tests/benchmark/harness/main_runner.py --verify-main
```

This reads and verifies receipts and native options, but sends no HTTP, acquires
no marker and does not stop Development. It prints `main_read_only_admission`,
`result: PASS`, `freeze_sha256`, `planned_runs: 18`, and `workload_authorized: false`.
The operator may then explicitly approve the matching digest and the maintenance
window (all six Development containers and the log lifecycle task are temporarily
stopped). Do not modify the source, environment or evidence between admission and
approval. Use the actual digest, not the placeholder:

```bash
PYTHONDONTWRITEBYTECODE=1 python tests/benchmark/harness/main_runner.py \
  --approve-main --freeze-sha <actual-freeze-sha256>
```

The runner recomputes admission and compares the supplied digest before acquiring
the marker. It then rechecks the exact predecessor, Development identities,
qualification, backup, ports, generator, source and memory before stopping Dev.
Record the immutable approved digest in local batch preflight evidence. Check
frozen sources before each run and again before launch. Execute all pairs in the
order in section 2, with no configurable rate, pair count, target or order override.
Record each validated container ID before starting it. Per-run accounting must
complete and intended load must be delivered; adverse HTTP outcomes are retained,
not retried. Do not substitute a later run for a missing or invalid run.

On successful execution restore Development, seal the complete 18-run batch and
release the marker only after successful closure. Final summary remains
`validity: pending_review`. The completed-batch verifier is read-only:

```bash
PYTHONDONTWRITEBYTECODE=1 python tests/benchmark/harness/main_runner.py \
  --verify-completed <actual-main-batch-id>
```

It replays client accounting, verifies all seals, required streams, ownership
journals, chronological run order, fixture, native TLS/options, current stopped
container identity/epochs/volumes and Development restoration. It distinguishes
common services owned by final `L2-P3/A` from the dormant Gateway owned by
`L2-P3/B`. It does not perform full resource-policy replay, exact client-to-Gateway
request correlation or statistical validity analysis. Historical launch paths
explicitly refuse this main predecessor until a later dedicated workload/backup
review. Main results and adverse runs must be analyzed and backed up independently.

## 7. Failure handling and implementation evidence

On failure, stop only already validated owned running containers, preserve partial
files and all prior sealed runs, keep the persistent marker, do not auto-retry,
remove volumes, auto-restore an unverified runtime, or adopt an incomplete main
batch. In particular, a failure during preparation or restoration needs operator
recovery based on the exact-ID journal, marker and current runtime inventory.
Do not use a Pilot recovery command or delete the lock manually. Automated
partial-main recovery/adoption is intentionally not implemented. Report the
failure and any owned-stop status for a scoped recovery decision.

Offline verification on reconstructed source: 272/272 tests (254 prior + 18
new), including mocked batch admission and lifecycle, 18-run synthetic sealed
receipt replay, final A / last B ownership, restart rejection, no retry, marker
retention and restoration-before-seal-before-release ordering. The native Windows
k6 executable and Docker runtime are not available in the offline environment;
local admission and execution are still required. The existing historical Pilot
schedule was reconstructed only for tests and verified against its pinned SHA.
No historical schedule, image, Compose or original protocol edits are included.
