# E1 client evidence and read-only preflight

Status: candidate implementation for P0.7.1.4d–f. This package never launches HTTP
workload, creates containers, resets Redis or changes Development. It does not
close the collector, manifest or runner gates. Keep E1's existing execution latch.

## Local acceptance

From repository root (Git Bash):

```bash
PYTHONPATH=tests/benchmark/harness PYTHONDONTWRITEBYTECODE=1 \
    python -m unittest discover -s tests/benchmark/unit -p 'test_e1_evidence.py' -v
PYTHONDONTWRITEBYTECODE=1 python tests/benchmark/harness/pilot_preflight.py
```

The first command uses synthetic records and temporary directories. No HTTP or
Docker operation. Expect 16 tests. The second runs only `k6 version` and `k6 inspect`
for A and B, using the approved Windows executable and its recorded SHA-256. Expect
`native_inspect: PASS` and `workload_authorized: false`. It checks reviewed source
fingerprints and rejects inherited configuration/proxy overrides. `inspect` is not
proof of final effective `run` options. No need to stop Development or repeat
manual inspect or the previous 13 native contract tests.

## Client collector contract

`e1_evidence.py` validates the schedule fingerprint and schema-1 attempt records.
Match by (cohort, started_index), never infer planned_slot_id. Check exact run/arm,
route, marker contract and response classification. Preserve missing terminal
records as unresolved. Cross-check raw k6 counters (`http_reqs`, `iterations`,
`dropped_iterations`, `checks`) by scenario and run tags. Unobserved slots are
explicit; absence of a drop point is not evidence that an unobserved slot was
started. A complete run with observed drops can reconcile without delivering the
intended offered load. Adverse HTTP/transport outcomes are not automatically
invalid experiments. Candidate client accounting is not full run validity.

Input streams (future runner): `request-outcomes.jsonl` (raw console JSON records)
and `k6-raw.jsonl` (k6 JSON Metric/Point records). Native capture of these streams
has not been tested yet. Raw console logs may include diagnostic lines; preserve
those separately, never silently discard malformed evidence. Native metric tags,
transport-error accounting and summary extraction need pilot verification.

Report nearest-rank p50/p95/p99, mean, max and n for successful, all complete HTTP,
and transport observations. Report successful route distributions. Missing timing
samples are not zero. Small-n tail flags follow protocol v0.5. Wall timing is the
script's Date.now interval and is not yet validated against a monotonic clock.

## Draft manifest and integrity

`evidence_manifest.py` exposes `process_client_evidence(directory, arm, run_id,
exit_code=...)` for the future runner. It reads closed streams, preserves the raw
files, and exclusively creates `client-report.json` and
`draft-client-manifest.json`. It marks runtime, safety, resource, TLS, provenance,
backup and restoration gaps explicitly. No complete manifest or launch approval.
`seal()` / `verify_seal()` are local checksum helpers for closed, owner-controlled
directories, tested only on temporary data. They reject file inventory changes,
reparse points and overwrites. They do not enforce NTFS ACLs or prove independent
backup, authenticity, or race-free security against privileged external writers.
The runner must validate root ownership and stop all writers before sealing.

## Remaining launch gates (do not run e1_workload.js yet)

- Real resource sampling with scope verification, watchdog and evidence budgets.
- TLS trust for the exact B loopback origin; no global insecure verification.
- Guarded replacement of the stopped successful A/B acceptance containers while
  preserving the ten benchmark volumes. Existing no-workload acceptance adapter
  is not a workload runner; do not simply bypass its previous-container guard.
- Link runtime, pre/post fixture, resource, native metrics, gateway telemetry,
  timeline, source/image and restoration receipts. Complete pilot manifest,
  restricted raw evidence policy, independent backup and abort/restore workflow.
- Validate real k6 output/counter behavior and intended rate in the A/B pilot.

No source modifications to the already accepted workload or runtime guards.
