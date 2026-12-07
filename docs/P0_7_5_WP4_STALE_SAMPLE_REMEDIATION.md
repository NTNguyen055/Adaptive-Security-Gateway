# P0.7.5 — MON-ERR-02: Stale sample remediation

Date: 2026-12-06. Status: OFFLINE REGRESSION PASS; LOCAL runtime qualification pending.

## Evidence and disposition

- Failed batch: `20261206T145420Z-7f2428c7533e4045` (no main measurement; TLS probe only).
- First idle acquisition: 11.297 s; remaining freshness at collection end: 3.703 s.
- Recovered owner: `20261206T145444Z-b265fe6e420b44df`.
- Redis epoch: `4a1ebd28d2060d4b83073f6a183d4a14546a5ea7` (39 unique epochs reported).
- Recovery seal: `c69e25ba7dec908c48be571d09e93e1412190d882c3afd4171d102ad1a53e595`.
- Failed inventory: `94b43bdea527f40c76e24abc988d86ce2a390bee6a9ade43c114259c0b820b76`.
- Local operator output reports Development restoration, USB restore and marker retirement PASS.

P3 is historical, not current runtime authority. This patch does not mutate its archives, the
failed batch, the recovery receipt, E1/E2 source, Compose, k6 scripts, or safety thresholds.
Preserve the original MON-P1 ZIP, previous patch and checksum manifests for reproducibility.

## Implementation

`monitoring_runtime.py`: split sealed P3 archive authentication from historical live P3 handoff.
For `MON-ACQUISITION-v2`, one full runtime verification runs alongside fixed-ID, read-only
resource acquisition. Its complete container inventory has before/after ID fences, and network,
port and optional TSDB metadata observations are parallelized. A final running-ID fence and
marker checks occur before returning each sample. Retain all full inventory predicates and
phase-boundary verification. This is a change in observation timing: it is not two full snapshots
surrounding every acquisition and cannot prove uninterrupted identity between observations.
Nested concurrency can itself incur contention on a two-CPU VM; live timing must decide.

`monitoring_pair_runner.py`: authenticate the pinned recovery receipt and failed inventory on both
D: and E:, link the exact historical P3 chain, verify current stopped owner, fixture, images,
volumes, development identity, environment and TLS. The recovery adds exactly one epoch.
Do not run the old standalone `monitoring_runtime.py` P3-only entry point for current admission.

Complete expensive TLS/environment checks before idle; repeat source and generator checks before
the final launch sample. The actual full runtime verification remains part of that fresh sample.
Do not reset `ResourcePolicy`, alter start timestamps or raise freshness limits.

Predeclare a 30-second idle timing gate for each treatment: at least five accepted v2 samples,
no missing/rejected rows, duration <= 5 s, consecutive start gaps <= 6 s. Require final launch
sample duration <= 5 s and unchanged memory/freshness checks. These are conservative new
qualification conditions; not a claim of measured capability. A timing-specific prelaunch
failure can close the owned treatment normally, retain gate evidence, restore Development and
seal a DEFERRED batch if all exact-ID closure and archive assertions pass. Otherwise retain
marker and evidence. Do not launch ON when OFF is deferred. Other safety errors are not converted
into successful deferrals. Main workload failures after launch retain existing abort behavior.

`idle-admission.json` records observed component timing maxima; `measurement_started: false`
refers to the gate snapshot before launch, not a successful run's final disposition.
`closed_without_measurement` distinguishes a normally closed timing deferral from a completed
measurement. The final summary includes the gate evidence. No workload or automatic retry is
introduced beyond the existing fixed benign MON-P1 pair.

## Verification

Offline: 86 monitoring tests passed in a reconstructed harness (65 prior tests, 21 additional
tests). Tests use synthetic receipts, mocked acquisition/lifecycle, and temporary evidence files;
no Windows Docker, k6 live execution or direct verification of the operator's D:/E: archives.
The new sampling algorithm and no-measurement restoration path are not live-qualified yet.

From repository root, after applying the patch and verifying the new manifest:

```bash
PYTHONPATH=tests/benchmark/harness PYTHONDONTWRITEBYTECODE=1 \
python -m unittest discover -s tests/benchmark/unit -p 'test_monitoring*.py' -v
```

Run the existing fixed benign MON-P1 command only after tests and checksum pass. Keep USB E:
connected, Development healthy, Docker context unchanged, no concurrent Compose/k6 operations.
A DEFERRED or DENIED batch must be reviewed before any retry; a newly closed owner needs adoption.
Keep all historical evidence. Monitoring overhead remains NOT EVALUATED until matched live runs
and quantitative review are complete.
