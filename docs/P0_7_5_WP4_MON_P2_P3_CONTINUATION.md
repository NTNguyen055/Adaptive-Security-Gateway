# WP4 — Monitoring continuation: MON-P2 and MON-P3

Date: 2026-12-06. Scope: LOCAL benign E1 L2 monitoring overhead only.

## Accepted input and remaining work

MON-P1 is a completed candidate, reviewed with limitations from the operator's
console export `Pasted text(20261206-155513).txt`. Batch
`20261206T153646Z-ff60b34f523b4c66`, seal
`4f69d863d08eea66a4b0f492a2648cc5ae8702e0b505f1fd3dd847e4fa886ae7`.
The operator reported verified USB backup, restored Development, retired marker,
and 41 distinct Redis epochs. The archive files and Docker state are not available
in the authoring environment; the continuation verifies them locally before mutation.

| P1 statistic | OFF | ON | ON minus OFF |
|---|---:|---:|---:|
| Successful measurement requests | 120 | 120 | 0 |
| Mean HTTP latency (ms) | 54.6318 | 60.5794 | +5.9476 |
| p95 HTTP latency (ms) | 208.5524 | 226.1734 | +17.6210 |
| Sum of service mean CPU (%) | 11.6475 | 10.73625 | -0.91125 pp |
| Sum of service mean RAM (MiB) | 566.4405 | 581.2039 | +14.763375 |
| Maximum collection duration (s) | 2.484 | 2.360 | -0.124 |

Eight distinct ON measurement scrapes, minimum coverage passed; continuous scrape
coverage and cross-source clock provenance remain unverified. Terminal accounting
is aggregate, not request-level join. One pair is not a final overhead estimate.
The two previous pre-start failures do not count as measurement runs.

## Frozen design and implementation

The existing ASG-MONITORING-v1 design SHA-256 remains
`beba0e283f985c88899d63af925e108041d968a5a7bd06c995461dad1c439d93`.
MON-P2 uses L2-P2, ON then OFF; MON-P3 uses L2-P3, OFF then ON.
Each treatment uses 60 warm-up and 120 measurement requests, 1 RPS.

`monitoring_continuation.py` is a new runner derived from the reviewed MON-P1
implementation. It inherits the closed-stream handling, exact-ID abort handling,
run-folder naming and Prometheus shutdown methods. Pair-specific startup,
measurement and review methods are carried forward with explicit per-instance
schedule and order. This intentionally duplicates some orchestration code to
avoid rewriting the sealed MON-P1 source. Reconcile this duplication after baseline
acceptance, not during this experiment. The P1 runner, collector v2 and all historical
source files are unchanged. The same idle gate, watchdog, resource thresholds,
workload script, security settings and sample semantics apply.

The continuation verifies both copies of the historical E2-L, recovery and P1 archives.
P1 client/resource/terminal summaries are replayed locally. P2 requires the pinned
P1 batch and seal; P3 requires an explicit completed P2 batch and seal and replays
both preceding monitoring pairs. Recomputed summaries must agree with sealed data.
Runtime admission checks current core IDs, epochs, original Prometheus volume,
retained TSDB metadata, Development readiness, TLS and source fingerprints.
The current Prometheus container is verified against its own ON run ID rather than
the most recent core-services run ID. This matters for P2, which ends with OFF.
Old TSDBs must remain detached after replacement. The previous ON TSDB stays
attached to its stopped Prometheus container during OFF; it is not used for scraping.
Every new ON creates its own run-specific volume. No volume deletion or image pull.
The 41 existing Redis epochs are retained; a fully completed P2 should append two
new epochs, and a fully completed P3 another two. Failed or deferred runs are not
silently retried or counted as complete pairs.

## Local execution

Extract the archive at the repository root. No existing source is overwritten.
Keep USB E: connected and Development healthy, with Docker Desktop running.
The runner performs admission and replay before suspending Development. Do not run
Docker Compose or k6 concurrently. Execute P2 only after the checksum and tests pass:

```bash
sha256sum -c SHA256SUMS_MON_CONTINUATION && \
PYTHONPATH=tests/benchmark/harness PYTHONDONTWRITEBYTECODE=1 \
python -m unittest discover -s tests/benchmark/unit -p 'test_monitoring_continuation.py' -v && \
PYTHONPATH=tests/benchmark/harness PYTHONDONTWRITEBYTECODE=1 \
python tests/benchmark/harness/monitoring_continuation.py --pair 2 --approve-benign-only
```

P3 is implemented but requires the actual P2 batch ID and seal. After P2 review:

```bash
PYTHONPATH=tests/benchmark/harness PYTHONDONTWRITEBYTECODE=1 \
python tests/benchmark/harness/monitoring_continuation.py --pair 3 \
  --predecessor-batch "$P2_BATCH" --predecessor-seal "$P2_SEAL" --approve-benign-only
```

Set the two shell variables to the actual reviewed P2 result; do not invent values.
Expected complete result: `PAIR_CANDIDATE_COMPLETE`, `development_restoration=PASS`,
`runtime_owner_verified=true`, `usb_copy_verified=true`, `marker_retired=true`.
`experimental_validity=pending_review`, `monitoring_overhead_evaluated=false` and
`workload_authorized=false` remain evidence disposition fields, not a production gate.
If DENIED/DEFERRED/INCOMPLETE, retain all files and marker if present; no automatic retry.

## Test evidence and limits

Authoring environment: reconstructed Python harness from the delivered archives and
applied patches. 104/104 monitoring tests passed, including 18 new continuation tests.
New coverage includes exact pair order, invalid CLI predecessor, historical seal/source/
owner rejection, incomplete pair, static global references, prior TSDB replacement,
wrong TSDB epoch/run and cross-run Prometheus ownership after OFF. Docker/native/API
operations are mocked in these tests. The archive replay itself still needs the actual
sealed local archives; negative archive tests use synthetic inputs. No claim of live
P2/P3 success, production readiness, continuous clock/scrape coverage or E3 mitigation.
