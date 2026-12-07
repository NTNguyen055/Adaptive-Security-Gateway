# WP4.3b / WP4.4 — MON-P1 lifecycle and first matched pair

**Date:** 2026-12-06

**Status:** implementation and offline regression; first live pair pending.
This package does not establish a monitoring overhead result.

## 1. Scope and predecessor

One fixed benign MON-P1 pair: B-OFF then B-ON, using the already qualified
E1 L2-P1 read-only schedule (60 warm-up and 120 measurement slots per arm,
1 request/s, 360 planned requests total). No other pair, destination, rate,
script, attack workload, automatic retry, policy or resource configuration
change is exposed. The only CLI approval is `--approve-mon-p1-benign-only`.

Design `ASG-MONITORING-v1` is unchanged, SHA-256:
`beba0e283f985c88899d63af925e108041d968a5a7bd06c995461dad1c439d93`.
The runner uses the existing `monitoring_contract.py`, `monitoring_runtime.py`,
E1 native script, E1 client evidence and resource watchdog. Historical files
and archives are not edited. It pins the P3 handoff (both local and USB seals),
38 prior Redis epochs, exact core IDs, fixture, TLS, private environment and
approved source/image fingerprints. The previously validated monitoring
adapter hashes are checked again before launch. No rebuild, pull or volume
removal occurs. P2/P3 of the monitoring experiment require a subsequent
handoff implementation based on the new sealed owner; do not rerun this
P1-specific entrypoint after a new Benchmark owner is established.

## 2. Lifecycle

The coordinator acquires the existing exclusive marker, verifies predecessor
again, stops the verified Development stack with the existing session helper,
and runs the two treatments sequentially under one batch. A known post-stop
Windows admission-floor failure before Benchmark mutation restores and seals
as DEFERRED with the P3 predecessor retained. Other uncertain failures keep
the marker and evidence; owned stop is attempted using exact validated IDs.
Development restoration after such an uncertain failure is not automatic.

The core arm procedure is copied from `Acceptance.arm()` so the existing
preparation and exact-ID checks remain intact while explicitly accounting
for the additional TSDB volume. `Pilot` helpers are reused for core creation,
replacement, snapshots, TLS/health probes and metrics. Core volumes are
fresh and the canonical MySQL fixture is reused and checked. Earlier run
volumes must remain unchanged and detached after replacement. No historical
runner, helper or guard is overwritten. E1Plan is used only for the existing
core volume/workload contract; monitoring inventory is separately verified.

ON creates a fresh run-specific `prometheus_data` volume through a distinct
Compose override, only replacing the exact stopped original Prometheus
container identified at the P3 handoff. The original TSDB volume is retained.
The new service must match the pinned image, command, network, read-only
configuration bind, loopback port and volume labels. A successful scrape
must be observed before the common 30-second idle interval. A bounded
readiness wait (30 seconds) and memory checks precede workload. OFF leaves
Prometheus stopped; ON stops its exact owner before normal core shutdown.
Both use the same MonitoringCollector, Watchdog and safety floors. ON includes
additional API polling and TSDB inspection; these operations are part of the
measured incremental monitoring/acquisition cost, not isolated process cost.

After each treatment, the client evidence is replayed, terminal log counts
are compared at aggregate level and a bounded metadata-only audit receipt is
collected. This E1 client schema does not provide a request-level log join;
no claim of one is made. Raw audit data is never written to host. The core
and Prometheus epochs, volumes and Development readiness are revalidated after
restoration. The closed batch uses the existing generic integrity seal with
128 MiB total budget; it does not impersonate a complete 18-run E1 batch.
Both archive copies must verify before marker retirement. A valid adverse
HTTP outcome is retained, not discarded or counted as success.

## 3. Predeclared review additions

- Both treatments have a common 25-second settle after observed process exit.
- Measurement windows use the recorded client measurement-scenario origin
  and its nominal 120 seconds. Host resource acquisition is approximated by
  `utc_epoch_s - duration_s` to `utc_epoch_s`; only samples fully within the
  window count. This is not verified cross-source clock provenance.
- Require at least 20 measurement samples and no gap exceeding 10 seconds
  including window edges, with no missing/rejected records. These are new
  evidence-quality gates for MON-P1, not relaxed runtime safety thresholds.
- ON requires the already defined scrape coverage: at least 7 distinct
  measurement timestamps, maximum observed surrounding gap 20 seconds, and
  a post-drain observation. The drain boundary is the later of the nominal
  measurement end and observed generator exit. Nominal admission duration
  can end slightly early; generator exit is not treated as a request clock.
- Source-specific scrape timestamps and host timestamps remain uncalibrated;
  the coverage predicate is a candidate evidence check, not proof of
  continuous scrape availability. Readiness may add time in ON before the
  common idle/warm-up, so startup/cache timing is not perfectly identical.
- OFF must meet accounting, offered-load, resource and aggregate terminal
  gates before ON is dispatched. Adverse HTTP with complete accounting is
  retained; latency differences are null if either measurement has fewer
  than 120 successes. The final pair is a descriptive candidate only.

## 4. Local usage

Extract the ZIP at repository root (all three source/document/test paths are
new). Retain the previous monitoring contract and runtime work packages.
Ensure Docker Desktop is running, Development is healthy, Benchmark stopped,
USB E: attached and memory headroom available. Do not change VM settings.

```bash
sha256sum -c SHA256SUMS_MON_P1 && \
PYTHONPATH=tests/benchmark/harness \
PYTHONDONTWRITEBYTECODE=1 \
python -m unittest discover -s tests/benchmark/unit \
  -p 'test_monitoring_pair_runner.py' -v && \
PYTHONPATH=tests/benchmark/harness \
PYTHONDONTWRITEBYTECODE=1 \
python tests/benchmark/harness/monitoring_pair_runner.py \
  --approve-mon-p1-benign-only
```

The CLI stops/restores Development and runs the two benign treatments only
if admitted. Keep the shell open; the existing STOP-PILOT operator-stop
mechanism remains in effect. Do not run other generators, Docker Compose
commands, or alter volumes while the batch is active. In DENIED/INCOMPLETE/
DEFERRED cases preserve all evidence and marker state; no automatic retry.

Expected successful closure: `PAIR_CANDIDATE_COMPLETE`, completed treatments
`["OFF", "ON"]`, `development_restoration: PASS`, `runtime_owner_verified:
true`, `usb_copy_verified: true`, `marker_retired: true`. Actual counts,
latencies, scrape coverage and resources are determined by measurement.
The result keeps `experimental_validity: pending_review`,
`monitoring_overhead_evaluated: false`, and `workload_authorized: false`.
`OFF/` and `ON/` store separate core runtime, monitoring runtime, timeline,
resource, client, terminal, metrics, audit metadata and final owner receipts.
The root summary holds candidate paired deltas and the new ownership chain.

## 5. Regression and limitations

23 new tests exercise mocked lifecycle dispatch/deferral/abort, Prometheus
create/start/stop identity, closed-owner checks, measurement boundaries,
resource selection, scrape coverage, terminal accounting and adverse latency
handling. The generic seal and copy are also exercised on a real temporary
local directory; this is not USB hardware validation. Tests import fixtures
from the existing `test_monitoring_contract.py` in the unit directory.
The reconstructed environment cannot execute the actual Windows Docker/k6
lifecycle. Actual container creation/config resolution, Prometheus shell-tool
compatibility, collection cadence, API readiness, TSDB growth and restoration
need the live Local result. This package is scoped to MON-P1; MON-P2/P3 and
P0.7.5 final quantitative acceptance remain open. No historical E3 gaps or
P0.8 formal acceptance are closed by the first pair.
