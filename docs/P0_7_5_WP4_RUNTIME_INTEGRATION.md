# WP4.3 — Monitoring Runtime Integration (acquisition adapter)

**Date:** 2026-12-06

**Status:** implementation and offline regression only; no monitoring workload
execution or live five-service lifecycle acceptance.

## 1. Scope

This additive adapter keeps the original E1/E2 runners and the accepted
`ASG-MONITORING-v1` design unchanged. It implements a pinned read-only P3
handoff and a `Watchdog`-compatible collector for a separately admitted B-OFF
or B-ON runtime. It does not implement container creation, startup, shutdown,
Development suspension/restoration, matched-pair dispatch or evidence sealing.
Do not use it as an execution authorization or modify old guards to run ON.

## 2. Predecessor and integrity

- P2 batch: `20261206T111129Z-234bbd1f79154b47`.
- P3 batch: `20261206T112712Z-6fc553c4505a4019`.
- P3 run: `20261206T112732Z-7e8ddeee37224647`.
- P3 seal: `00f0bb42628bcdb5106889ed9c9946be15bd192056b5d0933329cf61d5dbabf4`.

`p3_handoff()` authenticates both copies of the E1 predecessor and pinned
P1/P2/P3 archives, verifies historical and new source identities, replays P2
and P3 evidence, validates P3 closure/fixture/audit provenance and checks
current stopped ownership using the existing WP2 predicate. The old Prometheus
ID is relevant only at this initial handoff; later ON runs need a new,
explicitly verified stopped-owner receipt for all services. P1's historical
INCOMPLETE disposition is preserved. The CLI performs no benchmark startup,
workload, archive writes or state changes. Its receipt is a read-only snapshot,
not a persistent lock or a workload gate.

## 3. Collector interface and requirements

`MonitoringCollector(adapter, run_id, config, running, epoch, folder,
treatment, prom_volume=None)` returns the original `(ResourceSample, detail)`
interface. An orchestrator must provide independently verified exact IDs,
startup epochs, resolved configuration, images, Redis epoch, marker and
storage paths. The ON arm requires the fresh TSDB volume metadata. Both arms
use the same class and the existing resource parser, policy and watchdog;
no resource threshold is changed. `collect()` verifies the complete inventory
before and after acquisition, including network and port state, identity and
health. It uses fixed read-only Docker commands. ON additionally collects
TSDB size and the validated, minimized target observation from the fixed
loopback API. HTTP status, response size, target identity, scrape freshness
and target health are checked. OFF does not contact the Prometheus API.

`lab_tree_bytes` and `log_growth_bytes` include TSDB growth in ON; the same
existing storage-growth budget applies. `prometheus_storage_bytes` and
`scrape_observation` remain null in OFF. Polling and TSDB inspection add
measurement instrumentation cost in ON, so the paired estimate must be
reported as external monitoring plus treatment-specific acquisition overhead,
not isolated Prometheus process cost. The actual collection duration and
watchdog freshness must be observed; extra inventory checks may increase
sample latency. Prometheus image shell-tool compatibility, host mount path,
clock provenance and target readiness are not proved by mocked tests.

## 4. Required orchestration before live MON-P1

The lifecycle coordinator must still integrate the original exact-ID guards,
fresh core and TSDB volumes, immutable source/config checks, scheduler lock,
resource admission, target readiness, fixed E1 L2 workload, post-drain scrape
coverage, independent client replay, measurement-window resource summary,
exact-ID stop, restore and archive/USB verification. It must adopt each new
closed owner and preserve evidence and marker on uncertain failure; no retry
or volume deletion by default. Validate the real five-service inventory
without impersonating a four-service run. Use the same acquisition code in
both arms. Do not treat successful unit tests or the read-only receipt as
live admission. No MON-P1 run has been performed by this package.

## 5. Tests

13 targeted offline tests cover pinned P3 identity, wrong chain, repeated
Redis epoch, incomplete closure, changed service identity, failed restore,
fixed API, redirect rejection, response budget, OFF/ON collector integration,
foreign runtime and wrong OFF port state. Docker calls, storage and HTTP
responses in these tests are synthetic/mocked; they do not test Windows
Docker or actual Prometheus. No historical file has been modified.

Run the targeted test and the read-only P3 handoff once locally; do not repeat
previous regressions. If handoff fails, preserve the reported evidence and
leave runtime state unchanged. Monitoring overhead remains NOT EVALUATED.
