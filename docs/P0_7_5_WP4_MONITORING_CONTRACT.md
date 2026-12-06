# P0.7.5 — WP4: Matched Monitoring Contract

**Date:** 2026-12-06 (UTC+7)

**Version:** ASG-MONITORING-v1, design candidate (not runtime authorization).

## Purpose and scope

Measure the incremental cost of external Prometheus scraping and TSDB storage,
not total instrumentation cost, security effectiveness, or capacity. Both
arms use Group B, HTTPS loopback, the qualified app/gateway images, identical
security settings, native E1 L2 benign workload, telemetry, and watchdog.
No production endpoints, raw audit export, or abnormal workload are included.

## Preflight evidence

Owner-provided output confirms both monitoring files have no unstaged diff,
the pinned Prometheus image is present, all five Benchmark containers exited
with code 0, and Windows reports 2269 MiB available memory. This is not
proof of current memory admission, running network membership, volume
isolation, or successful scraping. Keep all historical sources and archives.

The immediate predecessor is E2-L P3:

- Batch: `20261206T112712Z-6fc553c4505a4019`
- Run: `20261206T112732Z-7e8ddeee37224647`
- Seal: `00f0bb42628bcdb5106889ed9c9946be15bd192056b5d0933329cf61d5dbabf4`
- Reported disposition: ACCOUNTING_COMPLETE; Development restored, USB verified,
  marker retired. Reauthenticate both archives and current ownership before a
  new live batch. The new contract does not yet implement this handoff.

## Frozen candidate design

| Pair | Native E1 reference schedule | Order |
|---|---|---|
| MON-P1 | L2-P1 | OFF, ON |
| MON-P2 | L2-P2 | ON, OFF |
| MON-P3 | L2-P3 | OFF, ON |

Each run uses 60 warm-up and 120 measurement requests (1 RPS). Reuse the
existing native benign script and schedule; retain the original timeout,
connection behavior, resource sampling and stop policy. Total: 6 runs,
1080 requests, 720 measurement requests. Order is fixed before measurement;
three pairs cannot be perfectly order-balanced. Exclude no completed pair
based on its observed overhead. Do not substitute historical OFF runs.

The candidate design digest is
`beba0e283f985c88899d63af925e108041d968a5a7bd06c995461dad1c439d93`.
The script prints the design and checks reviewed source hashes with LF
normalization; the Prometheus file's observed CRLF hash is
`5a7cb26c404ca444dd210b854135f1cbc7980011420b647617fd17c6e5bb31ac`.

## Runtime and scrape contract

`validate_inventory` checks complete observed membership, exact service IDs
and StartedAt, pinned images, network and alias membership, bind source,
loopback port, logging settings, and run-specific TSDB volume identity and
attachment. It explicitly validates the five-service topology in ON and
uses the historical four-core predicate only for the core subset. OFF has
only four running services. Its caller must obtain complete Docker inventory,
real port-boundary evidence, core volume metadata and source/config checks;
passed-in booleans are not independent acquisition evidence. Existing
fixture, TLS, Redis epoch, marker, recovery and resource checks stay required.

`validate_fresh_volume` requires a new run-specific Prometheus data volume
name absent from the complete existing and attached inventories. Verify
actual creation metadata and attachment before starting. Keep original
volumes intact; retain new TSDB volume for evidence. Never prune to force PASS.

`/api/v1/targets` observations must identify the sole expected job and
internal target, report up/no last error, and have a fresh timestamp from
the current Prometheus process epoch. API observations are not workload
requests. The proposed minimum before measuring is an observed healthy
scrape. Review requires at least seven distinct observed scrape timestamps
inside the 120-second measurement window, a preceding observation, maximum
observed gap of 20 seconds around the measurement window, and an observed
scrape within 30 seconds after drain. Duplicate polling observations do not
count as additional scrapes. These are declared evidence minima, not a claim
of continuous scrape success. Capture complete raw up sample history and
clock provenance if claiming continuous coverage. Record any failures,
query acquisition cost, timestamps and bounded error categories. Do not
replace missing observations with zeros or conceal failed scrapes.

## Paired interpretation

`pair_summary` consumes previously validated run summaries and checks the
pair/trace, distinct run IDs, declared order, shared matched-context identity,
complete accounting, resource evidence and observed scrape coverage minimum.
The caller must derive context and flags from archived native client replay,
actual validated runtime, source hashes, resource samples and scrape records;
this helper does not authenticate arbitrary supplied summaries. Record core
and Prometheus CPU/RAM, goodput, and client mean/p50/p95/p99. Report ON minus
OFF differences; negative differences are valid observations. Preserve
adverse HTTP outcomes; when either arm has fewer than 120 successful
measurement requests, suppress latency differences rather than compare only
survivors. Compare goodput independently. Do not fabricate missing samples.
`aggregate_pairs` reports median/min/max for all three paired values, or
null if a metric lacks a complete three-pair set. Do not pool percentiles.
CPU uses Docker percentages, not host percent; RAM is MiB. No significance,
SLA, maximum throughput or causal generalization is claimed.

## Integration boundary and remaining work

The existing `fresh_state_acceptance.validate_service`,
`safety_guards.validate_runtime`, and `resource_collector.ResourceCollector`
encode the four-core-service runtime. The old stopped-owner verifier also
pins the original Prometheus container ID. Do not run them unchanged with
Monitoring ON, omit the fifth service from actual observations, or modify
historical helper hashes. The new module is a pure design/validation and
paired-review adapter, not a Docker lifecycle or measurement runner.

A prospective runner must integrate the new contract with exact-ID lifecycle
and P3 sealed handoff, separate ON/OFF resource acquisition (same cadence and
core checks, include Prometheus CPU/RAM/storage in ON), live scrape capture,
post-drain check, original-volume preservation, exact-ID stop/restoration,
prospective audit metadata, seal and independent USB verification. It must
record and adopt each new stopped owner including Prometheus, preserve the
marker/evidence on uncertain failure and never auto-retry. The existing E1/E2
runners must remain unchanged. Use one matched pair per segment and review
closure before progressing. Keep temporal provenance limitations explicit.

## Test and disposition

27 unit cases passed on reconstructed source. Synthetic inspect records exercise
actual core validation predicates; scrape payloads and paired summaries are
synthetic. No live Docker, Prometheus or k6 execution was performed. Local
source integrity and targeted unit regression are the immediate next checks.
Monitoring overhead remains NOT EVALUATED; no runtime permission is granted.
