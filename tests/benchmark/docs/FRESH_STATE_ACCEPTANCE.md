# Fresh Redis and A/B runtime acceptance

Scope: LIVE-09/10, protocol v0.5, one-time acceptance on the current Windows lab.
This is not a workload launcher or the future P0.7.1.4f orchestrator.

## Prerequisites

- Existing safety, fixture/state, and runtime-inspection batches unchanged.
- `desktop-linux` context; reviewed base/direct Compose and protocol fingerprints.
- The actual validation receipt `20261203T065019Z-a8b167a07d98430a/fixture-maintenance.json`
  under `D:/ASG-Benchmark`, with the accepted DB container and Redis epoch.
- No unresolved `.asg-benchmark.lock`, no k6 process, all containers stopped.
- Owner controls Development shutdown/restoration and scheduler; no concurrent Docker actions.
- At least 5 GiB free on C: and evidence drive; check actual host/VM resources manually.
- Preserve the canonical MySQL volume and every existing volume. Do not prune.

## Invocation

From repository root in Git Bash, first run the new offline tests:

```bash
PYTHONPATH=tests/benchmark/harness PYTHONDONTWRITEBYTECODE=1 \
    python -m unittest discover -s tests/benchmark/unit -p 'test_fresh_state_acceptance.py' -v
```

After recording and stopping Development services, verify no container is running.
Then execute the approved no-load state acceptance:

```bash
PYTHONDONTWRITEBYTECODE=1 python tests/benchmark/harness/fresh_state_acceptance.py \
    --approve-fresh-state
```

The command will create a separate evidence directory at the approved root and
print its path. It creates A then B, sequentially, without k6 or HTTP workload.
The two loopback TCP probes do not send an HTTP request. Existing health checks
remain enabled; a TCP connection to the TLS listener may generate native log context.

## Checks and outputs

| Check | Evidence |
| --- | --- |
| New volume names and Compose labels | `A/compose.run.json`, `B/compose.run.json` |
| Redis empty before app starts | `*/redis-before-app.json` |
| Runtime identities, fixture read-back, health-only DB1 | `*/runtime-acceptance.json` |
| Graceful stop status | `*/stopped.json` |
| Cross-arm epochs and fixture digest | `summary.json` |
| File integrity | `SHA256SUMS` |

The controller uses `up --no-start --no-deps --force-recreate` for selected
benchmark services, verifies the created container and volume, and starts by
full container ID. It starts the existing canonical DB by its accepted ID in
both arms. It stops each selected container with a 60-second grace timeout.
It validates resolved declared env/commands without exporting secrets, preserves
original volumes, and never issues volume removal, Redis flush or a fixture seed.

A new volume name and inspected ownership, followed by all 16 logical databases
being empty, establish the scoped fresh-state evidence. The volume's physical
bytes before Redis startup are not independently inspected. Redis probe commands
may increment server command counters. A/B port evidence combines Docker metadata
and direct loopback TCP reachability; no independent host PID attribution or TLS
validation is claimed. No request-level enforcement or performance is measured.

On success, all benchmark containers are stopped. Four new volumes remain:
A Redis; B Redis, Gateway logs and Gateway audit. Do not delete them until
archive, backup and retirement acceptance. The stopped B containers remain
attached to their volumes. The previous original volumes remain preserved.
The marker covers this command's all-stopped entry and exit state, not the
operator's surrounding Development maintenance. Full-batch restoration, resource
sampling/watchdog, backup and general run orchestration remain future work.

## Failure handling

If any operation fails or times out, stop progression. Keep the printed evidence
path, `failure.json` if available, and the marker. The command deliberately does
not auto-retry, remove volumes, or restore Development after an uncertain result.
Do not bypass guards or delete a marker. Review actual Docker inventory and
receipts first. If a shutdown exit is nonzero, retain `stopped.json` and review.

### BENCH-EXEC-09: Windows loopback probe

On the observed Windows host, both closed benchmark ports returned timeout at
2 seconds but connection refused (Winsock 10061) after approximately 2.07 seconds
with a 6-second deadline. The probe now uses a 6-second timeout. A successful
connection means reachable; explicit connection refusal means not accepting a
connection at that instant. Timeout and all other errors remain inconclusive
and deny progression. Diagnostic fields contain only port, outcome category,
timeout and numeric error codes, not raw exception messages. This is not proof
of exclusive port ownership or future reachability.

Preserve the failed batch and operator logs. Before a new attempt, the owner must
verify that the old marker owner and generator are inactive, inspect actual
container/volume state, restore Development, and explicitly archive the exact
old marker without overwriting it. Keep the failure evidence and its checksum.
Never remove a marker simply because its PID no longer exists.

### BENCH-EXEC-10: optional Redis environment block

The reviewed Redis service defines its settings through `command`, not an
`environment` block. Docker Compose can omit the environment field from its JSON
configuration. Earlier validation raised KeyError after creating Redis but before
starting it. Permit the omitted mapping only for Redis. Reject invalid mapping
shapes; other services still require nonempty declared environment. Redis command
must remain explicitly declared and exactly match actual container Cmd. Image,
mount, port, ownership and startup checks remain unchanged.

Failure diagnostics now include exception category and up to eight frames from
known source files (basename and line number only). No raw exception args,
traceback source lines or resolved environment values are exported.

For the failed batch with a Created Redis container, verify exact container ID,
project, service, image, mount, run-specific volume labels and complete attachment
inventory. Owner may remove that never-started container alone (no force, no -v)
only after recording evidence and verifying no active marker owner or generator.
Preserve the named volume, original volumes, failed-run receipt and marker archive.
Do not reuse the partial run's Redis volume for the next acceptance batch.

## Acceptance limits

Offline mocks do not validate Docker Desktop command or inspect compatibility.
LIVE-09/10 close only after review of actual A/B receipts, checksum verification
and restoration of the recorded Development state. The script's PASS fields are
scoped assertions, not authorization to run a load generator. Do not reuse this
one-time adapter after changing the pinned canonical DB identity or protocol.
The receipt is checked against the previous observed identity, not independently
signed; backup and full evidence sealing are deferred to evidence management.
