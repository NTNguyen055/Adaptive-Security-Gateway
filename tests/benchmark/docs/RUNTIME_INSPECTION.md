# Runtime inspection and canonical fixture bootstrap

Status: P0.7.1.4b.2 implementation candidate; offline tests only.
Source reference: `837e97ca38cd214031c9bfac135b1b14fe66ecdb`.
Requires the unchanged safety and state preparation batches from .4a and .4b.1.

## Scope

- `runtime_inspector.py`: local Docker context and inventory adapter, normalized
  container metadata, maintenance scope validation, Redis snapshot inspection,
  explicit one-time bootstrap entrypoint.
- `fixture_seeder.py`: Django-side projection of all five models, insert only into
  empty fixture tables, InnoDB transaction and post-commit validation.
- `test_runtime_inspector.py`: offline mock and contract tests.
- This batch never starts/stops containers, creates/deletes volumes, flushes Redis,
  runs migrations itself, or sends HTTP workload. No new Python dependencies on host.
- Existing source, Compose, protocol and earlier guard/test files stay unchanged.

## Local acceptance of this batch (no writes to MySQL)

Run from repository root in Git Bash:

```bash
PYTHONPATH=tests/benchmark/harness PYTHONDONTWRITEBYTECODE=1 \
    python -m unittest discover -s tests/benchmark/unit -p 'test_runtime_inspector.py' -v

PYTHONDONTWRITEBYTECODE=1 python tests/benchmark/harness/runtime_inspector.py inventory
```

Expected: 19 test methods, no skips, then sanitized JSON with desktop-linux,
its expected named pipe, current benchmark container statuses and fixture reference.
Inventory works with stopped containers. It is not a readiness/freshness certificate.
The fixture fingerprint must be:
`6f85ed0e3c21e4b76e4c6b5a565a4e91e2f6afde11031e460a381191fea4b2f7`.
No need to rerun the 46 previously accepted local tests yet.
If DENIED, stop and review the fixed error reason; do not bypass checks or print
resolved Compose configuration, raw inspect environment or container credentials.

## Maintenance bootstrap contract (live acceptance in .4b.3, not yet authorized)

One-time canonical seed is separate from an independent experimental run. It uses
original accepted benchmark MySQL and Redis volumes without resetting either.
The runtime must have exactly three running containers: benchmark db, redis and app;
all other containers, including Development, must be stopped for this maintenance.
Use only the base benchmark Compose configuration, no direct override or profiles.
The app has no published port, gateway and monitoring remain stopped, the three
containers are healthy and only members of asg-benchmark_lab. An operator must
ensure no manual Docker operations, internal requests, SQL clients or other writers
occur during maintenance. The bridge and cooperative lock are not an air gap or
protection against a privileged host operator.

Before any write, confirm approved evidence root D:/ASG-Benchmark exists, is outside
Git, and is owner-controlled. No automatic creation of that root. Owner must approve
maintenance explicitly. The command acquires the existing persistent RunMarker,
creates a unique evidence directory, checks local Docker context, reviewed base
Compose/protocol fingerprints, complete container inventory (including stopped),
network/port/mount scope, image references and IDs, reference volume labels,
relevant runtime environment and dependency DNS. It verifies MySQL name, account,
server hostname, InnoDB table engines and a connection-scoped MySQL advisory lock.
Image IDs are not inferred from registry manifest digests. The registry references
are inspected independently and compared to actual running image IDs.

The future live commands, AFTER approval and preparation in .4b.3, are:

```bash
PYTHONDONTWRITEBYTECODE=1 python tests/benchmark/harness/runtime_inspector.py \
    seed-fixture --approve-benchmark-maintenance

PYTHONDONTWRITEBYTECODE=1 python tests/benchmark/harness/runtime_inspector.py \
    validate-fixture --approve-benchmark-maintenance
```

The first command inserts only when all five business tables are empty. An exact
canonical fixture is an idempotent no-op. A partial, extra or modified fixture is
rejected; there is no delete/update/reset fallback. Accounts have unusable passwords
and no elevated privileges. The seeder checks actual FK relationships and all
canonical projected fields within a transaction, then re-reads after commit.
Logical digest excludes the explicitly documented volatile fields; no claim of
whole-database hashing or physical media file creation. App source is transferred
as Python text over Docker exec stdin, not installed in or copied into the image.

The maintenance receipt `fixture-maintenance.json` records scope, digest, counts,
container IDs and Redis state observations in a unique directory at the approved
root. It is not a sealed experiment archive or a full EVD acceptance. Errors are
sanitized. If execution fails or times out, do not blindly retry: a transaction may
have committed before the failure or an exec process may still be active. The marker
is retained; owner must inspect and resolve it before another operation. No automatic
repair or cleanup. No automatic restoration of services because the command itself
never changes service state; external maintenance setup/restore is the operator's job.

## Redis snapshot and remaining gates

The inspector reads CONFIG, INFO, PING, DB0 DBSIZE and a fixed DB1 EVAL_RO probe for
`docapp:1:_health_ping` (type and positive TTL, no value exported). Complete INFO
keyspace covers nonempty DBs; explicit DB0/DB1 checks and bounded repeat snapshots
reject observed incoherence. Configured DB range and run_id are checked. The probe
does not change keys, although Redis may cache the script and increment counters.
No claim of an atomic whole-server snapshot; use only in quiescent preparation and
with previously verified container identity. The maintenance Redis snapshot is not
fresh-run acceptance. New per-run volume creation, pre-app empty keyspace, same
epoch before warm-up, and actual A/B run-specific runtime/host port checks remain
for .4b.3/integration. No load allowed until remaining safety, resource, TLS, evidence
and supervisor gates pass. Offline mocks cannot prove MySQL commit/rollback, runtime
Docker semantics or Django template rendering. No live runtime tests were performed
by the assistant; owner validation is required.
