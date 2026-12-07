# Benchmark state preparation — offline candidate

Scope: P0.7.1.4b, batch 1 (logical fixture and reset predicates).
Protocol: v0.5 at `837e97ca38cd214031c9bfac135b1b14fe66ecdb`.
Depends on the accepted safety_guards.py and safety_state.py from P0.7.1.4a.
No live startup, Docker command, ORM write, volume creation/removal, or load generation.

## Files

- `fixture_contract.py`: generate the E1 logical reference and its canonical SHA-256;
  verify exact logical content, fields, relationships, and row counts.
- `state_preparation.py`: generate a run-specific Compose volumes override; check volume
  name conflicts, reference ownership, created-volume metadata, and Redis state predicates.
- `test_state_preparation.py`: offline positive and negative cases.

## Fixture

`asg-synthetic-v1`, seed 20261203: 4 specializations, 12 users, 12 linked doctors
(3 per specialty), 1 page, zero appointments. All names are fictional. Emails are
reserved example.invalid addresses; telephone fields are non-contactable dummy strings.
Users require unusable passwords, no login timestamps, no staff/superuser flags,
and no group or direct permissions. The nonempty profile image field is a logical
path only; no file or media-serving claim. E1 fetches HTML, not embedded resources.

Canonical projection uses stable username/specialization references rather than SQL IDs.
Row order and JSON key order are normalized. Actual business fields and flags must
match, including type; merely having 29 rows is insufficient. The future ORM adapter
must project ALL records in these five models, derive password usability with Django,
check actual FK relationships, reject null/orphan links, include groups and permissions,
and verify the empty appointment table. Volatile PKs, creation/update/date-joined timestamps
and unusable-password random salts are excluded; `last_login_present` must remain false.
The current digest is of the logical fixture, NOT a live DB dump, template response,
password hash, or entire database. Independent render checks remain necessary.

## Fresh state

`compose_override()` returns a JSON-compatible mapping (Compose accepts YAML/JSON syntax).
Use the original benchmark files unchanged. A overrides only redis_data; B overrides
redis_data, gateway_logs and gateway_audit. No service, secret, external volume, or DB
reference volume changes. The existing guard computes the exact run-specific names.
Compose-generated project/volume labels must be verified from actual inspect output;
custom run/purpose labels are explicitly generated. The current output is a plan, not
permission to launch. Effective merged Compose, creation identity, absence of old/foreign
attachments (including stopped containers), blank initial volume, reference mount and
all container/network/port guards still require trusted live inspection.

`validate_new_volume_names()` consumes complete volume/attachment inventory;
`validate_created_volumes()` consumes actual post-creation volume metadata;
`validate_reference_volume()` checks the canonical MySQL volume's local driver/labels.
None of these proves inventory completeness or actual ownership by itself.

`validate_redis_state()` requires a new Redis server run_id, PONG, loading=0,
AOF enabled, write status ok, maxmemory=128 MiB, noeviction and everysec.
Before app startup every observed DB must be empty; after readiness the same run_id
must remain, DB0 and other DBs must be empty, DB1 may contain only the known health cache.
The future trusted adapter must obtain full INFO keyspace, explicit DB0/DB1 counts,
verify configured DB range and health key identity, check snapshot coherence and
actual mount/volume ownership. No raw key names/values in exported results. A fresh
run_id alone is not proof of fresh AOF. The boolean health-key predicate is not itself
proof of key identity. Redis persistence and configuration checks are scoped to the
fields represented here; further runtime health/persistence checks remain mandatory.

## Local acceptance (Git Bash, repository root)

```bash
PYTHONDONTWRITEBYTECODE=1 python tests/benchmark/harness/fixture_contract.py
PYTHONPATH=tests/benchmark/harness PYTHONDONTWRITEBYTECODE=1 \
    python -m unittest discover -s tests/benchmark/unit -p 'test_state_preparation.py' -v
```

Expected logical fixture SHA-256:
`6f85ed0e3c21e4b76e4c6b5a565a4e91e2f6afde11031e460a381191fea4b2f7`.
Expected 17 test methods (7 fixture, 5 volume plan, 5 Redis state), no skips.
No Docker or Django dependency for this batch. No need to repeat the 29 accepted
safety guard tests until integrated regression. Keep the four files from .4a unchanged.

## Next implementation gate

Build the trusted live inspection adapter and transactional Django seeder/validator.
Require exclusive marker, approved context/config/image/DB identity, empty or exact
canonical fixture, no other writers, and a transaction. Reject unexpected records;
no deletion or broad reset. Verify physical storage and rendering independently.
Connect state predicates to a bounded controller with owner-approved lab actions;
no workload before resource, TLS, manifest, archive and supervisor integration.
Keep original benchmark volumes, Development and Redis recovery resources protected.
SAF-07 remains pending at runtime; no full SAF/EVD acceptance from offline tests.
