# Benchmark safety guards — implementation candidate

Scope: P0.7.1.4a. Protocol: v0.5 at `837e97ca38cd214031c9bfac135b1b14fe66ecdb`.
Protocol SHA-256:
`ba4ef78286c8740214d90c03ef312787e96e79894a3e9eae640ecb232cebd74e`.
This is an offline policy component, NOT an executable benchmark or launch authorization.

## Files and tests

- `safety_guards.py`: exact E1 targets, inherited environment rejection, candidate Docker
  endpoint, pilot plan and attempt checks, normalized service identity/mount/port checks,
  volume ownership and retirement predicates.
- `safety_state.py`: approved local root checks, exclusive persistent marker, run-directory
  creation and sampled resource policy with a latched denial.
- `test_safety_guards.py`: synthetic metadata and temporary-directory tests.

From repository root (Git Bash):

```bash
PYTHONPATH=tests/benchmark/harness PYTHONDONTWRITEBYTECODE=1 \
    python -m unittest discover -s tests/benchmark/unit -p 'test_safety_guards.py' -v
```

Expected: 29 test methods, all passing; the link test can explicitly skip on Windows if the
OS denies test symlink creation. Report skips separately. Subtests are not independent test
methods. No Docker, k6, HTTP, real evidence path, credentials or real volume operations.

## Boundaries and integration requirements

- Only E1 pilot L2 plans (1 RPS, 60s warm-up + 120s measurement) validate. No main runs,
  L1/L3, C0/C1/D, E2–E5, authentication, mutations or monitoring-on scenario enabled.
  Successful plan validation is not owner approval, not permission to launch.
- Fixed origins and route IDs only; default TLS verification required. B may therefore be
  blocked by the existing self-signed certificate until the approved lab TLS policy is
  implemented. No insecure TLS exception is authorized here. Environment keys are rejected
  case-insensitively, even empty overrides. Later launcher constructs a reviewed child
  environment (including controlled usage-report opt-out); never inherits arbitrary options.
- The local Docker endpoint candidate is the exact Windows Desktop Linux named pipe
  `npipe:////./pipe/dockerDesktopLinuxEngine`; verify actual context inspect output before
  live integration. Refuse other endpoints pending explicit review; no remote contexts.
- Normalized `ServiceEvidence` and flags are NOT actual Docker inspection results. A trusted
  collector must acquire them directly from Docker and host, reject incomplete/malformed
  data, verify full image IDs independently of registry manifest digests, effective Compose
  config and source fingerprints, network driver/labels, exact volume metadata, unexpected
  mounts and stopped-container attachments, binding ownership and fresh epochs. The guard
  is intentionally stricter for E1: no other running containers, not merely no Dev services.
  Current architecture volumes will fail the fresh-volume predicate until .4b is implemented.
- Volume name and four labels must match; `compose_key` must be the expected logical key.
  The future state manager must register newly created volumes in a trusted manifest, verify
  actual creation identity, local mount metadata and ownership before use. Retirement flags
  are inputs from future evidence verification, not evidence themselves. No deletion API.
- `RunMarker` is a cooperative exclusive-create marker under one owner-approved root shared
  by all future harness invocations. Root must already exist, be outside the repository and
  contain no symlink/junction/reparse ancestors. It must be local, access-controlled and
  fixed by launcher configuration, not arbitrary user input. No automatic stale-lock removal.
  Only a verified marker can create its unique run directory. Marker remains on failure;
  explicit release requires close/restoration flags. This is not a security boundary against
  an administrator, noncooperating programs, path races or hostile concurrent directory
  replacement. Windows ACL/junction behavior, filesystem durability and actual single-batch
  orchestration still require integration validation. No deletion except the owned marker
  after verification and explicit release, or temporary test-directory cleanup.
- Resource policy consumes explicitly supplied byte counts, monotonic timestamps and health
  flags. Caller must provide OS available RAM (not summed Docker memory), disk free for both
  filesystems, Redis INFO data, verified runtime flags and fixed sampling cadence. Failed
  acquisition is a missed sample, not a zero. A 15s gap between valid samples is denied;
  timestamp jitter and source acquisition latency require pilot review. Threshold failures
  latch; all exceptions must be treated as fail-closed by the future supervisor. It must own
  and actually stop/drain the generator, enforce atomic attempt reservation, independent
  watchdog, retain partial evidence and handle restoration. These are not implemented here.
- Batch quotas, source-to-image provenance, archive integrity, backup, privacy export,
  egress containment, fixture digest and fresh Redis run_id/keyspace checks remain pending.
  No live resource collection or safety certification. Do not run workloads or reset data.

## Acceptance mapping

| Gate | Current offline scope | Remaining |
| --- | --- | --- |
| SAF-01 | Exact target, method and declared options | Effective k6 options, TLS, redirect/proxy containment |
| SAF-02 | Context and normalized runtime comparisons | Actual inspection adapter, config/network/volume provenance |
| SAF-03 | Root checks, marker and unique directory | Windows behavior, launcher ownership, batch lifecycle |
| SAF-04 | Volume metadata and retirement predicates | Actual ownership registry and attachment inventory |
| SAF-05 | Pilot plan and attempt/time checks | Actual scheduling, atomic cap and watchdog |
| SAF-06 | Sample thresholds, missingness and latch | Real collection, stop/drain and preserve partial evidence |
| SAF-07 | Expected runtime shape only | Fixture and fresh state proof at .4b/pilot |
| EVD-01–06 | Not accepted; retirement/release predicates only | Evidence manager, archive/backup/export/restore tests |

No full SAF/EVD gate is closed solely by these unit tests. Existing README and protocol are
unchanged; synchronize them with the integrated harness before pilot.
