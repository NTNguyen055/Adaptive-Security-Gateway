# P0.9.5 — Architecture Consolidation & Repository Refactoring

**Date:** 2026-12-10
**Branch:** `feature/p0.9-rule-based-refinement`
**Input checkpoint:** `bc6e9cc0e3d17c69fa9511fb298ffb4ad5b9a091`
**Status:** Review complete; cleanup and local static acceptance pending.

## 1. Scope and decision

The graduation project prioritizes a defensible Rule-Based baseline followed by P2–P5.
Keep existing runtime and test boundaries. Do not migrate directories, rewrite the
benchmark harness, or reduce active coverage merely to reduce file counts. Deadline:
2026-12-31. The owner performs all repository changes; review is read-only.

## 2. Evidence and dependency review

- P0.9.1 removed persistent IP reputation from the request-scoped Risk Engine.
- P0.9.4 configuration regression: 18/18 tests and 3/3 environment preflights passed.
  Configuration acceptance is scoped; new Nginx runtime validation remains pending.
- Local grep at `bc6e9cc` found historical references in
  `docs/P0_2_SECURITY_ACCEPTANCE_2026-11-21.md` and two active calls at lines 142 and
  144 of `tests/run-integration.sh`. The search excluded the two legacy scripts.
- The owner confirmed both legacy scripts exist under `v0.1.0-rule-based-baseline`.
- The read-only review of `tests/run-integration.sh` at GitHub revision
  `ac797ac9760250719d3f93ba22710f87618f7dc5` confirmed the Redis branch and count
  increments. The current local branch has not been fetched or executed by the reviewer.

## 3. ARCH-LEGACY-01 — obsolete integration dependencies

| Path | Disposition |
| --- | --- |
| `nginx/tests/test_reputation_atomic_live.sh` | Remove from active tree after caller cleanup |
| `nginx/tests/test_reputation_cas_live.sh` | Remove from active tree after caller cleanup |
| `tests/run-integration.sh` | Remove two obsolete calls and corresponding count increments |
| `docs/P0_2_SECURITY_ACCEPTANCE_2026-11-21.md` | Preserve historical evidence unchanged |
| `tests/helpers/redis-recovery.sh` | Retain synthetic Redis persistence qualification |
| `scripts/audit_legacy_bans.py` | Retain legacy-state inventory tool |

The removed tests depend on the retired `WRITE_REPUTATION_SCRIPT`. Historical test
results characterize the earlier implementation only. They are not evidence of the
current request-scoped engine. The old tests remain accessible through Git history.
The current request-isolation and WAF isolation suites remain registered and unchanged.

Expected integration runner suite counts (static review, not new execution):

| Mode | Before | After |
| --- | ---: | ---: |
| redis | 4 | 2 |
| http | 4 | 4 |
| monitoring | 1 | 1 |
| core | 8 | 6 |
| all | 9 | 7 |

## 4. Architecture boundaries retained

| Area | Responsibility |
| --- | --- |
| `nginx/lua/` | Request controls, risk, policy, observation and audit |
| `nginx/tests/` | Active Lua and isolated Gateway regressions |
| `docappsystem/` | Application and authentication/accounting |
| `tests/behavioral/` | Offline feature reference and semantics |
| `tests/benchmark/` | Research harness and historical evaluation |
| `tests/gateway_fault_lab/` | Isolated integration and fault qualification |
| `tests/helpers/`, `tests/privacy/` | Support and privacy checks |
| `tests/run-unit.sh`, `tests/run-ci.sh` | Registered Local/CI regressions |
| `Jenkinsfile` | Build, preflight, regression, deployment and rollback gates |

Directory migration is deferred because existing runners, test discovery and rollback
validators depend on stable paths. Gateway Dockerfile COPY instructions package runtime
Lua/configuration and dependencies, not the benchmark test tree. File counts alone do
not measure runtime overhead. No additional module consolidation is justified here.

## 5. Local acceptance gate

All checks below must pass before the owner marks P0.9.5 accepted:

- `bash -n tests/run-integration.sh` succeeds.
- No remaining tracked non-documentation references to either removed script or
  `WRITE_REPUTATION_SCRIPT`, within the declared search scope.
- Both historical script paths remain available in the frozen baseline tag.
- `git diff --check` and `git diff --cached --check` succeed.
- `bash tests/check-ci-suite-parity.sh` reports 30 registered suites.
- Staging contains only the runner modification, two script deletions and this report.
- Record the resulting commit and clean working-tree status.

The non-documentation reference search is expected to exit 1 when no match exists;
other errors are not acceptance. Syntax validation does not demonstrate runtime execution.
No new integration results or CI success are asserted in this report.

## 6. Handoff to P0.9.6

Run one final offline Gateway regression on the complete refined source. Expected
inventory: 30 suites, 32 invocations, 747 mandatory case executions (740 from the
P0.9.1 aggregate plus 7 added test cases at P0.9.3). Actual runner output governs.
Retain the original failure and recovery evidence from P0.9.1; never overwrite it.
The local runner bind-mounts source and tests read-only and uses an existing image as
runtime; success does not establish embedded-image source identity.

Subsequent P0.9.6 gates: qualify the newly built image/configuration, check runtime
provenance and benign functional behavior in isolated local development, and verify
CI on the exact revision. Confirm actual Login Accounting V3 activation as appropriate;
keep automatic ban issuance observation-only until qualified. Do not use unverified
production state or earlier CI success as evidence for the new revision.

## 7. Residuals

WAF-EVAL-02/03, score calibration and adaptive enforcement, behavioral collector and
dataset, runtime route enforcement, and production qualification remain scoped to their
assigned checkpoints. P0.9.5 does not close these findings. No historical source, tag,
benchmark result, or production data is modified by this cleanup.
