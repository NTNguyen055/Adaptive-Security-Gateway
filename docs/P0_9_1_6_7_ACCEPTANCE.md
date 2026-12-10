# P0.9.1 — Risk Engine & Behavioral Risk Scoring: Acceptance Review

- **Date:** 2026-12-10
- **Disposition:** AGGREGATE OFFLINE REGRESSION PASS; SCOPED ACCEPTANCE WITH LIMITATIONS.
- **Proposed scope:** request-scoped Rule-Based compatibility refactor and
  research-only scoring contracts. Owner approval of the reduced scope is required
  before recording formal closure. Full original scope is not established.
- **Not authorized:** deployment, candidate score enforcement, automatic IP ban,
  live workload, or a claim of calibrated behavioral risk scoring.

## 1. Source identity and evidence

- Reviewed GitHub base: `ac797ac9760250719d3f93ba22710f87618f7dc5`.
- Owner-reported branch: `feature/p0.9-rule-based-refinement`.
- Frozen baseline: `v0.1.0-rule-based-baseline`; do not move the tag.
- Design reference: `docs/P0_9_1_RISK_SCORING_CONTRACT.md`.
- Latest applied patch: `P0916_context_scoring.patch`.
- Patch SHA-256:
  `c3ae044533d4391f9e0ad4b3e3f1ee74b7de3a11e70ff898027f0dc8cf82edf2`.
- Reconstructed `nginx/lua/risk_engine.lua` SHA-256:
  `659a83f33e78309a0950650a2f62ebb3a5822fa482b9e25a355aba17f586a56d`.
  This was derived from the P0.9.1.4 candidate ZIP and the latest patch, not
  read from the owner's machine. TexLua replay: 20/20 isolation tests PASS.
- Owner-reported HEAD remains the reviewed GitHub base; the candidate is an
  uncommitted working tree, not a new release revision.
- The final metadata reports the following SHA-256 values:

| Runtime source | SHA-256 | Verification |
| --- | --- | --- |
| `risk_engine.lua` | `659a83f33e78309a0950650a2f62ebb3a5822fa482b9e25a355aba17f586a56d` | Matches independently reconstructed candidate |
| `security_policy.lua` | `14a7d4011d30c65c05d339ae9dd1218b85fb27aee71513384825de2b7e324884` | Owner-reported |
| `security_signal_adapter.lua` | `ec0a3caee579699b4911d66550181abe0408d8a8eefd26dd4456977d2fb932e1` | Owner-reported |
| `security_shadow.lua` | `6901676d0d35fe1bbbbbe6afc620ccee0fb06e4e2a0eeafdcb783acbc167b691` | Owner-reported |
| `behavior_history_decay.lua` | `2c374155a701b7bd3bc3be7eef2564dff10454b5ff43b03b6452385125669c7c` | Matches delivered ZIP member |

- Test runtime image ID:
  `sha256:565033e94352cd0548b806809fd0d1caa72c53369d69207241a258107fa4f8c3`.
- Final source hashes were captured after the split regression. Full per-run
  source and fixture hashes were not captured, so exact cross-run identity
  is not independently proven. The operator reported no diff for the WAF
  loader inputs against HEAD before the successful retry.
- The final five hashes do not cover all test files, dependencies or configuration.
  The complete working tree and rebuilt deployment image remain unverified.

## 2. Test evidence registry

The following are owner-reported LuaJIT results from separate checkpoints.
They overlap and must not be summed as distinct requirements or independent
experimental samples.

| Run | Passed | Scope |
| --- | ---: | --- |
| Baseline characterization V2 | 6/6 | Legacy behavior, frozen comparison |
| Request isolation and detector characterization | 24/24 | Initial migration |
| Regression migration | 89/89 | Compatibility and fault/terminal contracts |
| Temporal decay | 13/13 | Pure temporal arithmetic and input states |
| Decision contract | 17/17 | Pure candidate decision semantics |
| Policy consolidation | 202/202 | Existing policy, adapter and shadow |
| Evidence classification | 212/212 | Canonical evidence and shadow observation |
| Context scoring | 134/134 | Latest targeted policy and Risk Engine regression |

Targeted scoring log: `D:/ASG-Benchmark/evidence/p09_1/context_scoring.log`.
Latest six suite totals: policy 47, decision/evidence/scoring 34, isolation 20,
legacy Risk Engine 19, rate-only 6, WAF isolation 8. No failures reported.
Patch integrity and Local/CI parity (30 registered suites) passed. Static parity
is not Jenkins execution. New untracked files are not included in the reported
`git diff --stat HEAD`; record them explicitly in the acceptance review.

## 3. Architecture and scope decisions

- The live-compatible Risk Engine no longer reads or writes persistent IP
  reputation, stores historical score, or creates IP bans. Other components'
  Redis state must be preserved; offline fixtures do not prove live isolation.
- Legacy detector points, bonuses and combination rules remain in the
  compatibility path. The latest patch normalizes the finite nonnegative raw
  accumulator before final bounded scoring. Invalid numbers remain invalid.
- Canonical evidence classification is integrated into the existing shadow
  adapter/report. Evidence counts are not risk scores or independent proof.
- `security_policy.lua` owns the existing policy API, candidate decision API
  and candidate contextual scorer. The separate decision-contract module has
  been consolidated; its regression suite remains registered.
- The contextual scorer requires an explicit research profile. It bounds the
  entire profile below the comparison LIMIT, uses family maxima, and never
  authorizes enforcement. No production weights have been approved.
- `behavior_history_decay.lua` is a pure mathematical utility; no qualified
  history source is connected. H and K are inactive. Unavailable data must not
  be treated as measured zero, clean traffic or proof of maliciousness.
- Do not switch from existing mandatory controls to the candidate policy.
  Existing route-specific outcomes and fault handling remain the compatibility
  reference. In particular, legacy numerical score/action divergence remains
  an open finding, not a successful calibrated score-based decision.
- Retain `RISK_DECAY_ENABLED` and `RISK_DECAY_FACTOR` temporarily for the legacy
  preflight and rollback contract. They no longer affect the refactored Risk
  Engine. Retire or relabel them in a coordinated configuration migration.
- Keep historical reputation CAS/TTL scripts and sealed evidence as historical
  artifacts; do not run those obsolete tests against the new architecture.
  Review references and archival placement in P0.9.5.

## 4. SC-01 through SC-12 acceptance matrix

| ID | Demonstrated evidence | Remaining condition |
| --- | --- | --- |
| SC-01 | Candidate family maxima and duplicate/order tests | No calibrated live scorer |
| SC-02 | Context budget and compatibility isolation tests | Independent representative evaluation |
| SC-03 | Prior denial and mandatory-control unit tests | Route-aware HTTP integration |
| SC-04 | Pure state and fault/terminal regressions | Runtime candidate provenance |
| SC-05 | Candidate synthetic decision-boundary tests | Eligible calibrated scorer and wiring |
| SC-06 | Synthetic shared-IP and request isolation | Real scoped history and NAT evidence |
| SC-07 | Pure temporal decay and expiry tests | Qualified producer and lifecycle |
| SC-08 | Pure missingness and malformed-data tests | Real history-source failure integration |
| SC-09 | Shadow wrapper compatibility tests | HTTP shadow on/off equivalence |
| SC-10 | Terminal and route semantics unit tests | HTTP provenance on final revision |
| SC-11 | No reputation access in isolation fixtures | Runtime preservation of other Redis state |
| SC-12 | Historical WAF-specific research only | Independent labeled integrated evaluation |

Full original P0.9.1 acceptance is NOT established. The aggregate offline gate
below satisfies the proposed reduced technical scope, subject to owner approval
and preservation of the reviewed source. No new numeric scoring policy is activated.

## 5. Final local offline gate — completed across split runs

| Run | Successful suites | Successful invocations | Passed cases | Result |
| --- | ---: | ---: | ---: | --- |
| Initial `run-unit.sh gateway` | 24 | 24 | 564 | Stopped at multipart source load |
| Multipart Auth retry | 1 | 1 | 17 | PASS |
| P0917-FINAL-REMAINDER | 5 | 7 | 159 | PASS |
| Aggregate | 30 | 32 | 740 | Aggregate offline PASS |

The initial failure adds one unsuccessful invocation (33 attempted in total).
The failed invocation did not produce a test-case summary; it is not a failed
assertion to be added to the 740 successful cases. Do not report a single clean
740/740 run or count the earlier targeted regressions again.

Initial and final remainder totals were recomputed from the submitted console
summaries. The multipart retry count comes from the intervening user-reported
console output. No additional test execution was performed in this final review.

### 5.1. Harness finding P0917-HARNESS-01

Initial failure: `HARNESS_ERROR source_load` in `test_waf_multipart_auth`.
Before retry, `git diff HEAD` for the WAF module, multipart parser, multipart
auth test and dispatcher returned no changes. The retry completed 17/17 with
zero harness errors. Disposition: non-reproducible harness failure; root cause
unresolved. Preserve the original failed log and the successful retry console.
No diagnostic code change or repeated full run is required for scoped closure.

### 5.2. Final remainder detail

| Suite or fixture | Passed |
| --- | ---: |
| Multipart parser | 21 |
| WAF normalization | 18 |
| WAF reputation isolation | 8 |
| WAF resource budget | 11 |
| WAF benign corpus | 62 |
| WAF attack corpus | 32 |
| WAF context controls | 7 |
| Total | 159 |

Known WAF benign regression: 57 TN, 0 FP; attack positive controls: 32 TP,
0 FN, comprising 16 SQLi and 16 XSS controls. Context controls: 4 TN and 3
positive controls. Policy probes and coverage-only cases are diagnostics,
excluded from these mandatory counts. These known fixtures are not independent
holdout evidence. WAF-EVAL-02 and WAF-EVAL-03 remain open. The JSON duplicate-key
last-wins diagnostic warrants a consistency review with the backend; it is not
an assertion failure. No population FPR or real-world attack recall is established.

### 5.3. Evidence preservation and commit gate

Evidence directory: `D:/ASG-Benchmark/evidence/p09_1/`.

- `final_gateway_regression.log`: original incomplete run; do not overwrite.
- Multipart Auth successful retry: console supplied in chat; no standalone
  `tee` log was shown. Preserve the actual console, not a reconstructed run log.
- `final_gateway_remainder.log`: 5 suites, 7 invocations, 159 cases PASS.
- `final_source_metadata.log`: branch, base HEAD, working tree, five hashes,
  and local test runtime image identity.

Local/CI parity of 30 suites was previously reported after the last scoring
patch. No new Jenkins result was provided. Include the intended untracked
source/test/docs, review staged paths and whitespace, and record the resulting
commit identity. This commit is a local development checkpoint, not deployment
or a release tag. Do not commit raw logs, credentials or experiment archives.

## 6. Remaining research and release gates

| Item | Proposed disposition |
| --- | --- |
| Legacy score/action semantics and score provenance | P0.9.3 telemetry contract and P0.9.4 policy review |
| Route compatibility, authentication/rate precedence, NAT safety | P0.9.4 |
| Historical scripts and legacy configuration lifecycle | P0.9.5 repository consolidation |
| HTTP integration, runtime state checks and Jenkins acceptance | P0.9.6 global final regression |
| New Rule-Based release identity and documentation | P0.9.7 |
| Independent labeled feature dataset and history attribution | P2 |
| Weight selection and independent evaluation | P2/P3 after data qualification |
| Qualified adaptive decision integration | P4/P5, subject to evidence |

These are proposed deferrals, not completed controls. Preserve the original
contract and findings. The next WAF checkpoint should keep the locked holdout
separate from development data; historical WAF findings remain open until
independent re-evaluation. No production claim follows from an offline PASS.

## 7. Closure and next checkpoint

The technical disposition is scoped offline acceptance with findings and
limitations. Proceed to P0.9.2 after owner approval and the local checkpoint.
No automatic ban, calibrated score, live HTTP integration, CI acceptance or
production deployment is authorized. Preserve the frozen baseline tag and
original contract. The planned P0.9.5 consolidation must retain evidence and
coverage while auditing dependencies; it is not a blanket deletion approval.
