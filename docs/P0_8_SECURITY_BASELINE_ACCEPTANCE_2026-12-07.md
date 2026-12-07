# P0.8 — Security Baseline Acceptance

- Ngày review: 07/12/2026.
- Trạng thái: ACCEPTED WITH FINDINGS AND LIMITATIONS — BASELINE READY (research).
- CI-accepted predecessor: `74b2ccd4a658791787b62361f34e50e8695f8b58` (Jenkins #11).
- Frozen source: `ba57696354ac9f9d9f25cf680b00e4bc886c5615` (Jenkins #12).
- Annotated research tag: `v0.1.0-rule-based-baseline`; tag object `406a6eeb7c40f41b56da6bc729bc845ccf89057b`.
- Tag target verified against Local and origin; production release is not authorized.
- PR: [#29](https://github.com/NTNguyen055/Adaptive-Security-Gateway/pull/29), feature → develop;
  base observed `5d805d81ae35d077da490d69837b739fd64eead9`, open, mergeable, not merged.
- Jenkins: [PR-29 #12](https://jenkins-datn.duckdns.org/job/asg-multibranch/job/PR-29/12/display/redirect) (final); [#11](https://jenkins-datn.duckdns.org/job/asg-multibranch/job/PR-29/11/display/redirect) (predecessor).
- Scope: Rule-Based research baseline; no production, AWS, ML, or release acceptance implied.

## 1. Predecessor and CI integration

P0.7 reduced-scope closure approved at `c3bccdcd89fa565b273f0c3669bc11ed75a5a3f6`.
See `docs/P0_7_RULE_BASED_SECURITY_BENCHMARK_ACCEPTANCE_2026-12-07.md` and roadmap v2.7.
Linux offline qualification: 563 benchmark Python + 13 feature reference tests PASS;
13 E1 JavaScript contract checks PASS on local k6, not Jenkins coverage.

Commit `74b2ccd` integrates `tests/run-research-ci.sh` into `tests/run-ci.sh`, adds required-file,
syntax and first-parent whitespace checks to Jenkinsfile, and updates the benchmark README.
Research runner checks source HEAD, tracked worktree, App image ID and revision label; streams a Git
archive to a disposable network-disabled, read-only-root container with writable tmpfs and resource
limits. Discovery floors are 32 modules/563 cases and 1 module/13 cases; skips and failures fail closed.
CI success demonstrates this execution path completed for the reviewed checkout, not continuous
attestation or proof of every possible input. JavaScript/native scheduler/live benchmarks remain manual.

## 2. P0.8.2 — Historical predecessor CI and artifact identity (#11)

Jenkins UI supplied by owner: SUCCESS, 5m09s. GitHub read-only API independently returned 13 completed
check runs (7 success, 6 skipped), plus Jenkins `pr-head` success (14 total, 8 successful).
Checkout, Pre-build, Build, Unit, Smoke, HTTPS Fault Lab and Post Actions succeeded. Develop publish,
release verification, DockerHub publish, migration, deployment and latest publish skipped as intended.
No production gate was exercised. Do not infer merge or deployment acceptance from mergeable status.

Archive received from owner: `BuildArtifacts(1).zip`, 281665 bytes, 142 files, 1125387 uncompressed
bytes. All CRC checks passed, no duplicate entry names. Read in-place without executing archive code.

| Evidence | SHA-256 |
|---|---|
| ZIP | `35f8f02e23a6819aa044cd162ce42fbe207d4e27958e8dcc4e4f972c3a463379` |
| `archive/ci-unit.log` | `59550a5a44434c4ba42c18ded53f48e216c0e0d7227d0de4d8c3d4ef83ef5ac5` |
| Fault matrix manifest | `37077c36dd0a4d56542b75ab509798b976d85df9c24c2312e5f4f0edce566a2e` |
| Fault matrix summary | `935f42f8a40b5e10ad408b5d0f547125f6a910c841ca6d6e7330cebb43d0f64d` |
| Fault runner log | `bbc0c5f13b71c7af4ebd76ef0e9e3d5191cd9f5f37cf16962d775425f218e39b` |

Fault artifact directory: `archive/gateway-fault-lab-results-ci-FZ3U00LS/`.
`source-commit.txt` and research runner source identity match candidate exactly.

| Image role | Recorded image ID |
|---|---|
| App | `sha256:35fcfc065329ed252d70590281f4020cd1442eea6472bf2e8c95ddfb7db88369` |
| Gateway | `sha256:1d913a4d738ddd1ce490e3ac5ab718c2cf4a446c2b63c1ef7a8d8cd3dbc1ba66` |
| Redis | `sha256:7b1753b4c5ad8458906c272a8132b8c15f5557b000379eb115fb239706a384b7` |

App ID matches CI unit log and fault manifest. Gateway lab manifest contains 17 image-file hashes;
runner records image/source match PASS. At candidate, `run_lab.py` compares those files to checkout
with CRLF normalization and records hashes of actual image bytes. This review did not independently
recompute all 17 hashes from image or inspect OCI layers. IDs are not registry distribution digests.
The archive hash fingerprints the received copy, not a signature or independent proof of origin.
CI images are distinct from historical LOCAL benchmark candidates; retain their identities separately.

### 2.1. Unit regression

| Suite | Executions/cases | PASS | Skip | Fail/error |
|---|---:|---:|---:|---:|
| Gateway (30 suites / 32 invocations) | 699 | 699 | 0 | 0 |
| Django in-memory | 131 | 119 | 12 | 0 |
| Benchmark Python (32 modules) | 563 | 563 | 0 | 0 |
| Behavioral Feature Reference | 13 | 13 | 0 | 0 |
| Total | 1406 | 1394 | 12 | 0 |

Lua case counts independently summed from 32 invocation summaries. Python log has 576 research test
entries, and runner confirms 563/563 and 13/13, final research and offline regression markers PASS.
Django 12 skips remain excluded from PASS counts. Source review at candidate identifies 9 methods
in `test_login_accounting.py` and 3 in `test_login_accounting_safety.py`, both classes gated by
`ASG_RUN_LIVE_REDIS=1` (explicit opt-in for real Redis DB0). This reconciles the count statically;
the non-verbose CI log does not enumerate individual skipped methods. Do not enable live Redis
in the offline CI suite. Python 3.12.16; Django 16.616s, benchmark 11.815s, feature reference 0.003s.
Do not pool with E2E cases or count historical repeated tests as independent vulnerabilities.
WAF known corpus 101/101 is regression, not independent holdout recall (80% in P0.7).

### 2.2. HTTPS Fault Lab

| HTTP | Cases | Interpretation within lab |
|---|---:|---|
| 200 | 5 | Admitted mock upstream requests (reported upstream delta 1) |
| 503 | 10 | 8 gateway unavailable, 2 login accounting unavailable |
| 403 | 1 | WAF block preserved |
| 429 | 1 | Hard rate limit preserved |

17/17 expected statuses match raw HTTP/2 headers; reported upstream deltas are 1 for all five 200
cases and 0 for all 12 denial cases. 12/12 observability records match unique request IDs across
response headers, summary, observability JSON and schema-v3 terminal JSON. Independently recomputed
matching decision, total decision and HTTP status counter deltas: +1 each for all 12. Observed metric
errors 0 in both snapshots. Terminal risk_score null and upstream timing empty for all 12.
`nginx_security_risk_score_count` absent in both snapshots for every denial; runner reports delta 0
under its empty-series contract. Treat this as no histogram sample observed, not a measured zero
from a present series or proof of global completeness. Redis state snapshots show only rate-limiter
keys in inspected namespace, with rate entries changing in some cases; no claim of all Redis state
being invariant. Runner records matrix 17/17 PASS, error null, cleanup_errors empty, cleanup PASS.
Upstream deltas and cleanup are runner-reported, not independent live inspections.

Scope: mock backend, isolated real Redis, test-only worker hook. Not production dependency availability,
real Django business-flow acceptance, recovery under load, or ML fallback evidence.

### 2.3. CI disposition

- BASE-CI-01 and BASE-CI-03: verified in CI for this candidate.
- BASE-CI-02: manual JavaScript qualification retained; no automatic JS coverage claim.
- BASE-CI-04: first-parent committed whitespace check implemented, stage passed; not full PR range.
- BASE-DOC-01: README updated.
- P0.8.2: scoped technical CI and artifact acceptance PASS. No reason to rerun this build solely for docs.

Archive contains native log context, lab IP/path Redis keys and generated configuration. Keep raw ZIP
restricted outside Git and ML ingestion. CRC/hash verification is not proof of full privacy.

## 3. P0.8.3 — Baseline acceptance gates (SCOPED ACCEPTANCE)

| Gate / finding | Required disposition |
|---|---|
| WAF-EVAL-02/03 | Accept or remediate 4 SQLi and 8 XSS holdout false negatives; no tuning on locked test |
| FE-01–04 / FE-07 | Review potential DOM sinks/exposure and uploaded-media 404; no broad unsafe media exposure |
| LOG-03 / OBS-01 | Restricted logs, access/retention; no raw native logs for ML; long-term coverage remains open |
| E3 mixed/repeats / EXP-01 | Deferred P5 as approved; peer/clock proof, repeatability, matched comparisons remain open |
| Configuration | Scoped inventory PASS; see section 4; exact image parity and production config not established |
| Rollback | Local image availability and tag identity PASS; documented runbook, backup/restore unverified |
| Secrets / production | Confirm or defer credential rotation and operational readiness explicitly to P1; no production claim |
| Owner | Accept residual scope for research baseline explicitly; distinguish technical acceptance from formal sign-off |

Historical P0.2–P0.7 reports retain detailed evidence and scope. New CI does not eliminate known residuals.
Final candidate and tag acceptance are recorded in section 8; residual limits remain in force.
The reviewer performed no GitHub mutation, deployment or additional benchmark; the owner created the research tag.


## 4. P0.8.3.2 — Non-secret configuration inventory (07/12/2026)

Operator output at `74b2ccd4a658791787b62361f34e50e8695f8b58` shows only this report as an
untracked file. `P05 RISK CONFIG PREFLIGHT: PASS (4 explicit variables; strict mode)` for
`.env.local`. Both Development containers (`adaptive-security-local`, gateway and app) are
running and healthy. Both use json-file logging with max-size 20m and max-file 5.
The final inventory marker is present. The following are allowlisted container environment
values, not the result of a new enforcement test or production inspection.

| Configuration | Development observed (both containers) | Benchmark declared |
|---|---|---|
| RATE_LIMIT_RPS | 30 | 30 |
| RATE_LIMIT_BURST | 60 | 60 |
| REDIS_RATE_LIMIT | 150 | 150 |
| REDIS_RL_WINDOW | 60 | 60 |
| RISK_LIMIT_THRESHOLD | 50 | 50 |
| RISK_BLOCK_THRESHOLD | 80 | 80 |
| RISK_DECAY_ENABLED | true | true |
| RISK_DECAY_FACTOR | 0.1 | 0.1 |
| BRUTE_FORCE_MAX_ATTEMPTS | 5 | 5 |
| BRUTE_FORCE_WINDOW | 300 | 300 |
| BRUTE_FORCE_RISK_PENALTY | 80 | 80 |
| BRUTE_FORCE_COOLDOWN | 3600 | 3600 |
| SECURITY_SHADOW_ENABLED | true | true |
| SECURITY_SHADOW_LOG_ALL | false | false |
| SECURITY_CORRELATOR_SHADOW_ENABLED | false | false |
| LOGIN_ACCOUNTING_ENABLED | false | false (app) |
| DEBUG | False | Not reverified in this comparison |
| USE_S3 | False | Not reverified in this comparison |

Benchmark declarations are from `docker-compose.benchmark.yml` at candidate, not live inspection.
The Gateway policy declarations and app login-accounting latch are compared at their respective
service scopes. Both Development containers receive the same allowlisted environment, which does
not establish that every setting is consumed by each service. Shadow ON is not correlator ON;
V3 login accounting is OFF in the observed Development environment. Do not activate either
feature for documentation or merely because historical opt-in tests passed.

`docker-compose.dev.yml` consumes `.env.local`. Production Compose consumes
`/home/ubuntu/appointment-web/.env` and has source bind mounts for Gateway config/Lua.
Production effective policy, data and credentials were not inspected. The example risk settings
are not production attestation. No secrets, private dotenv hashes or full inspect output included.
No policy changes recommended by this inventory. Logging values are nominal limits, not proof
of disk quotas, retention duration or absence of private data.

### 4.1. Separate image identities

| Scope | App image ID | Gateway image ID |
|---|---|---|
| Development, observed | `sha256:55f75aadd97eaf6cf3d24f0bebfd02dc3c6b81d73666f5f5f98e853091327901` | `sha256:565033e94352cd0548b806809fd0d1caa72c53369d69207241a258107fa4f8c3` |
| P0.7 qualified benchmark | `sha256:779a86cee7a090a3f42dabb4292ae1322b407efa0343262a91614706972d66ea` | `sha256:00337adb9644f51e6a39b1c747b7eedb4733b0baa59cc22ff0556acc39b89d64` |
| P0.8 Jenkins #11 | `sha256:35fcfc065329ed252d70590281f4020cd1442eea6472bf2e8c95ddfb7db88369` | `sha256:1d913a4d738ddd1ce490e3ac5ab718c2cf4a446c2b63c1ef7a8d8cd3dbc1ba66` |
| P0.8 Jenkins #12 | `sha256:52337d6c9153d1bb46d4b2856036179fc98d7647edcbab5dc93d63ba54dc06a6` | `sha256:8c54e216bf7ab99d381c9aa1ae46e51faef5726252e4b97a694efbbb0b543779` |

These are four distinct pairs, not interchangeable. CI post actions attempt to remove CI image tags;
recorded image identity is not a retained rollback artifact. No image/source equivalence across
these scopes is asserted. Local availability and revision labels were subsequently inventoried
in section 6; empty Development revision labels remain a provenance limitation.

## 5. P0.8.3.1 — Owner-accepted residual and privacy disposition

| Finding | Disposition accepted for research scope | Follow-up |
|---|---|---|
| WAF-EVAL-02/03 | Retain measured 4 SQLi + 8 XSS false negatives; no universal detector claim | P2/P5, defense in depth; independent test not tuning target |
| FE-01–04 | Historical scoped remediation accepted; residual DOM/exposure review, not universal closure | P1 before production use; re-evaluate untrusted inputs |
| FE-07 | Uploaded-media 404 remains OPEN; excluded from benchmark | P1 controlled media access, not public route workaround |
| LOG-03 / OBS-01 | Native context remains restricted; no raw log ingestion into ML | P1 permissions/retention and long-term lifecycle; P2 minimized data |
| EXP-01 / E3 mixed/repeats | Owner already approved deferral of remaining mixed/repeat cells; clock/topology proof still missing | P5 matched design, no retrospective proof |
| CI exclusions | 12 real-Redis opt-in methods; E1 JS 13 checks manual PASS; scheduler/live tests manual | Retain evidence scopes; no blanket CI claim |
| Credentials / AWS | Rotation, actual production config and restore not established | P1 before exposure/deploy; rotate any exposed credentials promptly |
| BASE-PRIV-01 | 19 paths removed; final GitHub tree at `ba57696` has 0 tracked media; historical exposure remains separate | Owner verifies authorized local copies and provenance; historical exposure remains a separate review |

Read-only GitHub tree review at `74b2ccd` found 19 tracked blob paths under
`docappsystem/media/media/profile_pic/`. No images were opened; filenames and sizes alone cannot
establish whether they are personal data, synthetic fixtures or licensed assets. Both `.gitignore`
(`media/`) and `docappsystem/.dockerignore` (`media/`) exclude new media by policy, but Git ignore
rules do not untrack existing files. The CI research runner archives the entire Git tree, so tracked
media can enter its disposable source snapshot even when Docker build context excludes media.
This is a repository hygiene/privacy review finding, not proof of an actual data breach. Prefer
untracking runtime uploads after checking authorized local backup and provenance. Preserve working
files (`git rm --cached`), do not delete the physical media or rewrite shared history automatically.
If genuine personal data is identified, restrict access and assess history/copies separately;
removing paths in a subsequent commit alone does not erase prior copies or Git history.

### 5.1. Media remediation evidence

Operator output at `74b2ccd` records `git rm -r --cached` on the 19 tracked profile-media paths.
All 19 removals are staged, with no source-code modification; subsequent `git ls-files --
docappsystem/media/` count is 0. Staged whitespace check emitted no errors. The updated P0.8
report is untracked at this point. This historical index-level remediation was subsequently committed and verified in the GitHub tree at `ba57696`.
The command preserves working files by design; file presence, provenance and authorized backups
were not independently inspected. Do not infer erasure of historic Git objects or copies.

## 6. P0.8.3.3 — Rollback readiness (scoped inventory PASS)

Read-only operator inventory at `74b2ccd` records the following results. Full image IDs are in
section 4.1. All four inspected IDs match the previously recorded IDs exactly.

| Role | Available | Identity | OCI revision label | Size (bytes) |
|---|---|---|---|---:|
| Development App | Yes | MATCH | Empty | 206067873 |
| Development Gateway | Yes | MATCH | Empty | 186762666 |
| Benchmark App v3 | Yes | MATCH | `82cfbbb2797110583b8affe4cbcc9016afc73153` | 221150070 |
| Benchmark Gateway v2 | Yes | MATCH | `a6bee40328e5dc839e855d2e90899fbc086fdd2f` | 186768930 |

Both `adaptive-security-app:local` and `adaptive-security-gateway:local` match the previously
observed running image IDs. Inventory completion marker is present. This is a point-in-time
availability check, not durable storage or a restore test. Empty Development revision labels
cannot establish source-to-image parity at `74b2ccd`; no rebuild or retag is implied. Historical
benchmark candidates are not interchangeable with Development or CI images. CI image availability
was not tested. Do not prune required rollback or benchmark images before retention is arranged.

Known source checkpoints: `207da318` (P0.6 CI), `a9db30f` (P0.7 checkpoint), `74b2ccd` (P0.8 CI).
These are source references, not automatically compatible deployment rollback pairs.

Rollback runbook (planning only): stop promotion on unexpected regression or identity/config drift;
record affected source/image/config and dependency/schema state; preserve data, logs and evidence;
select an approved compatible prior App/Gateway pair and corresponding config (including bind-mounted
Gateway files where applicable); confirm authorized data backup and migration compatibility; in an
approved maintenance or isolated environment restore the matching deployment, then verify readiness,
auth/security controls and monitoring before resuming traffic. If schema/data are incompatible or
identity is uncertain, fail-stop and use the separate database recovery plan. Do not use `latest`
as an unverified rollback target, delete volumes, flush Redis, or force-push. Production rollback
and database restore tests belong to P1 and have not been executed here. Retain authorized data,
configuration and restricted artifacts outside Git; independently verifiable backup availability
and restore execution remain unproven. No new rollback execution is claimed or required solely for
this scoped research source freeze.

## 7. P0.8.3.4 — Owner acceptance and final candidate

Accepted scope: research Rule-Based baseline only, retaining all findings and exclusions in this
report and historical P0.1–P0.7 reports. P0.5/P0.6 formal residual acknowledgment is included in
this consolidated owner gate, not represented as historical test reruns. In particular:

- WAF independent holdout misses, DOM/media residuals and LOG-03/OBS-01 remain limitations.
- E3 mixed/repeat cells, clock/topology and E4-B deferred to P5; E4-L optional; E5 historical only.
- Local image revision labels, long-term retention, backup/restore, production config and credential
  rotation are not established by the evidence. Production gates remain mandatory before deployment.
- Raw audit/native context, restricted archives and runtime media are excluded from ML ingestion.
  The owner retains authorized data and reviews any real personal media/history separately.
- No feature flags or policy thresholds are changed by this acceptance.

Owner acceptance is recorded by the commit trailer
`Owner-Research-Scope: accepted-with-limitations` in `ba57696`, verified on GitHub. This
acceptance is not approval to expose data, deploy production, or enable additional workload.

## 8. P0.8.4 — Final candidate CI, evidence and version freeze

Final candidate `ba57696354ac9f9d9f25cf680b00e4bc886c5615` contains exactly 19 media deletions and two documentation
changes. Owner scope approval is recorded in the commit message. Read-only GitHub tree review
confirmed zero tracked files under `docappsystem/media/`; historic Git objects are unaffected.
Jenkins PR-29 #12 SUCCESS was reported by the owner and confirmed through GitHub at this SHA.
13 completed check runs (7 successful, 6 expected skipped) and one successful Jenkins status
produce 8 successful / 6 skipped checks overall. PR #29 was open and mergeable at review;
production publishing, migration and deployment were skipped.

### 8.1. Final CI evidence identity

`BuildArtifacts(3).zip` (byte-identical SHA-256 to `BuildArtifacts(2).zip`), 281664 bytes,
142 files, 1125387 uncompressed bytes; CRC PASS, duplicate names 0. Both source receipts match
`ba57696354ac9f9d9f25cf680b00e4bc886c5615`. The ZIP was read without executing archive content.

| Evidence | SHA-256 |
|---|---|
| ZIP | `2d79036e8338b8dcd481e86c5a1e1c9a17abee9186adc85efab2494dd9ef5b9c` |
| Unit log | `bc880c7a7839ca14785da91343a5ca5e9b880474ba7a6dfd8bb1cad0d59a5db0` |
| Fault manifest | `ee008aa231f14e42c27cb35e926cd08b5086b4fbf72344e870765e0d2f5cbfe1` |
| Fault summary | `a4a7987e330d95ca7f2f97174007878a5cd3b8b9145bb84f7aa07d0f042ef99d` |
| Fault runner log | `34ef0068708703e157d92f397b4e0c35f63c6cb144f715c306c886406e46b695` |
| Source receipt | `d5cfd3821c7eef3984f25d90340f7b54bb97261873b9db523eb07b0578a73775` |

Fault lab `asg-fault-lab-4477a4359062`; archive directory
`archive/gateway-fault-lab-results-ci-Jy9z5wuw/`. App and Gateway IDs in section 4.1;
Redis ID unchanged from #11. App ID matches unit log and manifest. All 17 recorded Gateway
file fingerprints and the fixture/runner/mock-backend hashes match #11; runner reports
image/source match PASS. This is receipt consistency, not independent OCI extraction or a
registry digest. Archive hashes fingerprint the received copy, not authenticated signatures.

### 8.2. Final regression and fault verification

| Suite | PASS | Skip | Fail/error |
|---|---:|---:|---:|
| Gateway, 30 suites / 32 invocations | 699 | 0 | 0 |
| Django in-memory | 119 | 12 | 0 |
| Benchmark Python | 563 | 0 | 0 |
| Behavioral Feature Reference | 13 | 0 | 0 |
| Total | 1394 | 12 | 0 |

Lua totals independently summed from 32 invocation summaries; Python suite results and both
research/offline PASS markers reviewed. The same exclusions as #11 apply, including 13 manual
JavaScript checks (not counted in CI). Fault Lab 17/17: raw HTTP statuses match summary
(5 HTTP 200, 10 HTTP 503, 1 HTTP 403, 1 HTTP 429). Reported upstream delta 1 for admissions,
0 for denials. All 12 denial IDs uniquely correlate with header, summary, observability and
terminal records; schema v3, null risk score and empty upstream time. Matching decision,
total decision and HTTP status counter deltas independently recomputed as +1 for each denial.
Metric errors 0 in both snapshots. Risk histogram absent in both snapshots for every denial;
no inference that an observed numeric series is zero. Runner reports no error and cleanup PASS.
No new live inspection, production restore, attack efficacy or load benchmark is claimed.
Raw archives remain restricted outside Git and are not ML training data.

### 8.3. Version identity and final disposition

- Annotated research tag: `v0.1.0-rule-based-baseline`.
- Tag object: `406a6eeb7c40f41b56da6bc729bc845ccf89057b`; peeled commit: `ba57696354ac9f9d9f25cf680b00e4bc886c5615`.
- Local tag object and target matched origin's tag refs before documentation finalization.
- This documentation update is a later record of the frozen revision, not a new CI claim.
  Do not move the tag to a later documentation commit or treat a branch merge as tested at #12.
- Preserve historical media/privacy review, LOG-03, all P0.7 findings and deferred experiments.
  Production operations and restore gates remain P1; actual peer/clock/mixed experiments remain P5.

| Gate | Disposition |
|---|---|
| P0.8.1 | COMPLETE; offline coverage validated and integrated |
| P0.8.2 | PASS at #11 and final exact candidate #12 |
| P0.8.3 | ACCEPTED WITH LIMITATIONS; owner trailer, scoped config/image inventory, documented rollback |
| BASE-PRIV-01 | 0 tracked media in candidate tree; historical privacy separate |
| P0.8.4 | COMPLETE for research source freeze; annotated tag verified |
| Baseline Ready | DECLARED FOR RESEARCH SCOPE ONLY |

Next: P2.1 Dataset Protocol and independent ground truth; P1 operational gates separately.
No production release, model validation, adaptive enforcement or full E3 experimental claim.
