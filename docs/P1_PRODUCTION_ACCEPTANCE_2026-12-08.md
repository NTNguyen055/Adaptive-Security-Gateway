# P1 — PRODUCTION DEPLOYMENT & RESEARCH-SCOPE ACCEPTANCE

**Đề tài:** Nghiên cứu giải pháp Adaptive Security Gateway phòng chống tấn công lớp 7 dựa trên OpenResty và Machine Learning

**Ngày chốt:** 08/12/2026 (UTC+7)
**Trạng thái:** COMPLETE WITH FINDINGS AND LIMITATIONS — RESEARCH SCOPE
**Quyết định:** Dừng mở rộng kiểm thử hạ tầng; chuyển sang P2.1 Dataset Protocol.

## 1. Mục tiêu và phạm vi

P1 xác minh bản Rule-Based Gateway đã triển khai trên AWS phục vụ demo và nghiên cứu, không phải chứng nhận an toàn cấp doanh nghiệp. Các bằng chứng gồm Jenkins, quan sát Production có giới hạn, các lab cô lập và terminal outputs do người thực hiện cung cấp trong ngày 07–08/12/2026. Không cộng các nhóm evidence khác đơn vị hoặc trùng phạm vi thành một tỷ lệ PASS chung.

Báo cáo này bổ sung, không thay thế [P0.8 Security Baseline Acceptance](P0_8_SECURITY_BASELINE_ACCEPTANCE_2026-12-07.md), [P0.7 Benchmark Acceptance](P0_7_RULE_BASED_SECURITY_BENCHMARK_ACCEPTANCE_2026-12-07.md) và các báo cáo P0.2–P0.6. Không coi các workload P1 là dataset ML hoặc benchmark thay thế P0.7.

## 2. Release provenance và configuration variants

| Hạng mục | Identity |
|---|---|
| Frozen research baseline | `ba57696354ac9f9d9f25cf680b00e4bc886c5615` |
| Research tag | `v0.1.0-rule-based-baseline` |
| Develop Jenkins #13 | `791524c68a0462eb15eaefff013517467fdabab6` |
| Production PR #31 / Main Jenkins #10 | `93342bfb6fecec50257853e948510ce1835b60d7` |
| Production source tree | `822bb2e2d7e09053e46793dcd05188c9d9e282e8` |
| Production image tag (App/Gateway) | `ci-main-10-93342bfb6fec` |
| Previous release / Main #9 | `0c12073e82577c85dba5711275582bd7dc106862` |

Production RepoDigests đã đối chiếu tại E.1/E.5:

```text
ntnguyen055/adaptive-security-app@sha256:fc8310bd641cd00442377cb72b887605417a5b82ae76e8731023d114fd86a830
ntnguyen055/adaptive-security-gateway@sha256:b8e73492aded7a7ec69ff8809fb0567b0c77dc56c356144a3f7ba61125a0a60f
redis@sha256:7b1753b4c5ad8458906c272a8132b8c15f5557b000379eb115fb239706a384b7
```

Main #10: 1394 PASS, 12 skipped theo tổng hợp CI; HTTPS fault lab 17/17, observability 12/12 là evidence trong CI, không cộng lại vào tổng regression. Console và archive đã được đối chiếu trước đó; không đưa raw logs/secrets vào Git.

| Evidence artifact (lưu ngoài repo) | SHA-256 |
|---|---|
| Main #10 console (`#10.txt`) | `ec525a0f23fa9541db0a6153d7338bb405589fe4dd543131b771911f55c379dd` |
| Main #10 archive (`archive(4).zip`, 142 files, CRC verified) | `cd06a4014aba6771c2fceb35553c9db352ac586046d7f75a1b6b7689a15be7e2` |

### 2.1. Production configuration sau E.3.4

| Setting | Qualified value |
|---|---|
| Risk limit / block | 50 / 80 (score-based branches; explicit policy precedence) |
| Risk decay / factor | false / 0.1 |
| L1 rate / burst | 30 / 60 |
| L2 Redis limit / window | 150 / 60s; URI scope 105/60s |
| Login Accounting v3 | true (explicit activation; template remains opt-in false) |
| Accounting Redis / session Redis | DB0 / DB1 |
| Account / pair failure thresholds | 12 / 5 |
| Failure window / backoff | 300s / 10s |
| Max active / reservation | 4 / 30s |
| Spray distinct threshold / window | 10 / 60s |
| Security shadow flags | Defaults false unless separately configured |

Production `.env` was intentionally updated outside Git; App recreated with the same pinned release image, Gateway reloaded. Grafana datasource/dashboard were imported into the existing volume. These are operational configuration changes, not source changes. Do not compare baseline and v3 variants without recording the configuration; do not overwrite the live environment with `.env.example`. No ML inference or adaptive ML enforcement is qualified here.

## 3. Gate E — Production Security Regression

| Gate | Evidence | Disposition |
|---|---|---|
| E.1 Runtime & Release Identity | Commit/tree/image digests, targeted 5-file bind parity, Nginx syntax, Redis and Django runtime settings | PASS targeted |
| E.2 Functional & Authentication | 54 HTTP + 23 browser checks = 77/77; roles, CSRF, session, assets, sampled S3 media | PASS WITH LIMITATIONS |
| E.3 Gateway Security Enforcement | 6/6 initial HTTP probes; 6/6 post-v3 auth smoke; 30/30 isolated groups/cases | PASS WITH LIMITATIONS |
| E.4 Observability & Performance Sanity | Prometheus, 45 sampled series, 281 JSON v3 records, Grafana, Telegram, resources, HTTPS | PASS WITH LIMITATIONS |
| E.5 Final Runtime Snapshot | 9/9 checkpoint assertions; release identity and runtime availability | PASS |

### 3.1. E.2 and E.3 — Security effectiveness evidence

- E.2: 77 successful scoped HTTP/browser cases; anonymous redirect, authorization, CSRF, method enforcement, session/logout and sampled frontend/media. Nonstaff Admin was used for cross-role/sys-admin denial qualification; actual staff/superuser privileges are different. Full object-level authorization, all mutations and native Django Admin positive flow not fully verified.
- E.3 initial probes: benign requests pass; one SQLi, one XSS and one JWT-missing request blocked with gateway-level evidence and no upstream response in the sampled logs. Not a new generalization corpus or full JWT lifecycle test.
- Login Accounting v3: successful login smoke, one synthetic failed-password counter increment, rejected method/missing-CSRF cases; `unknown` outcome is not a failed-password label. Isolated lab: 13/13 (9 existing opt-in with reduced thresholds + 4 production-parameter contract cases), including pair/account gates, admission concurrency, source isolation and preserved counts. Actual end-to-end v3 Redis outage, gate expiry and all concurrency paths remain limited.
- Risk Engine: 9/9 isolated contract cases; 49/50/79/80 boundaries and WAF/JWT/rate/context reputation isolation. Real Redis with synthetic context, decay OFF; no multi-hour expiry or complete HTTPS/concurrency proof.
- Rate Limiting: 8/8 isolated cases; real L1 library/shared dict and Redis L2, scoped limits, simulated sliding-window recovery, TTL and no sampled rate-only persistent penalty/ban. Not full live throughput or multiworker/distributed DDoS validation.

The 30 isolated cases are 13 + 9 + 8; do not add overlapping prior CI suites. WAF-EVAL-02/03, FE residuals, LOG-03 and prior research scope limitations remain. Rule-based decisions and risk are not independent truth labels.

### 3.2. E.4 — Observability and operational sanity

| Observation | Result |
|---|---|
| Prometheus target | 1 target up; 15s scrape, 5s timeout; 71 samples; 5m observed up ratio 1 |
| Final sample freshness | 5.403s at E.5 |
| Metric contract | 45 returned series across 9 populated metric families, zero invalid labels/values; error family absent |
| JSON v3 sample | 281/281 passed selected schema/risk/status checks; pass 208, block 19, not_evaluated 54 |
| Risk states | final 227, not_evaluated 54; no partial/unavailable in sample |
| Grafana | 12 panels reviewed; 11 data panels, error panel No data; refresh configured 30s |
| Telegram | 2 WAF notifications correlated by request ID; 1 additional scanner notification observed |
| Telegram connectivity | HTTP 302 at API root, TLS verify 0; 1 earlier delivery failure, cause unknown |
| Host resources | 3.7 GiB RAM, 2.9 GiB available; disk 36%, swap unused in snapshot |
| Container stability | Five running; restart count 0 and OOMKilled false in snapshot |
| Redis | 1.51 MiB of 128 MiB, noeviction, AOF write/rewrite OK, zero eviction/delayed fsync in snapshot |
| HTTPS health from EC2 | 3/3 HTTP 200, TLS verify 0; total 267.901/61.708/185.438 ms |
| Prometheus aggregate p95 | 40.57 ms (5m), 46.88 ms (30m), histogram estimates |

Prometheus and Grafana are aggregate operational metrics: `increase()` may miss a series' first event and is extrapolated; absence of an error series is not proof of zero errors. Matching 19 block counts across two snapshots is not one-to-one time-aligned attribution. No raw logs or restricted audit/Telegram IP fields belong in the dataset. P95 includes other request classes, not Django-only latency; no load/capacity claim. The Grafana import file is versioned separately; production auto-provision and dashboard recovery are not qualified. Snapshot freshness closes the specific E.4.1 observation, not long-term availability.

### 3.3. E.5 — Final state

At 08/12/2026 01:02:37 UTC+7: source commit/tree matched, working tree clean, App/Gateway RepoDigests matched, five services running (App/Gateway/Redis healthy), Login Accounting enabled, strict risk preflight PASS, Prometheus sample age 5.403s. F.3 later confirmed `latest` tags match running images. Git clean does not prove configuration outside Git is unchanged.

## 4. Gate F — Selected Recovery Qualification

| Gate | Evidence | Disposition |
|---|---|---|
| F.1 RDS restore | Actual isolated snapshot restore, TLS, table and migration checks; temporary instance deletion user-confirmed | PASS WITH LIMITATIONS |
| F.2 Redis recovery | 10/10 synthetic AOF groups; 10/10 Production RDB backup/isolated readback groups | PASS WITH LIMITATIONS |
| F.3 Rollback | Prior source/image/env inventory, migration delta/current history, 7/7 function-level mock tests | PASS WITH LIMITATIONS |
| F.4 EC2 rebuild/off-host backup | Not executed; owner narrowed scope to Layer 7 + ML | DEFERRED, NOT PASS |
| F.5 Scoped recovery acceptance | Evidence consolidated here | COMPLETE WITH LIMITATIONS |

### 4.1. RDS restore

Snapshot `asg-mysql-prod-before-machine-learning` restored to separate temporary instance. Initial incorrect Production endpoint was rejected by harness before connecting. Correct endpoint passed TLS identity verification, MySQL 8.4.11 authentication, 13/13 expected model tables present/readable (14 total tables), 37 applied migrations with no missing required leaves; four user rows counted without printing data. Temporary recovery instance deleted per owner confirmation; original snapshot retained as intended, retention not independently rechecked.

| Measurement | UTC (07/12/2026) | Elapsed |
|---|---|---|
| Start | 18:25:23 | — |
| Available (owner observation) | 18:35:22 | 599s |
| Verified | 18:37:57.402682 | 754.403s from start |
| Read-only qualification execution | — | 0.227s |

Not full ASG RTO, no cutover, no full record-by-record integrity or exact RPO measurement. TLS, authentication, table existence/readability and leaf history are the demonstrated scope, not every column/index/constraint.

### 4.2. Redis

- Isolated AOF lab: pinned Redis image, `appendfsync everysec`, graceful shutdown, copied offline volume, new instance restore. 10/10 groups; synthetic risk/account/ZSET/blacklist/DB1 values, absolute expiry preservation on sampled keys, expired key absent at check, DB isolation. Readiness 1s at integer-second resolution. Not abrupt-crash or fsync-window loss testing.
- Production RDB: `redis-cli --rdb` at 18:43:13 UTC on 07/12, verified at 18:43:18 UTC (5s). 661 bytes, directory 0700 and file 0600, source/copy SHA-256 match, `redis-check-rdb` PASS. Independent container with `--network none`, read-only backup mount, AOF OFF to force RDB load; DB0 2 keys, DB1 0; readiness 0s at integer-second resolution (not instantaneous). No snapshot-time inventory for one-to-one comparison. Production PONG, HTTPS 200/TLS 0 and zero restart/OOM observed afterward; temporary container cleanup PASS.
- Backup directory identifier: `p1-redis/20261207T184312Z` under restricted EC2 backup root. Actual backup remains outside Git; same-host backup does not protect against complete EC2/EBS loss. Do not restore old sessions/authorization state blindly.

### 4.3. Jenkins rollback

Current Main #10 and previous Main #9 source available. `latest` matched running images, `rollback` and `pre-p0-0c12073` pointed to the previous release images. Prior environment backup existed with mode 0600. No migration Python file delta or model-file delta in inspected glob; settings changed. MySQL current migration history consistent, 37 applied, five leaves, zero pending. This is compatibility evidence, not proof of old release startup with current DB or all rollback paths.

Previous local image IDs:

```text
app     sha256:bd91fc129ede4a9062146d2909836d7bbf6aedb21b673ebf022e3c220b579718
gateway sha256:a3553e9fb61cfcad6eada314e91be50c4a1c69d661ad880394aa45f59705621c
```

`do_rollback()` extracted from exact release; SHA-256 `6efffa7bdace6997f9541df0cb2d88091902e3d0cd6f7fe3e9ed2644bf39552c`. Seven mock cases passed: success, bootstrap, image mismatch, startup failure, down failure, source failure, tag failure. Git/Docker mutations mocked; no actual production rollback. Migration stage runs before deploy and rollback does not reverse DB migration.

## 5. P1 workstream mapping and residual disposition

| Workstream | Status / evidence |
|---|---|
| P1.1 AWS & Security Guardrails | PARTIAL; sampled private bindings/TLS, S3 media; full IAM/MFA/SG/budget/credential rotation and S3 IAM not accepted |
| P1.2 Runtime/Observability | Scoped PASS, E.1–E.5 |
| P1.3 Database Recovery | Actual isolated restore PASS WITH LIMITATIONS |
| P1.4 Jenkins Rollback | Readiness + mock PASS WITH LIMITATIONS |
| P1.5 Redis Recovery | AOF lab and Production RDB readback PASS WITH LIMITATIONS |
| P1.6 Production Release / EC2 Rebuild | Release verified; full EC2 rebuild, off-host EBS backup and Grafana recovery DEFERRED |

| Residual | Disposition |
|---|---|
| WAF-EVAL-02/03; FE-01–04/07; LOG-03; P0 OBS-01 | Retain original P0 findings and P5 deferred cells; no automatic closure |
| PROD-OBS-01 | One Telegram delivery request failure; current sampled delivery verified, root cause/reliability open |
| PROD-HDR-01 / CSP / TLS | Duplicate X-Frame-Options, unsafe-inline/eval policy debt, OCSP warning; targeted hardening when needed |
| PROD-07 / PROD-08 | AWS guardrails, credential rotation and Django lifecycle/EOL debt remain; prioritize if exposure/secret risk is confirmed |
| RBK-01–06 | `latest` drift risk, migration compatibility, missing rollback HTTP matrix, downtime, incomplete error paths, env rollback; no actual runtime rollback claim |
| Resource limits | Gateway/Prometheus/Grafana no dedicated hard memory limit observed; future operational hardening |
| Recovery | No system-wide RTO/RPO, Redis crash recovery, off-host backup verification or full rebuild |
| Data | No independent attack labels, per-client collector, completed windows or leakage-controlled dataset from P1 snapshots |

Any confirmed credential exposure or critical exploitable issue remains an operational priority, even when unrelated to the ML critical path. Deferred does not mean resolved. Do not repeat completed tests without changed scope/config or a real evidence gap.

## 6. Research-scope closure and handoff

P0 remains frozen at the annotated research tag; Main #10 is the qualified deployment release, with a separately recorded v3 configuration variant. P1 is closed within research scope by owner decision. No claim of enterprise production readiness or full disaster recovery.

Next: P2.1 Dataset Protocol & independent ground truth, then P2.2 bounded collector, P2.3 controlled traffic, P2.4 feature/window parity, P2.5 leakage-safe splits, P3 model evaluation, P4 shadow/enforce and stateful Adaptive Decision, P5 matched A/B/C0/C1/D experiments. Preserve the original four stages and P0–P5 workstreams in [overall plan](Ke_hoach_tong_the_ASG_ML.md). Do not use raw audit/native logs, user records, Telegram IPs, policy block/pass or current-request outcomes as training truth. Aggregate metrics are not per-client features.

Repository reconciliation includes a secret-free `.env.example`, the portable Grafana manual-import JSON and this report/plan update. No source/security algorithm change, no Production Compose provisioning change, no requirement to redeploy Main #10 solely for documentation. Future release through the existing feature/develop/main workflow after review.
