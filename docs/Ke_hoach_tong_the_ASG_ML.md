# KẾ HOẠCH TRIỂN KHAI TỔNG THỂ ĐỒ ÁN TỐT NGHIỆP

**Đề tài:** Nghiên cứu giải pháp Adaptive Security Gateway phòng chống tấn công lớp 7 dựa trên OpenResty và Machine Learning
**English:** Research on an Adaptive Security Gateway Solution for Defending Against Layer 7 Attacks Based on OpenResty and Machine Learning
**Phiên bản kế hoạch:** 3.4 — Giữ kết quả P0–P5, bổ sung P6–P10 ở mục X (chưa triển khai). Ưu tiên thuyết trình thử.
**Repository:** https://github.com/NTNguyen055/Adaptive-Security-Gateway
**Nhánh đối chiếu P1:** `test/test-prod-P0`; P2 sẽ dùng feature branch riêng sau review.
**Checkpoint source P0.6 (LOCAL):** [`6dccf966b118353081a95253d1b25956aed1d27b`](https://github.com/NTNguyen055/Adaptive-Security-Gateway/commit/6dccf966b118353081a95253d1b25956aed1d27b) — final LOCAL tests ngày 01/12/2026.
**Checkpoint CI đã nghiệm thu:** `ba57696354ac9f9d9f25cf680b00e4bc886c5615` — Jenkins PR-29 #12 SUCCESS, artifacts verified; #11 `74b2ccd` là evidence lịch sử. Research tag `v0.1.0-rule-based-baseline`.
**Checkpoint P0.7.2 detector (LOCAL):** `a6bee40328e5dc839e855d2e90899fbc086fdd2f` (historical).
**Checkpoint P0.7 source:** `a9db30f7aa22fe94f527ab7b1c746b6bbced49cb`; cleanup `b556444ef5eb50ae38e55a3c2ce2100d761cb9b0` (GitHub verified).
**Checkpoint Production:** Main #10 `93342bfb6fecec50257853e948510ce1835b60d7`; Gate E PASS WITH LIMITATIONS; P1 đóng trong research scope, F.4 deferred.
**Checkpoint P0.9:** `70875e7d0894b053255bf800cfc94444193fd0a7` (develop, PR #36);
PR-36 #1 CI/artifacts PASS tại `ae58690`, source tree khớp merge commit.
**Công việc tiếp theo:** chuẩn bị thu và đối soát phiên benign cho FDC-01/02/04 theo P2-IF-00.
Dataset Ready và phê duyệt phạm vi của giảng viên đang chờ.

> **Quy tắc trạng thái:** `PASS` chỉ áp dụng cho phạm vi có bằng chứng kiểm thử; `TECHNICAL PASS (LOCAL/SHADOW/CI)` nêu rõ môi trường; `FORMAL PENDING` còn xác nhận/hồ sơ; `CODE/REPORTED` có source hoặc kết quả lịch sử chưa nghiệm thu lại; `OPEN` chưa đạt gate; `PLANNED` chưa triển khai. Feature checkpoint không đồng nghĩa đã merge `develop`/`main`, đã release production hoặc đã đạt Baseline Ready. Người thực hiện tự sửa, kiểm thử, commit, push và merge; trợ lý chỉ đọc/review GitHub.

## Lộ trình triển khai P2–P5 theo Isolation Forest (16/12/2026)

Chủ dự án đã duyệt [P2-IF-00](P2_ISOLATION_FOREST_PROTOCOL_ADDENDUM.md) để triển khai local.
Sau khi giảng viên xác nhận phạm vi, addendum là căn cứ cho mục tiêu,
điều kiện chuyển giai đoạn và phép đo P2–P5 theo phương pháp mới. Các yêu cầu
supervised ở I, V, VI và VII là mốc lịch sử. Phê duyệt của giảng viên và nghiệm thu
dữ liệu vẫn cần hồ sơ riêng.

| Giai đoạn | Việc triển khai và điều kiện chuyển bước |
| --- | --- |
| P2 | Chốt phạm vi học thuật. Thu các phiên hợp lệ đa dạng, đối soát bằng chứng độc lập và kiểm tra behavioral-v1 (FDC-01/02/04). Tiếp nhận dữ liệu, khóa tập test theo block, đánh giá sufficiency và nghiệm thu (FDC-05/06). |
| P3 | Huấn luyện Isolation Forest trên benign train, hiệu chuẩn bằng validation độc lập, đánh giá một lần trên test đã khóa và đóng gói model có phiên bản. |
| P4 | Tích hợp OFF/SHADOW trong lab, kiểm tra parity quyết định Rule-Based, hợp đồng score/schema và fallback. Xem xét ENFORCE ở phạm vi riêng sau khi có bằng chứng và chính sách được duyệt. |
| P5 | Đo false alerts và abstention trên normal và legitimate burst. Đối chiếu rate-only, chi phí vận hành OFF/SHADOW và độ tin cậy fallback. Báo cáo theo cửa sổ và block độc lập. |

FDC-03 giữ `OPEN — PRIMARY_POSITIVE_EVIDENCE_MISSING`. Dataset benign và dataset
supervised HTTP Flood có điều kiện nghiệm thu riêng. Đánh giá hiệu quả phát hiện
HTTP Flood cần bằng chứng dương độc lập.

## I. TÓM TẮT ĐIỀU HÀNH VÀ MỤC TIÊU NGHIÊN CỨU

Kế hoạch giữ nguyên **4 giai đoạn lớn** của tài liệu gốc (29/10/2026): hoàn thiện nền tảng bảo mật; triển khai/vận hành AWS; nghiên cứu và tích hợp Machine Learning; thực nghiệm và hoàn thiện luận văn. Các việc được quản lý qua **6 workstream P0–P5**, không thay thế cấu trúc gốc.

**Mục tiêu cuối cùng:** xây dựng và đánh giá Gateway lớp 7 có khả năng phòng vệ rule-based ổn định trên OpenResty, phát hiện hành vi bất thường bằng ML được huấn luyện, đưa ra phản ứng thích ứng có trạng thái và giới hạn an toàn, chứng minh hiệu quả/chi phí/khả năng chịu lỗi bằng thực nghiệm tái lập.

**Câu hỏi nghiên cứu:**

- **RQ1 — Hiệu quả phát hiện:** Kết hợp ML có cải thiện Recall/F1 với HTTP Flood và bot-like behavior so với Rule-Based Gateway hay không? Đánh đổi FPR là bao nhiêu?
- **RQ2 — Giá trị Adaptive:** Với cùng mô hình ML, chính sách phản ứng thích ứng theo hành vi/risk history có cải thiện mitigation delay, recovery và false positives đối với legitimate burst so với policy tĩnh không?
- **RQ3 — Tính khả thi:** Chi phí p95/p99 latency, throughput, CPU/RAM/Redis và fallback khi Redis/ML lỗi có chấp nhận được không?

Rule-Based là lớp bảo vệ độc lập; ML không là single point of failure. Không dùng dữ liệu bệnh nhân thật, token/cookie/password hoặc raw restricted/native logs trong dataset. Chỉ thực nghiệm traffic tấn công trong lab được ủy quyền.

### I.1. Bản đồ 4 giai đoạn và 6 workstream

| Giai đoạn gốc | Workstream | Trọng tâm | Trạng thái 19/12/2026 |
|---|---|---|---|
| GĐ1 — Rule-Based Security Baseline | P0 | Baseline và final refinement P0.9 | `COMPLETE WITH FINDINGS AND LIMITATIONS` (`v0.2.0-rule-based-refined`, `70875e7`) |
| GĐ2 — AWS Deployment & Operations | P1 | Preflight, vận hành, recovery, rollback, monitoring, chi phí | `COMPLETE WITH LIMITATIONS` (research scope; F.4 deferred) |
| GĐ3 — ML Research & Hybrid | P2 + P3 + P4 | Dataset/feature → training → inference + Adaptive Decision | P2 `DATASET_READY`, P3 `MODEL_READY` (Model v3, FDC-03 `PASS_SCOPED`), P4 `HYBRID_READY` (Docker Lab) |
| GĐ4 — Experiments & Thesis | P5 | E1–E5; A/B/C0/C1/D; luận văn, slide, demo | `RESEARCH_VALIDATED (PASS_SCOPED)` trong Docker Lab; bước tiếp theo: tích hợp kiểm thử website Dev/Production |

### I.2. Mốc bắt buộc

1. **Baseline Ready:** P0.1–P0.8 được nghiệm thu theo phạm vi, có benchmark Rule-Based, test report và source/config/image versioned.
2. **Dataset Ready:** Collector/synthetic traffic protocol, schema, coverage, label và split chống leakage tái lập.
3. **Model Ready:** Ít nhất một ML model đã huấn luyện, calibration/independent evaluation, versioned artifact.
4. **Hybrid Ready:** `off/shadow/enforce`, ML signal đi vào Gateway, stateful adaptive policy và fallback có test.
5. **Research Validated:** Số liệu A/B/C0/C1/D, phân tích đóng góp ML/Adaptive, giới hạn, luận văn và demo.

## II. ĐÁNH GIÁ TIẾN ĐỘ THỰC TẾ (10/12/2026)

### II.1. Các checkpoint đã xác nhận

| Mốc | Source / evidence | Trạng thái |
|---|---|---|
| P0.1 — Authorization | 8/8 authorization; 84/84 Django regression ngày 18/11 | PASS lịch sử |
| P0.2 — NAT-aware Login & Ban Policy | `4e7b350` (21/11); formal acceptance 22/11; AOF recovery 13/13 theo báo cáo | FORMAL PASS (LOCAL/SHADOW); không bật auto ban từ correlator |
| P0.3 — CSRF & Auth Request | `b510488`, docs `7c51a35`; 114 discovered / 102 PASS / 12 skips; HTTPS 37/37, proxy 19/19, roles 36/36 | LOCAL TECHNICAL PASS |
| P0.4 — CI & Regression | Jenkins PR-29 #1, source `8786e191955f6087ed0ca6f6ccf63251c7f5dc54`; 18 Lua suites/299 checks, Django 102 PASS/12 skips, CI negative contract 5/5 | TECHNICAL PASS theo revision lịch sử |
| P0.5 — Risk & Fault Handling | Rollback `1cce9d5`; `71eafdf7503d5af21cd541f63487eef492a2e5cc`; Jenkins PR-29 #6 SUCCESS, 8 successful/6 skipped/0 failed, 142 archived files | LOCAL + CI TECHNICAL PASS; báo cáo hiện ghi formal closure pending |
| P0.6 — WAF hardening | `266c6def33aa2bc17f8854211a156611010686bf` | Checkpoint detector/inspection/pipeline |
| P0.6 — Final source | `6dccf966b118353081a95253d1b25956aed1d27b`; 69 files (40 modified, 29 new), +7.251/−1.019 | Source push verified; SCOPED LOCAL TECHNICAL PASS tại checkpoint lịch sử; CI acceptance ở revision sau |
| LOCAL cuối P0.6 | Candidate `sha256:565033e94352cd0548b806809fd0d1caa72c53369d69207241a258107fa4f8c3`; final WAF, auth, upload, health PASS | LOCAL scope, không phải production |
| CI remediation #8 → #9 | `35707dd` parity FAIL; `9259a0c` runtime-aware runners, CI unit PASS nhưng Redis readiness FAIL | Hai lỗi test infrastructure, đã khắc phục tại #10 |
| P0.6 — CI acceptance #10 | `207da31863ec32f7344479b2f08429fd310b67ea`; 30 suites/32 invocations/699 cases, Django 119 PASS/12 skips, 52 preflight tests, fault lab 17/17, observability 12/12 | CI TECHNICAL PASS; 8 successful/6 conditional skips/0 failing |
| P0.6 — Artifact verification | `BuildArtifacts.zip`, 142 files; source/image identity, summary và raw evidence khớp; SHA-256 trong report mục 9.1 | ARTIFACT VERIFICATION PASS; docs v1.1/v2.5 đã có trên remote; owner acknowledgement vẫn cần xác nhận |
| P0.7.1 — Protocol và pilot | Protocol v0.5 `837e97c`; historical batch `20261204T065845Z-4e29ad6fc9484a2a`; 180 requests/arm gồm 60 warm-up + 120 measured | Technical pilot accepted; validity pending review; không dùng làm main baseline v2 |
| P0.7.2 — Detector evaluation | v1 144 rows TP40/TN80/FN24/FP0; v2 known regression 144/144, 324 mandatory executions; v2 holdout mới 120 rows TP48/TN60/FN12/FP0 | ACCEPTED WITH FINDINGS, contextual holdout; không blind/semantic independent |
| P0.7.2 — Image & live integration | LOCAL `a6bee403`; v2 image `00337adb9644…`; 47/47 parity, 208/208 Python, 5/5 live controls; original FAIL preserved | LOCAL TECHNICAL ACCEPTANCE; checkpoint pushed; residual review at P0.8 |
| P0.7.2 — App qualification | App static-v3; 222/222 parity, 357/357 HTTP, 34/34 browser with limitations, 224/224 local units | Scoped acceptance; FE-07 OPEN |
| P0.7.3 — E1 main | 18 runs, 9 matched pairs, 3780/3780 contract successes | ACCEPTED WITH LIMITATIONS; architecture overhead, not WAF-only cost |
| P0.7.4 — E2-L / E3-F | 450/450 benign successes; 270/270 E3-F accounted, 229 PASS / 41 LIMIT | SCOPED ACCEPTANCE; E3-F single repetition, nominal timing; mixed/repetitions deferred to P5 |
| P0.7.5 — Monitoring | 6 runs, 3 matched pairs, 1080/1080 successes | ACCEPTED WITH LIMITATIONS; external ON/OFF cost |
| P0.7.6 — Consolidation | [P0.7 Benchmark Acceptance](P0_7_RULE_BASED_SECURITY_BENCHMARK_ACCEPTANCE_2026-12-07.md); `b556444ef5eb50ae38e55a3c2ce2100d761cb9b0` | COMPLETE WITH LIMITATIONS; original evidence and contracts preserved |
| P1 — Main #10 / Gate E | `93342bf`; 1394 CI PASS/12 skips; 77/77 functional, 6/6 probes, 6/6 auth smoke; 30 isolated cases; observability and final snapshot | PASS WITH LIMITATIONS |
| P1 — Gate F | Actual RDS restore 13/13 model tables; Redis AOF 10/10, RDB 10/10; Jenkins rollback mock 7/7 | F.1–F.3 scoped PASS; F.4 DEFERRED; [P1 report](P1_PRODUCTION_ACCEPTANCE_2026-12-08.md) |

Các báo cáo nghiệm thu là nguồn chi tiết theo từng mốc, không cộng các bộ regression lặp lại thành số lượng tests độc lập. Hồ sơ P0.2 đã hợp nhất Security Correlator, P0.3 đã hợp nhất HTTP Method Inventory, P0.5 đã hợp nhất Risk Configuration Policy và HTTPS Fault Lab. Không tiếp tục tham chiếu các file độc lập đã được hợp nhất như thể chúng còn tồn tại.

### II.2. Những điều chưa được phép tuyên bố

- P0.6 CI PASS áp dụng cho PR head `207da318` (PR-29 #10); 30 suites/32 invocations gồm WAF 9 invocations, terminal/observer/privacy/runtime tests. Không suy ra full CI coverage của tất cả manual labs, real auth/upload, feature reference, privacy/lifecycle hoặc 12 Django opt-in skips. P0.8 xác minh lại coverage và evidence trên revision baseline cuối; không dùng SUCCESS lịch sử cho SHA khác.
- WAF v2 FPR quan sát 0/60, Recall 80% trên 120 contextual holdout rows (SQLi 90%, XSS 60%); cùng corpus v1 regression 144/144 nhưng không còn independent. Bốn diagnostic probes vẫn match. WAF-EVAL-02/03 OPEN; FE-01–04 REVIEW tại P0.8. Không suy rộng FPR=0 hoặc recall=100% sang production. E1 main, E2-L và E3-F P1 đã có measurements; không suy ra full E3/mixed effectiveness, verified temporal recovery, actual peer topology hoặc capacity.
- Native Nginx context (LOG-03) vẫn REVIEW; dữ liệu restricted audit không phải dữ liệu huấn luyện. Scheduler Ready sau final deployment chưa chứng minh chu kỳ mới hoặc vận hành dài hạn.
- Behavioral metrics là aggregate observations, không phải per-client windows hoặc model predictions. `feature_reference.py` kiểm chứng semantics trên synthetic fixtures, chưa có dataset thật.
- Correlator `verify()` vẫn fail-closed khi thiếu independent evidence/NAT assessment. Không dùng một WAF event, login failure hoặc ML score đơn lẻ làm quyền cấp ban dài hạn.
- Credentials từng được chia sẻ cần rotation có kiểm soát; chưa có chứng cứ hoàn tất. Không tuyên bố AWS/TLS/recovery production PASS từ các kết quả LOCAL. P1 đã có evidence riêng cho TLS/restore/monitoring; không suy rộng thành full AWS guardrails, actual rollback, full EC2 rebuild hoặc full RTO/RPO.

## III. GIAI ĐOẠN 1 — P0: HOÀN TẤT SECURITY BASELINE

**Mục tiêu:** chốt baseline rule-based đủ ổn định, bảo vệ các luồng hợp lệ và có số liệu đối chứng cho nghiên cứu ML. Ưu tiên kết thúc P0 đúng phạm vi, không kéo dài hardening vô hạn bằng tính năng tùy chọn.

| Mã | Nội dung | Trạng thái | Điều kiện còn lại |
|---|---|---|---|
| P0.1 | Authorization, profile/password, POST-only update | PASS | Giữ regression |
| P0.2 | Login HTTP contract, NAT-aware V3, authorized ban, correlator Shadow | FORMAL PASS LOCAL/SHADOW | Không mở rộng auto ban; production rollout riêng |
| P0.3 | CSRF, auth methods, session/logout, role/proxy | TECHNICAL PASS LOCAL | Giữ regression |
| P0.4 | Jenkins CI và fail-closed regression runner | TECHNICAL PASS; CI integration tái xác nhận tại #10 | CI mới tại revision P0.8; mock fail-closed 5/5 LOCAL |
| P0.5 | Risk, reputation, decay/TTL, fault guard, rollback | TECHNICAL PASS LOCAL + CI | Xác nhận hồ sơ nếu còn formal pending |
| P0.6 | WAF, privacy, telemetry | TECHNICAL PASS SCOPED LOCAL + CI; ARTIFACT PASS | Owner residual review (formal closure); docs v1.1 đã trên remote |
| **P0.7** | **Rule-Based Security Benchmark** | **SCOPED ACCEPTANCE WITH FINDINGS AND LIMITATIONS** | WP-D reduced scope closed; mixed/repeats/E4-B deferred P5, residuals tracked at P0.8 |
| **P0.8** | **Baseline Versioning & Acceptance** | **COMPLETE WITH LIMITATIONS** | Final CI #12, owner acceptance, config/image inventory, rollback documentation, media tree hygiene and research tag verified |
| **P0.9** | **Final Rule-Based Refinement** | **SCOPED TECHNICAL ACCEPTANCE** | PR-36 và develop #16 CI PASS; refined tag verified; docs/owner gate |

### III.1. P0.2 — Kiến trúc và ranh giới an toàn

POST `/doLogin/` → Gateway xác thực source → V3 `admit()` → Django authenticate → `finalize()` atomic → chỉ tạo session khi finalize success được xác nhận; internal headers bị loại khỏi client response. V3 dùng account/pair HMAC pseudonyms và bounded backoff, không khôi phục IP-only failed-login lockout. Khi Redis không xác nhận trạng thái liên quan, fail-closed theo contract. Final authentication E2E P0.6 tạm bật V3 và rollback `LOGIN_ACCOUNTING_ENABLED=False`.

Ban authority tách `ip_ban_authorizer.lua` → `ip_ban_issuer.lua` → `ip_blacklist.lua`; Redis `SET NX EX` lưu `ban:v2:ip:<ip>` TTL tối đa 300s và metadata; manual/legacy/V2 tách biệt. Correlator Shadow tối thiểu 8 requests / 3 windows 60s / 2 WAF classes trong 5 buckets, không chứng minh exploit thành công hoặc quyền ban. Synthetic ban E2E chứng minh persistence/enforcement/expiry, không phải production issuance.

**Nguồn chi tiết:** [P0.2 Security Acceptance](P0_2_SECURITY_ACCEPTANCE_2026-11-21.md), [P0.3 Security Acceptance](P0_3_SECURITY_ACCEPTANCE_2026-11-22.md).

### III.2. P0.5 — Risk, Reputation, Fault Handling & Observability

Risk request-scoped khác persistent reputation; strict config validation, bounded TTL và atomic CAS. Required controls fail-closed, optional controls degraded, dual rate limiter fallback và preserved block/limit. Báo cáo lịch sử: validator 15/15, LuaJIT 347/347, Redis live 67/67, fault lab 17/17, terminal 12/12, monitoring 6/6, Grafana 10/10 panels, rollback 13/13. Không cộng trùng checks, không coi số liệu này chạy lại tại P0.6.

**Nguồn chi tiết:** [P0.4 CI & Regression](P0_4_SECURITY_ACCEPTANCE_2026-11-22.md), [P0.5 Security Acceptance](P0_5_SECURITY_ACCEPTANCE_2026-11-27.md).

### III.3. P0.6 — WAF False Positives, Log Privacy & Telemetry

| Checkpoint | Bằng chứng chủ yếu | Kết luận |
|---|---|---|
| .1–.2 Audit & detector | 57 benign gates + 32 attacks; RED FP=8/FN=1 → GREEN FP=0/FN=0 | PASS regression; không independent test |
| .3 Inspection/pipeline | Normalization 18/18, safety 21/21, budget 11/11, multipart parser 21/21, auth coverage 17/17, reputation 8/8 | PASS contracts |
| .4.1–.3 Privacy/lifecycle | Managed logs, central event, Django privacy, rotation/pruning, scheduler smoke | LOCAL PASS; LOG-03 residual |
| .4.4 Terminal semantics | 40 Python, 242 LuaJIT, 9 terminal probes, 17 fault cases, 14 event requests/10 audit events, 3 live probes | Scoped PASS |
| .4.5 Behavioral | 13 reference, 8 verifier, 21 LuaJIT; 15 probes/13 in-scope; 3/3 live | Scoped PASS; 67 bounded label combinations, no per-client history |
| .4.6 Final review | Finding disposition, source/evidence review, residual risk register | Review complete; owner acceptance pending |
| .5 Final Integration | 197/197 mandatory WAF checks; 19/19 auth E2E; upload + cleanup PASS; image/health PASS | Final LOCAL PASS 01/12 |
| CI acceptance bổ sung | PR-29 #10: parity 30/30, 699/699 Gateway, 17/17 fault lab, 142 artifacts verified; 0 failing checks | Scoped CI PASS 02/12; chi tiết remediation/evidence tại report mục 9.1 |

**Source chính:** `6dccf966b118353081a95253d1b25956aed1d27b` push ngày 02/12; CI acceptance revision `207da318` sau runtime-aware integration và Redis readiness fixes. Source và test runners nằm trong repository; kết quả từng batch gắn đúng image/checkpoint. Build #10 [Console Output](https://jenkins-datn.duckdns.org/job/asg-multibranch/job/PR-29/10/console) và [Artifacts](https://jenkins-datn.duckdns.org/job/asg-multibranch/job/PR-29/10/artifact/) là evidence tại PR head, không phải production release. Full contract, confusion matrix, findings, runbook và residual risks được chuyển vào [P0.6 Security Acceptance](P0_6_SECURITY_ACCEPTANCE_2026-12-02.md). Behavioral Telemetry Contract version 1 nằm ở mục 8 của báo cáo đó; không nhân bản toàn bộ đặc tả trong kế hoạch.

**Kế thừa sang ML:** Security JSON v3 phân biệt actual enforcement/HTTP outcome và risk `final/partial/not_evaluated/unavailable`; observer độc lập access logs với six pipelines; missing không bằng zero; V3 login outcomes không suy ra từ HTTP 403; không dùng policy/risk/WAF làm ground truth. Per-client collector và windows thật thuộc P2.

### III.4. P0.7 — Rule-Based Security Benchmark (SCOPED ACCEPTANCE)

Mục đích là đo chất lượng Rule-Based reference, không điều chỉnh detector bằng
chính test set. Nguồn chi tiết duy nhất: [P0.7 Benchmark Acceptance](P0_7_RULE_BASED_SECURITY_BENCHMARK_ACCEPTANCE_2026-12-07.md). Các historical reports,
per-run identities và manifests truy vết tại `a9db30f7aa22fe94f527ab7b1c746b6bbced49cb`; cleanup tại `b556444ef5eb50ae38e55a3c2ce2100d761cb9b0`.
Giữ chín technical contracts và delivery manifests dưới `tests/benchmark/manifests/`.
Raw evidence, credentials, private keys và dữ liệu nhạy cảm lưu ngoài Git.

| Bước | Trạng thái và kết quả | Giới hạn/gate còn lại |
|---|---|---|
| P0.7.1 — Protocol/environment | COMPLETED technical scope; guarded pilot và isolation | Pilot không phải main; giữ safety contract |
| P0.7.2 — WAF/App | ACCEPTED WITH FINDINGS; independent recall 80%, FP 0/60; 324 regressions, 5/5 live controls; v3 qualification | WAF-EVAL-02/03, FE-01–04/07, LOG-03; không production acceptance |
| P0.7.3 — Performance | ACCEPTED WITH LIMITATIONS; 18 runs, 9 pairs, 3780/3780 successes | Architecture-level overhead; không saturation/SLA |
| P0.7.4 — Security under load | SCOPED ACCEPTANCE; E2-L 450/450, E3-F 270/270 accounting | E3-F P1 only; 19.44% abnormal mitigation, 10% recovery rejection; nominal timing |
| P0.7.5 — Observability | ACCEPTED WITH LIMITATIONS; 3 ON/OFF pairs, 1080/1080 successes | Incremental treatment cost; not isolated observer cost |
| P0.7.6 — Consolidation | COMPLETE WITH LIMITATIONS | Một report chính; residuals transferred to P0.8/P5 |

**WP-D scope decision (07/12/2026):** Owner xác nhận phạm vi nghiệm thu thu hẹp
khi áp dụng bản cập nhật. E3-F repetitions 2/3, E3-M-S/D và E4-B chuyển sang P5;
E3-M-D phụ thuộc actual distinct-peer qualification. E4-L optional, chưa có
live evaluation riêng; E5 kế thừa 17/17 historical HTTPS Fault Lab, không chứng
minh recovery under load hay ML fallback. Full cross-source clock, temporal
recovery, topology, producer provenance và repeatability vẫn chưa xác minh.
Không thay đổi historical INCOMPLETE/pending_review/workload_authorized flags.
Không cấp quyền chạy workload mới, không chỉnh thresholds để đạt PASS.

**Research handoff:** E3-F là một bounded policy observation, không phải DDoS
capacity test hoặc training dataset. P5 cần matched Rule-Based B / C0 / C1 với
cùng workload, seed, actual topology, fixture và resources; không so kết quả mixed
với E3-F nối tiếp phases như cùng treatment. Ground truth độc lập; không dùng
risk score, WAF decisions hoặc HTTP status làm nhãn ML. Missing không bằng zero.

**Gate P0.7:** Scoped local acceptance, không đồng nghĩa full original experimental
matrix, final CI, production acceptance hoặc Baseline Ready. Owner residual review
và exact revision acceptance thuộc P0.8. Không rerun accepted experiments vì docs.

### III.5. P0.8 — Baseline Versioning & Acceptance

| Bước | Công việc | Điều kiện đóng |
|---|---|---|
| P0.8.1 | COMPLETE: 30 Lua suites/32 invocations; 563 benchmark + 13 feature reference Python tests trong CI; 13 JS checks manual PASS | Giữ 12 Django opt-in skips và manual live labs; không chạy live benchmark trong Jenkins |
| P0.8.2 | PASS tại `ba57696`/PR-29 #12: 1394 PASS, 12 skips; Fault Lab 17/17, observability 12/12, 142 artifacts reviewed | #11 là historical evidence; không chuyển PASS sang SHA khác |
| P0.8.3 | ACCEPTED WITH LIMITATIONS: config, image inventory, rollback documentation, owner scope trailer, 0 tracked media in candidate tree | Restore, historical privacy, production provenance/rotation chưa được chứng minh |
| P0.8.4 | COMPLETE: annotated research tag `v0.1.0-rule-based-baseline` tại `ba57696354ac9f9d9f25cf680b00e4bc886c5615`; #12 verified | Feature source freeze; merge/deploy theo gate riêng |

### III.6. Điều kiện đóng Baseline Ready

- [x] P0.1–P0.6 có hồ sơ và owner xác nhận các giới hạn; P0.7 benchmark có evidence.
- [x] Không còn security regression nghiêm trọng trong các contract được nghiệm thu; NAT-aware ban boundaries được bảo toàn.
- [x] CI mới trên revision được chốt; logs/artifacts và skip reasons rõ, không cộng trùng test counts.
- [x] Source SHA, config không chứa secret, image identity, benchmark protocol và baseline tag được versioned.
- [x] Legitimate burst và scoped dependency failure có evidence; E3 shared/distinct peer, repetitions và clock proof deferred P5 theo owner scope decision. Không coi deferred cells là PASS; HTTP status/risk không bị gán trực tiếp thành attack label.
- [x] Native log residual, retention, observation coverage và missingness có disposition rõ trước P2.

Research scope only: các ô trên xác nhận evidence và disposition theo phạm vi đã duyệt; không xác nhận production restore, full attack effectiveness hoặc deferred experiments đã PASS.

### III.7. P0.9 — Final Rule-Based Refinement & Research Acceptance

P0.9 giữ nguyên frozen baseline v0.1.0; không thay thế số liệu benchmark lịch sử.
Nguồn tổng hợp: [P0.9 Research Acceptance](P0_9_RESEARCH_ACCEPTANCE_2026-12-10.md).
Các checkpoint P0.9.1–P0.9.6 có scoped acceptance; develop #16 CI PASS.
Tag `v0.2.0-rule-based-refined` đã được xác minh trỏ đúng `70875e7`; P0.9.7 còn hồ sơ/owner gate.

Risk Engine hiện request-scoped, không ghi persistent IP reputation. Temporal
decay và contextual candidate scoring là research contracts, chưa enforce.
Giữ WAF residual findings, harness root cause, NAT/ban authorization, runtime
scope và Jenkins maintenance limitations trong hồ sơ.

## IV. GIAI ĐOẠN 2 — P1: AWS VẬN HÀNH & KHẢ NĂNG PHỤC HỒI

**Trạng thái 08/12/2026:** COMPLETE WITH FINDINGS AND LIMITATIONS — RESEARCH SCOPE.
Chi tiết: [P1 Production Acceptance](P1_PRODUCTION_ACCEPTANCE_2026-12-08.md).
Production Main #10 `93342bfb6fecec50257853e948510ce1835b60d7` đã qua Gate E;
Gate F.1–F.3 được nghiệm thu có giới hạn. Không đồng nhất release Production và
frozen research baseline `ba57696354ac9f9d9f25cf680b00e4bc886c5615`.

| Hạng mục | Bằng chứng / trạng thái | Giới hạn / việc còn lại |
|---|---|---|
| P1.1 AWS & Security Guardrails | PARTIAL; sampled TLS, private bindings, S3 media | IAM/MFA/SG/budgets, credential rotation, S3 IAM chưa nghiệm thu đầy đủ |
| P1.2 Runtime/Observability | Gate E PASS WITH LIMITATIONS; 77/77 functional, 6/6 gateway probes, 6/6 auth smoke, 30 isolated cases; 45 series, 281 records, Grafana/Telegram | Sampled only; không phải capacity test; không suy ra ground truth |
| P1.3 Database Recovery | Actual isolated RDS restore; 13/13 tables, 37 migrations, 599s ready / 754.4s verified | Không cutover, chưa đo full RTO/RPO; cleanup user-confirmed |
| P1.4 Jenkins Rollback | Previous source/images/env available, zero migration file delta, consistent history, 7/7 mock cases | Không actual rollback; RBK-01–06 vẫn mở |
| P1.5 Redis Persistence & Recovery | AOF lab 10/10; Production RDB backup/readback 10/10 | Không crash recovery/full key equivalence; backup cùng EC2 |
| P1.6 EC2 Rebuild / Production Release | Main #10 source/images verified; Login Accounting v3 enabled; Grafana manual import | Full rebuild/off-host EBS/Grafana recovery DEFERRED; không đánh dấu PASS |

**Scope decision:** Chủ dự án dừng mở rộng kiểm thử hạ tầng để tập trung Layer 7 + ML.
F.4 deferred; F.5 tổng hợp trong báo cáo P1. Không cần redeploy chỉ vì thay đổi
`.env.example`/tài liệu/dashboard import. Giữ các residuals P0/P1 và xử lý sớm
nếu phát hiện rủi ro credentials hoặc lỗ hổng nghiêm trọng. P1 không chặn P2.

**Handoff P2:** dùng telemetry contract và controlled workloads để thiết kế dataset;
không lấy raw restricted/native logs, aggregate counters hoặc rule decisions làm
per-client ground truth. Giữ workflow `feature → develop → main` và các gate
Dataset Ready, Model Ready, Hybrid Ready, Research Validated.

## V. GIAI ĐOẠN 3 — P2 + P3 + P4: MACHINE LEARNING & ADAPTIVE SECURITY

### V.1. Định nghĩa đóng góp kỹ thuật (điểm mới của bản 2.0)

**Bắt buộc:** (a) mô hình ML thực sự huấn luyện từ feature L7, (b) ảnh hưởng của ML tới quyết định được đo, (c) **Adaptive Decision** điều chỉnh trạng thái hoặc mức giảm thiểu theo hành vi/risk history có kiểm thử. **Không bắt buộc** triển khai adaptive global threshold tự chỉnh mỗi 60 giây hoặc triển khai Z-score như một service production riêng.

**Adaptive ≠ chỉ có Risk Score tĩnh.** Cần chỉ ra trạng thái thay đổi theo chuỗi cửa sổ quan sát hoặc mức tin cậy ML, điều kiện tăng/giảm mức mitigation, giới hạn thời gian và khả năng phục hồi. **Z-score** là thống kê anomaly baseline để so sánh/giải thích; không được gọi là mô hình ML được huấn luyện nếu không có quy trình ML tương ứng.

**Kiến trúc đích (chưa phải trạng thái đã chạy):**

```text
Client / HTTP traffic
    → OpenResty (WAF/JWT/RateLimit/BruteForce/Blacklist)
    → Bounded per-client collector + window features (10s/60s)
    → ML inference (async / cached score; internal only)
    → Rule evidence + ML score + bounded behavioral history
    → Adaptive Decision Policy (guardrails/hysteresis/TTL)
    → ALLOW / LIMIT / TEMPORARY BLOCK
    ↖ audit/feedback/decay | ML failure → Rule-Based fallback
```

### V.2. P2 — Dataset & Feature Engineering

**Đầu bài ưu tiên:** HTTP Flood lớp 7, phân biệt `normal`/`attack`, legitimate burst là nhóm kiểm chứng riêng. Bot-like behavior và login abuse bổ sung theo khả năng thu dữ liệu. Không coi SQLi/XSS regression corpus là toàn bộ dataset ML hành vi.

**Nguồn contract chính thức:** mục 8 của [P0.6 Security Acceptance](P0_6_SECURITY_ACCEPTANCE_2026-12-02.md) — Behavioral Telemetry and Feature Contract v1. Tại baseline P0.9, live observer chỉ có aggregate metrics. Reference hiện nằm tại `ml/behavioral/feature_reference.py`, vẫn dùng observations thuộc một group được caller xác nhận.

**Checkpoint sau P2.2:** tách ba Python reference modules sang `ml/behavioral/`; giữ tests tại `tests/behavioral/` và runtime labs tại `tests/gateway_fault_lab/`. Giữ nguyên feature schema, Lua enforcement và lịch sử nghiệm thu P0/P1. P2.2 đã scoped technical acceptance; P2.3–P2.5 và final CI vẫn chưa nghiệm thu.

**Checkpoint Hybrid Dataset Strategy (15/12/2026):**

- Public Dataset qualification and exploratory feature engineering completed
  with documented limitations.
- CICIDS2017 Friday: 149,676 HTTP request candidates and 1,667 exploratory
  behavioral windows; not admitted for official training.
- CSE-CIC-IDS2018 selected captures: acquisition and HTTP content qualification
  completed; independent dataset admission not achieved.
- Hybrid strategy selected: internal ASG observations as the primary candidate
  dataset, public sources as complementary research evidence.
- Preserve behavioral-v1, mandatory Rule-Based controls and independent
  ground-truth requirements.
- Next: Internal Dataset Readiness, source qualification, formal feature
  engineering, independent split and P2 final acceptance.

Protocol addendum: [P2 Hybrid Dataset Protocol](P2_HYBRID_DATASET_PROTOCOL_ADDENDUM.md).

Dataset Ready: NOT ACHIEVED.

| Nhóm | Công việc | Điều kiện bàn giao |
|---|---|---|
| P2.1 Dataset Protocol | Định nghĩa controlled workloads và ground truth độc lập; chọn public dataset có quyền sử dụng nếu schema tương thích; không mặc định phải có public dataset | Dataset card, nhãn, source/seed/time/group, privacy review |
| P2.2 Collector & Grouping | Thiết kế canonical peer hoặc verified session group, đánh giá NAT/shared-IP; keyed scoped rotating identifiers nếu cần, không plain hash IP; bounded state/TTL, max groups/entries, overflow, dedup, watermark, late events, backpressure và loss policy | Collector có quality/coverage contract, không raw identity xuất ra dataset |
| P2.3 Traffic Capture | Synthetic normal/legitimate burst/controlled HTTP Flood; bot/login abuse khi đủ điều kiện; tách arrival/completion event time và availability time; không lấy raw restricted/native logs | Versioned raw observations đã minimization, provenance và explicit missing/loss |
| P2.4 Window & Feature Extraction | Completed epoch-aligned half-open 10s/60s windows, online/offline parity với reference; không dùng current response, chỉ sử dụng events đã có trước prediction cutoff | 10-feature schema, tests boundary/null/ordering/late event, sample vectors |
| P2.5 Split & Version | Chia train/validation/test theo time/source/group độc lập, chống overlap window leakage; fit preprocessing chỉ trên train, chọn threshold trên validation | Versioned dataset, preprocessing scripts, hold-out untouched |
| P2.6 Statistical Comparator (optional) | Z-score baseline theo feature; test sigma=0, drift, calibration nếu có dữ liệu; không yêu cầu service production | Comparator offline nếu đủ thời gian |

**Mười features v1:** `requests_per_10s`, `requests_per_60s`, `avg_interarrival_ms`, `interarrival_std_ms`, `unique_uri_count`, `http_4xx_ratio`, `http_5xx_ratio`, `avg_request_size`, `user_agent_change_count`, `login_failure_count`. `unique_uri_count` là distinct normalized-path tokens, không gồm query; interarrival std là population SD; request size là Nginx request length theo completion, không phải Content-Length; login failure chỉ từ sync-v3 assertion có provenance. Định nghĩa đầy đủ và missing-value policy nằm trong report mục 8.

Arrival và completion coverage độc lập; không biến `null` thành 0; zero chỉ dùng khi count có coverage được xác nhận. Nếu cần imputation ở P3, chính sách fit trên train và quality flags phải được versioned. Không dùng WAF action, risk score hoặc HTTP outcome của current request làm label/predictor. Không dùng aggregate scrape counts làm per-client vectors. Dữ liệu nhãn scenario do generator/control plane xác nhận; phân biệt event-time với thời điểm thật sự có dữ liệu trước inference. `BASELINE_MIN_SAMPLES=5`, Z=2/3/4 và risk +15/+35/+60 cũ chỉ là giả thuyết chưa hiệu chuẩn.

**Gate P2 — Dataset Ready:** collector bounded và có chất lượng được kiểm chứng, schema chung online/offline, dataset card/labels/rights, split chống leakage, đủ samples theo workload và test độc lập được khóa.

**Nghiệm thu ngày 18/12/2026 (ICT):** FDC-06 đạt `PASS_SCOPED`; P2 ghi
`BENIGN_NOVELTY_DATASET_READY` theo P2-IF-00 với 18 block train, 6 validation
và 29 locked test. P3 áp dụng nhánh Isolation Forest trong phạm vi benign.
Holdout giữ nguyên khóa cho đánh giá đã đăng ký. FDC-03 tiếp tục mở.
Dataset card và biên bản nghiệm thu nằm tại `D:/ASG-Benchmark/P2.3`. Digest
SHA-256 của biên bản FDC-06 là
`6ae535588b67a4b8152b7ac39c1920973636b75b9759dd19f3dc58fe8facc4b4`.

### V.3. P3 — ML Training, Calibration & Independent Evaluation

| Mức | Mô hình/việc | Mục tiêu |
|---|---|---|
| Bắt buộc | **Random Forest** (hoặc một supervised model tương đương nếu dataset đòi hỏi) | ML baseline dễ giải thích, có confusion matrix/feature importance |
| Nên có | **Isolation Forest** | Đối chứng anomaly detection không giám sát; đánh giá được ưu/nhược |
| Tùy thời gian | XGBoost, tối ưu sâu | Chỉ khi không đe dọa milestone tích hợp |
| Bắt buộc | Versioned preprocessing + model + schema + threshold | Train/validation/test tách độc lập, tái tạo được |

**Metrics:** Precision, Recall, F1, FPR = FP/(FP+TN), confusion matrix, PR-AUC khi phù hợp; xem riêng legitimate bursts. Chọn model/threshold trên validation, chỉ mở independent test một lần cho đánh giá chốt. **Block rate khác FPR** và không được dùng thay ground truth.

**Gate P3 — Model Ready:** Có ít nhất 1 model artifact + script training/evaluation + kết quả test độc lập + model version và feature schema.

### V.4. P4 — Hybrid + Adaptive Decision Engine (MVP bắt buộc)

**Phạm vi tối thiểu ưu tiên theo tên đề tài:**

1. **Inference Service nội bộ:** Có thể FastAPI/Flask, `/predict`, `/health`, feature schema validation, model version, timeout và tài nguyên giới hạn; không public trực tiếp.
2. **Lua integration:** OpenResty lưu/tải ML score theo traffic window qua Redis cache hoặc kênh nội bộ, ưu tiên không gọi blocking synchronous inference ở mọi request.
3. **Ba chế độ:** `off` = Rule-Based, `shadow` = ML chỉ quan sát, `enforce` = ML signal tham gia quyết định với guardrails.
4. **Adaptive Decision Policy:** kết hợp rule evidence, ML score và bounded
   behavioral history đã đủ điều kiện; hysteresis/cooldown/TTL để kiểm soát
   tăng/giảm mitigation. Không khôi phục persistent IP reputation hoặc cấp
   quyền ban từ score đơn lẻ. Threshold phải được hiệu chuẩn trên validation.
5. **Quy tắc an toàn:** WAF/JWT/CSRF bắt buộc vẫn độc lập; score ML đơn lẻ không được tạo blacklist dài hạn; Redis/ML timeout phải fallback có test; log decision kèm `model_version`, `policy_version`, lý do và độ trễ, không log PII.
6. **Optional nâng cao:** Adaptive Threshold Engine điều chỉnh global limit/block threshold dựa trên thống kê, **chỉ bổ sung nếu có nhãn/ước lượng FP đáng tin cậy, safe bounds, rollback và thời gian**. Không dùng `block_rate` làm FPR.

**Đặc điểm thích ứng có thể chứng minh:** (a) một IP từ allow sang limit/tạm block sau nhiều window bất thường; (b) sau thời gian và chuỗi window sạch, mức phạt suy giảm theo chính sách; (c) false alarm/legitimate burst ít bị phạt hơn chính sách tĩnh trong phép so sánh có kiểm soát. Các ví dụ là **tiêu chí cần thử**, không phải kết quả có sẵn.

**Gate P4 — Hybrid Ready:** Inference và schema khớp, `off/shadow/enforce` test PASS, score đi vào Gateway, thích ứng có log trạng thái, ML outage fallback, load/latency được đo; bản triển khai demo được xác nhận.

### V.5. Cấu hình môi trường và feature flags

Giữ các nhóm `ADAPTIVE_*`/`BASELINE_*` theo định hướng đồ án và quản lý chúng như cấu hình dự kiến nếu chưa có implementation được xác nhận. Không bật enforcement hoặc tuyên bố chức năng hoạt động chỉ vì biến tồn tại. Tách config hiện hành và experimental, có strict validation/defaults, owner review và rollout/rollback khi P4 triển khai; không xóa biến theo suy đoán.

Giữ `RISK_LIMIT_THRESHOLD=50`, `RISK_BLOCK_THRESHOLD=80` làm tham chiếu legacy
trước hiệu chuẩn. `RISK_DECAY_ENABLED` và `RISK_DECAY_FACTOR` chỉ còn tương thích
release cũ; không được Risk Engine request-scoped sử dụng. Temporal decay mới
chỉ áp dụng cho history đã đủ điều kiện ở P2/P4. Không đổi config đối chứng
ngoài treatment được định nghĩa. `ML_MODE`, `ADAPTIVE_POLICY_ENABLED`,
`MODEL_VERSION` chỉ là đề xuất tới khi có implementation/test/docs.

## VI. GIAI ĐOẠN 4 — P5: THỰC NGHIỆM, ĐÁNH GIÁ VÀ BÁO CÁO

### VI.1. Thiết kế nghiên cứu E1–E5 (kế thừa tài liệu gốc)

| Mã | Kịch bản | Mục tiêu |
|---|---|---|
| E1 | Normal HTTP traffic | Đo overhead, false positives trên traffic hợp lệ |
| E2 | Legitimate bursts | Chứng minh không đánh đồng burst với HTTP Flood |
| E3 | HTTP Flood trong lab cô lập | Đánh giá detection/mitigation của Rule vs ML/Adaptive |
| E4 | Bot-like behavior / scripted login abuse | Đánh giá khả năng mở rộng sang hành vi L7 bất thường |
| E5 | Redis/ML timeout, restart, recovery | Kiểm tra độ tin cậy fallback và phục hồi |

**P5 carry-over từ P0.7:** E3-F repetitions còn lại, mixed shared/distinct peer và E4-B chưa được thực nghiệm. Đưa vào kế hoạch qualification/đối chứng P5; E4-L optional. Giữ guardrails và owner authorization riêng; không mặc định mọi cell đã sẵn sàng chạy.

### VI.2. Cấu hình đối chứng và phép kiểm tra đóng góp Adaptive

Giữ khung **A–D** từ kế hoạch gốc, **tách cấu hình C thành hai biến thể để kiểm định RQ2**:

| Nhóm | Cấu hình | Mục đích |
|---|---|---|
| A | Django backend trực tiếp trong lab cô lập, không Gateway | Baseline hiệu năng backend |
| B | OpenResty Rule-Based Gateway (ML off) | Baseline bảo mật & hiệu năng |
| C0 | Rule-Based + ML **fusion tĩnh** (không điều chỉnh theo lịch sử/window) | Đo giá trị ML tách biệt với Adaptive |
| C1 | Rule-Based + ML + **Adaptive Decision** | Đo đóng góp riêng của tính thích ứng |
| D | Như C1 nhưng ML service không khả dụng | Fallback/reliability |
| Optional | B1: Rule-Based + behavioral adaptive policy, ML off | Tách giá trị ML khỏi adaptation không dùng ML nếu đủ thời gian |
| Optional | Z-score statistical comparator trên cùng dataset | So sánh thống kê đơn giản với ML |

Không coi các cấu hình C0/C1 là thay đổi mục tiêu gốc: chúng là *ablation* bên trong mục C. Mọi phép so sánh phải dùng workload/seed/hardware tương đương, nhiều lần chạy và đo biến thiên. Phân biệt metric ở **đơn vị traffic window (ML classification)** với **đơn vị HTTP request (gateway decision)**.

### VI.3. Metric và biểu đồ bắt buộc

| Nhóm | Metric chính |
|---|---|
| Detection | Precision, Recall, F1, FPR, PR-AUC và confusion matrix |
| Performance | RPS, p50/p95/p99 HTTP latency, gateway overhead |
| Resources | CPU/RAM, Redis memory/ops, service resources |
| ML | inference latency, timeout rate, feature freshness, cache hit rate |
| Adaptive | detection delay, mitigation delay, recovery time, số lần policy chuyển trạng thái |
| Reliability | fail-safe/fallback success, HTTP error rate, recovery duration |
| Practicality | chi phí vận hành bổ sung, mức phức tạp tích hợp |

**Điều kiện đóng P5 — Research Validated:** Có raw measurements, script và cấu hình tái lập; đánh giá ML test độc lập, bảng đối chiếu A–D/C0–C1, phân tích kết quả không cải thiện, privacy review, báo cáo các chương 1–5, slide và demo (không sử dụng số liệu minh họa làm kết quả thật).

## VII. LỊCH ƯU TIÊN ĐẾN 31/12/2026

Lịch mục tiêu theo thời hạn chủ dự án; acceptance gate quyết định chuyển bước.
Không chạy lại kiểm thử chỉ để cập nhật tài liệu.

| Khoảng thời gian | Critical path | Việc song song | Mốc đầu ra |
|---|---|---|---|
| 10/12 | P0.9.7 docs; refined tag verified | Jenkins maintenance riêng | Refined Baseline Ready sau docs/owner gate |
| 11–16/12 | P2 protocol, collector, features, dataset split | Privacy/coverage | Dataset Ready |
| 17–21/12 | P3 một supervised model, validation, independent test | Model documentation | Model Ready |
| 22–26/12 | P4 inference, off/shadow/enforce, adaptation và fallback | P5 workload preparation | Hybrid Ready trong lab |
| 27–30/12 | P5 đối chứng A/B/C0/C1/D, đo và phân tích | Luận văn, slide, demo | Research Validated nếu đủ evidence |
| 31/12 | Dự phòng, hoàn thiện hồ sơ | Không thêm tính năng | Chốt phạm vi thực tế |

Nếu trễ: bỏ XGBoost trước → bỏ Z-score production (giữ offline nếu có) → bỏ global adaptive threshold auto-tuning → giảm phạm vi AWS rebuild không cần thiết. Không bỏ independent test, ML model thật, adaptive state transitions, fallback, Rule-Based benchmark và C0/C1 ablation. Không dùng ngày dự kiến thay cho acceptance gate.

## VIII. QUẢN TRỊ THAY ĐỔI, BẰNG CHỨNG VÀ WORKFLOW

### VIII.1. Quy tắc thực hiện

- GitHub chỉ đọc/review; chủ dự án tự chỉnh sửa, kiểm thử, commit và merge theo workflow `feature → develop → main`. Không force push hoặc release từ feature branch ngoài gate.
- File mới chuẩn hóa UTF-8/LF, formatting nhất quán, có mô tả chức năng; file hiện có ghi path/vị trí/before-after/lý do/impact hoặc cung cấp full replacement đã review. Giữ Coding Standards và Vertical Spacing Standards đã thống nhất.
- Mỗi checkpoint lưu source SHA, image identity, ngày, lệnh, môi trường, expected/observed, PASS/FAIL và giới hạn. Không cộng lặp số tests, không suy rộng LOCAL sang production.
- Tách code commit và documentation commit nếu phù hợp; report nghiệm thu là nguồn chi tiết duy nhất, kế hoạch là nguồn tiến độ/lộ trình. Không xóa file đã hợp nhất trước khi kiểm tra references; giữ lịch sử Git.
- Không lưu secret, `.env` thật, raw logs, patient data, private keys, database dump hoặc artifacts chưa giảm dữ liệu nhạy cảm vào Git. Dùng synthetic fixtures trong lab.
- Kiểm thử tinh gọn: không rebuild/recreate khi không cần; kiểm tra candidate identity, tránh scheduler/lifecycle đồng thời, xác nhận rollback/cleanup. Không tự xóa persistent lock hoặc che dấu REVIEW.

### VIII.2. Evidence organization (đề xuất, không khẳng định các thư mục đã tồn tại)

```text
docs/
  Ke_hoach_tong_the_ASG_ML.md
  P0_2_SECURITY_ACCEPTANCE_2026-11-21.md
  P0_3_SECURITY_ACCEPTANCE_2026-11-22.md
  P0_4_SECURITY_ACCEPTANCE_2026-11-22.md
  P0_5_SECURITY_ACCEPTANCE_2026-11-27.md
  P0_6_SECURITY_ACCEPTANCE_2026-12-02.md
  P0_7_RULE_BASED_SECURITY_BENCHMARK_ACCEPTANCE_2026-12-07.md
  evidence/   # chỉ evidence đã giảm dữ liệu nhạy cảm và được duyệt
    p0/rule-based-baseline/
    p1/operations-recovery/
    p2/dataset-card-and-schema/
    p3/ml-training-and-evaluation/
    p4/hybrid-shadow-enforce-fallback/
    p5/experiments-A-B-C0-C1-D/
```

Bản gốc của logs/artifacts được lưu theo quyền truy cập và retention phù hợp ngoài source nếu chứa dữ liệu nhạy cảm. Mỗi evidence bundle ghi version, input, output, environment, reproducibility và provenance. Không giả định GitHub đã lưu toàn bộ output LOCAL.

### VIII.3. Bảng hành động lịch sử trước P2-IF-00

Các bước triển khai tiếp theo nằm trong mục Lộ trình triển khai P2–P5 theo
Isolation Forest ở đầu tài liệu.

| Ưu tiên | Hành động | Trạng thái/đầu ra |
|---|---|---|
| Ngay | Hoàn tất P0.9.7; sau đó P2.1 protocol, ground truth và privacy | NEXT sau docs/owner gate; chưa capture/training khi contract chưa duyệt |
| Tiếp theo | P2 collector, feature schema, missingness và group/time split | PLANNED; không đưa raw native logs hoặc restricted archives vào ML |
| Sau đó | P2 Dataset Ready gates → P3 model training/evaluation | PLANNED; không dùng locked holdout để tuning |
| Khi thực sự cần | P1 residual guardrails hoặc incident remediation | DEFERRED/PARTIAL; không mở thêm infrastructure gates trước P2; ưu tiên nếu có critical exposure |
| Khi Dataset Ready | P3 model training/validation/test | PLANNED |
| Khi Model Ready | P4 hybrid/adaptive policy + fallback | PLANNED |
| Khi Hybrid Ready | P5 matched experiments, deferred E3/E4 scope và luận văn | PLANNED; actual peer and safety qualification riêng |

## IX. NGUỒN TÀI LIỆU VÀ NHẬT KÝ CẬP NHẬT

**3.4** Bổ sung kế hoạch P6–P10 sau rà soát, chưa thay đổi trạng thái nghiệm thu P0–P5.

**Nguồn:** Kế hoạch gốc 4 giai đoạn ngày 29/10/2026, các báo cáo P0.2–P0.6 và review GitHub read-only; nguồn lịch sử v2.5 tại blob `abf44edb76808c72eead64be9b93d1f097bf13ea` đã đối chiếu với remote `ed1533a` ngày 04/12. V2.6 bổ sung protocol/pilot v1 và [P0.7.2 historical report](https://github.com/NTNguyen055/Adaptive-Security-Gateway/blob/a9db30f7aa22fe94f527ab7b1c746b6bbced49cb/docs/P0_7_WAF_EVALUATION_ACCEPTANCE_2026-12-04.md) theo terminal outputs LOCAL ngày 04/12. Chi tiết corpus, metrics, source/image/evaluator fingerprints, findings và giới hạn nằm trong report; không nhân bản đầy đủ contract. Các kết quả lịch sử không phải bằng chứng mới của production hoặc CI revision khác. V2.7 đồng bộ [P0.7 Benchmark Acceptance](P0_7_RULE_BASED_SECURITY_BENCHMARK_ACCEPTANCE_2026-12-07.md) và WP-D scope decision; P0.8.1 bắt đầu.

| Phiên bản | Ngày | Thay đổi |
|---|---|---|
| v2.0 | 18/11/2026 | Điều chỉnh 4 giai đoạn/6 workstreams, P0.1/P0.2.1 PASS; Adaptive MVP có state và C0/C1 đối chứng; Z-score optional |
| v2.1 | 21/11/2026 | P0.2 NAT-aware/authorized ban/correlator Shadow; source `4e7b350`, giới hạn automatic issuance |
| v2.2 | 22/11/2026 | P0.3 local technical acceptance; source `b510488`, docs `7c51a35`, HTTP/CSRF/role/proxy evidence |
| v2.3 | 27/11/2026 | P0.5 Risk, Fault Handling và Jenkins PR-29 #6; source `71eafdf`, rollback `1cce9d5`; hồ sơ formal closure pending |
| v2.4 | 02/12/2026 | P0.6 final LOCAL PASS; remote `6dccf96` verified; hợp nhất Behavioral Telemetry Contract vào report riêng; đồng bộ P0.2–P0.6 states và bỏ references tới docs đã hợp nhất; cụ thể hóa P0.7/P0.8 và P2 collector; lập lại lịch 5 tuần theo tiến độ hiện tại |
| v2.5 | 02/12/2026 | Chốt scoped LOCAL + CI Technical Acceptance và artifact verification của P0.6 tại `207da318`/PR-29 #10; đồng bộ 30 suites/32 invocations/699 cases, fault lab 17/17, 142 artifacts; giữ formal closure/LOG-03 residual; P0.7.1 READY/NEXT, cập nhật P0.8 và giữ lịch 5 tuần |
| v2.6 | 04/12/2026 | Cập nhật protocol/pilot v1, P0.7.2 LOCAL technical acceptance WITH FINDINGS, remediation/holdout, live corrected acceptance và predecessor v2; chuyển NEXT sang P0.7.3 preparation, giữ authorization gate và lịch 5 tuần |
| v2.7 | 07/12/2026 | P0.7 unified report và cleanup; scoped closure E3-F, deferred mixed/repeats/E4-B sang P5; P0.8.1 IN PROGRESS, giữ final CI/residual/version gates |
| v2.8 | 07/12/2026 | Jenkins #11 scoped CI/artifact PASS; Development config/image inventory, media index remediation, rollback and residual review; final candidate CI/owner/tag gates OPEN |
| v2.9 | 07/12/2026 | Final Jenkins #12/artifacts PASS, owner acceptance and research tag verified; P0 scoped closure, P2.1 NEXT; P1/P5 residual gates retained |
| v3.0 | 08/12/2026 | Main #10/Gate E verified, RDS/Redis/rollback scoped qualification; F.4 deferred theo scope decision; P1 research-scope closure và P2.1 NEXT; giữ P0–P5/RQ1–RQ3/A–D-C0/C1 contract |
| v3.1 | 10/12/2026 | P0.9 scoped technical acceptance, PR #36, develop #16, refined tag verified; lịch đến 31/12; bỏ persistent IP reputation khỏi kiến trúc đích |
| v3.2 | 19/12/2026 | Đồng bộ trạng thái nghiệm thu P2 (`P2_DATASET_ACCEPTANCE.md`), P3 Model v3 & FDC-03 `PASS_SCOPED` (`P3_ML_MODEL_ACCEPTANCE.md`), P4 `HYBRID_READY` (`P4_HYBRID_ADAPTIVE_ACCEPTANCE.md`), và P5 `RESEARCH_VALIDATED` (`P5_RESEARCH_ACCEPTANCE.md`) |
| v3.3 | 19/12/2026 | Hợp nhất P0 (`P0_RULE_BASED_ACCEPTANCE.md`), đồng bộ đầy đủ các protocol/addendum vào `P2_DATASET_ACCEPTANCE.md`; bổ sung giai đoạn tiếp theo trên nhánh `feature/ml-dev-prod-integration` (tích hợp & kiểm thử ML v3 trên website local `docker-compose.dev.yml` và chuẩn bị triển khai `SHADOW` trên AWS Production `docker-compose.yml`) |

**Quyết định hiện tại (19/12/2026):** Toàn bộ **P0–P5** đã hoàn thành và nghiệm thu theo phạm vi nghiên cứu (`Docker Research Lab` cho P4/P5; `AWS` cho P1 Rule-Based). Các báo cáo hợp nhất chính thức gồm [P0](P0_RULE_BASED_ACCEPTANCE.md), [P1](P1_PRODUCTION_ACCEPTANCE_2026-12-08.md), [P2](P2_DATASET_ACCEPTANCE.md), [P3](P3_ML_MODEL_ACCEPTANCE.md), [P4](P4_HYBRID_ADAPTIVE_ACCEPTANCE.md) và [P5](P5_RESEARCH_ACCEPTANCE.md) (các báo cáo chi tiết `P0.2–P0.9` và `P2_*_PROTOCOL*` được giữ nguyên làm hồ sơ lịch sử).

### Giai đoạn tiếp theo (`feature/ml-dev-prod-integration`)
1. **Website Local (`docker-compose.dev.yml`):** Tích hợp service `ml-inference` (Model v3) vào `docker-compose.dev.yml`, kiểm thử trực tiếp các luồng nghiệp vụ thật của website (đăng nhập, đặt lịch khám, `/admin/`, static/media) ở cả chế độ `ML_MODE=shadow` và `ML_MODE=enforce`.
2. **Môi trường Production AWS (`docker-compose.yml`):** Bổ sung service `ml-inference` (mặc định `ML_MODE=${ML_MODE:-shadow}` để đảm bảo an toàn, không chặn nhầm người dùng thật), đóng gói và đẩy image `asg-ml-inference:v3` lên Docker Hub, triển khai và chạy smoke test kiểm chứng vận hành thực tế trên EC2.
3. **Hướng phát triển nâng cao (nếu kịp thời gian trước 31/12):** Thử nghiệm thu thập & kiểm định dữ liệu tấn công trên live ASG (đủ 10 đặc trưng `behavioral-v1`, ≤ 256 req/block) trong lab cô lập để phát triển Model v4.

## X. Kế hoạch bổ sung P6–P10 sau rà soát nghiên cứu

**Trạng thái chung — Đã thống nhất kế hoạch, chưa triển khai.** Ưu tiên hiện tại là thuyết trình thử bằng kết quả P0–P5. Chỉ khởi động P6 khi sinh viên yêu cầu tiếp tục. Lịch cũ ở mục VII là mốc lịch sử. Chưa ấn định ngày cho các giai đoạn mới. Bản trình bày thử không phải nghiệm thu P10.

Giữ nguyên mã phiên bản, số liệu, mô hình v3 và biên bản P0–P5. Phân biệt kết quả đã đo với giả thuyết cần xác minh. Mỗi đợt mới lưu riêng phiên bản mã, cấu hình, nguồn dữ liệu, tiêu chí đã chốt, kết quả thô và sai lệch so với kế hoạch. Giữ SHADOW trên AWS. Các thử nghiệm có thực thi chính sách chỉ diễn ra trong môi trường nghiên cứu cô lập.

| Thứ tự | Phụ thuộc | Câu hỏi quyết định | Sản phẩm dự kiến |
|---|---|---|---|
| P6 | Được yêu cầu khởi động | Có thể diễn giải đúng các phép đo chưa? | Biên bản kiểm chứng và giao thức đo |
| P7 | P6 xác nhận phương pháp | ML bổ sung gì so với đếm yêu cầu? | Bộ dữ liệu phân tách và bảng đóng góp |
| P8 | P7 có đối chứng | Cách điều chỉnh nào giảm can thiệp nhầm? | Cấu hình ứng viên đã khóa hoặc quyết định giữ v3 |
| P9 | P8 chốt ứng viên | Kết quả có lặp lại trên dữ liệu độc lập? | Kết quả xác nhận và độ bất định |
| P10 | P9 chốt số liệu | Mỗi kết luận dựa vào bằng chứng nào? | Hồ sơ học thuật và tài liệu bảo vệ |

### P6. Kiểm chứng phương pháp và tính đúng đắn (ưu tiên cao nhất)

- [ ] **P6.1 (R01)** Đối chiếu đề cương với chương 1, 3, 4, 5. Giữ riêng H1 gốc về F1/FPR và H2 gốc về độ trễ/thông lượng. Ánh xạ sang RQ1–RQ3 và H1–H3 mới, ghi lý do, thời điểm thay đổi và phần cần xác nhận với GVHD. A gần B1, B gần B2, C1 gần B4. C0 vẫn có luật, chưa thay thế B3. D kiểm tra sự cố.
- [ ] **P6.2 (R02)** Đối chiếu ml_adaptive_hook.lua, ml_inference_client.lua và adaptive_policy.lua. Phân biệt yêu cầu, dự đoán mới và cửa sổ độc lập. Kiểm tra đọc lại cùng dự đoán, kết quả hết hạn, trạng thái bình thường, cooldown, TTL, SHADOW và dự phòng. Lưu diễn tiến bộ đếm và quyết định kỳ vọng/thực tế trước khi kết luận về ngưỡng 1/2 và 2/4.
- [ ] **P6.3 (R03)** Dùng cùng chuỗi sự kiện có mốc thời gian để so sánh bốn đầu vào trực tuyến và ngoại tuyến tại cùng thời điểm. Kiểm tra biên 10/60 giây, giá trị thiếu, lịch sử ngắn và thời điểm có phản hồi. Tách kiểm chứng đặc trưng khỏi đối chiếu 58/58 điểm mô hình.
- [ ] **P6.4 (R04, R05, R10)** Tách thí nghiệm độc lập khỏi chuỗi liên tục. Đối chiếu trạng thái đầu kỳ, nhật ký luật, dự đoán, nguồn HTTP 403/429 và kết quả nghiệp vụ. Điều tra riêng E1 và E2, gồm 0/12 yêu cầu hợp lệ được phục vụ ở C1 trong E2. Rà soát cách tính p95/p99, lỗi kết nối và mẫu số.
- [ ] **P6.5 (R19)** Tổng hợp WAF, giới hạn tốc độ, xác thực, đăng nhập và GeoIP theo từng hợp đồng kiểm thử. Ghi rõ phạm vi và phần chuyển tiếp từ P0, không cộng các tập trùng nhau.

**Điều kiện chuyển bước:** Có bảng sai khác và mức ảnh hưởng, phân biệt kết quả dùng lại được với kết quả phải đo lại. Thống nhất đơn vị quan sát, tiêu chí chấp nhận và cách xử lý bất định trước khi mở dữ liệu mới. Nếu chưa xác định được ý nghĩa bộ đếm, chưa kết luận về số cửa sổ liên tiếp.

### P7. Dữ liệu bổ sung và đối chứng ML

- [ ] **P7.1 (R07, R11, R12)** Thu thập phiên hợp lệ có nhãn độc lập bằng tài khoản thử nghiệm, gồm đặt/hủy lịch, tìm kiếm, truy cập nhanh, dùng chung IP và tăng đột biến. Ghép nhóm theo tốc độ và thời lượng. Ghi nguồn, số phiên, số cửa sổ, tỷ lệ thiếu và độ bao phủ. Loại thông tin cá nhân.
- [ ] **P7.2 (R06, R18)** So sánh Request Count, Rate Guard, Isolation Forest riêng và Hybrid trên cùng mẫu. Nếu hai nhánh đếm tương đương, ghi rõ. Lập bảng chỉ IF, chỉ Rate Guard, cả hai, không nhánh nào theo nhãn thật. Đánh giá ML độc lập ngoại tuyến, giữ luật bắt buộc trên hệ thống.
- [ ] **P7.3 (R13)** Chọn thêm thuật toán phù hợp. Chỉ so sánh Logistic Regression, Random Forest hoặc XGBoost khi đủ nhãn huấn luyện độc lập. Tách kết quả AIT khỏi CSE-CIC-IDS2018. Báo cáo cả chi phí suy luận.
- [ ] **P7.4** Phân nhóm theo phiên, nguồn và thời gian trước khi chia dữ liệu. Chỉ học phép biến đổi trên tập huấn luyện. Không dùng lại holdout v1/v2 hoặc tập ngoài đã chấm để chọn ngưỡng. Tạo danh mục kiểm thử mới và khóa đến P9.

**Điều kiện chuyển bước:** Có bảng đóng góp và lỗi riêng từng nhánh trên dữ liệu phát triển, hồ sơ phân tách và quyết định có cần v4 hay không. Kết quả không cải thiện vẫn có giá trị.

### P8. Hiệu chỉnh Hybrid và chính sách thích ứng

- [ ] **P8.1 (R05, R14)** Phân nhóm lỗi E1/E2 theo luật, Rate Guard, IF, trạng thái và ứng dụng. So sánh với v3 nguyên trạng. Chỉ thay đổi từng yếu tố đã có bằng chứng trên tập phát triển.
- [ ] **P8.2** Kiểm chứng tương quan giữa mức can thiệp nhầm và thời gian phản ứng của C0/C1. Xác nhận cơ chế giảm mức, hết hạn, ưu tiên luật và phục hồi khi dịch vụ ML gián đoạn.
- [ ] **P8.3** Chốt trước ngân sách can thiệp nhầm, tiêu chí phục vụ hợp lệ và giới hạn chi phí vận hành với GVHD. Ghi mã băm mô hình, ngưỡng, phiên bản chính sách và cấu hình dự phòng.

**Điều kiện chuyển bước:** Ứng viên đáp ứng tiêu chí phát triển và không làm suy yếu luật bắt buộc. Nếu chưa đạt, giữ v3 làm đối chứng và công bố giới hạn. Không mặc định phải huấn luyện v4.

### P9. Thực nghiệm xác nhận độc lập

| Mã | Phạm vi dự kiến | Chỉ số chính |
|---|---|---|
| E1–E2 | Bình thường và tăng đột biến hợp lệ | Số yêu cầu thành công, can thiệp nhầm theo nguyên nhân |
| E3–E4 | Bộ kiểm thử phòng thủ hiện có và chính sách xác thực | Phát hiện, bỏ sót, nguồn quyết định |
| E5 | Gián đoạn và phục hồi ML | Tính liên tục, thời gian phục hồi, đối chiếu luật |
| E6 | Nhóm tự động và người dùng cùng tốc độ | Chênh lệch theo nhóm ghép cặp |
| E7–E8 | Lưu lượng hỗn hợp trong lab và nhiều người dùng chung IP | Tỷ lệ phục vụ hợp lệ, ảnh hưởng ngoài ý muốn |
| E9 | Độ ổn định và hiệu năng | Độ trễ, thông lượng, CPU, RAM, lỗi |
| E10 | Quan sát SHADOW trên AWS | Độ bao phủ, đối soát dự đoán và cảnh báo |

- [ ] **P9.1 (R08, R09)** Khảo sát biến thiên bằng ít nhất 5 lượt độc lập mỗi điều kiện chính trên dữ liệu thăm dò. Chốt cỡ mẫu xác nhận theo độ chính xác cần đạt. Giữ tải, phần cứng và dữ liệu tương đương, cân bằng thứ tự cấu hình, ghi seed và trạng thái đầu kỳ.
- [ ] **P9.2 (R15–R17)** Lập ma trận nhầm lẫn theo cửa sổ, báo cáo Precision, Recall, F1, FPR và ROC-AUC/PR-AUC khi có điểm liên tục phù hợp. Ở cấp yêu cầu, tính tỷ lệ phục vụ bằng số yêu cầu hợp lệ thành công theo nghiệp vụ chia tổng yêu cầu hợp lệ. Tách thời gian phát hiện khỏi thời gian can thiệp. Đo p50/p95/p99, trung bình, thông lượng thành công, CPU/RAM và lỗi.
- [ ] **P9.3 (R20)** Theo dõi nhiều phiên SHADOW, đối chiếu nguồn lỗi và phân biệt kiểm chứng lab với vận hành. Không suy diễn hiệu quả ENFORCE từ SHADOW.
- [ ] **P9.4** Báo cáo từng lượt, trung bình, độ lệch chuẩn và khoảng tin cậy phù hợp với đơn vị độc lập. Không tính các cửa sổ cùng chiến dịch như nhiều chiến dịch độc lập. Không chỉnh ngưỡng từ kết quả xác nhận.

**Điều kiện chuyển bước:** Có dữ liệu gốc truy vết được, bảng đối chứng và kết luận cho từng giả thuyết theo ba mức ủng hộ, chưa đủ bằng chứng hoặc trái với dự đoán. Công bố mọi sai khác so với giao thức.

### P10. Đồng bộ báo cáo và chuẩn bị bảo vệ chính thức

- [ ] **P10.1 (R21–R22)** Chốt bộ số liệu, đồng bộ báo cáo Anh–Việt và giải thích sự thay đổi từ cộng điểm sang phối hợp chính sách. Đối chiếu tên đề tài, giả thuyết, công thức, đơn vị, mẫu số và hạn chế.
- [ ] **P10.2 (R23–R24)** Kiểm tra hướng dẫn VKU, giới hạn trang, trích dẫn APA và bản thảo bài báo IEEE. Xác nhận yêu cầu còn mở với GVHD.
- [ ] **P10.3 (R25–R26)** Chọn ảnh thật đã loại thông tin nhạy cảm, cập nhật slide tối đa 20 trang từ kết quả đã chốt. Phân biệt rõ AWS và lab.
- [ ] **P10.4 (R27–R28)** Chuẩn bị demo, phương án dự phòng, câu hỏi phản biện về giá trị ML, sai số, phạm vi và tính tái lập.

**Điều kiện hoàn thành:** Mọi kết luận chính có nguồn đối chiếu. Báo cáo, bài báo, slide và demo dùng cùng phiên bản và không vượt phạm vi bằng chứng.
