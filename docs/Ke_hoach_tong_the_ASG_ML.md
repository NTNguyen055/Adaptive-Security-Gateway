# KẾ HOẠCH TRIỂN KHAI TỔNG THỂ ĐỒ ÁN TỐT NGHIỆP

**Đề tài:** Nghiên cứu giải pháp Adaptive Security Gateway phòng chống tấn công lớp 7 dựa trên OpenResty và Machine Learning
**English:** Research on an Adaptive Security Gateway Solution for Defending Against Layer 7 Attacks Based on OpenResty and Machine Learning
**Phiên bản kế hoạch:** 2.6 — cập nhật ngày 04/12/2026 (GMT+7)
**Repository:** https://github.com/NTNguyen055/Adaptive-Security-Gateway
**Nhánh phát triển:** `feature/p0-security-baseline`
**Checkpoint source P0.6 (LOCAL):** [`6dccf966b118353081a95253d1b25956aed1d27b`](https://github.com/NTNguyen055/Adaptive-Security-Gateway/commit/6dccf966b118353081a95253d1b25956aed1d27b) — final LOCAL tests ngày 01/12/2026.
**Checkpoint CI đã nghiệm thu:** [`207da31863ec32f7344479b2f08429fd310b67ea`](https://github.com/NTNguyen055/Adaptive-Security-Gateway/commit/207da31863ec32f7344479b2f08429fd310b67ea) — Jenkins PR-29 #10 SUCCESS, artifacts verified ngày 02/12/2026.
**Checkpoint P0.7.2 detector (LOCAL):** `a6bee40328e5dc839e855d2e90899fbc086fdd2f`; remote tại review 04/12 vẫn `ed1533a99242a0612735d98c7750984e952c7550`. Harness closure và report chưa commit/push.
**Công việc tiếp theo:** P0.7.2.7.5 owner review/commit/push → P0.7.3 Performance Benchmark preparation → P0.7.4–.6 → P0.8. Performance authorization vẫn khóa.

> **Quy tắc trạng thái:** `PASS` chỉ áp dụng cho phạm vi có bằng chứng kiểm thử; `TECHNICAL PASS (LOCAL/SHADOW/CI)` nêu rõ môi trường; `FORMAL PENDING` còn xác nhận/hồ sơ; `CODE/REPORTED` có source hoặc kết quả lịch sử chưa nghiệm thu lại; `OPEN` chưa đạt gate; `PLANNED` chưa triển khai. Feature checkpoint không đồng nghĩa đã merge `develop`/`main`, đã release production hoặc đã đạt Baseline Ready. Người thực hiện tự sửa, kiểm thử, commit, push và merge; trợ lý chỉ đọc/review GitHub.

## I. TÓM TẮT ĐIỀU HÀNH VÀ MỤC TIÊU NGHIÊN CỨU

Kế hoạch giữ nguyên **4 giai đoạn lớn** của tài liệu gốc (29/10/2026): hoàn thiện nền tảng bảo mật; triển khai/vận hành AWS; nghiên cứu và tích hợp Machine Learning; thực nghiệm và hoàn thiện luận văn. Các việc được quản lý qua **6 workstream P0–P5**, không thay thế cấu trúc gốc.

**Mục tiêu cuối cùng:** xây dựng và đánh giá Gateway lớp 7 có khả năng phòng vệ rule-based ổn định trên OpenResty, phát hiện hành vi bất thường bằng ML được huấn luyện, đưa ra phản ứng thích ứng có trạng thái và giới hạn an toàn, chứng minh hiệu quả/chi phí/khả năng chịu lỗi bằng thực nghiệm tái lập.

**Câu hỏi nghiên cứu:**

- **RQ1 — Hiệu quả phát hiện:** Kết hợp ML có cải thiện Recall/F1 với HTTP Flood và bot-like behavior so với Rule-Based Gateway hay không? Đánh đổi FPR là bao nhiêu?
- **RQ2 — Giá trị Adaptive:** Với cùng mô hình ML, chính sách phản ứng thích ứng theo hành vi/risk history có cải thiện mitigation delay, recovery và false positives đối với legitimate burst so với policy tĩnh không?
- **RQ3 — Tính khả thi:** Chi phí p95/p99 latency, throughput, CPU/RAM/Redis và fallback khi Redis/ML lỗi có chấp nhận được không?

Rule-Based là lớp bảo vệ độc lập; ML không là single point of failure. Không dùng dữ liệu bệnh nhân thật, token/cookie/password hoặc raw restricted/native logs trong dataset. Chỉ thực nghiệm traffic tấn công trong lab được ủy quyền.

### I.1. Bản đồ 4 giai đoạn và 6 workstream

| Giai đoạn gốc | Workstream | Trọng tâm | Trạng thái 04/12/2026 |
|---|---|---|---|
| GĐ1 — Rule-Based Security Baseline | P0 | Authorization, NAT-aware security, CSRF, CI, risk, WAF/privacy, benchmark | P0.1–P0.6 technical PASS theo phạm vi; P0.7.1 protocol/pilot kỹ thuật đã hoàn thành; P0.7.2 LOCAL technical acceptance WITH FINDINGS, formal closure pending; P0.7.3 preparation NEXT, P0.8 OPEN |
| GĐ2 — AWS Deployment & Operations | P1 | Preflight, vận hành, recovery, rollback, monitoring, chi phí | Có nền tảng source và lịch sử vận hành; cần nghiệm thu chọn lọc |
| GĐ3 — ML Research & Hybrid | P2 + P3 + P4 | Dataset/feature → training → inference + Adaptive Decision | Có observer aggregate và reference contract; collector, dataset, model và adaptive enforcement PLANNED |
| GĐ4 — Experiments & Thesis | P5 | E1–E5; A/B/C0/C1/D; luận văn, slide, demo | Thiết kế đã xác định, chưa có kết quả cuối |

### I.2. Mốc bắt buộc

1. **Baseline Ready:** P0.1–P0.8 được nghiệm thu theo phạm vi, có benchmark Rule-Based, test report và source/config/image versioned.
2. **Dataset Ready:** Collector/synthetic traffic protocol, schema, coverage, label và split chống leakage tái lập.
3. **Model Ready:** Ít nhất một ML model đã huấn luyện, calibration/independent evaluation, versioned artifact.
4. **Hybrid Ready:** `off/shadow/enforce`, ML signal đi vào Gateway, stateful adaptive policy và fallback có test.
5. **Research Validated:** Số liệu A/B/C0/C1/D, phân tích đóng góp ML/Adaptive, giới hạn, luận văn và demo.

## II. ĐÁNH GIÁ TIẾN ĐỘ THỰC TẾ (04/12/2026)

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
| P0.7.2 — Image & live integration | LOCAL `a6bee403`; v2 image `00337adb9644…`; parity 47/47, 208/208 Python, 5/5 live controls; corrected receipt/preflight và 4/4 closure checksums | LOCAL TECHNICAL ACCEPTANCE; original FAIL preserved; formal commit/push pending |

Các báo cáo nghiệm thu là nguồn chi tiết theo từng mốc, không cộng các bộ regression lặp lại thành số lượng tests độc lập. Hồ sơ P0.2 đã hợp nhất Security Correlator, P0.3 đã hợp nhất HTTP Method Inventory, P0.5 đã hợp nhất Risk Configuration Policy và HTTPS Fault Lab. Không tiếp tục tham chiếu các file độc lập đã được hợp nhất như thể chúng còn tồn tại.

### II.2. Những điều chưa được phép tuyên bố

- P0.6 CI PASS áp dụng cho PR head `207da318` (PR-29 #10); 30 suites/32 invocations gồm WAF 9 invocations, terminal/observer/privacy/runtime tests. Không suy ra full CI coverage của tất cả manual labs, real auth/upload, feature reference, privacy/lifecycle hoặc 12 Django opt-in skips. P0.8 xác minh lại coverage và evidence trên revision baseline cuối; không dùng SUCCESS lịch sử cho SHA khác.
- WAF v2 FPR quan sát 0/60, Recall 80% trên 120 contextual holdout rows (SQLi 90%, XSS 60%); cùng corpus v1 regression 144/144 nhưng không còn independent. Bốn diagnostic probes vẫn match. WAF-EVAL-02/03 OPEN; FE-01–04 REVIEW tại P0.8. Không suy rộng FPR=0 hoặc recall=100% sang production. Chưa có main performance/security under load benchmark.
- Native Nginx context (LOG-03) vẫn REVIEW; dữ liệu restricted audit không phải dữ liệu huấn luyện. Scheduler Ready sau final deployment chưa chứng minh chu kỳ mới hoặc vận hành dài hạn.
- Behavioral metrics là aggregate observations, không phải per-client windows hoặc model predictions. `feature_reference.py` kiểm chứng semantics trên synthetic fixtures, chưa có dataset thật.
- Correlator `verify()` vẫn fail-closed khi thiếu independent evidence/NAT assessment. Không dùng một WAF event, login failure hoặc ML score đơn lẻ làm quyền cấp ban dài hạn.
- Credentials từng được chia sẻ cần rotation có kiểm soát; chưa có chứng cứ hoàn tất. Không tuyên bố AWS/TLS/recovery production PASS từ các kết quả LOCAL.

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
| **P0.7** | **Rule-Based Security Benchmark** | **.1 COMPLETE (technical pilot); .2 LOCAL ACCEPTED WITH FINDINGS; .3 PREPARATION NEXT** | Owner review/commit P0.7.2; freeze/requalify v2, performance, legitimate burst, availability |
| **P0.8** | **Baseline Versioning & Acceptance** | **OPEN** | CI evidence, config/image manifest, test matrix, owner acceptance và baseline tag |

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

### III.4. P0.7 — Rule-Based Security Benchmark (IN PROGRESS)

Mục đích là đo chất lượng baseline đã xây dựng, không tiếp tục tối ưu detector bằng chính test set hoặc coi regression PASS là số liệu hiệu năng. P0.7.1 có protocol v0.5, isolated benchmark stack, k6, canonical fixture, guarded pilot A/B v1 và evidence contracts. P0.7.2 đã hoàn tất technical evaluation WAF v2; formal owner review/commit/push còn lại. Chỉ dùng synthetic workloads trong LOCAL lab cô lập; freeze source, image, hardware/container resource limits, policy flags, thresholds, traffic seed và tool version trước khi đo chính thức. Development image v1 giữ riêng với candidate v2.

| Bước | Công việc thực hiện | Sản phẩm/gate |
|---|---|---|
| P0.7.1 — Benchmark protocol & environment | **COMPLETED (technical scope):** protocol v0.5, Compose isolation, native k6, state reset/safety/evidence, paired v1 pilot | Protocol, manifest, kịch bản đo; scheduler amendment và experiment validity cần chốt trước main |
| P0.7.2 — Independent WAF evaluation | **LOCAL ACCEPTED WITH FINDINGS:** contextual holdouts v1/v2, SQLi remediation, 324 regression executions, 47/47 parity, 208/208 units, 5/5 live controls; corrected receipt | [P0.7.2 WAF Evaluation Acceptance](P0_7_WAF_EVALUATION_ACCEPTANCE_2026-12-04.md); owner residual review và checkpoint commit/push pending |
| P0.7.3 — Performance baseline | **PREPARATION NEXT:** A direct HTTP vs B Rule-Based Gateway HTTPS (ML off); v2 pilot requalification, normal traffic theo protocol E1 | Freeze treatment/config/workload; review scheduler boundary và request-ID join; authorization riêng; p50/p95/p99, RPS, resources, 18 main runs dự kiến sau pilot acceptance |
| P0.7.4 — Security under load & collateral | Controlled HTTP Flood và normal traffic đồng thời; so shared peer/NAT và different peers nếu mô phỏng được; WAF/limit/block, upstream success và recovery; giữ safety stop | Legitimate success/latency, attack mitigation, FP/FN theo nhãn, recovery delay; phân biệt 403/429/503 |
| P0.7.5 — Observability/quality overhead | Arrival/completion/size counts, bounded series, counter reset/loss, observer cost, Redis/Gateway resource pressure; không dùng scrape làm per-client vector | Coverage theo protocol, overhead và limitations; không suy diễn missing=zero |
| P0.7.6 — Consolidation | Đối chiếu kết quả với RQ3, ghi workload/hardware/seed và deviations, xác định lỗi bắt buộc sửa | P0.7 report + reproducible scripts/config + candidate baseline |

### P0.7.2 — Final Technical Acceptance (05/12/2026)

- Independent WAF evaluation và Gateway WAF v2 qualification đã hoàn thành theo phạm vi nghiên cứu.
- App Static v3: source-to-image parity 222/222, HTTP qualification 357/357, browser regression 34/34 PASS_WITH_LIMITATIONS và visual review hoàn thành.
- Benchmark App Identity Requalification: 224/224 local unit tests PASS; read-only preflight PASS.
- Hai frontend smoke environments đã được cleanup; historical evidence và Development identities được bảo toàn.
- Residual findings FE-07, LOG-03, WAF-EVAL-02 và WAF-EVAL-03 được chấp nhận có điều kiện trong phạm vi LOCAL synthetic benchmark; không phải production acceptance.
- Reviewed activation policy chỉ cho phép E1 L2 Pilot thông qua explicit operator approval và đầy đủ runtime safety gates.
- Arm A và Arm B sử dụng cùng App Static v3; Arm B sử dụng Gateway WAF v2.
- Không lặp lại frontend qualification hoặc WAF corpus nếu không có source, image hoặc contract drift.

**Acceptance references:**

- `docs/P0_7_WAF_EVALUATION_ACCEPTANCE_2026-12-04.md`
- `docs/P0_7_APP_CANDIDATE_ACCEPTANCE_2026-12-05.md`

**Next:** P0.7.3 — Performance Baseline, bắt đầu bằng một cặp E1 L2 Pilot và đánh giá tính hợp lệ của evidence trước khi tiến tới các phép đo chính thức.

**P0.7.3 preflight:** qualified predecessor `20261204T134336Z-14956ace16c840b2`, Group B owner `20261204T134353Z-3ca8efdd20844975`, candidate `adaptive-security-gateway:benchmark-waf-v2` / `sha256:00337adb9644f51e6a39b1c747b7eedb4733b0baa59cc22ff0556acc39b89d64`. Giữ `WAF_V2_INTEGRATION_ACCEPTED=False` đến khi review/authorize riêng; không chạy main workload chỉ vì live acceptance PASS. Xác minh backup, freeze revision/config và protocol amendment; historical v1 pilot không phải main v2 result. E1 0.5/1/2 RPS, mix 50/30/20, 3 repetitions/arm/load, 2520 measured slots dự kiến. A HTTP vs B HTTPS gồm chi phí transport/proxy/security, không gọi là pure WAF overhead.

**Quy tắc đánh giá:** chọn ngưỡng chấp nhận và safety stop sau khi xác định tài nguyên/mục tiêu demo, trước khi xem kết quả chính; không đặt số p99/RPS tùy tiện để ép PASS. Báo cáo median và biến thiên qua các lượt chạy; không lấy một lần tốt nhất làm kết luận. Không gọi block rate là FPR. Nếu phát hiện lỗi security nghiêm trọng, sửa có regression rồi dùng revision mới và held-out set phù hợp; không chỉnh rules theo independent test rồi vẫn gọi test đó độc lập. Không sử dụng production để tạo tải.

**Gate P0.7:** có protocol, data, scripts, source/config/image identity, kết quả independent detector và performance/security workload đủ để tái lập; residual limitations được ghi, không yêu cầu kết quả tuyệt đối 100%.

### III.5. P0.8 — Baseline Versioning & Acceptance

| Bước | Công việc | Điều kiện đóng |
|---|---|---|
| P0.8.1 | Kiểm tra final source và CI wiring từ baseline đã có 30 LuaJIT/resty suites, 32 invocations; Django, fault/terminal/behavioral/privacy/lifecycle và reference coverage theo mức tự động hóa phù hợp | CI gate phân biệt unit, isolated runtime, manual LOCAL; review skips/gaps; không bỏ qua lỗi bằng cách parse PASS sai |
| P0.8.2 | Jenkins chạy revision baseline được chốt; lưu artifacts/source/image identity, log và skip reasons; không triển khai production từ feature branch | CI evidence mới, không tái sử dụng PR-29 #6 hoặc #10 cho SHA khác |
| P0.8.3 | Tổng hợp P0.1–P0.7, owner residual review, baseline config manifest, runbook rollback và data privacy | Báo cáo baseline, hồ sơ P0.6/P0.7, known limitations |
| P0.8.4 | Chốt commit/tag theo quy ước repo, review PR theo `feature → develop → main`; chỉ merge/release sau gate tương ứng | Baseline Ready có SHA/tag, không mặc định production ready |

### III.6. Điều kiện đóng Baseline Ready

- [ ] P0.1–P0.6 có hồ sơ và owner xác nhận các giới hạn; P0.7 benchmark có evidence.
- [ ] Không còn security regression nghiêm trọng trong các contract được nghiệm thu; NAT-aware ban boundaries được bảo toàn.
- [ ] CI mới trên revision được chốt; logs/artifacts và skip reasons rõ, không cộng trùng test counts.
- [ ] Source SHA, config không chứa secret, image identity, benchmark protocol và baseline tag được versioned.
- [ ] Legitimate burst/shared-IP/different-IP và dependency failure được đánh giá; HTTP status/risk không bị gán trực tiếp thành attack label.
- [ ] Native log residual, retention, observation coverage và missingness có disposition rõ trước P2.

## IV. GIAI ĐOẠN 2 — P1: AWS VẬN HÀNH & KHẢ NĂNG PHỤC HỒI

**Định hướng:** kế thừa AWS/CI/CD/DockerHub/HTTPS/RDS/S3 hiện có; chỉ kiểm chứng những điểm ảnh hưởng tới demo và tính lặp lại. P1 **không được chặn toàn bộ P2/P3** nếu local lab vẫn đủ điều kiện nghiên cứu.

| Hạng mục | Thực hiện có trọng tâm | Sản phẩm/bằng chứng |
|---|---|---|
| P1.1 AWS & Security Guardrails | Đối chiếu IAM/MFA, budgets, SG, private ports, TLS, secrets, S3 private; không tạo thêm hạ tầng ngoài nhu cầu | Ảnh cấu hình đã che, checklist kiểm tra |
| P1.2 Runtime/Observability | Gateway/Django/Redis/RDS health; Prometheus/Grafana, log rotation, alerting | Dashboard/health reports theo mốc thời gian |
| P1.3 Database Recovery | Chạy restore trên môi trường cô lập, kiểm tra migrations, schema/dữ liệu synthetic và RTO/RPO ghi nhận | Restore evidence + runbook |
| P1.4 Jenkins Rollback | Kiểm thử application rollback và database migration compatibility **riêng biệt** | Log rollback, điều kiện thành công/thất bại |
| P1.5 Redis Persistence & Recovery | Restart, AOF, counters, lockout/blacklist, dữ liệu cần sống qua restart | Recovery report |
| P1.6 EC2 Rebuild / Production Release | Runbook từ image đã versioned, environmental checklist, domain/TLS | Rebuild/redeployment runbook |

**Điều kiện đóng P1:** Có bằng chứng chọn lọc cho các luồng thực sự dùng khi demo; không chấp nhận suy luận “Jenkins SUCCESS” đồng nghĩa DB restore/rollback đã PASS. `feature → develop → main`, DockerHub và Jenkins theo workflow có sẵn.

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
    → Rule score + ML score + reputation + state history
    → Adaptive Decision Policy (guardrails/hysteresis/TTL)
    → ALLOW / LIMIT / TEMPORARY BLOCK
    ↖ audit/feedback/decay | ML failure → Rule-Based fallback
```

### V.2. P2 — Dataset & Feature Engineering

**Đầu bài ưu tiên:** HTTP Flood lớp 7, phân biệt `normal`/`attack`, legitimate burst là nhóm kiểm chứng riêng. Bot-like behavior và login abuse bổ sung theo khả năng thu dữ liệu. Không coi SQLi/XSS regression corpus là toàn bộ dataset ML hành vi.

**Nguồn contract chính thức:** mục 8 của [P0.6 Security Acceptance](P0_6_SECURITY_ACCEPTANCE_2026-12-02.md) — Behavioral Telemetry and Feature Contract v1. Live observer chỉ có aggregate metrics; reference `tests/behavioral/feature_reference.py` dùng synthetic observations thuộc một group được caller xác nhận.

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
4. **Adaptive Decision Policy:** kết hợp rule score + ML confidence + reputation + trạng thái các window trước; ví dụ tăng mitigation theo chuỗi tín hiệu có độ tin cậy cao và hạ mức sau nhiều window bình thường. Dùng hysteresis/cooldown/TTL để tránh dao động liên tục. **Giá trị threshold cần được hiệu chuẩn**, không hardcode tùy tiện.
5. **Quy tắc an toàn:** WAF/JWT/CSRF bắt buộc vẫn độc lập; score ML đơn lẻ không được tạo blacklist dài hạn; Redis/ML timeout phải fallback có test; log decision kèm `model_version`, `policy_version`, lý do và độ trễ, không log PII.
6. **Optional nâng cao:** Adaptive Threshold Engine điều chỉnh global limit/block threshold dựa trên thống kê, **chỉ bổ sung nếu có nhãn/ước lượng FP đáng tin cậy, safe bounds, rollback và thời gian**. Không dùng `block_rate` làm FPR.

**Đặc điểm thích ứng có thể chứng minh:** (a) một IP từ allow sang limit/tạm block sau nhiều window bất thường; (b) sau thời gian và chuỗi window sạch, mức phạt suy giảm theo chính sách; (c) false alarm/legitimate burst ít bị phạt hơn chính sách tĩnh trong phép so sánh có kiểm soát. Các ví dụ là **tiêu chí cần thử**, không phải kết quả có sẵn.

**Gate P4 — Hybrid Ready:** Inference và schema khớp, `off/shadow/enforce` test PASS, score đi vào Gateway, thích ứng có log trạng thái, ML outage fallback, load/latency được đo; bản triển khai demo được xác nhận.

### V.5. Cấu hình môi trường và feature flags

Giữ các nhóm `ADAPTIVE_*`/`BASELINE_*` theo định hướng đồ án và quản lý chúng như cấu hình dự kiến nếu chưa có implementation được xác nhận. Không bật enforcement hoặc tuyên bố chức năng hoạt động chỉ vì biến tồn tại. Tách config hiện hành và experimental, có strict validation/defaults, owner review và rollout/rollback khi P4 triển khai; không xóa biến theo suy đoán.

Giữ `RISK_LIMIT_THRESHOLD=50`, `RISK_BLOCK_THRESHOLD=80` làm baseline tham chiếu trước hiệu chuẩn, xác minh config thực tế và decay từng môi trường khi chốt P0.7/P0.8. Không đổi ngưỡng giữa các cấu hình đối chứng nếu không thuộc treatment được định nghĩa. Các biến như `ML_MODE`, `ADAPTIVE_POLICY_ENABLED`, `MODEL_VERSION` là đề xuất tên tương lai, chỉ được dùng khi implementation/test/docs tương ứng đã có.

## VI. GIAI ĐOẠN 4 — P5: THỰC NGHIỆM, ĐÁNH GIÁ VÀ BÁO CÁO

### VI.1. Thiết kế nghiên cứu E1–E5 (kế thừa tài liệu gốc)

| Mã | Kịch bản | Mục tiêu |
|---|---|---|
| E1 | Normal HTTP traffic | Đo overhead, false positives trên traffic hợp lệ |
| E2 | Legitimate bursts | Chứng minh không đánh đồng burst với HTTP Flood |
| E3 | HTTP Flood trong lab cô lập | Đánh giá detection/mitigation của Rule vs ML/Adaptive |
| E4 | Bot-like behavior / scripted login abuse | Đánh giá khả năng mở rộng sang hành vi L7 bất thường |
| E5 | Redis/ML timeout, restart, recovery | Kiểm tra độ tin cậy fallback và phục hồi |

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

## VII. LỊCH ƯU TIÊN RÚT GỌN (5 TUẦN TƯƠNG ĐỐI TỪ 02/12/2026)

Lịch dưới đây là đề xuất để ưu tiên critical path, không phải deadline chính thức của trường. Không kéo dài P0.6 bằng việc chạy lại các suite đã PASS chỉ để cập nhật tài liệu. Chỉ lặp test khi có thay đổi source/config, gap bằng chứng thực sự hoặc gate mới cần kết quả.

| Khoảng thời gian dự kiến | Critical path | Việc song song | Mốc đầu ra |
|---|---|---|---|
| W1 — 02–08/12 | P0.6 CI/artifacts đã PASS 02/12; P0.7.1 và P0.7.2 technical acceptance 04/12; chốt docs/owner review, P0.7.3–.6 performance/security/overhead, P0.8 CI/versioning | P2 dataset protocol và collector design; nếu trễ ưu tiên ML critical path, không ép gate | Baseline Ready nếu đạt gates; giữ residuals minh bạch |
| W2 — 09–15/12 | P2 bounded collector, traffic generation, feature extraction, data quality/split | P1 preflight/monitoring/recovery có trọng tâm | Dataset Ready |
| W3 — 16–22/12 | P3 Random Forest, calibration, independent test; bắt đầu inference service | P1 rollback/restore chọn lọc, chuẩn bị P5 workload | Model Ready + inference candidate |
| W4 — 23–29/12 | P4 OpenResty integration, off/shadow/enforce, stateful Adaptive Decision, fallback và safety tests | P5 A/B/C0 measurements, tài liệu kỹ thuật | Hybrid Ready trong lab |
| W5 — 30/12–05/01/2027 | P5 A/B/C0/C1/D, repeated experiments, phân tích RQ1–RQ3 | P1 demo readiness, luận văn, slide, demo | Research Validated nếu có đủ evidence |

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
  P0_7_WAF_EVALUATION_ACCEPTANCE_2026-12-04.md
  evidence/   # chỉ evidence đã giảm dữ liệu nhạy cảm và được duyệt
    p0/rule-based-baseline/
    p1/operations-recovery/
    p2/dataset-card-and-schema/
    p3/ml-training-and-evaluation/
    p4/hybrid-shadow-enforce-fallback/
    p5/experiments-A-B-C0-C1-D/
```

Bản gốc của logs/artifacts được lưu theo quyền truy cập và retention phù hợp ngoài source nếu chứa dữ liệu nhạy cảm. Mỗi evidence bundle ghi version, input, output, environment, reproducibility và provenance. Không giả định GitHub đã lưu toàn bộ output LOCAL.

### VIII.3. Bảng hành động kế tiếp

| Ưu tiên | Hành động | Trạng thái/đầu ra |
|---|---|---|
| Ngay (hồ sơ) | Owner review P0.7.2 report v1.0/plan v2.6, WAF-EVAL-02/03, FE-01–04, LOG-03; review local source, commit/push feature checkpoint | Technical acceptance WITH FINDINGS; formal closure pending; không rerun detector/live chỉ vì tài liệu |
| Tiếp theo | P0.7.3 preparation: freeze source/config/image, verify evidence backup, scheduler/ID accounting, v2 pilot authorization | PREPARATION NEXT; dùng predecessor v2, không mở gate tự động |
| Sau đó | P0.7.3 main E1 sau pilot; P0.7.4–.6 security/collateral, observability và consolidation | OPEN; không dùng pilot v1 làm main baseline |
| Sau P0.7 | P0.8 CI coverage, final baseline version/tag, acceptance | OPEN; chưa Baseline Ready |
| Song song có giới hạn | P1 production guardrails/recovery và P2 collector/data protocol | PARTIAL/PLANNED; không trì hoãn toàn bộ P2 do AWS |
| Khi Dataset Ready | P3 model training/validation/test | PLANNED |
| Khi Model Ready | P4 hybrid/adaptive policy + fallback | PLANNED |
| Khi Hybrid Ready | P5 experiments và luận văn | PLANNED |

## IX. NGUỒN TÀI LIỆU VÀ NHẬT KÝ CẬP NHẬT

**Nguồn:** Kế hoạch gốc 4 giai đoạn ngày 29/10/2026, các báo cáo P0.2–P0.6 và review GitHub read-only; nguồn lịch sử v2.5 tại blob `abf44edb76808c72eead64be9b93d1f097bf13ea` đã đối chiếu với remote `ed1533a` ngày 04/12. V2.6 bổ sung protocol/pilot v1 và [P0.7.2 WAF Evaluation Acceptance](P0_7_WAF_EVALUATION_ACCEPTANCE_2026-12-04.md) theo terminal outputs LOCAL ngày 04/12. Chi tiết corpus, metrics, source/image/evaluator fingerprints, findings và giới hạn nằm trong report; không nhân bản đầy đủ contract. Các kết quả lịch sử không phải bằng chứng mới của production hoặc CI revision khác.

| Phiên bản | Ngày | Thay đổi |
|---|---|---|
| v2.0 | 18/11/2026 | Điều chỉnh 4 giai đoạn/6 workstreams, P0.1/P0.2.1 PASS; Adaptive MVP có state và C0/C1 đối chứng; Z-score optional |
| v2.1 | 21/11/2026 | P0.2 NAT-aware/authorized ban/correlator Shadow; source `4e7b350`, giới hạn automatic issuance |
| v2.2 | 22/11/2026 | P0.3 local technical acceptance; source `b510488`, docs `7c51a35`, HTTP/CSRF/role/proxy evidence |
| v2.3 | 27/11/2026 | P0.5 Risk, Fault Handling và Jenkins PR-29 #6; source `71eafdf`, rollback `1cce9d5`; hồ sơ formal closure pending |
| v2.4 | 02/12/2026 | P0.6 final LOCAL PASS; remote `6dccf96` verified; hợp nhất Behavioral Telemetry Contract vào report riêng; đồng bộ P0.2–P0.6 states và bỏ references tới docs đã hợp nhất; cụ thể hóa P0.7/P0.8 và P2 collector; lập lại lịch 5 tuần theo tiến độ hiện tại |
| v2.5 | 02/12/2026 | Chốt scoped LOCAL + CI Technical Acceptance và artifact verification của P0.6 tại `207da318`/PR-29 #10; đồng bộ 30 suites/32 invocations/699 cases, fault lab 17/17, 142 artifacts; giữ formal closure/LOG-03 residual; P0.7.1 READY/NEXT, cập nhật P0.8 và giữ lịch 5 tuần |
| v2.6 | 04/12/2026 | Cập nhật protocol/pilot v1, P0.7.2 LOCAL technical acceptance WITH FINDINGS, remediation/holdout, live corrected acceptance và predecessor v2; chuyển NEXT sang P0.7.3 preparation, giữ authorization gate và lịch 5 tuần |

**Quyết định hiện tại:** đóng hồ sơ P0.7.2 sau owner review/commit/push, chuyển sang preparation P0.7.3. Giữ residual WAF-EVAL-02/03 OPEN và FE-01–04/LOG-03 REVIEW, không tuning holdout v2. Không mở performance gate trong lần cập nhật tài liệu. Giữ trọng tâm OpenResty + ML + Adaptive Decision; chưa tuyên bố Baseline Ready, production acceptance, trained model hoặc research validated.
