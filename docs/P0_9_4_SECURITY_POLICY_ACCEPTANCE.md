# P0.9.4 — BLOCK, LIMIT, Brute-force & IP Ban Policy

- Ngày review: 2026-12-10.
- Branch: `feature/p0.9-rule-based-refinement`.
- Checkpoint đầu vào: `f5a3204405afabfa78f551857e3eb534f7f3ccab` (P0.9.3).
- Static review: GitHub revision `ac797ac9760250719d3f93ba22710f87618f7dc5`;
  các thay đổi Local được đối chiếu theo kết quả người thực hiện cung cấp.
- Trạng thái: CONFIGURATION PASS; SCOPED ACCEPTANCE đề xuất, chờ final diff/commit.
- Không phải runtime, deployment hoặc Jenkins acceptance.

## 1. Phạm vi và quyết định

Đồng bộ configuration contract với Request-scoped Risk Engine của P0.9.1;
review chính sách request mitigation, login accounting và IP ban hiện có.
Không xây dựng lại WAF, JWT, Brute-force V3 hoặc automatic ban authority.
Không thay đổi giá trị threshold, TTL, quyền ban hay thuật toán detector.
Giữ frozen tag `v0.1.0-rule-based-baseline` và bằng chứng lịch sử nguyên vẹn.

## 2. Request mitigation và IP Ban

| Action | Ngữ nghĩa |
| --- | --- |
| PASS | Gateway cho phép tiếp tục xử lý; không bảo đảm HTTP 2xx |
| LIMIT | Giới hạn request hiện tại |
| BLOCK | Từ chối request theo security policy |
| REJECT | Từ chối theo inspection contract |
| UNAVAILABLE | Kiểm soát bắt buộc không khả dụng |
| IP BAN | Hạn chế nhiều requests theo IP đã được cấp quyền và TTL |

BLOCK không đồng nghĩa IP BAN. Risk score, một detector match hoặc dự đoán ML
không phải căn cứ độc lập để cấp quyền automatic IP ban. Không khôi phục persistent
IP reputation. Giữ nguyên phân biệt heuristic score, decision provenance, HTTP
outcome và candidate score đã thống nhất tại P0.9.1/P0.9.3.

Live route-level policy consistency còn mở; cần xác minh ở P0.9.6, bao gồm
sự phù hợp giữa action, status và route policy. RISK-OBS-01 chưa đóng ở tầng
enforcement. Không suy ra mọi route có hành vi như nhau từ unit tests.

## 3. Brute-force và NAT-aware accounting

Review `docappsystem/docappsystem/login_accounting.py` và
`nginx/lua/brute_force_login.lua`: giữ account/pair-aware accounting, IP-based
observations và trusted login outcomes; không phục hồi IP-wide risk penalty.
Không coi IP là định danh duy nhất của người dùng hoặc một lỗi đăng nhập là
bằng chứng tấn công. Không đồng nhất HTTP 403/429 với authentication failure.

Source có V3 accounting không chứng minh môi trường đang bật chức năng.
`LOGIN_ACCOUNTING_ENABLED` cần kiểm tra ở P0.9.6 trong phạm vi môi trường
được phép. Không thay đổi Production hoặc giả định đã có coverage đầy đủ.

## 4. Automatic IP Ban Authority

Giữ chuỗi correlator, authorizer, issuer, blacklist. Static review xác nhận
correlator hiện chưa chứng nhận independent evidence và NAT impact đủ điều kiện.
Automatic issuance từ correlator vẫn chưa được qualify; giữ observation-only.
Không kích hoạt quyền ban mới, không thay đổi manual/legacy ban enforcement.

Evidence kế thừa từ P0.9.1 (không phải test mới):

| Suite | PASS |
| --- | ---: |
| IP Blacklist | 22/22 |
| IP Ban Authorizer | 24/24 |
| IP Ban Issuer | 13/13 |
| Security Correlator | 23/23 |
| Brute-force Login | 16/16 |
| Tổng | 98/98 |

Các test này kiểm tra contract offline, không chứng minh automatic issuance
Production, mức ảnh hưởng NAT thật, hoặc khả năng chống mọi loại login abuse.

## 5. CONFIG-RISK-01 — Configuration drift

Risk Engine mới không còn tiêu thụ `RISK_DECAY_ENABLED` và `RISK_DECAY_FACTOR`.
Hai threshold `RISK_LIMIT_THRESHOLD` và `RISK_BLOCK_THRESHOLD` vẫn cần thiết.
Validator mới yêu cầu hai threshold, kiểm tra legacy decay nếu được khai báo.
Giữ validation duplicate, malformed assignment, finite/range và ordering.
Không dùng việc bỏ requirement decay để nới lỏng threshold validation.

| File | Thay đổi dự kiến |
| --- | --- |
| `tests/check_risk_config.py` | Hai required variables; optional legacy validation |
| `tests/test_check_risk_config.py` | Regression cho contract mới |
| `.env.example` | Ghi rõ trạng thái deprecated, giữ giá trị rollback |
| `.env.local.example` | Ghi rõ trạng thái deprecated |
| `docker-compose.benchmark.yml` | Giữ legacy values; chú thích lịch sử |
| `nginx/nginx.conf` | Bỏ env exports decay khi không còn Lua consumer |

Không xóa legacy values khỏi Production `.env`. Jenkins rollback dùng validator
từ source commit của release cần khôi phục; tính tương thích ngược phụ thuộc
việc giữ các giá trị mà release đó yêu cầu. Không tuyên bố đã kiểm thử rollback.
Các historical manifests và scripts không bị chỉnh sửa trong checkpoint này.

## 6. Evidence — configuration regression

Nguồn: output Local do người thực hiện gửi ngày 2026-12-10.
Log: `D:/ASG-Benchmark/evidence/p09_4/risk_config_regression.log`.

| Gate | Result |
| --- | --- |
| Python configuration tests | 18/18 PASS, 0.024s |
| `.env.example` preflight | PASS |
| `.env.local.example` preflight | PASS |
| `.env.local` preflight | PASS |
| `git diff --check` | Không có diagnostic |
| `git diff --cached --check` | Không có diagnostic |
| Local/CI Lua suite parity | 30 suites PASS |
| Working tree diff | 6 files, +77/-25 |

Thông báo `FAIL - cannot read the specified UTF-8 environment file` xuất hiện
trong negative test `test_missing_file_exits_failure`, kết quả test là `ok`.
Không phải failure của regression. Preflight chỉ chứng minh contract cấu hình
được kiểm tra, không chứng minh env thực tế của worker hoặc runtime policy.
Diff thực tế sáu file chưa được đọc toàn bộ ở thời điểm lập báo cáo.
Không cộng 98 inherited tests vào 18 test mới như một đợt thực thi duy nhất.

## 7. Acceptance matrix và residuals

| Checkpoint | Disposition |
| --- | --- |
| P0.9.4.1 | Scoped review; runtime route consistency OPEN |
| P0.9.4.2 | Scoped review; inherited PASS; runtime activation OPEN |
| P0.9.4.3 | Scoped review; inherited PASS; authority remains qualified-only |
| P0.9.4.4 | Configuration regression/preflight PASS |
| P0.9.4.5 | Pending final local source review and commit |

P0.9.6 cần xác minh Nginx config, source-to-image identity, HTTP decision
provenance, route enforcement, login accounting state, integration/CI và
các runtime residual thuộc phạm vi nghiệm thu đã thống nhất. Không coi việc
hoãn kiểm thử là bằng chứng thành công. P0.9.5 xử lý obsolete reputation tests
và dependency review, không xóa dữ liệu Redis hoặc historical evidence.

## 8. Final gate

- Review đầy đủ diff sáu file; không có thay đổi policy hoặc threshold ngoài scope.
- Xác minh không còn runtime consumer của legacy decay trong `nginx/lua`.
- Xác minh source/document staging và `git diff --cached --check`.
- Commit riêng P0.9.4, giữ clean working tree trước P0.9.5.
- Chủ dự án tự thực hiện commit; trợ lý chỉ review GitHub.

Khi gate trên đạt, ghi nhận SCOPED ACCEPTANCE WITH RUNTIME LIMITATIONS.
Không yêu cầu chạy lại 18 tests nếu source đã kiểm thử không thay đổi.
