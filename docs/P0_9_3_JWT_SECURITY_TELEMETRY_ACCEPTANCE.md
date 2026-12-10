# P0.9.3 — JWT & Security Telemetry

- Ngày review: 2026-12-10.
- Branch: `feature/p0.9-rule-based-refinement`.
- Checkpoint đầu vào: `e3e36f0be42bcf96183ce6ae2ee890ce20220332` (P0.9.2).
- Revision GitHub dùng cho static review: `ac797ac9760250719d3f93ba22710f87618f7dc5`.
- Trạng thái đề xuất: SCOPED OFFLINE ACCEPTANCE, pending final local diff/commit.
- Không thay thế frozen tag `v0.1.0-rule-based-baseline` hoặc bằng chứng P0/P1.

## 1. Phạm vi và quyết định

Hoàn thiện JWT reason mapping, score quality và decision provenance trong telemetry hiện có;
chuẩn bị điều kiện dữ liệu cho P2. Không đổi JWT authentication, HTTP enforcement, IP ban,
WAF, metric names, Access Log schema v3 hoặc Restricted Audit schema v1. Không tạo collector,
feature store, ML model hay module/test suite mới trong P0.9.3.

Các thay đổi local được mô tả theo hướng dẫn đã áp dụng và output người thực hiện cung cấp.
Chưa đọc trực tiếp toàn bộ working tree sau chỉnh sửa; final diff là điều kiện đóng checkpoint.
Không gọi đây là runtime, deployment hoặc Jenkins acceptance.

## 2. Findings và remediation

| ID | Finding | Disposition |
| --- | --- | --- |
| JWT-REASON-01 | Bảy reason JWT thiếu trong bounded allowlist | Offline PASS |
| TELEMETRY-SCORE-01 | Audit/Telegram xuất partial score không có quality | Offline PASS |
| RISK-OBS-01 | Heuristic score và action không đồng nghĩa | Semantics clarified; enforcement OPEN |
| ML-LEAK-01 | Outcome/policy-dependent data có thể gây leakage | Contract reviewed; P2/P3 OPEN |
| LOG-03 | Native operational log residual | Giữ nguyên residual đã ghi nhận |

### 2.1. JWT reason mapping

`metrics_labels.lua` bổ sung `jwt_malformed`, `jwt_blocked_cache`, `jwt_payload_invalid`,
`jwt_no_exp`, `jwt_expired`, `jwt_nbf`, `jwt_iat_future`. Giữ bốn reason JWT trước đó và thứ tự
ưu tiên tương đối của reason đã tồn tại. Đây là mapping các signal producer quan sát được,
không phải phân loại ground truth hoặc bằng chứng toàn bộ các tín hiệu đều là tấn công.
`jwt_config_error` là operational failure, không được biến thành attack evidence.
`jwt_blocked_cache` là lý do cache denial; không suy ra nguyên nhân xác thực gốc.

### 2.2. Risk score quality và provenance

`security_terminal.lua` phân biệt HTTP outcome, actual Gateway action, decision source,
score và risk state. `final` có nghĩa engine hoàn thành với điểm số hợp lệ theo contract
hiện có, không phải toàn bộ detector đều chạy, không phải calibration hay xác suất tấn công.
Điểm heuristic vẫn có thể cao với action pass; không sửa action trong log phase.
Không sử dụng score/action làm independent labels. Candidate scoring không được bật enforcement.

| State | Access Log v3 | Final histogram | Audit/Telegram |
| --- | --- | --- | --- |
| final | Numeric + state | Nếu action đủ điều kiện | Numeric |
| partial | Numeric + state | Excluded | null / n/a |
| unavailable | null + state | Excluded | null / n/a |
| not_evaluated | null + state | Excluded | null / n/a |

`security_event.lua` chỉ chuyển numeric score khi risk state là final; giữ nguyên event,
actual action, audit admission và notification delivery. Null trong audit không chứng minh
không có sự kiện. Số 0 hợp lệ không được chuyển thành null. Audit schema v1 không chứa risk
state; khi cần điều tra quality, đối chiếu Access Log v3 trong phạm vi quyền được cấp.
Không nhập restricted audit trực tiếp vào ML. Các test hiện tại kiểm chứng producer/formatter
trong môi trường mock, chưa kiểm chứng toàn bộ log-phase consumers trên runtime.

## 3. Evidence — operator-reported Local LuaJIT

| Run | Suite | Cases PASS |
| --- | --- | ---: |
| P093-JWT-REASON | Metrics Labels | 12 |
| P093-JWT-REASON | Security Terminal | 22 |
| P093-SCORE-QUALITY | Security Terminal | 23 |
| P093-SCORE-QUALITY | Telegram Alert & Security Event | 41 |

- `D:/ASG-Benchmark/evidence/p09_3/jwt_reason_mapping.log`: 34/34, 2 invocations.
- `D:/ASG-Benchmark/evidence/p09_3/score_quality.log`: 64/64, 2 invocations.
- Tổng 98 lượt test thành công; 76 cases tính theo kết quả mới nhất của ba suites (12+23+41).
  Không coi 98 là số unique cases; không cộng vào historical P0.9.1 như một full run mới.
- `git diff --check`: không có output; parity: 30 suites PASS.
- 6 file sửa đổi, 118 insertions, 1 deletion theo diff stat người thực hiện gửi.
- `security_terminal.lua`: 11 dòng bổ sung, cần đối chiếu actual diff vì đề xuất ban đầu chỉ
  thêm comment hai dòng. Chưa kết luận các dòng chênh lệch chỉ là formatting.

Bằng chứng được ghi nhận theo output người thực hiện, chưa tái chạy độc lập trong phiên review.
Các suite không chứng minh HTTP end-to-end, log rotation, delivery Telegram thật hoặc full CI.

## 4. P0.9.3.4 — ML Feature Readiness & Leakage Prevention

Nguồn contract giữ nguyên: mục 8 của `docs/P0_6_SECURITY_ACCEPTANCE_2026-12-02.md`,
`tests/behavioral/feature_reference.py` và mục V.2 của `docs/Ke_hoach_tong_the_ASG_ML.md`.
Không thay đổi tên, thứ tự, đơn vị hay missing policy của 10 features v1.

### 4.1. Nguồn dữ liệu và giới hạn

`behavior_observer.lua` đo aggregate metrics: arrivals, completions, request bytes,
size samples, login outcomes, observation errors. Sáu access pipelines có route labels
cố định; không có per-client state, group token, URI token, UA token hay event-time export.
Không suy ra per-client features từ Prometheus scrape counts hoặc Security JSON v3.
Các counter có thể reset, mất observation, thiếu series; missing không phải measured zero.

`feature_reference.py` là offline reference cho một caller-certified group, không phải collector.
Coverage mặc định false; reference lọc theo event time nhưng caller phải xác nhận availability,
grouping, dedup và completeness. 13 test methods hiện có đã được review về phạm vi; không chạy
lại trong P0.9.3 vì implementation không đổi. P2 phải xác minh online/offline parity.

### 4.2. Feature eligibility

| Feature v1 | Source / window | Điều kiện và hạn chế |
| --- | --- | --- |
| requests_per_10s | Arrival / 10s | Certified coverage |
| requests_per_60s | Arrival / 60s | Certified coverage |
| avg_interarrival_ms | Arrival / 60s | >= 2 arrivals, valid ordering |
| interarrival_std_ms | Arrival / 60s | >= 2 intervals, population SD |
| unique_uri_count | Arrival / 60s | Normalized path tokens; no query |
| user_agent_change_count | Arrival / 60s | Opaque UA tokens; ties may be ambiguous |
| http_4xx_ratio | Completion / 60s | Past outcomes only; policy-dependent |
| http_5xx_ratio | Completion / 60s | Past outcomes only; infrastructure-dependent |
| avg_request_size | Completion / 60s | Valid observed length; early rejection may affect size |
| login_failure_count | Completion / 60s | Trusted sync-v3 failure; not HTTP status |

Bốn completion features không tự động là leakage nếu chỉ dùng dữ liệu đã khả dụng trước cutoff.
Chúng có thể phản ánh policy hoặc điều kiện hạ tầng thay vì hành vi độc lập. Giữ trong schema v1,
đánh giá riêng policy dependence. Đề xuất comparator arrival-only (6 features) nếu đủ dữ liệu và
thời gian P3; không bắt buộc thêm model/service. Không lựa chọn feature set bằng locked test.

### 4.3. Cutoff, coverage và missingness

Với cutoff t và width w (10000/60000 ms), dùng latest completed epoch-aligned half-open window
`[floor(t/w)*w-w, floor(t/w)*w)`. Arrival và completion có event time riêng. Cả event time lẫn
thời điểm observation thật sự khả dụng phải đáp ứng cutoff; không sử dụng completion của request
đang cần quyết định. Chỉ dùng cửa sổ đã được xác nhận complete theo watermark/loss policy.
Late observations không được âm thầm sửa feature vector đã dùng để inference.

Unknown coverage -> null; zero chỉ dùng với count có coverage đã xác nhận. Ratio không có mẫu,
missing token, thiếu interval hoặc unknown login outcome xử lý đúng reference. Không blanket
fill-null bằng 0. Preprocessing/imputation nếu cần phải fit trên train, versioned và dùng nhất quán.

### 4.4. Ground truth và split

- Nhãn do controlled scenario manifest/control plane xác nhận độc lập với Gateway verdict.
- Không dùng current-request status, action, reason, risk_score, WAF/JWT verdict hoặc ML verdict
  làm target hoặc predictor. Outcome hiện tại chưa tồn tại ở thời điểm quyết định.
- Historical completion features chỉ lấy dữ liệu đúng cutoff và đánh giá policy dependence.
- Group token, request ID, scenario ID, run ID, timestamp tuyệt đối dùng cho join/split/provenance;
  không dùng làm predictor nhận diện trực tiếp experiment hoặc nhãn.
- Chia train/validation/test theo group, run/scenario và thời gian; không chia ngẫu nhiên các
  request/rows có chung observation window. Tránh overlap giữa tập; kiểm tra cửa sổ và event IDs
  tại boundary, purge nếu cần. Không dùng test để fit preprocessing, chọn feature hoặc threshold.
- Không biến lỗi collector, HTTP 403/429, unknown outcome hoặc detector miss thành nhãn độc hại.
- Không dùng dữ liệu bệnh nhân, credential, JWT, raw IP/URI/UA, raw restricted/native logs hoặc
  production backup. P2 thiết kế bounded scoped opaque tokens, access/retention và data quality.

### 4.5. Handoff P2 — điều kiện Dataset Ready còn mở

Giữ kế hoạch P2.1 protocol/labels, P2.2 bounded grouping/collector, P2.3 minimized observations,
P2.4 window features, P2.5 leakage-safe split/version. Cần chứng minh event-time/availability,
loss/reset/dedup, coverage, privacy, dataset card, online/offline parity và locked holdout.
Không tuyên bố Dataset Ready chỉ từ telemetry unit tests hoặc historical aggregate metrics.

## 5. Acceptance matrix và final gate

| Checkpoint | Status |
| --- | --- |
| P0.9.3.1 JWT Reason Mapping | Offline PASS |
| P0.9.3.2 Risk Score & Decision Provenance | Offline PASS for semantics; enforcement residual |
| P0.9.3.3 Telemetry Consistency | Offline PASS for tested paths |
| P0.9.3.4 ML Feature Readiness | Contract review complete; collector/dataset OPEN |
| P0.9.3.5 Final Acceptance | Pending actual local diff and commit |

Final gate: inspect all six source/test diffs; resolve unexpected terminal diff before commit.
Check whitespace and parity; stage only six files and this report. Record exact commit and
clean working tree. No additional regression for unchanged implementation after diff review;
if functional changes are discovered, run only impacted existing suites before closing.

Next: P0.9.4 — BLOCK, LIMIT, Brute-force & IP Ban Policy Review, retain existing scope.
Legacy score/action enforcement, active ban authority and configuration cleanup remain open.
Full integration/CI acceptance remains P0.9.6; versioning/planning reconciliation P0.9.7.
No production deployment, new independent evaluation or ML calibration is claimed here.
