# P0.9.1 — Security Signal Classification & Risk Scoring Contract

- Status: DESIGN CANDIDATE — chưa triển khai, chưa nghiệm thu runtime.
- Scope: P0.9.1.2–P0.9.1.3; handoff P0.9.1.4–P0.9.1.7.
- Working branch: `feature/p0.9-rule-based-refinement`.
- Reviewed source: `ac797ac9760250719d3f93ba22710f87618f7dc5`.
- Frozen research source: `ba57696354ac9f9d9f25cf680b00e4bc886c5615`.
- Frozen tag: `v0.1.0-rule-based-baseline` (không di chuyển).
- Evidence: Baseline Characterization V2, 6/6 PASS theo output local của owner.

## 1. Objectives and non-goals

- Tính điểm cho request hiện tại, không duy trì điểm hình phạt tích lũy theo IP.
- Phân biệt bằng chứng tấn công, vi phạm chính sách, ngữ cảnh và lỗi vận hành.
- Bảo toàn mandatory controls, fail-closed policy, NAT safety và baseline lịch sử.
- Không thay đổi rule WAF, JWT semantics, login accounting hay quyền cấp IP ban tại đây.
- Không bổ sung ML inference, per-client feature store đầy đủ hoặc benchmark hạ tầng.

## 2. Signal classification contract

Mỗi observation có canonical ID, trusted producer, evidence family, severity, confidence,
scope và enforcement eligibility. Confidence mô tả độ chắc chắn của điều được quan sát,
không phải xác suất người dùng độc hại. Scope phải phản ánh đối tượng chịu tác động.

| Group | Evidence | Trusted producer | Scope | Contract |
| --- | --- | --- | --- | --- |
| A | WAF denial | `waf_sqli_xss` | request | Giữ quyết định detector; không coi match là exploit đã xác minh |
| A | JWT denial | `jwt_auth` | request/session | Bảo toàn auth policy; không suy diễn IP độc hại |
| A | Active blacklist | `ip_blacklist` | IP | Kiểm tra trạng thái ban hiện có; không cấp ban mới |
| A | Mandatory network/geo policy | `xff_guard`, `geo_block` | request | Giữ policy hiện tại; không suy diễn từ geo context |
| A* | Scanner policy denial | `bad_bot` | request | Giữ denial hiện tại; UA không phải exploit proof |
| B | Rate enforcement | `rate_limit`, `rate_limit_redis` | request | Giữ rate mitigation; không tạo IP ban |
| B* | Headless policy | `bad_bot` | request | Giữ hành vi theo route hiện tại đến P0.9.4 |
| B | Login backoff | `login_accounting` | account/pair | Django xử lý khi V3 bật; không giả định gateway có signal |
| C | UA/network/geo context, rate observation | Respective detector | request | Chỉ đóng góp có giới hạn; không tự cấp quyền deny |
| D | Runtime/inspection/configuration failure | Respective control | operation | Fault/reject handling; không phải attack evidence |

(*) Chính sách tương thích, không phải xác nhận độ tin cậy cao. Review lại tại P0.9.4.

### 2.1. Provenance and availability

- Tận dụng canonical registry trong `security_signal_adapter.lua` và `security_policy.lua`.
- Registry hiện là shadow contract; không lấy output tùy ý từ HTTP header hoặc client JSON.
- Canonicalize alias và deduplicate theo trusted producer, ID và evidence family.
- Unknown observations không tự nhận trọng số hoặc quyền enforcement. Preserve existing denial.
- Wrong-source/malformed observations xử lý theo control-fault contract, không suy diễn attack.
- Phân biệt observed, not applicable, skipped, unavailable; absence không mặc nhiên là clean.
- `security_shadow.start()` hiện phụ thuộc feature flag. Live scoring không được phụ thuộc
  vào việc bật shadow logging. P0.9.1.6 cần tách provenance collection khỏi compare/logging
  hoặc chứng minh một adapter độc lập tương đương trước khi chuyển enforcement.
- Không chạy lại detector chỉ để tính thêm điểm: bảo toàn short-circuit và side effects.

## 3. Scoring contract

### 3.1. Request-scoped score

`S_candidate = clamp(C + H + K, 0, 100)`

- `C`: Tổng đóng góp từ các evidence family đã chuẩn hóa trong request.
- `H`: Đóng góp của lịch sử hợp lệ, có giới hạn và giảm theo thời gian.
- `K`: Đóng góp tương quan có căn cứ, không cộng trùng với `C` hoặc `H`.
- `clamp`: Giới hạn điểm hữu hạn trong [0, 100]; invalid input không trở thành score hợp lệ.
- Không cộng `ctx.security.risk` cũ với điểm từ cùng detector. Legacy score chỉ dùng đối chứng.
- Trong mỗi family, dùng đóng góp lớn nhất cho bằng chứng trùng nguồn gốc; chỉ cộng thêm
  nếu có chứng minh chúng phản ánh các quan sát khác nhau.
- Không có Redis-backed IP penalty, IP reputation floor hoặc historical score override.

### 3.2. Weight and correlation design

| Component | Initial design constraint |
| --- | --- |
| Low-confidence context | Bounded family contribution; combined context remains in PASS band |
| Direct policy verdict | Evaluate separately from additive attack evidence |
| Behavioral history | Bounded contextual support, not a persistent penalty |
| Correlation | Zero by default until documented evidence independence and validation |
| Unknown, skipped, failed control | No invented numeric contribution |

Không ấn định trọng số production theo cảm tính. Dùng weight registry versioned, có rationale,
family cap, confidence, eligible scope và calibration evidence. Bắt đầu bằng candidate
shadow-only; `H = 0` và `K = 0` đến khi producer và correlation contract được kiểm chứng.
Không giả định nhiều detector đồng nghĩa với nhiều nguồn bằng chứng độc lập.

Giữ ngưỡng mặc định LIMIT=50, BLOCK=80 cho so sánh ban đầu, đọc ngưỡng đã validate từ config.
Điểm C của context-only phải nằm dưới LIMIT kể cả khi ngưỡng config thay đổi hợp lệ.
Không suy ra xác suất tấn công từ thang điểm heuristic hoặc dùng quyết định gateway làm
nhãn ground truth cho ML. Các trọng số số học cụ thể là đối tượng hiệu chuẩn, chưa được duyệt.

### 3.3. Behavioral history (handoff P0.9.1.5)

- Tận dụng observation/counters hiện có sau khi xác minh source, freshness, scope và privacy.
- Không xây dựng lại toàn bộ feature engineering của P2 trong P0.9.
- Lịch sử chung IP chỉ là ngữ cảnh, không quy kết cá nhân. Không deny chỉ vì IP có lịch sử xấu.
- Không lưu tổng điểm request như state cho request tiếp theo.
- Missing history: không có historical contribution; không đánh đồng unavailable với empty.
- Temporal decay làm giảm ảnh hưởng observation theo tuổi; không phạt request sạch hoặc
  làm mới TTL của historical abuse chỉ vì có lưu lượng hợp lệ.
- Giữ TTL/counter bounds, clock rollback handling và atomicity cho state còn cần thiết.

## 4. Decision contract (handoff P0.9.1.6)

| Condition | Target decision | Score interpretation |
| --- | --- | --- |
| Mandatory denial / existing valid ban | Preserve denial | Explicit policy basis; not attack probability |
| Required control unavailable | Preserve prior denial or unavailable | No fabricated score |
| Inspection rejection | Preserve inspection status | Not evaluated if scoring did not occur |
| Rate/account mitigation | LIMIT where applicable | Explicit policy basis, not evidence of exploit |
| Valid eligible scored decision | PASS / LIMIT / BLOCK by thresholds | Score-based decision |

Với score-based decision: 0 <= S < L: PASS; L <= S < B: LIMIT; B <= S <= 100: BLOCK.
Các mandatory outcomes có precedence độc lập; không ép một số điểm attack để giải thích
mọi HTTP status. Không publish observed/candidate score dưới tên enforcement score.
Nếu policy sử dụng score để quyết định thì action phải khớp band; không có 100/PASS.
Nếu decision hoàn toàn do mandatory policy thì enforcement score có thể null kèm basis;
không trộn null với 0. Chốt schema với P0.9.3; giữ legacy fields có version rõ ràng khi migrate.

Cần phân biệt `gateway_action` với HTTP outcome của upstream (vd. Django trả 429).
JWT reauth status, asset LIMIT parity, account backoff và ban policy thuộc P0.9.4.
Không gọi IP-ban issuer từ score hoặc từ shadow correlation. Auto issuance vẫn fail-closed.

## 5. Implementation sequence and dependencies

| Checkpoint | Work | Candidate acceptance |
| --- | --- | --- |
| .2 | Classification, provenance and evidence-family contract | Review complete; unknown/fault semantics specified |
| .3 | Pure scoring design, bounded contributions and decision semantics | Design review; no live threshold change |
| .4 | Remove IP reputation code and config dependencies | No score read/write; existing ban/accounting untouched |
| .5 | Add bounded eligible history if justified | Clean/NAT safety; freshness and failure handling |
| .6 | Integrate decision contract and route-compatible enforcement | Mandatory controls preserved; score/action consistent |
| .7 | Targeted regression and integrated acceptance | Evidence, source/image IDs and residuals retained |

Dependency inventory for .4: `risk_engine.lua`, Redis scripts and `risk:v1:` state,
legacy decay environment/config validators, compose wiring, Lua/Redis tests, telemetry,
CI runner, documentation and monitoring/benchmark consumers. Verify all references before
changing configuration. Do not delete active Redis state or flush databases; plan rollback
and natural expiration of unused legacy keys. Preserve evidence and old revision behavior.

## 6. Acceptance test design

| ID | Synthetic/local test property | Expected invariant |
| --- | --- | --- |
| SC-01 | Duplicate or reordered evidence | Stable, bounded candidate score |
| SC-02 | Context-only observations | No score-only deny; no IP penalty |
| SC-03 | Existing mandatory denial | No downgrade from scoring |
| SC-04 | Unavailable/skipped control | No invented clean or attack evidence |
| SC-05 | Candidate score at configured boundaries | Correct score-based action |
| SC-06 | Same shared IP, unrelated valid client | No inherited IP penalty |
| SC-07 | Valid bounded history with aging | Influence decreases; no clean TTL extension |
| SC-08 | History unavailable, stale or malformed | Defined degradation; no fabricated history |
| SC-09 | Shadow disabled or enabled | Same live enforcement for identical inputs |
| SC-10 | Route integration and upstream responses | Correct gateway/HTTP provenance |
| SC-11 | No reputation state, preserved other Redis state | No unintended ban/accounting mutation |
| SC-12 | Independent benign/attack holdout | Compare FP/FN and decision outcomes; disclose limits |

Use existing fail-closed test dispatcher where applicable. Preserve V1 characterization
5/6 and corrected V2 6/6 separately; baseline characterization is not candidate acceptance.
Run focused unit tests, one affected integration suite and final CI at the appropriate gate.
Record source SHA, image ID, config without secrets, commands, expected/observed, log hashes,
limitations and test corpus version. Do not count historical test results as new runs.

## 7. Source review references (pinned commit above)

- `nginx/lua/risk_engine.lua`, `bad_bot.lua`: legacy scoring and scanner saturation.
- `nginx/lua/security_signal_adapter.lua`, `security_policy.lua`: shadow registry and policy.
- `nginx/lua/security_shadow.lua`, `gateway_fault_guard.lua`: collection gating and early exit.
- `nginx/lua/security_terminal.lua`, `metrics_labels.lua`, `nginx/nginx.conf`: decision telemetry.
- `nginx/lua/security_correlator.lua`, `ip_ban_authorizer.lua`: independent ban authorization.
- `docappsystem/docappsystem/login_accounting.py`: account-aware login policy, conditional on V3.

Review status: classification and scoring architecture proposed; no implementation or new runtime
results. Numeric calibration and enforcement integration remain open. No repository write performed.
