# P0.9 — Final Rule-Based Refinement & Research Acceptance

- Đề tài: Adaptive Security Gateway phòng chống tấn công lớp 7 dựa trên OpenResty và ML.
- Ngày chốt kỹ thuật và hợp nhất hồ sơ: 10/12/2026 (GMT+7).
- Phiên bản tài liệu: 2.0 — Unified acceptance and research handoff.
- Trạng thái kỹ thuật: **COMPLETE WITH FINDINGS AND LIMITATIONS (research scope)**.
- Trạng thái hồ sơ: chờ tích hợp documentation-only PR và owner xác nhận closure.
- Refined source: `70875e7d0894b053255bf800cfc94444193fd0a7` (`develop`).
- Refined research tag: `v0.2.0-rule-based-refined` (remote verified).
- Không phải Production release, Dataset Ready, Model Ready hoặc Hybrid Ready.

## 1. Mục tiêu, phạm vi và kết luận tổng thể

P0.9 là đợt refinement cuối của Rule-Based trước P2. Mục tiêu là loại bỏ persistent IP
reputation khỏi Risk Engine, bảo toàn mandatory controls, chuẩn hóa chất lượng điểm và
nguồn gốc quyết định, đồng bộ configuration và tinh gọn dependency lỗi thời. Các contract
nghiên cứu chuẩn bị cho ML nhưng không kích hoạt adaptive scoring trong runtime.

Tài liệu này hợp nhất tám báo cáo P0.9 (xem mục 11). Những trạng thái pending trong báo cáo
trung gian được đối chiếu với commit, kết quả Local, PR-36 #1, develop #16 và tag đã xác minh.
Các bảng lịch sử giữ nguyên phạm vi thực nghiệm, không được hiểu là test mới hoặc full closure
của mọi mục tiêu thiết kế ban đầu. Owner là người thực hiện thay đổi Git; review chỉ đọc.

### 1.1. Acceptance matrix

| Checkpoint | Commit | Kết luận |
| --- | --- | --- |
| P0.9.1 | `ab90e46` | Scoped request-scoped refactor; candidate contracts, 740 aggregate PASS |
| P0.9.2 | `e3e36f0` | Scoped review, không đổi detector; residual FN/FP findings |
| P0.9.3 | `f5a3204` | 76 cases ở 3 suites cuối; telemetry và leakage contract |
| P0.9.4 | `bc6e9cc` | 18/18 config, 3/3 preflight; policy review với runtime limits |
| P0.9.5 | `c42d21a` | Retire obsolete suites và caller; static acceptance |
| P0.9.6 | `10e574a`, `ae58690` | 747 single-run CI PASS, image và isolated integration |
| P0.9.7 | `70875e7` | Develop CI và tag PASS; documentation/owner gate còn chờ |

Không thay đổi WAF/JWT validation, threshold đang dùng, IP ban authority hoặc mở rộng
hạ tầng chỉ để tăng số lượng tính năng. Không đánh đồng score, HTTP status, detector
verdict và ground truth. Không xóa dữ liệu Redis hoặc historical evidence.

### 1.2. Kiến trúc trước và sau refinement

| Thành phần | Baseline v0.1.0 | Refined v0.2.0 |
| --- | --- | --- |
| Risk Engine | Legacy IP reputation path | Request-scoped compatibility engine |
| Behavioral decay | Legacy reputation decay | Pure history freshness reference; not wired |
| Candidate scoring | Chưa có contract chuẩn hóa | Explicit research profile; not enforced |
| JWT telemetry | Thiếu 7 reason mappings | Bounded mapping đầy đủ nhóm đã review |
| Audit/Telegram | Partial score thiếu quality state | Numeric only for final state |
| WAF | Detector v2 | Không đổi detector; giữ residual findings |
| Gateway regression | Historical 699 cases | 747 cases, PR-36 single-run CI |

Tăng ròng 48 cases không chứng minh tăng detection accuracy hoặc line coverage.

### 1.3. Phân biệt các loại bằng chứng

- Static review và mock unit tests chứng minh các contract được kiểm tra, không phải
  toàn bộ hành vi HTTP hoặc attack effectiveness.
- Local aggregate regression không phải một lần chạy liên tục; PR CI đã bổ sung gate này.
- Local candidate, PR CI image và develop CI là các execution identities khác nhau.
- Historical WAF holdout và performance measurements giữ đúng source/image/workload gốc.
- Develop #16 được xác minh qua GitHub checks/status, chưa review console/ZIP riêng.

## 2. P0.9.1 — Risk Engine & Behavioral Risk Scoring

### 2.1. Baseline characterization và thay đổi kiến trúc

Baseline V1 5/6, V2 6/6 theo Local output; V2 sửa kỳ vọng characterization, không phải
sửa detector để đạt test. Legacy engine có thể cho contextual score 100/PASS; scanner
có thể làm persistent reputation bão hòa, clean request không sử dụng historical score.
Đây là lý do tách request-scoped score khỏi persistent IP penalty và quyền cấp IP ban.

Risk Engine hiện không đọc/ghi persistent IP reputation, không lưu tổng điểm sang
request kế tiếp, không cấp ban. Redis vẫn phục vụ các chức năng rate/accounting/ban
độc lập; isolation fixtures không chứng minh toàn bộ trạng thái Redis live.
Legacy detector points, bonuses và combination rules vẫn nằm trong compatibility path;
raw accumulator hữu hạn, không âm, được chuẩn hóa trước khi bounded scoring. Không
coi legacy score là calibrated score hoặc buộc action theo band của candidate.

`security_policy.lua` giữ policy API và tích hợp pure candidate decision/context scorer;
không thêm module decision riêng. Canonical classification tích hợp shadow adapter.
`behavior_history_decay.lua` là utility thuần, chưa kết nối qualified history producer.

### 2.2. Security Signal Classification Contract

Đây là contract thiết kế và phần candidate đã được kiểm thử thuần, không phải live
scoring contract đã được kích hoạt. Confidence là độ chắc chắn của observation,
không phải xác suất người dùng độc hại. Scope phải tương ứng đối tượng chịu tác động.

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

#### Provenance and availability

- Tận dụng canonical registry trong `security_signal_adapter.lua` và `security_policy.lua`.
- Registry hiện là shadow contract; không lấy output tùy ý từ HTTP header hoặc client JSON.
- Canonicalize alias và deduplicate theo trusted producer, ID và evidence family.
- Unknown observations không tự nhận trọng số hoặc quyền enforcement. Preserve existing denial.
- Wrong-source/malformed observations xử lý theo control-fault contract, không suy diễn attack.
- Phân biệt observed, not applicable, skipped, unavailable; absence không mặc nhiên là clean.
- `security_shadow.start()` hiện phụ thuộc feature flag. Live scoring không được phụ thuộc
  vào việc bật shadow logging. Trước khi enforce cần tách provenance collection khỏi compare/logging
  hoặc chứng minh một adapter độc lập tương đương trước khi chuyển enforcement.
- Không chạy lại detector chỉ để tính thêm điểm: bảo toàn short-circuit và side effects.

### 2.3. Candidate Scoring Contract

`S_candidate = clamp(C + H + K, 0, 100)`

- `C`: Tổng đóng góp từ các evidence family đã chuẩn hóa trong request.
- `H`: Đóng góp của lịch sử hợp lệ, có giới hạn và giảm theo thời gian.
- `K`: Đóng góp tương quan có căn cứ, không cộng trùng với `C` hoặc `H`.
- `clamp`: Giới hạn điểm hữu hạn trong [0, 100]; invalid input không trở thành score hợp lệ.
- Không cộng `ctx.security.risk` cũ với điểm từ cùng detector. Legacy score chỉ dùng đối chứng.
- Trong mỗi family, dùng đóng góp lớn nhất cho bằng chứng trùng nguồn gốc; chỉ cộng thêm
  nếu có chứng minh chúng phản ánh các quan sát khác nhau.
- Không có Redis-backed IP penalty, IP reputation floor hoặc historical score override.

#### Weight and correlation design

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

Implementation hiện tại yêu cầu research profile versioned, không có default production
weights; family maxima, context budget dưới comparison LIMIT, không tự cấp quyền enforce.
H và K vẫn không hoạt động. Không diễn giải absent/unknown/unavailable thành clean evidence.

### 2.4. Behavioral history và temporal decay

- Tận dụng observation/counters hiện có sau khi xác minh source, freshness, scope và privacy.
- Không xây dựng lại toàn bộ feature engineering của P2 trong P0.9.
- Lịch sử chung IP chỉ là ngữ cảnh, không quy kết cá nhân. Không deny chỉ vì IP có lịch sử xấu.
- Không lưu tổng điểm request như state cho request tiếp theo.
- Missing history: không có historical contribution; không đánh đồng unavailable với empty.
- Temporal decay làm giảm ảnh hưởng observation theo tuổi; không phạt request sạch hoặc
  làm mới TTL của historical abuse chỉ vì có lưu lượng hợp lệ.
- Giữ TTL/counter bounds, clock rollback handling và atomicity cho state còn cần thiết.

Pure reference sử dụng freshness factor `2^(-age / half_life)` khi observation, timestamp,
policy và age hợp lệ; expired, unavailable hoặc inconsistent không được biến thành dữ liệu
đã quan sát. Utility không đọc/ghi state và không quyết định action. Việc qualification
producer, bounded history và wiring thuộc P2/P4.

### 2.5. Decision contract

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
không trộn null với 0. P0.9.3 giữ schema hiện hành; candidate score không xuất dưới tên enforcement score.

Cần phân biệt `gateway_action` với HTTP outcome của upstream (vd. Django trả 429).
JWT reauth status, asset LIMIT parity và account backoff vẫn cần route-aware qualification.
Không gọi IP-ban issuer từ score hoặc từ shadow correlation. Auto issuance vẫn fail-closed.

### 2.6. Implementation sequence và phạm vi nghiệm thu

| Checkpoint | Kết quả thực tế |
| --- | --- |
| .1 | Legacy characterization V2 6/6; nhận diện score/reputation limitations |
| .2–.3 | Classification, evidence family, candidate scoring/decision design |
| .4 | Bỏ IP reputation khỏi runtime compatibility engine; isolation regressions |
| .5 | Pure temporal decay; chưa có qualified history source |
| .6 | Candidate policy, evidence classification và contextual scoring hợp nhất |
| .7 | Aggregate offline regression 740 cases; commit `ab90e46` |

Config cleanup đã xử lý ở P0.9.4; obsolete CAS/TTL integration tests được retire
ở P0.9.5. Không xóa old Redis state hoặc lịch sử Git. Không đóng full original
scoring scope vì live calibration, provenance và history qualification còn mở.

### 2.7. SC-01–SC-12: design requirements và bằng chứng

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

Bảng acceptance tại thời điểm P0.9.1 (các HTTP/CI bằng chứng bổ sung ở mục 7):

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

### 2.8. Test evidence registry (các đợt chạy có overlap)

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
is not Jenkins execution. Untracked source/test/docs were subsequently included in the P0.9.1 commit.

Final local gate tại P0.9.1:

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

Các lỗi harness và giới hạn source identity được bảo toàn trong mục 7. Không cộng
các đợt targeted runs vào 740 như các test cases độc lập. P0.9.1 là scoped offline
acceptance; CI sau đó kiểm thử source tích hợp, không chứng minh calibration.

### 2.9. Source/evidence identity tại P0.9.1

Source review anchors: `nginx/lua/risk_engine.lua`, `bad_bot.lua`,
`security_signal_adapter.lua`, `security_policy.lua`, `security_shadow.lua`,
`gateway_fault_guard.lua`, `security_terminal.lua`, `metrics_labels.lua`,
`nginx/nginx.conf`, `security_correlator.lua`, `ip_ban_authorizer.lua` and
`docappsystem/docappsystem/login_accounting.py`. These identify the reviewed
contracts, not a claim that every module was changed.

Reviewed base: `ac797ac9760250719d3f93ba22710f87618f7dc5`.
Latest candidate patch `P0916_context_scoring.patch` SHA256:
`c3ae044533d4391f9e0ad4b3e3f1ee74b7de3a11e70ff898027f0dc8cf82edf2`.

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
  At the P0.9.1 checkpoint, full working-tree and rebuilt-image identity was unverified.

Các hash trên thuộc checkpoint P0.9.1, không phải full image/source manifest của
revision cuối. Risk Engine hash sau đó khớp CI Fault Lab manifest (mục 7).
Evidence: `D:/ASG-Benchmark/evidence/p09_1/`. Preserve `final_gateway_regression.log`,
actual retry console (not reconstructed), `final_gateway_remainder.log` and
`final_source_metadata.log`.

## 3. P0.9.2 — WAF False Negative & False Positive Refinement

Disposition: scoped no-detector-change review accepted tại `e3e36f0`.
Giữ inspection budgets, credential privacy, mandatory denials, request isolation,
fault handling và locked evidence. Không xây parser hoặc WAF mới khi chưa có căn cứ.

### 3.1. Historical evaluation (P0.7)

Source: `docs/P0_7_RULE_BASED_SECURITY_BENCHMARK_ACCEPTANCE_2026-12-07.md`, section 3.1.

| Evaluation | TP | TN | FP | FN | Recall | Observed FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| v1 holdout before remediation | 40 | 80 | 0 | 24 | 62.50% | 0/80 |
| v2 known regression on v1 corpus | 64 | 80 | 0 | 0 | 100% | 0/80 |
| v2 independent contextual holdout | 48 | 60 | 0 | 12 | 80% | 0/60 |

The v2 holdout recorded 90% accuracy, 100% observed precision and 88.89% F1.
The 60 attack rows represent 15 templates in four contexts; 12/15 templates
were detected. Repeated contexts are not independent attack mechanisms. The
v1 corpus became known development regression data after remediation. No
population false positive rate, exploitability or production prevalence follows.

| Finding | Historical evidence | Disposition |
| --- | --- | --- |
| WAF-EVAL-01 | Remediated in P0.7 | Retain evidence |
| WAF-EVAL-02 | 4 SQLi FN rows | OPEN; residual detector limitation |
| WAF-EVAL-03 | 8 XSS FN rows | OPEN; residual detector limitation |
| Policy probes | 4 diagnostic matches | Retain context-dependent observations |
| Parser consistency | JSON duplicate keys LAST_WINS | Diagnostic; cross-layer proof absent |

Do not tune against the locked v2 holdout and subsequently claim a fresh
independent estimate from it. Preserve original results, including all FN/FP.

### 3.2. Inherited WAF regression

197 mandatory executions là subset của P0.9.1 aggregate; không phải đợt mới.

| WAF regression scope | Mandatory PASS |
| --- | ---: |
| Inspection safety | 21 |
| Multipart/auth | 17 |
| Multipart parser | 21 |
| Normalization | 18 |
| Resource budget | 11 |
| Reputation isolation | 8 |
| Benign fixture | 62 |
| Attack fixture | 32 |
| Context controls | 7 |
| Total | 197 |

The three detector fixtures contain 101 mandatory classified/control rows:
61 benign gates and 40 positive controls, all successful in this known suite.
Fourteen other rows are diagnostic/coverage-only. The observed 0/61 benign
rejections and 40/40 control matches are not independent population estimates.
Do not combine these counts with historical holdout results for an accuracy claim.
No fresh test execution was performed for this P0.9.2 review.

### 3.3. Source identity và defense-in-depth

| GitHub source path | Git blob |
| --- | --- |
| `nginx/lua/waf_sqli_xss.lua` | `39425880e73364331c78524e4559dfab908cf821` |
| `nginx/lua/waf_multipart.lua` | `8c641e743cb015216be47b438aacd366614932de` |
| `nginx/tests/fixtures/waf_benign_corpus.json` | `27de63f692f4a632c64b376c4d7f628e9358d27f` |
| `nginx/nginx.conf` | `bb4a7c0ca5ed7abf4d2dfa6d2198131dfcfc7909` |

Bảng hash là source review tại revision gốc. Local identity tại P0.9.2 được xác nhận
trước commit; `nginx.conf` sau đó thay đổi ở P0.9.4 do config cleanup. Detector và
fixtures không đổi trong WAF refinement. Không dùng hash config lịch sử như hash cuối.

Fixture metadata and the final regression identify WAF-050 (literal Unicode
escape), WAF-064/065/066 (technical literals) as diagnostic matches. WAF-067
was a diagnostic non-match; WAF-060–063 were credential-policy non-matches.
These are not mandatory business allow gates. The historical credential notes
refer to an earlier checkpoint; do not use them as current route documentation.
No broad field exemption or allowlist is justified by these diagnostics.

`docappsystem/dasapp/models.py` contains personal/contact fields and appointment
text including `additional_msg`, `remark`, `prescription` and `recommendedtest`.
Legitimate medical text, Unicode and ordinary punctuation require appropriate
business validation, safe rendering and privacy protection. Free-text fields
must not be exempted from WAF simply because they are legitimate business fields.

The previous lexical review of `views.py`, `userviews.py`, `docviews.py` and
`adminviews.py` found ORM and form access, and no direct `json.loads`,
`request.body`, `request.data`, raw SQL execution or `mark_safe` calls in those
files. `urls.py` contains a constant database health-check query.

Additional targeted lexical review at the pinned revision covered:

- `docappsystem/templates/appointment.html` and `profile.html`;
- `docappsystem/templates/doc/patient_appointment_details.html`;
- `docappsystem/templates/admin/patient_appointment_details.html`;
- `docappsystem/templates/user_appointment-details.html` and `search-appointment.html`;
- `docappsystem/static/assets/js/script.js` and `static/js/main.js`.

No `safe`/`safeseq` filter, explicit `autoescape off`, searched DOM HTML API
or template interpolation inside a script block was found in these selected
files. This is a lexical scan, not an end-to-end data-flow audit or proof of
safe rendering in all contexts. A broader scan exceeded the connector call
limit; only the successful targeted reads are counted. Keep parameterized data
access, contextual escaping, authorization and input validation independent
of detector results. Do not infer backend exploitability from detector FN.

The duplicate JSON-key diagnostic is retained. The inspected main views do not
establish a production parser disagreement. Do not add a second JSON parser
solely to change a diagnostic. Review parser consistency if JSON-consuming
endpoints are introduced or independently confirmed.

### 3.4. Quyết định refinement và acceptance gates

No signature change was made on the evidence available in this checkpoint.
The historical holdout is not a fresh development dataset, and aggregate FN
counts do not justify claiming a corrected detector. There is no demonstrated
business requirement to allow the four diagnostic literals unconditionally.
This decision protects known controls and avoids arbitrary rule tuning; it
also means actual FN/FP improvement has NOT been established.

A future revised candidate must use a separately reviewed development set,
predeclared legitimate business expectations, independent labels and a fresh
locked evaluation. Preserve historical holdouts; report TP/TN/FP/FN and UNKNOWN
separately, both request and template units, with uncertainty and legitimate
user impact. Use the existing isolated evaluation infrastructure. No live
workload is authorized by this report. Do not treat detector decisions or HTTP
status as ground truth for ML.

| Gate | Final scoped disposition |
| --- | --- |
| WAF-R01 | Source/frozen evidence checked; commit `e3e36f0` |
| WAF-R02 | Targeted lexical business-context review complete |
| WAF-R03 | No detector change; actual FN/FP improvement not established |
| WAF-R04 | Inherited regression; final CI revalidated known suites |
| WAF-R05 | New independent evaluation NOT PERFORMED |
| WAF-R06 | Historical counts retained, no new population estimate |
| WAF-R07 | Inherited privacy/safety contracts; isolated CI scope only |

P0.9.2.1–.2 reviewed, .3 no-change decision, .4 inherited regression, .5 scoped
acceptance. WAF-EVAL-02/03 OPEN. Nếu đánh giá lại ở P5, dùng independent data phù hợp;
không khẳng định ML behavioral detection sẽ sửa content-detector false negatives.

## 4. P0.9.3 — JWT & Security Telemetry

Disposition: scoped offline acceptance tại `f5a3204`; final CI ở mục 7.
Giữ nguyên authentication, HTTP enforcement, metric names, Access Log v3 và Audit v1.

### 4.1. Findings và score quality

| ID | Finding | Disposition |
| --- | --- | --- |
| JWT-REASON-01 | Bảy reason JWT thiếu trong bounded allowlist | Offline PASS |
| TELEMETRY-SCORE-01 | Audit/Telegram xuất partial score không có quality | Offline PASS |
| RISK-OBS-01 | Heuristic score và action không đồng nghĩa | Semantics clarified; enforcement OPEN |
| ML-LEAK-01 | Outcome/policy-dependent data có thể gây leakage | Contract reviewed; P2/P3 OPEN |
| LOG-03 | Native operational log residual | Giữ nguyên residual đã ghi nhận |

#### JWT reason mapping

`metrics_labels.lua` bổ sung `jwt_malformed`, `jwt_blocked_cache`, `jwt_payload_invalid`,
`jwt_no_exp`, `jwt_expired`, `jwt_nbf`, `jwt_iat_future`. Giữ bốn reason JWT trước đó và thứ tự
ưu tiên tương đối của reason đã tồn tại. Đây là mapping các signal producer quan sát được,
không phải phân loại ground truth hoặc bằng chứng toàn bộ các tín hiệu đều là tấn công.
`jwt_config_error` là operational failure, không được biến thành attack evidence.
`jwt_blocked_cache` là lý do cache denial; không suy ra nguyên nhân xác thực gốc.

#### Risk score quality và provenance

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

### 4.2. Targeted regression và source review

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

Final diff xác nhận 11 dòng trong `security_terminal.lua` chỉ gồm hai comment và
chín dòng trống; không có thay đổi logic ngoài dự kiến. Commit đã hoàn tất.
76 cases là phiên bản mới nhất của ba suites, không phải 98 unique cases.

### 4.3. ML Feature Readiness & Leakage Prevention

Nguồn contract giữ nguyên: mục 8 của `docs/P0_6_SECURITY_ACCEPTANCE_2026-12-02.md`,
`tests/behavioral/feature_reference.py` và mục V.2 của `docs/Ke_hoach_tong_the_ASG_ML.md`.
Không thay đổi tên, thứ tự, đơn vị hay missing policy của 10 features v1.

#### Nguồn dữ liệu và giới hạn

`behavior_observer.lua` đo aggregate metrics: arrivals, completions, request bytes,
size samples, login outcomes, observation errors. Sáu access pipelines có route labels
cố định; không có per-client state, group token, URI token, UA token hay event-time export.
Không suy ra per-client features từ Prometheus scrape counts hoặc Security JSON v3.
Các counter có thể reset, mất observation, thiếu series; missing không phải measured zero.

`feature_reference.py` là offline reference cho một caller-certified group, không phải collector.
Coverage mặc định false; reference lọc theo event time nhưng caller phải xác nhận availability,
grouping, dedup và completeness. 13 test methods hiện có đã được review về phạm vi; không chạy
lại trong P0.9.3 vì implementation không đổi. P2 phải xác minh online/offline parity.

#### Feature eligibility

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

#### Cutoff, coverage và missingness

Với cutoff t và width w (10000/60000 ms), dùng latest completed epoch-aligned half-open window
`[floor(t/w)*w-w, floor(t/w)*w)`. Arrival và completion có event time riêng. Cả event time lẫn
thời điểm observation thật sự khả dụng phải đáp ứng cutoff; không sử dụng completion của request
đang cần quyết định. Chỉ dùng cửa sổ đã được xác nhận complete theo watermark/loss policy.
Late observations không được âm thầm sửa feature vector đã dùng để inference.

Unknown coverage -> null; zero chỉ dùng với count có coverage đã xác nhận. Ratio không có mẫu,
missing token, thiếu interval hoặc unknown login outcome xử lý đúng reference. Không blanket
fill-null bằng 0. Preprocessing/imputation nếu cần phải fit trên train, versioned và dùng nhất quán.

#### Ground truth và split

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

#### Điều kiện Dataset Ready còn mở

Giữ kế hoạch P2.1 protocol/labels, P2.2 bounded grouping/collector, P2.3 minimized observations,
P2.4 window features, P2.5 leakage-safe split/version. Cần chứng minh event-time/availability,
loss/reset/dedup, coverage, privacy, dataset card, online/offline parity và locked holdout.
Không tuyên bố Dataset Ready chỉ từ telemetry unit tests hoặc historical aggregate metrics.

### 4.4. Acceptance

P0.9.3.1 JWT reason, .2 score semantics, .3 tested telemetry paths: offline PASS.
P0.9.3.4 contract review complete; .5 final source/commit PASS. RISK-OBS-01 vẫn mở
ở tầng enforcement. Không khẳng định toàn bộ consumers, log rotation hoặc Telegram
thật đã được kiểm định. Runtime evidence mới có phạm vi tại mục 7.

## 5. P0.9.4 — BLOCK, LIMIT, Brute-force & IP Ban Policy

Disposition: scoped acceptance with runtime limitations tại `bc6e9cc`.
Không đổi threshold, TTL, ban authority hoặc detector algorithms.

### 5.1. Request mitigation và IP Ban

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

Live route-level policy consistency còn mở; cần qualification bổ sung, bao gồm
sự phù hợp giữa action, status và route policy. RISK-OBS-01 chưa đóng ở tầng
enforcement. Không suy ra mọi route có hành vi như nhau từ unit tests.

### 5.2. NAT-aware accounting và ban authority

Review `docappsystem/docappsystem/login_accounting.py` và
`nginx/lua/brute_force_login.lua`: giữ account/pair-aware accounting, IP-based
observations và trusted login outcomes; không phục hồi IP-wide risk penalty.
Không coi IP là định danh duy nhất của người dùng hoặc một lỗi đăng nhập là
bằng chứng tấn công. Không đồng nhất HTTP 403/429 với authentication failure.

Source có V3 accounting không chứng minh môi trường đang bật chức năng.
`LOGIN_ACCOUNTING_ENABLED` chưa được xác minh trên Production trong P0.9.6.
Không thay đổi Production hoặc giả định đã có coverage đầy đủ.

#### Automatic IP Ban Authority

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

### 5.3. CONFIG-RISK-01 — Configuration drift

Risk Engine mới không còn tiêu thụ `RISK_DECAY_ENABLED` và `RISK_DECAY_FACTOR`.
Hai threshold `RISK_LIMIT_THRESHOLD` và `RISK_BLOCK_THRESHOLD` vẫn cần thiết.
Validator mới yêu cầu hai threshold, kiểm tra legacy decay nếu được khai báo.
Giữ validation duplicate, malformed assignment, finite/range và ordering.
Không dùng việc bỏ requirement decay để nới lỏng threshold validation.

| File | Thay đổi đã áp dụng |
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
Final review sau đó xác nhận diff sáu file đúng phạm vi và commit `bc6e9cc`.
Không cộng 98 inherited tests vào 18 test mới như một đợt thực thi duy nhất.

### 5.4. Acceptance

P0.9.4.1–.3 scoped policy review, kế thừa 98 offline tests; .4 18/18 configuration,
3/3 environment preflights PASS; .5 final source/commit PASS. Không tuyên bố
rollback thật, production V3 activation hoặc full route parity. Candidate image
và isolated runtime validation ở mục 7; các residual còn mở ở mục 9.

## 6. P0.9.5 — Architecture Consolidation & Repository Refactoring

Disposition: scoped static acceptance tại `c42d21a`. Không di chuyển hàng loạt
thư mục hoặc rewrite benchmark harness; deadline 31/12/2026.

### 6.1. ARCH-LEGACY-01 — Dependency audit và cleanup

- P0.9.1 removed persistent IP reputation from the request-scoped Risk Engine.
- P0.9.4 configuration regression: 18/18 tests and 3/3 environment preflights passed.
  Configuration acceptance was scoped; subsequent image/config validation is in section 7.
- Local grep at `bc6e9cc` found historical references in
  `docs/P0_2_SECURITY_ACCEPTANCE_2026-11-21.md` and two active calls at lines 142 and
  144 of `tests/run-integration.sh`. The search excluded the two legacy scripts.
- The owner confirmed both legacy scripts exist under `v0.1.0-rule-based-baseline`.
- The read-only review of `tests/run-integration.sh` at GitHub revision
  `ac797ac9760250719d3f93ba22710f87618f7dc5` confirmed the Redis branch and count
  increments. Final Local cleanup evidence and the merged tree later confirmed the intended inventory.

| Path | Disposition |
| --- | --- |
| `nginx/tests/test_reputation_atomic_live.sh` | Removed after caller cleanup |
| `nginx/tests/test_reputation_cas_live.sh` | Removed after caller cleanup |
| `tests/run-integration.sh` | Removed two obsolete calls and corresponding count increments |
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

### 6.2. Architecture boundaries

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

### 6.3. Acceptance và giới hạn

Shell syntax, dependency gate, historical scripts in frozen tag, whitespace,
30-suite parity và commit được xác nhận trong Local review. Hai scripts obsolete
đã xóa; runner cập nhật; Redis recovery helper và historical audit tool giữ nguyên.
Số mode suites ở bảng trên là static inventory, không phải execution results.
Không xóa Redis state, giảm active Lua coverage hoặc sửa production runtime.

## 7. P0.9.6 — Final Regression, Integration & CI Acceptance

### 7.1. Harness finding P0917-HARNESS-01 và Local regression

P0.9.1: initial 564 cases rồi `HARNESS_ERROR source_load` tại Multipart Auth;
retry 17 và remainder 159, tổng 740 across 30 suites/32 successful invocations.
Nguyên nhân chưa xác định. Tại P0.9.6, lỗi tương tự tái diễn sau 571 cases (24 suites).
Bốn loader-input Git blobs khớp source review; diagnostic trong
`nginx/tests/test_waf_multipart_auth.lua` ghi lỗi từ `loadfile()` khi nạp source
thất bại; không thay assertion hoặc exit status. Commit `10e574a`.

Targeted diagnostic: 197/197 PASS (7 suites, 9 invocations), trong đó 21 cases
Inspection Safety trùng với run đầu. Aggregate 571 + 197 - 21 = 747 cases.
Không tuyên bố single-run Local PASS. PR-36 #1 sau đó hoàn thành 747/747 trong
một lần chạy CI, 30 suites, 32 invocations; Multipart Auth 17/17. Root cause
vẫn OPEN, diagnostic giữ nguyên. Không cần chạy lại chỉ để tìm lỗi đã không tái hiện.

### 7.2. Candidate image và Terminal Telemetry Lab (Local)

| Item | Result |
| --- | --- |
| Candidate revision | `10e574aae54c3813d1d3c742d2c6661f5b91a2f0` |
| Image tag | `adaptive-security-gateway:p096-10e574aae54c` |
| Source/image integrity | 27/27 (26 Lua modules + nginx.conf) MATCH |
| OpenResty configuration | PASS; self-signed SSL stapling warning |
| Terminal tooling unit | 7/7 PASS |
| Terminal runtime | 9 probes PASS; cleanup PASS |

Local candidate image ID:
`sha256:ec84fbbb1d8220ee86aa1684e3c2365f76b8176a8fd514bcdd1e5d8d3ee515ce`.
Test tooling image selector commit `ae58690`, không sửa runtime source.
Lab dùng disposable Gateway/Redis/mock backend, không dùng production credentials,
volumes hoặc patient data. Terminal schema, missing risk, explicit provenance,
no false attack audit và metric deltas PASS (7 decisions, 2 valid final scores).
Không chứng minh full route parity hoặc real authentication V3 activation.

### 7.3. PR-36 #1 — Source provenance và artifact review

- Pull request: #36 (replacement for #35), targeting `develop`
- Jenkins: `asg-multibranch/PR-36/1`, result SUCCESS
- Tested source: `ae586907f4fd66dd7af25ea82ef8caf27dcba77b`
- Target revision: `ac797ac9760250719d3f93ba22710f87618f7dc5`
- GitHub synthetic merge: `6720d1f9d944d1b0e2990c039b4a809238bc57df`

Jenkins successfully fetched the PR head and target branch. Its merge operation
produced the feature head commit, which is the actual checkout and build source.
The GitHub synthetic merge reference is not the actual checked-out commit.
The archived `source-commit.txt` matches the checkout and build source.

Evidence inputs reviewed on 2026-12-10:

| Input | SHA256 |
| --- | --- |
| `console_output.txt` | `250d30d9f843a2040e062467fbb532eeab49b09636446d5332aa08d5dcd98027` |
| `archive(5).zip` | `2e83bafdda459b3731074a09279df4966de6d5419de0f25cd81c1b2dba088376` |

The ZIP contains 142 files; CRC validation succeeded. The archived `ci-unit.log`
text matches the console unit-regression segment after removing timestamps and
normalizing boundary whitespace. The ZIP's manifest and summary were inspected
without executing any archived code. CRC and hashes identify the supplied evidence;
they are not an independent attestation of its origin.

Archived fault-lab directory: `gateway-fault-lab-results-ci-Zf1FaDP3/`.
Lab identifier: `asg-fault-lab-5180bbcaba36`.

### 7.4. CI Regression Inventory (PR-36 #1)

| Validation | Result |
| --- | --- |
| Local/CI Lua suite parity | 30 suites PASS |
| Risk configuration unit tests | 18/18 PASS |
| Environment examples preflight in CI | 2/2 PASS |
| Gateway fault wiring unit tests | 10/10 PASS |
| Fault lab helper unit tests | 27/27 PASS |
| Gateway offline regression | 747/747 mandatory cases PASS |
| Gateway suite invocations | 32 invocations, 30 distinct suites |
| Django test run | 131 total, 119 passed, 12 skipped |
| Benchmark Python | 32 modules, 563/563 PASS |
| Behavioral Feature Reference | 13/13 PASS |
| Research offline regression | PASS |
| Image smoke test | PASS |

The previously interrupted local Gateway regression was accepted as aggregate
coverage only. The PR-36 CI run now establishes single-run regression acceptance.
Multipart/auth coverage completed 17/17 cases without `HARNESS_ERROR`.
The earlier recurring source-loading failure is not reproduced in this CI run;
its root cause remains unverified. Retain the diagnostic instrumentation.

Django skips are reported separately; this evidence does not establish execution
or passing results for the skipped tests. Benchmark and feature-reference tests
validate tooling and feature semantics, not trained-model effectiveness.

### 7.5. CI image identity và HTTPS Fault Lab

PR-36 CI built distinct images tagged `ci-PR-36-1-ae586907f4fd`:

- Gateway image ID recorded by CI:
  `sha256:5daafdfb357593bc422c3bcb770082976c88a515ff5aad7d3193d5a63d5d6009`
- App image ID recorded by the lab:
  `sha256:f85be051a994c7327fb1b1685724623f15323be0e4cf12dd7f7af9cca119fb4f`

The HTTPS Fault Lab reported image/source identity PASS. Its manifest contains
17 selected source file hashes (not the entire 27-file local manifest). The
recorded risk engine SHA256 matches the P0.9.1 acceptance checkpoint:
`659a83f33e78309a0950650a2f62ebb3a5822fa482b9e25a355aba17f586a56d`.

The archived lab summary contains 17 distinct cases with matching expected and
actual HTTP status, all PASS. The recorded error is null and cleanup errors
are empty. The scope is mock backend, isolated real Redis and test-only hooks.

| HTTP result | Cases | Upstream behavior |
| --- | ---: | --- |
| 200 | 5 | One expected upstream request per case |
| 503 | 10 | No upstream request |
| 403 | 1 | No upstream request |
| 429 | 1 | No upstream request |

All 12 denial/unavailable cases report observability PASS, exactly one decision
and HTTP-status counter increment, and zero final-risk histogram increment.
This supports fault containment, preservation of established denial and score
quality within the tested matrix, not universal route or attack coverage.

### 7.6. CI status và sự cố hạ tầng

GitHub API inspection confirmed 13 completed check runs: seven successful and
six skipped. The separate `continuous-integration/jenkins/pr-merge` commit
status is successful, yielding the eight successful items shown in the PR UI.

The six skipped release/publish/deployment stages are expected for a PR build.
No Production deployment or image publication is established by this evidence.

PR #35 previously failed discovery and SCM checkout because its PR head ref
was unavailable to Git and REST API queries. Switching Jenkins discovery to
merge strategy restored Jenkinsfile discovery but did not restore checkout.
Close/reopen regenerated only the merge reference. Replacement PR #36 restored
successful fetch and CI without changing application source. Root cause of
GitHub's original reference inconsistency is not established.

PR #35 missing head reference là infrastructure incident, không phải security
regression. PR #36 khôi phục checkout với cùng source. Không đổi Jenkinsfile,
không bypass required checks. P0.9.6.1–.5 được nghiệm thu theo phạm vi trên.

## 8. P0.9.7 — Integrated baseline, documentation và versioning

### 8.1. Integrated revision và Develop CI

| Item | Identity |
| --- | --- |
| Original frozen research source | `ba57696354ac9f9d9f25cf680b00e4bc886c5615` |
| Original tag | `v0.1.0-rule-based-baseline` |
| PR-36 head, actually tested in Jenkins | `ae586907f4fd66dd7af25ea82ef8caf27dcba77b` |
| PR-36 target before merge | `ac797ac9760250719d3f93ba22710f87618f7dc5` |
| GitHub temporary merge for PR-36 | `6720d1f9d944d1b0e2990c039b4a809238bc57df` |
| Integrated develop commit | `70875e7d0894b053255bf800cfc94444193fd0a7` |
| Equal head/integrated Git tree | `dfcd6d80f812d735ed607e20b7d03ecdbc383e37` |

Read-only GitHub review confirms PR #36 is merged, the integrated commit has
both expected parents, and `origin/develop` points to the integrated commit.
The equal tree identifies equal tracked content; it does not prove equal image
bytes, commit metadata, runtime environment or a second successful CI run.
The user reported develop CI SUCCESS and supplied the local fast-forward log.
GitHub API initially returned pending; the final read-only check confirmed
develop #16 on `70875e7` SUCCESS: eight successful check runs, five skipped
check runs, and one successful branch commit status (nine successful items).
Develop DockerHub Publish succeeded. Production deployment stages were skipped.
Do not substitute PR-36 detailed artifact evidence for #16.

Develop #16: 9 successful, 5 expected skipped (8 check runs SUCCESS + 1 branch
commit status SUCCESS); Develop DockerHub Publish SUCCESS. Chưa review riêng
console/artifacts #16, không chuyển test counts PR-36 thành số liệu #16.

### 8.2. Source freeze: hai annotated research tags

| Tag | Tag object SHA | Peeled commit SHA |
| --- | --- | --- |
| `v0.1.0-rule-based-baseline` | `406a6eeb7c40f41b56da6bc729bc845ccf89057b` | `ba57696354ac9f9d9f25cf680b00e4bc886c5615` |
| `v0.2.0-rule-based-refined` | `20fed3a345d20347827bf236e7d21cfd444fa724` | `70875e7d0894b053255bf800cfc94444193fd0a7` |

Remote tag objects và peeled commits đã được xác minh read-only qua GitHub API
ngày 10/12/2026. Tag cũ giữ nguyên; tag mới trỏ đúng develop revision đã qua CI.
Tag mới là source đối chứng chính cho P5, không phải Production release.
Không di chuyển tag sang documentation commit. Historical experiments thuộc
source/image/workload thực sự được kiểm thử, cần matched baseline P5 mới.

### 8.3. Closure gate

- [x] P0.9.1–P0.9.6 scoped acceptance, PR-36 #1 artifacts verified.
- [x] PR-36 merged; integrated source tree khớp PR head.
- [x] Develop #16 status SUCCESS trên revision chính xác.
- [x] Original and refined annotated tags verified remotely.
- [ ] Lưu console/check evidence develop #16; record location/hash nếu có artifacts.
- [ ] Tích hợp unified report và plan v3.1 bằng documentation-only PR.
- [ ] Owner xác nhận residuals, documentation integration và P2 handoff.

Closure record: develop #16 SUCCESS; tag objects/commits như mục 8.2.
Develop evidence location/hash: pending. Documentation commit/PR: pending.
Owner acceptance/date: pending. Không prefill kết quả chưa xảy ra.

Sau documentation/owner gate, ghi nhận P0.9 COMPLETE WITH FINDINGS AND LIMITATIONS
và Refined Rule-Based Baseline Ready. Phần kỹ thuật và versioning đã đạt theo phạm vi;
không tuyên bố mọi original design requirement đã hoàn tất.

## 9. Residual risks và disposition

| Finding or limitation | Disposition |
| --- | --- |
| WAF-EVAL-02/03 | OPEN: historical independent holdout, 4 SQLi and 8 XSS FN |
| WAF effectiveness | Historical 120-row holdout: recall 80%, observed FP 0/60 |
| RISK-OBS-01 | Score meaning clarified; live alignment/calibration deferred P2–P4 |
| P0917-HARNESS-01 | Not reproduced in PR CI; root cause OPEN; diagnostics retained |
| PR #35 missing ref | Recovered via #36; original GitHub cause unverified |
| Login V3 / cross-route policy | Production activation and full route coverage not established |
| Automatic IP ban | No new live issuance authority; independent evidence and NAT gate |
| Build reproducibility | Some dependencies not pinned; image identity per execution |
| Jenkins security advisories | Separate maintenance OPEN; patch before production release |
| P0/P1 historical residuals | Retain FE, LOG, OBS and deferred P1/P5 findings in original reports |
| Dataset / model / hybrid | NOT READY; P2–P4 implementation and evidence required |

Historical WAF and performance experiments belong to their original source,
image and workload. Re-run matched baseline measurements at P5 on the selected
refined version before attributing comparative gains to ML or adaptation.
Do not use policy decisions, HTTP outcomes or historical holdout reuse as
independent attack ground truth. No production release is included here.

Giữ FE-01–04/07, LOG-03, OBS-01 và P1 F.4 deferred theo báo cáo lịch sử. Không
khẳng định Jenkins plugin advisories đã được vá; ưu tiên bảo trì có kiểm soát,
không phát hành Production trước security maintenance. Các giới hạn P0.9 không
được xem là PASS chỉ vì đã được hoãn. Critical regression mới phải được xử lý.

## 10. Handoff sang P2 và phạm vi đến 31/12/2026

Next task: P2.1 Dataset Protocol & independent ground truth. Preserve the ten
existing feature definitions and 10s/60s completed-window reference. Define
coverage, source grouping, availability time, cutoff, label provenance and
split before collecting data. Use approved synthetic lab data; no patient data,
raw credentials or restricted/native log export. Keep mandatory Rule-Based
controls independent from model predictions.

The target is 31/12/2026. Prioritize one explainable trained model, a bounded
collector and a guarded adaptive MVP with an independent evaluation. Optional
models and global threshold auto-tuning are subordinate to evidence quality.
Do not claim Dataset Ready, Model Ready, Hybrid Ready or Research Validated
until each corresponding gate is met.

| Giai đoạn | Mốc đầu ra ưu tiên | Lịch mục tiêu |
| --- | --- | --- |
| P2 | Dataset protocol, bounded collector, 10 features, leakage-safe split | 11–16/12 |
| P3 | Một supervised model, validation, independent test, versioned artifacts | 17–21/12 |
| P4 | Internal inference, adaptive state, off/shadow/enforce, safe fallback | 22–26/12 |
| P5 | Matched A/B/C0/C1/D experiments, RQ1–RQ3, luận văn/demo | 27–30/12 |
| Buffer | Hoàn thiện hồ sơ; không thêm tính năng | 31/12 |

Lịch là mục tiêu, không thay thế acceptance gates. Ưu tiên model thật, dataset có
provenance và independent evaluation thay vì nhiều mô hình hoặc auto-tuning.
Không sử dụng ML để thay thế mandatory controls hay cấp persistent IP ban.

## 11. Evidence registry và lịch sử hợp nhất

Tài liệu hợp nhất không thay thế raw experimental evidence. Giữ bản gốc ngoài Git
với access/retention phù hợp. Không đưa credentials, production `.env`, raw logs,
patient data, private keys hoặc database backup vào repository.

| Evidence | Phạm vi |
| --- | --- |
| `D:/ASG-Benchmark/evidence/p09_1/` | Characterization, targeted và split regression, source metadata |
| `D:/ASG-Benchmark/evidence/p09_3/` | `jwt_reason_mapping.log`, `score_quality.log` |
| `D:/ASG-Benchmark/evidence/p09_4/` | `risk_config_regression.log`, preflight outputs |
| `D:/ASG-Benchmark/evidence/p09_6/` | Final regression, diagnostic, build, manifests, config, terminal integration |
| `console_output.txt`, `archive(5).zip` | PR-36 #1; SHA256 mục 7.3, 142 files, CRC PASS |
| Develop #16 checks | GitHub revision `70875e7`; riêng console/ZIP chưa review |

Historical committed reports P0.9.1–P0.9.5 còn trong frozen refined tag
`v0.2.0-rule-based-refined` ([historical docs tree](https://github.com/NTNguyen055/Adaptive-Security-Gateway/tree/v0.2.0-rule-based-refined/docs)). Hai tài liệu P0.9.6 và tổng hợp v1 chưa tracked theo
Local output; cần giữ bản gốc ngoài repository hoặc trong evidence archive.
Các SHA256 dưới đây là fingerprint của tám file owner cung cấp để hợp nhất, không
phải checksum của raw test logs hay attestation độc lập về nguồn gốc evidence.

- `P0_9_1_6_7_ACCEPTANCE.md`
  SHA256: `6e605de3b3ccdf394459e994880dfb791b57b519a541d8b0edd71bc6a5f72539`

- `P0_9_1_RISK_SCORING_CONTRACT.md`
  SHA256: `4f8903fbfb660e444c91fccb1aab50897aa67c8bbcdc3e9d32623db739cf54b3`

- `P0_9_2_WAF_REFINEMENT.md`
  SHA256: `e402984686df8c8598e6587ee459d7318ccccc5041f5e1331ed0de26c82b8835`

- `P0_9_3_JWT_SECURITY_TELEMETRY_ACCEPTANCE.md`
  SHA256: `2744aedcfa85fedc3625e311d102edd03a3ff8e04aa058f383c66eba62b2f61c`

- `P0_9_4_SECURITY_POLICY_ACCEPTANCE.md`
  SHA256: `1260601b4cca89cedd98aeac2a222d14e367267cfc8ccf360be48e2673db8cfd`

- `P0_9_5_ARCHITECTURE_CONSOLIDATION.md`
  SHA256: `38f3478827020c2c4641dabd7275a9c681b896864e4efdd1c9cbd91e5cf6af2f`

- `P0_9_6_CI_INTEGRATION_ACCEPTANCE.md`
  SHA256: `2ef21a892a76f8f6a8f96f999e6887612e74d9c1aa1b074ab8abc6b700578280`

- `P0_9_RESEARCH_ACCEPTANCE_2026-12-10.md`
  SHA256: `1f9f213328fb38d7159cd291659d5f5b79f7127ba38ed9cc19c340860a962699`

Các file lịch sử chỉ được xóa khỏi active docs sau khi kiểm tra references; cập nhật
active links sang báo cáo này. Không xóa tag, Git history hoặc historical measurements.
Tài liệu này thay thế tám báo cáo làm nguồn nghiệm thu hiện hành duy nhất của P0.9.
