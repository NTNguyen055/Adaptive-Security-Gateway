# BÁO CÁO NGHIỆM THU P0.6 — WAF FALSE POSITIVES, LOG PRIVACY & TELEMETRY

**Đề tài:** Nghiên cứu giải pháp Adaptive Security Gateway phòng chống tấn công lớp 7 dựa trên OpenResty và Machine Learning

**Mã hồ sơ:** ASG/P0.6/ACC-01
**Phiên bản:** 1.1 — cập nhật nghiệm thu CI và artifacts ngày 02/12/2026 (GMT+7)
**Ngày hoàn thành kiểm thử LOCAL:** 01/12/2026; kiểm thử bổ sung CI fixes và Jenkins acceptance: 02/12/2026
**Repository:** https://github.com/NTNguyen055/Adaptive-Security-Gateway
**Branch:** `feature/p0-security-baseline`
**Technical checkpoint:** [`6dccf966b118353081a95253d1b25956aed1d27b`](https://github.com/NTNguyen055/Adaptive-Security-Gateway/commit/6dccf966b118353081a95253d1b25956aed1d27b)
**CI acceptance checkpoint:** [`207da31863ec32f7344479b2f08429fd310b67ea`](https://github.com/NTNguyen055/Adaptive-Security-Gateway/commit/207da31863ec32f7344479b2f08429fd310b67ea) — Jenkins PR-29 #10 SUCCESS.
**Trạng thái:** **TECHNICAL ACCEPTANCE PASS (SCOPED LOCAL + CI); ARTIFACT VERIFICATION PASS; FORMAL CLOSURE PENDING** — còn owner xác nhận residual risks và commit/push tài liệu v1.1; đủ điều kiện bắt đầu P0.7.1.

> Báo cáo hợp nhất nội dung `BEHAVIORAL_TELEMETRY_CONTRACT.md` (contract version 1) vào mục 8. Không tạo thêm nguồn đặc tả song song. V1.0 ghi nhận output LOCAL và review source GitHub read-only; v1.1 bổ sung CI remediation, Jenkins Console Output, PR Checks và `BuildArtifacts.zip` do chủ dự án cung cấp. Review artifacts thực hiện bằng đọc file và đối chiếu offline, không chạy lại Docker/Jenkins hoặc sửa repository. CI PASS áp dụng cho revision và phạm vi đã kiểm thử, không xác nhận production readiness.

## 1. Mục tiêu, phạm vi và kết luận điều hành

P0.6 cải thiện Security Baseline theo ba hướng: giảm nhận diện nhầm của WAF mà vẫn duy trì detection; hạn chế dữ liệu nhạy cảm đi vào nhật ký/cảnh báo; chuẩn hóa telemetry để phân tích hành vi và xây dựng dữ liệu ML trong các giai đoạn sau. Phần quan sát không thay thế các security controls, không tự động cấp ban IP và chưa phải mô hình Machine Learning.

| Checkpoint | Phạm vi | Nghiệm thu |
|---|---|---|
| P0.6.1 | Audit detector, normalization, inspection, pipeline và logging | COMPLETE — findings được lập và theo dõi |
| P0.6.2 | RED → GREEN benign/attack regression, context-aware rules | PASS theo tập regression |
| P0.6.3 | Attack regression, Unicode, parser/resource safety, multipart/authentication, reputation isolation | PASS các contracts đã kiểm thử; đánh giá độc lập chuyển P0.7 |
| P0.6.4.1–.2 | Privacy audit và sensitive-data minimization | Scoped PASS |
| P0.6.4.3 | Central event, Telegram, Django logging, storage/lifecycle | Scoped LOCAL PASS; LOG-03 REVIEW |
| P0.6.4.4 | Terminal Decision Telemetry | Isolated + LOCAL runtime PASS |
| P0.6.4.5 | Behavioral Observation và ML Feature Contract | Isolated + LOCAL runtime PASS; chưa có per-client collector |
| P0.6.4.6 | Rà soát bằng chứng, residual risks | Technical review COMPLETE; owner acceptance còn lại |
| P0.6.5 | Final WAF, authentication, multipart upload, runtime identity | LOCAL PASS ngày 01/12/2026 |
| CI acceptance bổ sung | Runtime-aware regression, Redis startup readiness, PR checks và artifacts | CI PASS ngày 02/12/2026; 142 files verified theo mục 9.1 |

## 2. Checkpoints, môi trường và ranh giới bằng chứng

| Thuộc tính | Giá trị |
|---|---|
| P0.5 baseline trước khi mở P0.6 | `71eafdf7503d5af21cd541f63487eef492a2e5cc` |
| WAF & security pipeline checkpoint | [`266c6def33aa2bc17f8854211a156611010686bf`](https://github.com/NTNguyen055/Adaptive-Security-Gateway/commit/266c6def33aa2bc17f8854211a156611010686bf) |
| P0.6 source cuối | `6dccf966b118353081a95253d1b25956aed1d27b` |
| Commit message | `feat(security): harden log privacy and behavioral telemetry` |
| Commit cha | `266c6def33aa2bc17f8854211a156611010686bf` |
| Commit timestamp GitHub | 02/12/2026 11:45:49 GMT+7 |
| Diff commit cuối | 69 files: 40 modified, 29 added; +7.251 / −1.019 dòng |
| Terminal candidate image (giai đoạn .4.4) | `sha256:733a4ef4e73c79dd5a609a8c857f878e8e8a055fcd3e6e61c316cb1d49a296ec` |
| Behavioral/final candidate image | `sha256:565033e94352cd0548b806809fd0d1caa72c53369d69207241a258107fa4f8c3` |
| Runtime | LOCAL Docker Compose; OpenResty, Django, Redis, MySQL; HTTPS loopback `127.0.0.1:443` |
| CI lịch sử | P0.5 PR-29 #6 SUCCESS; không chuyển trạng thái sang revision khác |
| CI acceptance P0.6 | `207da31863ec32f7344479b2f08429fd310b67ea`; PR-29 #10 SUCCESS; 8 successful, 6 conditional skips, 0 failing; artifacts 142 files |

Source/image match đã được kiểm tra trong các isolated labs và final WAF runner trên LOCAL. GitHub xác nhận checkpoint source sau kiểm thử và các file thay đổi phù hợp danh sách staging. Không khẳng định toàn bộ 69 file đã được byte-compare với image, hoặc mọi test lịch sử đều chạy trên đúng SHA cuối: từng kết quả được gắn với batch/checkpoint tương ứng.

Các lab fault/event/behavior dùng network cô lập, Redis disposable, synthetic upstream; HTTPS thực với Django/Redis thật dùng riêng cho integration. Không dùng tài khoản bệnh nhân, production endpoint hoặc traffic thực làm dữ liệu thử. HTTPS lab với `curl -k` không xác nhận trust chain production. Số lượt kiểm thử và số assertions ở các batch có thể trùng nhau; không cộng thành một tổng test độc lập.

## 3. WAF detection — phương pháp RED/GREEN và kết quả

### 3.1. Thiết kế corpus

`nginx/tests/test_waf_sqli_xss.lua` thực thi fixtures theo mode benign/attack/context. Tập benign gồm 74 cases: 57 mandatory benign gates, 5 positive smoke controls, 10 policy probes, 2 coverage-only probes. Attack corpus gồm 32 cases (16 SQLi, 16 XSS). Context corpus gồm 9 cases: 4 benign gates, 3 positive controls, 1 policy probe, 1 coverage-only probe.

Đánh giá detection dùng đúng 57 benign gates và 32 attack cases (89 mẫu), không đưa smoke, context controls hoặc diagnostic probes vào confusion matrix chính. Ground truth là nhãn fixture do kịch bản xác định, không phải HTTP status, WAF decision hoặc risk score.

### 3.2. Kết quả thực nghiệm

| Chỉ số | RED baseline 27/11 | GREEN/final regression 01/12 |
|---|---:|---:|
| True Positive (TP) | 31 | 32 |
| True Negative (TN) | 49 | 57 |
| False Positive (FP) | 8 | 0 |
| False Negative (FN) | 1 | 0 |
| Accuracy | 89,89% | 100% |
| Precision | 79,49% | 100% |
| Recall | 96,88% | 100% |
| F1-score | 87,32% | 100% |
| FPR | 14,04% | 0% |
| Specificity | 85,96% | 100% |

FPR = FP/(FP+TN); Recall = TP/(TP+FN); Precision = TP/(TP+FP); F1 = 2TP/(2TP+FP+FN). Số liệu tính từ các counts, làm tròn hai chữ số.

Quá trình điều chỉnh có RED/GREEN thực: lần GREEN đầu giảm FP về 0 nhưng attack recall giảm (30/32); context controls 6/7. Sau khi sửa rule theo ngữ cảnh, GREEN V3 đạt 57/57 benign gates, 32/32 attack cases và 7/7 context mandatory checks. Final runner duy trì kết quả đó. Điều này có giá trị regression hơn việc chỉ báo cáo lần chạy cuối.

**Giới hạn:** corpus đã được sử dụng để điều chỉnh rules. Kết quả không phải independent test hoặc ước lượng FPR production. Bốn policy probes `WAF-050`, `WAF-064`, `WAF-065`, `WAF-066` vẫn match; chúng liên quan literal Unicode escape và technical literals, không được âm thầm tính là TN. Các coverage probes `WAF-068`, `WAF-069`, `WAF-209` nay có `BODY_READS=1`. Đọc body không tự chứng minh mọi trường đã được phân tích; multipart-specific suites cung cấp bằng chứng bổ sung.

## 4. Inspection safety, multipart và security pipeline

### 4.1. Normalization & giới hạn phân tích

`nginx/lua/waf_sqli_xss.lua` xử lý context-aware SQLi/XSS và bounded normalization; numeric HTML entities hợp lệ được chuyển thành Unicode scalar UTF-8, invalid surrogate/out-of-range/malformed entities giữ nguyên theo contract. URI decode có giới hạn hai lớp. Không tuyên bố hỗ trợ toàn bộ HTML5 entities, Unicode NFC/NFKC hoặc mọi parser differential.

| Giới hạn source | Giá trị |
|---|---:|
| Một inspected value | 8.192 bytes |
| WAF body | 1 MiB |
| Query/form arguments | 100 |
| Headers | 100 |
| JSON depth / nodes | 16 / 1.024 |
| Số inspected values / aggregate bytes | 512 / 256 KiB |
| Multipart parts | 100 |
| Multipart boundary / part header | 70 / 1.024 bytes |
| Multipart field name / filename | 128 / 255 bytes |

WAF từ chối malformed JSON/form/multipart bằng 400; kích thước/args/depth vượt giới hạn bằng 413; loại body không hỗ trợ tại credential routes bằng 415; header truncation bằng 431; lỗi regex/read infrastructure bằng 503 theo contracts. Không silently pass dữ liệu đã biết không thể kiểm tra. WAF body limit khác giới hạn body của Nginx; native pre-access rejection không thuộc toàn bộ WAF telemetry contract. JSON duplicate keys vẫn theo hành vi last-wins của decoder; đây là diagnostic/limitation, không phải test chứng minh reject duplicate keys.

### 4.2. Multipart & authentication

`nginx/lua/waf_multipart.lua` hỗ trợ bounded parsing cho text fields, repeated fields và file-backed bodies. Text fields được inspect; file bytes không được đưa vào regex/log. Parser chấp nhận tập con boundary/filename theo contract, không cam kết hỗ trợ mọi MIME variant, nested multipart, content-transfer encoding hoặc malware detection. Chưa có allowlist file field theo từng route; file classification cần tiếp tục được kiểm chứng theo ứng dụng.

Credential exemptions chỉ áp dụng field chính xác trên POST routes `/doLogin/`, `/doctor/signup/`, `/password/`, `/sys-admin-panel/login/` và encoding form/multipart được hỗ trợ; field được kiểm tra kích thước trước khi loại khỏi regex. Không bỏ qua toàn bộ route hoặc mọi field có tên password. Query, headers và các text fields còn lại vẫn được kiểm tra theo policy. Không thay thế Django validation/authentication/CSRF.

### 4.3. Reputation & trust boundary

WAF detection là request-scoped hard denial; không truy cập/ghi persistent reputation chỉ vì WAF match, kể cả kết hợp scanner signal. Scanner-only được phép dùng reputation theo policy/TTL hiện hành. Ordinary failed login không đồng nghĩa IP ban. Fault Guard bảo toàn established block/limit; Shadow phân biệt partial observation và không biến instrumentation/inspection failure thành bằng chứng correlation hợp lệ. Correlator vẫn shadow-only, `verify()` không cấp ban khi thiếu independent evidence và NAT assessment.

### 4.4. Final regression — bằng chứng trên candidate cuối

| Suite | Mandatory checks PASS |
|---|---:|
| Benign corpus (57 benign + 5 smoke) | 62/62 |
| Attack corpus | 32/32 |
| Context controls | 7/7 |
| Normalization | 18/18 |
| Inspection safety | 21/21 |
| Resource budget | 11/11 |
| Multipart & authentication | 17/17 |
| Multipart parser | 21/21 |
| Reputation isolation | 8/8 |
| **Tổng mandatory checks trong 9 invocations** | **197/197** |

14 diagnostic probes không tính vào 197. `tests/run-waf-regression.sh` xác minh source/image match rồi chạy trong disposable container; final exit code 0. Kết quả các batch RED/GREEN trước không cộng lại vào 197. Resource-budget assertions giới hạn công việc inspection, không phải phép đo throughput/CPU production.

## 5. Log privacy, security events và lifecycle

### 5.1. Data minimization & phân tách nguồn

| Nguồn | Nội dung / giới hạn |
|---|---|
| Security JSON v3 | Metadata có giới hạn, không raw query/payload/IP/UA; logical schema v3 giữ physical path `security.v2.json.log` để tương thích lifecycle. File có thể chứa bản ghi v2 lịch sử; consumer phải lọc schema version. |
| Restricted audit | `/var/log/asg-audit/security.events.json.log`, schema 1, event/action/status/risk/request ID và socket-peer IP hợp lệ phục vụ điều tra; không phải dataset ML hoặc định danh con người. |
| Gateway explicit diagnostics | Fixed messages/allowlisted reasons, không raw exception/payload; native Nginx error context vẫn là LOG-03 residual. |
| Django/Gunicorn | `logging_privacy.py`, `gunicorn_config.py`: timestamp UTC, level, component, event, status, has_exception; không raw message/args/traceback trong formatter. Không chứng minh mọi stdout hoặc mọi thư viện ngoài contract đều an toàn. |
| Telegram | Allowlisted event, bounded score, source IP, request ID hợp lệ; không payload/credentials. Notification failure không làm thay đổi enforcement/audit. |

`security_event.lua` tập trung attribution theo detector đủ điều kiện và nguồn quyết định; ordinary JWT 403, inspection rejection và faulty detector không tự trở thành attack audit. Một request có thể có detection đáng ghi nhận dù không đủ bằng chứng ban. Authorized-ban notification chỉ phản ánh issuance được xác nhận. Schema audit 1 chưa có `risk_state` riêng; đối chiếu request ID với Security JSON v3 khi cần. Không dùng audit numeric risk độc lập làm feature/ground truth.

Telegram sử dụng `telegram_alert_cache` 1 MiB, dedup theo event + source TTL 600s, global budget 20/60s (budget key TTL 120s), timeout 3s và TLS verification. Best effort, không retry tự động, không có priority queue; timeout hoặc HTTP failure có thể giữ dedup, release không phải giao dịch nguyên tử, HTTP 200 chưa tự chứng minh API body `ok=true` hay người dùng đã nhận. Không tuyên bố đã load-test/concurrency-test production.

### 5.2. Storage & retention policy

| Stream | Active path | Rotation / retention |
|---|---|---|
| Telemetry | `/usr/local/openresty/nginx/logs/security.v2.json.log` | Daily hoặc 20 MiB; giữ tối đa 7 archives / 7 ngày |
| Restricted audit | `/var/log/asg-audit/security.events.json.log` | Daily hoặc 10 MiB; giữ tối đa 30 archives / 30 ngày |

Directories root:gateway `0750`, active files gateway:gateway `0640`; archives root `0600`. Legacy `security.json.log` được giữ riêng với mode `0600`, không tự nhập vào pruning. Docker json-file giới hạn `20m × 5` mỗi service trong cấu hình đã áp dụng; LOCAL sáu services, production năm services theo compose. Prometheus LOCAL giữ 7 ngày/512MB. Đây là nominal policy, không phải hard disk quota; paired rotation, burst, downtime và legacy data ảnh hưởng dung lượng/retention thực tế.

`rotate_gateway_logs.py` thực hiện rename + USR1, xác minh master/workers đã chuyển descriptor sang inode mới trước pruning. Persistent root-owned transaction lock, fail-stop khi trạng thái chưa rõ; không copytruncate, không tự xóa lock cũ. Chỉ prune file regular, không symlink, nlink=1, đúng ownership/mode và không descriptor đang mở. `--dry-run` không mutation; `--force` paired rotation không prune; `--auto --no-prune` không xóa archive; `--auto` mới thực thi đầy đủ policy.

Scheduler LOCAL `ASG-Local-LogLifecycle` mỗi 5 phút, current-user interactive, IgnoreNew, StartWhenAvailable, không tự terminate lifecycle đang chạy; runner `pythonw.exe`/windowless child, explicit Docker endpoint và opt-in pruning, host-side bounded history (100 records/64 KiB), advisory lock, heartbeat kiểm tra lần hoàn thành thành công gần nhất trong 15 phút. Không cam kết chủ động cảnh báo khi không chạy; Windows/Docker dependency vẫn còn. Linux/EC2 scheduler cần nghiệm thu P1.

### 5.3. Bằng chứng thực nghiệm privacy/lifecycle

| Evidence | Kết quả và phạm vi |
|---|---|
| Gateway privacy batch 29/11 | 11 checks XFF/bot; 129 JWT/fault/shadow; 103 remaining modules; 48 helper/wiring/issuer/live JSON. Không cộng các lần chạy này như test độc lập. |
| Central event/Telegram 30/11 | 39 Telegram/central checks; isolated HTTPS 14 requests, 10 audit events; real timer/shared-dict admission 3/3 với mock HTTP. Một real Telegram observation LOCAL được ghi nhận ở checkpoint trước terminal v3. |
| Django logging 30/11 | Full suite 131 discovered, 119 executed PASS, 12 opt-in Redis skips; bao gồm 17 privacy tests. Gunicorn config/runtime smoke và synthetic canary exclusion PASS theo phạm vi. |
| Storage unit/filesystem | 30/30 unit checks, 11/11 filesystem checks; worker permissions 8/8, unauthorized identity 4/4. |
| Storage runtime lab | Paired inode switch + age/size pruning PASS; 4 synthetic archives pruned, retained hashes verified. Không coi synthetic audit fixture là dataset. |
| Storage deployment | 4 core services healthy, 6 LOCAL Docker logging policies, 3 historical/archive hashes giữ nguyên; không chứng minh mọi DB persistence. |
| Scheduler 01/12 | 53/53 runner tests; 2 scheduled windowless cycles 02:24 và 02:29 GMT+7 success, heartbeat PASS. Sau các deployment cuối task Ready, chưa có bằng chứng cycle mới. |
| Managed privacy acceptance | 3/3 probes clean/CSRF/JWT, schema/correlation, canary exclusion, audit attribution PASS; exit 2 vì 3 native context matching lines. |

Sự cố scheduler trước đó có interruption và owner-only lock còn lại. Đã thực hiện controlled recovery sau khi xác nhận không còn lifecycle process, inode/descriptor hiện hành và archive hashes; không xóa archive để ép PASS. Nguyên nhân gốc chưa được xác định chắc chắn. Windowless runner và hai cycles thành công chỉ chứng minh biện pháp giảm thiểu trong phạm vi thử nghiệm ngắn.

## 6. Terminal Decision Telemetry — P0.6.4.4

### 6.1. Canonical result

`security_terminal.lua` phân biệt HTTP outcome, thực thi của Gateway và chất lượng Risk Engine. `gateway_fault_guard.lua` đánh dấu risk evaluation started/completed. `nginx.conf` resolve/publish ở log phase, ghi bounded decision một lần cho block/limit/reject/unavailable, cung cấp canonical result cho audit/Shadow và chỉ đưa final eligible risk vào histogram. Không suy diễn Gateway block từ HTTP status hoặc risk recommendation đơn lẻ.

| Action | Meaning |
|---|---|
| `pass` | Có access-pass provenance, kể cả upstream trả 403/5xx |
| `block` / `limit` | Quyết định đã thực thi, phù hợp HTTP 403/429 |
| `reject` | WAF inspection từ chối input (400/413/415/431) |
| `unavailable` | Không thể phục vụ an toàn (503 có provenance) |
| `not_evaluated` | Không có terminal provenance phù hợp, hoặc mismatch |

| Risk state | Score và eligibility |
|---|---|
| `final` | Numeric 0–100; histogram nếu action pass/block/limit |
| `partial` | Numeric nhưng có degradation/fault flags; không vào final histogram |
| `not_evaluated` | `null`; chưa có đánh giá hợp lệ |
| `unavailable` | `null`; lỗi/incomplete evaluation hoặc invalid score |

`decision_source`: `security_policy`, `waf_inspection`, `fault_guard`, `login_accounting`, `none`. JSON v3 gồm 14 fields: `schema_version`, `timestamp`, `request_id`, `method`, `route_class`, `status`, `action`, `reason`, `risk_score`, `risk_state`, `decision_source`, `request_time_seconds`, `upstream_time_seconds`, `ua_class`. Risk ghi một chữ số thập phân; histogram sử dụng numeric score. Source filename không phải schema version.

### 6.2. Nghiệm thu thực tế

| Suite | Kết quả |
|---|---|
| Python verifier | 28 fault/terminal helpers + 12 privacy self-tests = 40/40 |
| LuaJIT | Terminal 21, labels 9, fault guard 35, Shadow 83, adapter 55, Telegram 39 = 242/242 |
| Isolated terminal lab | 9/9 probes; 7 terminal decisions, 2 final risk samples; cleanup PASS |
| Fault runtime lab | 17/17; 5 HTTP 200, 10 HTTP 503, 1 HTTP 403, 1 HTTP 429; 12 denials upstream_delta=0 |
| Central event lab | 14 HTTPS requests, 10 correlated audit events, disabled/mock modes; cleanup PASS |
| LOCAL deployment/live | Candidate identity PASS; 3/3 schema/correlation/canary probes; privacy exit 2 (LOG-03 REVIEW) |

E2E-11 preserved WAF block (403, `waf_sqli`) và E2E-12 preserved rate denial (429, `rate_limit_hard`): decision_delta=1, risk_delta=0, upstream_delta=0. Các 503 fault cases cũng không thêm invalid risk vào histogram. Đây là bằng chứng về decision preservation và telemetry quality, không phải bảo đảm mọi lỗi có thể xảy ra.

LOCAL CSRF 403 được ghi `action=pass` vì Django từ chối sau khi Gateway cho phép; JWT missing 403 được ghi `action=block`. Không gán attack label chỉ vì status 403. Native Nginx pre-access paths, internal redirects, loss giữa channels và mọi combination degradation chưa có chứng minh đầy đủ.

## 7. Behavioral Observation — kết quả nghiệm thu P0.6.4.5

`behavior_observer.lua` quan sát tại đầu sáu access pipelines, thu completion ở log phase, nhận sync-v3 header assertion ở login header filter. Không thay đổi security decisions, không phát sinh Redis state hoặc raw identity labels. Observer metrics độc lập với access-log sampling, xử lý được khoảng trống TEL-07 trong phạm vi sáu pipelines.

| Kiểm thử | Kết quả |
|---|---|
| Feature reference | 13/13 PASS |
| Behavioral lab verifier | 8/8 PASS |
| LuaJIT observer | 21/21 PASS |
| Behavioral candidate build | 6,3 giây; exit 0 |
| Isolated HTTPS | 15 probes; 13 in-scope arrivals/completions và size samples; cleanup PASS |
| Coverage gap | 3 static/media requests không có Security JSON nhưng observer vẫn ghi nhận |
| Authentication | 4 outcomes: sync-v3 failure/success, unknown CSRF, not_admitted inspection rejection |
| Exclusion | Native redirect, health, metrics không tăng observer counts theo fixture |
| LOCAL deployment/live | Candidate identity PASS; 4 core services healthy; 3/3 arrivals/completions/size samples; unknown login +1, false failure +0, observed errors +0 |

13/13 là coverage của in-scope fixture, không phải tỷ lệ detection hoặc toàn bộ HTTP traffic. Metrics library có thể mất samples mà không throw; 0 observed errors không chứng minh completeness tuyệt đối. Real V3 accounting được chứng minh riêng ở authentication E2E, còn 4 outcomes trong behavioral lab dùng mock upstream. LOCAL behavioral acceptance wrapper exit 0 chấp nhận privacy REVIEW exit 2; LOG-03 không được chuyển thành resolved.

## 8. Behavioral Telemetry and Feature Contract

**Contract version:** 1 (baseline observation / P2 reference)

**Scope:** Adaptive Security Gateway, OpenResty. Observe only; no policy, risk,
reputation, rate-limiter, authentication or ban changes. This is not a trained ML
model, a production per-client collector or a claim of complete HTTP coverage.

### 8.1. Online observation boundary

`nginx/lua/behavior_observer.lua` records one arrival when a main request enters
one of six access pipelines. A request-local marker prevents duplicate publication
within the same Lua request context. Its start timestamp comes from
`ngx.req.start_time()` and is not exported. A completion is observed independently
in log phase, including early WAF inspection rejection and Gateway fault paths
that occur after access entry. Completion denotes log-phase outcome, not a guarantee
that the client consumed all response bytes. Internal redirects which replace the
request context and requests that terminate before access entry are not certified
by this contract. Subrequests, exact health endpoint, internal metrics server and
HTTP-to-HTTPS redirect do not enter the observer. Asset cache hits which enter an
access pipeline are included, even when access-log sampling excludes the request.

Six route values are fixed pipeline identifiers (`main`, `admin`, `login`,
`dologin`, `static`, `media`); they are not the `route_class` of Security JSON v3.
No raw URI, IP, user agent, cookie, authorization header, credential, payload,
request ID or arbitrary string is added to metrics. No per-client identity or
request history is persisted. Security JSON v3 and restricted audit schema/path,
file modes, rotation and retention remain unchanged. Operational error logs may
still contain native Nginx context (known LOG-03 residual risk).

### 8.2. Metrics contract

All metrics are monotonic counters in the existing Prometheus registry. Values
may reset on restart/reload depending on storage lifecycle; scrape gaps and worker
failure can lose observations. A missing series is not proof of zero traffic.
Prometheus counters are aggregate operational evidence, not exact event-time
per-client feature windows. No separate disk stream or Redis key is introduced.

| Metric | Labels | Unit / meaning |
|---|---|---|
| `nginx_behavior_arrivals_total` | `route` | Access-pipeline entries (requests) |
| `nginx_behavior_completions_total` | `route`, `status_class` | Log-phase observations (responses); 1xx–5xx or unknown |
| `nginx_behavior_request_bytes_total` | `route` | Sum of valid `$request_length` values (bytes) |
| `nginx_behavior_size_samples_total` | `route` | Valid request-length sample count |
| `nginx_behavior_login_outcomes_total` | `outcome` | POST `/doLogin/` outcomes only |
| `nginx_behavior_observation_errors_total` | `stage` | Detected observation failure (best effort) |

The maximum configured combinations are 6 + 36 + 6 + 6 + 4 + 9 = **67**, not
including existing metrics or library housekeeping. They do not grow with clients
or URI diversity. Failure stages are `init`, `arrival`, `completion`, `status`,
`size_bytes`, `size_samples`, `size_invalid`, `login`, `login_header`. If registry
initialization fails, the observer is disabled and a fixed diagnostic is logged;
its own error counter may not exist. Lua exceptions are contained, without
retrying partially published observations. Counters are not an atomic transaction.
The underlying metric library may log an error without throwing, so absence of
an observer error counter alone cannot certify completeness.

A valid size is a positive integral Nginx request length (header/request-line and
body bytes as observed by Nginx; not body-only length or claimed Content-Length).
Early rejection may involve partial request consumption. Protocol differences
(e.g. HTTP/2) and parser coverage must be held constant or stratified in a study.
A byte sum without a valid sample denominator is not a valid average.

#### Login attribution

For POST `/doLogin/`, `sync_v3_failure` and `sync_v3_success` require a matching
allowlisted upstream response header, `X-Login-Accounting: sync-v3`, access-pass
provenance and an unambiguous upstream status matching the header-filter status.
The observer receives these values locally after the internal headers are stripped.
The result describes a trusted backend's accounting assertion, not an independent
Redis consistency check or identification of an attacker. Existing real V3
accounting tests remain the evidence for backend accounting behavior.
`not_admitted` describes a present security context without access-pass provenance;
`unknown` covers missing context, no valid accounting assertion, CSRF, unsupported
legacy accounting and ambiguous upstream results. Ordinary HTTP 403 or 429 is
never converted into an authentication failure. Other login endpoints are outside
this specific V3 contract. `not_applicable` is used only by the offline reference
for completions that are not POST `/doLogin/`.

### 8.3. P2 reference window semantics (not live aggregation)

`tests/behavioral/feature_reference.py` is a deterministic reference implementation
for synthetic observations from one caller-certified group. A future production
collector must establish grouping, deduplication, event-time ordering, bounded
storage, overflow/loss tracking, watermark and late-event policy before using it.
No group tokens or URI/UA tokens are generated or exported by the live observer.

Use integer epoch milliseconds. For prediction cutoff `t`, choose the latest
completed, epoch-aligned, half-open window `[floor(t/w)*w-w, floor(t/w)*w)` for
width `w = 10000` or `60000`. Arrivals use arrival event time; completed outcomes
use completion event time. A completion can originate from an earlier arrival
window. The production collector must also certify that all included observations
were available before prediction, not merely that their event times precede it.
The reference assumes the caller has performed this certification. Window widths
are separate and their end boundaries may differ. This is a proposed fixed-window
baseline, not a claim that rolling windows have been evaluated.

| Feature | Type | Window / definition | Missing policy |
|---|---|---|---|
| `requests_per_10s` | integer/null | Count of arrivals in 10s | Unknown arrival coverage -> null |
| `requests_per_60s` | integer/null | Count of arrivals in 60s | Unknown arrival coverage -> null |
| `avg_interarrival_ms` | number/null | Mean consecutive arrival intervals in 60s | Fewer than two arrivals or unknown coverage -> null |
| `interarrival_std_ms` | number/null | Population SD of intervals in 60s | Fewer than two intervals or unknown coverage -> null |
| `unique_uri_count` | integer/null | Distinct normalized-path tokens in 60s; excludes query | Missing token or unknown coverage -> null |
| `http_4xx_ratio` | number/null | 4xx log-phase outcomes / all completions in 60s | Empty, unknown status or unknown completion coverage -> null |
| `http_5xx_ratio` | number/null | 5xx log-phase outcomes / all completions in 60s | Same as 4xx |
| `avg_request_size` | number/null | Mean valid Nginx request length in 60s of completions | Empty, any missing size or unknown coverage -> null |
| `user_agent_change_count` | integer/null | Transitions of consecutive UA tokens in 60s | Empty, missing token, ambiguous ordering or unknown coverage -> null; one valid token -> 0 |
| `login_failure_count` | integer/null | `sync_v3_failure` completions in 60s | Unknown login outcome or unknown completion coverage -> null |

A certified empty window may have zero counts; it has no valid ratio or mean.
Zero is not a placeholder for missing. Arrival and completion coverage are
independent. `Coverage` flags apply only to the exact previous windows. All ten
fields exist in the reference result even when unavailable. URI tokens represent
normalized path equality, not URI query equality; if P2 needs full URI diversity,
revise the schema and evaluate privacy rather than relabeling the existing feature.
UA changes are within-window transitions. Distinct tokens at the same timestamp
make their order ambiguous; no ordering is invented. The reference accepts only
synthetic opaque 32-hex tokens (format is not a privacy guarantee); never feed raw
clinical paths, UA, IP, session IDs or credentials to it. The synthetic fixture
uses arbitrary tokens, not hashes of actual identifiers.

### 8.4. P2 prerequisites / scientific validity

- Select canonical peer or a verified client-session grouping; never trust client
  XFF. A peer is not a person; evaluate NAT/shared-address collateral bias.
- Design keyed, scoped, rotating identifiers only if needed, with secret handling,
  access/retention and unlinkability limits. Plain hashes of low-entropy IP/path
  values are not anonymization. Keep internal identity away from exported features.
- Define observation completeness, replay deduplication, watermark, TTL, maximum
  groups/entries, backpressure and explicit loss before enabling collection.
- Do not treat aggregate scrape counts as per-client windows or assume a missing
  series means zero. Scrape errors, worker restarts, internal redirects, rejected
  pre-access requests and late completions require explicit quality handling.
- Outcome ratios and login counts must use completed windows available at cutoff.
  Do not use the current request's response as a predictor of that response.
- Keep labels independent of WAF action, HTTP status, risk and policy recommendation.
  Label controlled workloads by scenario; split by time/source/group to prevent
  overlap leakage. Calibrate and report false positives and overhead independently.
- Existing Security JSON v3 is operational evidence, not a full behavioral dataset.
  No raw restricted audit, native error logs or historical v1/v2 files in training.

### 8.5. Acceptance scope

Pure Lua tests verify bounded labels, once-per-context accounting, missing status
and size handling, conservative login attribution and exception isolation. Python
reference tests verify fixed window boundaries, numeric values, missing policy and
future-event exclusion. The isolated HTTPS lab verifies six pipeline categories,
asset observations despite conditional logging, HTTP outcomes, synthetic sync-v3
headers, size sample counts, bounded metrics and excluded native/health requests.
Its mock backend is not evidence of real Django login accounting. The baseline
observer is ready for evaluation only after OpenResty runtime acceptance; per-client
collector, production quality, multi-worker load, feature freshness, inference,
training, AWS and resource overhead remain separate acceptance items (P0.7/P2–P4).

**Cập nhật trạng thái nghiệm thu contract:** OpenResty isolated runtime và LOCAL live acceptance đã PASS ngày 01/12/2026 theo mục 7. Giữ nguyên đặc tả version 1 và giới hạn ở trên; không đồng nhất observer với collector thật.

## 9. Final Integration — P0.6.5

| Gate ngày 01/12/2026 | Kết quả |
|---|---|
| `git diff --check` + source/image identity | PASS |
| Final WAF regression | 9 invocations, 197/197 mandatory checks, exit 0 |
| Authentication WAF + V3 HTTPS E2E | 19/19 PASS; thật Django/Redis; exit 0 |
| Multipart upload | HTTP 302 `/profile/`; text fields và uploaded bytes persisted exactly; fixture cleanup PASS |
| Parser differential | SKIP có chủ đích (`--upload-only`); 14/14 đã kiểm thử tại checkpoint trước |
| V3 rollback | `LOGIN_ACCOUNTING_ENABLED=False`; synthetic account removed/absent |
| Final runtime identity | Đúng behavioral candidate image; 4 core containers healthy |
| Lifecycle | Dry-run không rotation/pruning trigger, không mutation; scheduler trở lại Ready |
| GitHub checkpoint (source ban đầu) | 69 files đã push 02/12/2026, parent đúng; CI acceptance tại revision kế tiếp xem mục 9.1 |

Login hợp lệ tạo Django session, success marker không tăng failed counters. Failed credentials ghi nhận theo real peer, forwarded `X-Real-IP` giả bị ghi đè. Malformed multipart 400 và hai WAF denials 403 không có upstream; không tăng failed-login counters, không tạo ban IP; marker credentials và internal headers không xuất hiện trong các kênh đã kiểm tra. Các fixture được dọn và runtime rollback về cấu hình ban đầu.

Multipart upload cuối có request ID `35cb18d41eb95ac530fbf9bdcd4201a2`, được đối chiếu với upstream response và persisted bytes. Đây là ID synthetic từ log LOCAL, không phải dữ liệu khách hàng. Không suy rộng thành chứng nhận mọi upload types hay mọi endpoint.

### 9.1. CI remediation và Artifact Verification — 02/12/2026

#### 9.1.1. RED/GREEN history và phạm vi khắc phục

| Build / source checkpoint | Kết quả | Nguyên nhân, xử lý và giới hạn |
|---|---|---|
| PR-29 #8 — `35707dd2884d82f11b7ada1c2bc38d97e53273c9` | FAILURE tại Pre-build Checks; 1 successful / 10 skipped / 3 failing | CI đăng ký 19 suites, LOCAL 21; parity gate phát hiện lệch hai suites. Sau khi đồng bộ, gate LOCAL tiếp tục phát hiện 9 test files chưa được đăng ký trong cả hai runners. Các runtime/arguments/summary contracts mới cần tích hợp đúng, không chỉ thêm tên. |
| PR-29 #9 — `9259a0ccd0f0f835222d80457408733e04e1e87c` | FAILURE tại HTTPS Fault Lab; 5 successful / 6 skipped / 3 failing | Parity, build, unit regression, smoke đã PASS. Redis CLI connection refused; strict PING ném exception làm gián đoạn readiness loop, 0/17 PASS; cleanup PASS. Startup delay là giả thuyết phù hợp, không có startup logs để loại trừ crash/configuration failure. |
| PR-29 #10 — `207da31863ec32f7344479b2f08429fd310b67ea` | SUCCESS; 8 successful / 6 skipped / 0 failing | Dedicated `redis_ready()` cho phép bounded retry khi nonzero exit/timeout; yêu cầu exit 0 và PONG. Giữ strict `redis_cmd()` cho state verification; 6 readiness helper tests mới PASS. Fault Lab 17/17, cleanup PASS. |

Hai commit remediation: `fix(ci): integrate runtime-aware gateway regression suites` và `fix(ci): handle Redis startup readiness in HTTPS fault lab`. Runtime dispatcher `tests/gateway-suite-runtime.sh` dùng chung cho LOCAL/CI, chọn LuaJIT/resty, truyền đúng arguments/fixtures, thực thi trong disposable containers với network none và read-only mounts; runner từ chối failed/invalid summaries theo contracts đã kiểm thử. Jenkinsfile kiểm tra dependency và syntax của dispatcher; parity gate vẫn được bảo toàn. Không thay đổi production security modules trong hai bản sửa CI theo phạm vi diff đã review.

| Finding (ID theo dõi remediation) | Disposition |
|---|---|
| CI-PARITY-01 — LOCAL/CI array drift | Remediated; parity 30/30 tại LOCAL và CI |
| CI-PARITY-02 — Unregistered Lua suites | Remediated; toàn bộ `nginx/tests/test_*.lua` hiện tại được đăng ký |
| CI-RUNTIME-01 — Runtime incompatibility | Remediated; 30 suites / 32 invocations trên LOCAL và CI |
| CI-SUMMARY-01 — Summary parsing | Verified scoped; 699 cases, mock contract; không chứng minh mọi malformed summary |
| CI-CONTRACT-01 — Outdated mock positive control | Remediated; 5/5 mock fail-closed checks tại LOCAL; không tính là Jenkins evidence |
| CI-READINESS-01 — Redis startup retry failure | Remediated; 6/6 readiness helper tests và HTTPS Fault Lab 17/17 tại LOCAL và CI |

#### 9.1.2. Jenkins và GitHub Checks

| Gate Build #10 | Evidence / kết quả |
|---|---|
| Checkout | PR head `207da31863ec32f7344479b2f08429fd310b67ea`; image tag `ci-PR-29-10-207da31863ec` |
| Pre-build Checks | Lua suite parity 30/30; risk preflight 15/15, wiring 10/10, lab helpers 27/27 (gồm 6 readiness tests); Bash/Python syntax PASS |
| Build Images | App và Gateway build SUCCESS; revision labels khớp source SHA |
| Gateway Unit Regression | 30 unique suites, 32 invocations, 699/699 cases; WAF 197/197 là tập con; Terminal 21/21, Behavior 21/21, Gateway log privacy 11/11, Telegram runtime 3/3 là các tập con |
| Django In-memory Regression | 131 discovered / 119 PASS / 12 skipped; 0 failures/errors; 29.360s; system check 0 issues |
| Smoke Test | OpenResty config syntax và Lua dependencies PASS; dummy certificate có ssl_stapling warning |
| Gateway HTTPS Fault Lab | 17/17; 12/12 terminal observability; image/source match và cleanup PASS |
| GitHub Checks | 8 successful, 6 skipped, 0 failing; PR head status tốt, không có merge conflicts theo UI người thực hiện cung cấp |
| Overall | `Finished: SUCCESS`; không publish/deploy trên PR |

Sáu stage skip theo `when conditional`, không phải vì lỗi trước đó: Develop DockerHub Publish, Verify Release Commit, DockerHub Publish, Database Migration, AWS Deploy và Publish Latest. PR head PASS không đồng nghĩa đã merge `develop`/`main` hoặc release production. Jenkins post actions đã remove hai CI image tags; image IDs là evidence lịch sử, không mặc định image còn tồn tại trên host. Base image/Redis digest được pin nhưng OS packages và Lua transitive dependencies có thể thay đổi khi rebuild; P0.7 phải ghi manifest môi trường đo riêng.

#### 9.1.3. Artifact provenance và inventory

- Build: [Jenkins PR-29 #10](https://jenkins-datn.duckdns.org/job/asg-multibranch/job/PR-29/10/); [Console Output](https://jenkins-datn.duckdns.org/job/asg-multibranch/job/PR-29/10/console); [Artifacts](https://jenkins-datn.duckdns.org/job/asg-multibranch/job/PR-29/10/artifact/); [GitHub PR #29 Checks](https://github.com/NTNguyen055/Adaptive-Security-Gateway/pull/29/checks).
- Archive do chủ dự án tải từ Jenkins UI và cung cấp: `BuildArtifacts.zip`; SHA-256: `2f9172c1f01ddbc670afc20d639d74dc23fe662a5bd54e75bbe0dcdf2c18218a`.
- Kiểm tra ZIP CRC: PASS, 142 regular file entries, không trùng path; toàn bộ nội dung đọc được UTF-8, tổng uncompressed 1.059.090 bytes. SHA-256 dùng nhận diện bản ZIP nhận được, không phải chữ ký nguồn gốc.
- Evidence root trong ZIP: `archive/`; fault lab directory `gateway-fault-lab-results-ci-scI3vDLC/`; lab ID `asg-fault-lab-8b60665f27c7`.

| Artifact | Kết quả đối chiếu |
|---|---|
| `archive/ci-unit.log` | Đọc 32 invocation summaries, 30 suite names; tính lại 699 PASS, 0 fail; 197 WAF mandatory checks; Django 131 / 119 PASS / 12 skips |
| `runner.log`, `source-commit.txt` | 17/17, cleanup PASS; source SHA và lab ID khớp Console Output |
| `matrix/manifest.json` | Gateway/App/Redis image identities; 17 image file SHA-256 entries (nginx.conf + 16 Lua modules); fixture, runner và mock backend SHA-256; scope `mock backend, isolated real Redis, test-only worker hook` |
| `matrix/summary.json` | Đúng 17 unique ordered scenarios E2E-01–17, expected=actual, result PASS; `error=null`, `cleanup_errors=[]` |
| `matrix/E2E-01`–`E2E-17` | 137 per-scenario files; 17 HTTP headers, configs, Gateway logs, Backend logs, Redis snapshots; thêm 2 profile headers + 2 Redis snapshots; 12 observability JSON, 12 Security JSON logs, 24 metrics snapshots |

Các path runner/manifest/summary trong bảng tương đối với fault lab directory, trừ `archive/ci-unit.log`. Tổng 137 scenario files + 5 files chung = 142. Phân loại: 48 `.log`, 33 `.json`, 24 `.prom`, 20 `.txt`, 17 `.conf`.

| Image | Identity trong manifest và Console Output |
|---|---|
| Gateway | `sha256:0b39e286b6ed02c743784e1e54ca004c07fe311a5832654998b6ac5ad538aec6` |
| App | `sha256:141ca8c043716b0b64833bdf81c0b73c3c80720c7cc112e8db19845686df6772` |
| Redis | `sha256:7b1753b4c5ad8458906c272a8132b8c15f5557b000379eb115fb239706a384b7` |
| Fault fixture SHA-256 | `79cac9c20e9ef7cc6bf27e79973e01941557b548b6da8f6396b93c8e20733fff` |
| Runner SHA-256 | `f4703a336ece9397c63f1c27c4cf09f407921b0a719a79fa2b373515431756e9` |
| Mock backend SHA-256 | `00810a8c9d8d0dd21281a1472e2200fdc67187818ddc13e97904681bc867b682` |

Image IDs khớp log build/inspection/cleanup và runner báo image/source match PASS. Manifest hash inventory được kiểm tra hiện diện, không có image bytes gốc để thực hiện lại byte comparison hoặc xác minh mọi module. Không đồng nhất với LOCAL image `565033e...`, dù test outcomes khớp.

#### 9.1.4. Đối chiếu độc lập evidence của từng scenario

| Scenario | HTTP expected/actual | Upstream delta | Rate entries trước → sau | Observability |
|---|---:|---:|---|---|
| E2E-01 | 200 / 200 | 1 | 0 → 2 | — |
| E2E-02 | 503 / 503 | 0 | 4 → 4 | PASS |
| E2E-03 | 503 / 503 | 0 | 4 → 6 | PASS |
| E2E-04 | 503 / 503 | 0 | 6 → 8 | PASS |
| E2E-05 | 200 / 200 | 1 | 8 → 10 | — |
| E2E-06 | 200 / 200 | 1 | 10 → 12 | — |
| E2E-07 | 200 / 200 | 1 | 12 → 12 | — |
| E2E-08 | 503 / 503 | 0 | 12 → 12 | PASS |
| E2E-09 | 503 / 503 | 0 | 12 → 12 | PASS |
| E2E-10 | 503 / 503 | 0 | 12 → 14 | PASS |
| E2E-11 | 403 / 403 | 0 | 14 → 16 | PASS |
| E2E-12 | 429 / 429 | 0 | 16 → 16 | PASS |
| E2E-13 | 200 / 200 | 1 | 16 → 18 | — |
| E2E-14 | 503 / 503 | 0 | 20 → 20 | PASS |
| E2E-15 | 503 / 503 | 0 | 20 → 20 | PASS |
| E2E-16 | 503 / 503 | 0 | 20 → 20 | PASS |
| E2E-17 | 503 / 503 | 0 | 20 → 20 | PASS |

Đối chiếu 17 generated configs: mỗi file có đúng scenario ID, `worker_processes 1`, error log `/dev/stderr` và 6 pipeline hooks; đây là static spot-contract verification, không phải chạy lại Nginx.

Hai profile checks bổ sung tại E2E-01/13 đều HTTP 200, tăng rate entries lần lượt 2 → 4 và 18 → 20; không tính chúng thành scenario độc lập. Đã đối chiếu header upstream marker và cumulative Backend logs (loại health probes) cho cả 17 scenario: 5 allow scenarios đến upstream đúng kỳ vọng, 12 rejection scenarios không có upstream hit mới. Các snapshots chỉ có `rrl:` keys, không thấy reputation/ban/accounting keys trong phạm vi lab; E2E-06 có hai rate entries bổ sung theo fallback. Việc tăng rate counters tại một số denied requests không đồng nghĩa ghi persistent reputation.

Trong 12 rejection scenarios, đối chiếu raw HTTP request ID, Security JSON v3, observability JSON và Shadow logs; mỗi scenario có một record tương ứng, `risk_score=null`, risk state `not_evaluated` hoặc `unavailable`. Tính lại metric deltas từ 24 raw `.prom` snapshots: decision delta = 1, total decision delta = 1, status delta = 1, không tăng risk series/histogram; các kết quả khớp summary. E2E-11 bảo toàn `block/waf_sqli` (403), E2E-12 bảo toàn `limit/rate_limit_hard` (429), E2E-16/17 ghi `unavailable/login_accounting_unavailable` (503). Không coi HTTP status hay security decision là attack ground truth.

#### 9.1.5. Kết luận và ranh giới CI evidence

**Artifact Verification PASS** trên archive được cung cấp. LOCAL/CI cùng 30 suites, 32 invocations, 699 cases; WAF 197/197 được tái xác nhận với TP=32, TN=57, FP=0, FN=0 trên 89 regression samples, 14 diagnostics tách riêng (4 policy probes vẫn match). Không cộng 197, 21 terminal, 21 observer hoặc các lần LOCAL vào 699 như test độc lập. CI helper, runtime fault và Django counts được báo riêng.

Đây là evidence đối với PR head, không phải CI chạy mọi manual lab: real Django/Redis auth E2E, behavioral HTTPS lab, feature reference, privacy live, storage/scheduler và upload/differential evidence vẫn theo LOCAL scope ở các mục trước; P0.8 rà soát CI wiring và final revision, không chạy lại Build #10 chỉ để cập nhật docs. Django 12 opt-in skips chưa được biến thành PASS. Mock Backend, simulated faults, `curl -k`, một lần Jenkins thành công và cleanup result không chứng minh mọi failure/recovery, production TLS, tải đồng thời, sustained availability hoặc ML performance.

ZIP có native Gateway log context, Redis keys mang lab IP/path và test-generated config; đây là restricted evidence, không phải dataset ML hoặc file để commit nguyên trạng. LOG-03 giữ nguyên REVIEW; không kết luận full log privacy chỉ từ CI PASS. Lưu ZIP theo access/retention phù hợp ngoài Git. P0.7 có thể bắt đầu từ checkpoint kỹ thuật đã nghiệm thu; formal closure vẫn cần owner review/acknowledgement và commit/push report/roadmap cập nhật.

## 10. Finding disposition & residual risk register

`Verified (scoped)` = có test đúng phạm vi; `Mitigated / OPEN` = có giảm thiểu nhưng còn giới hạn; `Deferred` = chủ động chuyển gate, chưa nghiệm thu. Các đánh giá này không thay thế quyết định chấp nhận rủi ro của chủ dự án.

| Finding | Xử lý và bằng chứng | Disposition |
|---|---|---|
| WAF-01 — Context thiếu | Context-aware rules; RED/GREEN và final corpus | Verified (regression); policy probes còn lại |
| WAF-02 — FP ảnh hưởng persistent reputation | WAF request-scoped, REP 8/8 + runtime | Verified (scoped) |
| WAF-03 — Normalization mất thông tin | Bounded decode và preservation; 18/18 | Verified contract; không full Unicode canonicalization |
| WAF-04 — HTML entity Unicode | UTF-8 scalar validation; 18/18 | Verified contract; không full HTML5 |
| WAF-05 — Inspection limits | Safety 21/21, budget 11/11, runtime 400/413/431 | Verified contract; parser/overhead residual |
| WAF-06 — Multipart text bỏ sót | Parser 21/21, coverage 17/17, differential/upload | Verified supported subset; file-field residual |
| WAF-07 — Auth route coverage | Exact credential rules, E2E 19/19, unsupported type 415 | Verified tested routes |
| WAF-08 — Pipeline ordering | Early ctx, Shadow partial, policy/fault/reputation regression | Verified tested branches |
| WAF-09 — HTTP 413 telemetry | Terminal resolver, runtime inspection cases | Verified in-pipeline; native pre-access outside |
| LOG-01 — Raw normalized payload | Fixed diagnostics và canary checks | Verified managed channels |
| LOG-02 — Raw IP/path/UA | Security JSON bounded metadata; restricted audit riêng | Mitigated; audit IP vẫn cần kiểm soát |
| LOG-03 — Native Nginx context | Managed minimization, restricted storage/retention, REVIEW 3 lines | Mitigated / OPEN residual; loại khỏi dataset |
| LOG-04 — Raw metadata/exceptions | Gateway/Django formatter và fault privacy regression | Verified managed paths; third-party/native residual |
| LOG-05 — Telegram | Allowlist, budget/dedup, timers, failure isolation | Verified scoped; transport/concurrency limits |
| LOG-06 — Retention | Permissions, rotation/prune lab, scheduler smoke | Verified LOCAL scope; long-term/AWS pending |
| TEL-01 — Partial/final risk ambiguity | Explicit risk_state, null; histogram contract | Verified scoped |
| TEL-02 — Terminal inspection coverage | Canonical terminal + 9 probes | Verified tested paths |
| TEL-03 — Unknown labels thành pass | Bounded not_evaluated | Verified scoped |
| TEL-04 — Degraded risk quality | Started/completed flags; 17 fault cases | Verified tested faults; not exhaustive |
| TEL-05 — Cross-channel consistency | Terminal, event/audit/Shadow/metrics integration | Verified scoped; audit schema 1 lacks risk_state |
| TEL-06 — Upstream vs Gateway | LOCAL CSRF/JWT correlation | Verified tested cases |
| TEL-07 — Behavioral coverage | 13/13 in-scope + 3/3 LOCAL; asset independence | Verified six pipelines, not all HTTP |

| Residual / open gate | Ảnh hưởng | Hướng xử lý |
|---|---|---|
| Independent WAF evaluation và bốn policy probes | Không thể suy ra FPR/recall population từ tuning corpus | P0.7: freeze rules, tạo held-out benign/attack set, báo cáo probes riêng |
| Parser differential, Unicode, file classification | Coverage bị giới hạn theo contract | P0.7: kiểm tra chọn lọc nếu liên quan workload; sửa lỗi nghiêm trọng trước baseline, không mở rộng WAF vô hạn |
| LOG-03 và restricted audit data | Native context có thể chứa raw metadata; IP audit vẫn nhạy cảm | Owner xác nhận residual, quyền truy cập/retention; P1 kiểm tra production; không đưa vào ML |
| Scheduler interruption/retention | Fail-stop có thể trì hoãn rotation; không hard quota | P1 vận hành dài hạn, disk/heartbeat/recovery checklist |
| Observation loss, counter reset, pre-access/internal redirect | Không đủ để suy ra per-client windows | P0.7 đo completeness/overhead; P2 collector chất lượng dữ liệu |
| Full regression CI / final baseline | PR-29 #10 scoped CI và artifacts PASS; không bao phủ tất cả manual/isolated labs hoặc Django opt-in skips | P0.8: kiểm tra coverage và artifact trên revision baseline cuối; không lặp Build #10 nếu không có thay đổi/gap |
| ML/adaptive | Chưa có dataset/model/inference/enforcement | P2–P4; labels độc lập, C0/C1 đối chứng |
| Automatic ban | Thiếu independent confirmed exploit/NAT assessment | Giữ correlator fail-closed; không cấp ban từ một ML score hay WAF event |
| Production TLS/AWS/credentials rotation | LOCAL không chứng minh production safety | P1: preflight, TLS trust, secret rotation, recovery và release isolation |

## 11. Bằng chứng, source references và cách tái lập

### 11.1. Source trọng điểm tại checkpoint cuối

Các đường dẫn tương đối dưới đây tính từ repository root; link pin tại `6dccf96` để không phụ thuộc branch dịch chuyển.

| Nhóm | Source / test |
|---|---|
| WAF | `nginx/lua/waf_sqli_xss.lua`, `nginx/lua/waf_multipart.lua`, `nginx/tests/test_waf_*.lua`, `nginx/tests/fixtures/`, `tests/run-waf-regression.sh` |
| Gateway policy | `nginx/nginx.conf`, `nginx/lua/risk_engine.lua`, `nginx/lua/gateway_fault_guard.lua`, `nginx/lua/security_shadow.lua`, `nginx/lua/security_signal_adapter.lua` |
| Privacy/alerts | `nginx/lua/security_event.lua`, `nginx/lua/telegram_alert.lua`, `nginx/tests/test_gateway_log_privacy.lua`, `nginx/tests/test_telegram_alert.lua`, `nginx/tests/test_telegram_admission_runtime.lua` |
| Django | `docappsystem/docappsystem/logging_privacy.py`, `docappsystem/docappsystem/gunicorn_config.py`, `docappsystem/docappsystem/tests/test_django_log_privacy.py`, `docappsystem/docappsystem/tests/test_framework_log_privacy.py` |
| Lifecycle | `nginx/Dockerfile`, `docker-compose.dev.yml`, `docker-compose.yml`, `scripts/log_rotation/`, `nginx/tests/check_log_descriptors.sh` |
| Terminal | `nginx/lua/security_terminal.lua`, `nginx/tests/test_security_terminal.lua`, `tests/gateway_fault_lab/run_terminal_telemetry_lab.py`, `tests/gateway_fault_lab/run_lab.py` |
| Behavior | `nginx/lua/behavior_observer.lua`, `nginx/tests/test_behavior_observer.lua`, `tests/behavioral/`, `tests/gateway_fault_lab/run_behavioral_telemetry_lab.py` |
| Integration | `tests/gateway_fault_lab/run_security_event_lab.py`, `tests/gateway_fault_lab/run_storage_lifecycle_lab.py`, `tests/privacy/run_privacy_acceptance.py`, `nginx/tests/test_successful_login_accounting_e2e.sh`, `nginx/tests/test_waf_multipart_compatibility.sh` |
| CI tại source checkpoint `6dccf96` (lịch sử) | `tests/run-unit.sh` (21 registered suites), `Jenkinsfile`; WAF runner riêng. Đã supersede về CI integration bởi revision nghiệm thu mục 9.1 |

[GitHub source tree tại checkpoint P0.6](https://github.com/NTNguyen055/Adaptive-Security-Gateway/tree/6dccf966b118353081a95253d1b25956aed1d27b).

**CI source references tại revision nghiệm thu:** [source tree](https://github.com/NTNguyen055/Adaptive-Security-Gateway/tree/207da31863ec32f7344479b2f08429fd310b67ea), `tests/run-unit.sh`, `tests/run-ci.sh`, `tests/gateway-suite-runtime.sh`, `tests/check-ci-suite-parity.sh`, `tests/test-ci-fail-closed.sh`, `Jenkinsfile`, `tests/gateway_fault_lab/run_lab.py`, `tests/gateway_fault_lab/test_lab_helpers.py`.

### 11.2. Evidence inventory

Các tên output dưới đây là bản text người thực hiện cung cấp trong quá trình làm việc, không phải đường dẫn artifact đã commit vào repository. Giữ bản gốc ở nơi hạn chế truy cập, chỉ lưu tóm tắt đã giảm dữ liệu nhạy cảm; không nhập raw logs hoặc credentials vào Git.

| Ngày / dấu thời gian output | Nội dung |
|---|---|
| 27/11 — 080713, 083737, 084953, 090341 | RED, intermediate GREEN, GREEN V3 detector/context |
| 27–28/11 — 150538, 172321, 100620, 113822 | Normalization, inspection, resource budget, multipart/auth |
| 29/11 — 072859, 074132, 090542, 092953, 162645 | Pipeline, Shadow, authentication/exception privacy, remaining modules, JSON live |
| 30/11 — 032438, 125818, 135318, 151339 | Central event, Django, storage permissions |
| 01/12 — 032152 | Terminal verifier/LuaJIT/build/9-probe lab |
| 01/12 — terminal fault/event, deployment outputs | 17 fault cases, 14 central-event requests, LOCAL schema v3 |
| 01/12 — 091637 | Behavioral verifier/LuaJIT/build/15-probe lab |
| 01/12 — behavioral deployment output | 3 live probes; privacy REVIEW; behavioral exit 0 |
| 01/12 — 094745 | Final WAF 197/197, authentication 19/19, multipart upload, identity/health |
| 02/12 — GitHub read-only review (v1.0) | Branch HEAD, parent, changed files, selected source, combined status tại thời điểm review |
| 02/12 — CI #8 / #9 | Console failures và PR checks; nguyên nhân parity/readiness; hai commit remediation |
| 02/12 — LOCAL CI fixes | 30 suites/32 invocations/699 cases; 5/5 mock fail-closed; 27/27 fault helpers; 17/17 HTTPS Fault Lab |
| 02/12 — CI #10 và BuildArtifacts.zip | Source/image identity, 52 preflight helpers/wiring/risk tests, 699 Gateway cases, Django 119 PASS/12 skips, 17/17 fault scenarios; 142 files đối chiếu offline mục 9.1 |

### 11.3. Lệnh tái lập có chọn lọc (không yêu cầu chạy lại khi chỉ cập nhật tài liệu)

Trên LOCAL lab được ủy quyền, kiểm tra source SHA, image identity và cấu hình trước khi thực thi. `tests/run-unit.sh` dùng cho regression chung (30 suites, 32 invocations sau CI fixes); WAF runner riêng kiểm tra source/image và chạy offline container. Không cộng kết quả runner riêng với regression chung. Các isolated labs dùng candidate image phù hợp, không trỏ vào production.

```bash
# Read-only identity / source checks
git rev-parse HEAD
git diff --check
docker image inspect adaptive-security-gateway:local --format '{{.Id}}'

# Static/runner contracts tại revision CI acceptance hoặc revision baseline sau này
bash tests/check-ci-suite-parity.sh
bash tests/test-ci-fail-closed.sh
# Khi cần tái lập Gateway regression trên LOCAL candidate image phù hợp
bash tests/run-unit.sh gateway
# Khi cần tái lập trên đúng image/source đã nghiệm thu
bash tests/run-waf-regression.sh \
     'sha256:565033e94352cd0548b806809fd0d1caa72c53369d69207241a258107fa4f8c3'
python -m unittest discover -s tests/behavioral -p 'test_*.py' -v
python -m unittest discover -s tests/gateway_fault_lab -p 'test_*.py' -v
python tests/privacy/run_privacy_acceptance.py --self-test
```

Dùng `--help` của các runtime lab runners để chọn output directory và expected-image-id theo phiên bản. Authentication E2E tạo/xóa synthetic account và tạm recreate Django/Gateway với V3 ON, sau đó rollback; upload E2E tạo/xóa fixture. Chỉ chạy ở LOCAL chuyên dụng, không chạy cùng user traffic; tạm ngừng scheduler và xác nhận không còn lifecycle process/lock trước recreate. Kiểm tra rollback, health, dry-run rồi khôi phục task. Không tự terminate process hoặc xóa persistent lock để chạy lại.

Privacy `--local`: exit 0 = managed contract PASS không có native match quan sát được; exit 2 = managed PASS nhưng native REVIEW; exit 1 = FAIL. Không sửa verifier để biến REVIEW thành PASS hoàn toàn.

## 12. Kết luận nghiệm thu, quản trị tài liệu và bàn giao

**P0.6 TECHNICAL ACCEPTANCE PASS (SCOPED LOCAL + CI); ARTIFACT VERIFICATION PASS:** final WAF regression, authentication, multipart upload, terminal/behavioral telemetry và lifecycle có evidence theo phạm vi LOCAL; Jenkins PR-29 #10 tại `207da31863ec32f7344479b2f08429fd310b67ea` đạt SUCCESS, 142 archived files đã được đối chiếu theo mục 9.1. Hai lỗi CI đã được khắc phục. Formal closure còn owner xác nhận residual risks và commit/push hai tài liệu cập nhật; không cần chạy lại CI chỉ để lập hồ sơ. Đủ điều kiện chuyển P0.7.1, chưa có independent benchmark, final Baseline Ready, production/AWS hoặc ML model effectiveness.

Báo cáo này là nguồn kỹ thuật chính của P0.6, bao gồm toàn bộ Behavioral Telemetry Contract version 1 (mục 8). `Ke_hoach_tong_the_ASG_ML.md` chỉ tóm tắt trạng thái, tham chiếu contract và kế hoạch tiếp theo. File contract độc lập có thể bỏ sau khi kiểm tra references; hiện không có trong tree GitHub của checkpoint `6dccf96`.

Bàn giao P0.7 — Rule-Based Security Benchmark: freeze source/config, đánh giá WAF độc lập, đo performance/behavioral coverage, legitimate bursts và collateral effects. P0.8 — Baseline Versioning & Acceptance: kiểm tra CI coverage/artifact trên revision chốt, xác nhận residual risks và đóng Baseline Ready. P1 chọn lọc kiểm chứng vận hành AWS; P2–P4 triển khai per-client dataset, model và Adaptive Decision theo contract, P5 đánh giá đóng góp nghiên cứu bằng A/B/C0/C1/D.

**Lịch sử:** v1.0 (02/12/2026): lập hồ sơ từ bằng chứng 27/11–01/12 và checkpoint GitHub 02/12; hợp nhất contract.

**v1.1 (02/12/2026):** bổ sung CI remediation #8/#9 → #10, CI acceptance checkpoint, artifact inventory/hash và đối chiếu raw evidence, đồng bộ trạng thái/giới hạn và bàn giao P0.7.1; giữ nguyên contract v1 và evidence lịch sử. Không thực hiện lại Docker/Jenkins hoặc sửa repository trong lượt cập nhật tài liệu.
