# BÁO CÁO NGHIỆM THU P0.5 — RISK ENGINE, REPUTATION, FAULT HANDLING & OBSERVABILITY

**Đề tài:** Nghiên cứu giải pháp Adaptive Security Gateway phòng chống tấn công lớp 7 dựa trên OpenResty và Machine Learning

**Mã hồ sơ:** ASG/P0.5/ACC-01
**Phiên bản:** 1.0 — lập và đối chiếu hồ sơ ngày 27/11/2026 (GMT+7)
**Ngày hoàn thành kiểm thử kỹ thuật cuối:** 26/11/2026
**Repository:** https://github.com/NTNguyen055/Adaptive-Security-Gateway
**Branch:** `feature/p0-security-baseline`
**Technical checkpoint:** [`71eafdf7503d5af21cd541f63487eef492a2e5cc`](https://github.com/NTNguyen055/Adaptive-Security-Gateway/commit/71eafdf7503d5af21cd541f63487eef492a2e5cc)
**Rollback source checkpoint:** `1cce9d5ba1ab5dd7fac15c77263cca6c427c5f04`
**CI:** Jenkins `asg-multibranch / PR-29 / #6` — SUCCESS
**Trạng thái:** **TECHNICAL ACCEPTANCE PASS (LOCAL + CI); FORMAL CLOSURE PENDING** (đồng bộ tài liệu, commit/push hồ sơ và xác nhận của chủ dự án). Ngày trên tên file là ngày lập hồ sơ, không phải tuyên bố formal closure đã xảy ra. Production acceptance thuộc P1.

> Tài liệu hợp nhất và thay thế về nội dung cho `GATEWAY_HTTPS_FAULT_LAB.md` và `P0_5_RISK_CONFIGURATION_POLICY.md`. Giữ lịch sử hai tài liệu trong Git; chỉ xóa bản độc lập sau khi rà soát và cập nhật liên kết. Không sửa source, cấu hình đang vận hành hoặc bật automatic ban qua việc chuẩn hóa tài liệu này.

## 1. Mục tiêu, phạm vi và kết luận điều hành

P0.5 hoàn thiện nền tảng Rule-Based Gateway: chuẩn hóa Risk Configuration, phân biệt request risk với persistent IP reputation, giới hạn TTL và side effects, bảo toàn quyết định khi lỗi dependency/module, kiểm chứng HTTPS enforcement và khả năng truy xuất security decisions. Kết quả làm cơ sở cho P0.6 (WAF false positives và log privacy), P0.7 (benchmark), P0.8 (baseline versioning), rồi P2–P4 (Dataset, ML và Adaptive Decision).

| Checkpoint | Mục tiêu | Kết quả/phạm vi |
|---|---|---|
| P0.5.1–P0.5.3 | Risk scoring, reputation, decay, TTL, Redis atomicity và configuration contract | Technical PASS trong phạm vi kiểm thử offline/local/CI; production preflight runtime chưa nghiệm thu |
| P0.5.4 | Gateway Fault Guard và HTTPS fault CI gate | Technical PASS; checkpoint `1cce9d5` |
| P0.5.5.1 | Final Source & Policy Audit | LOCAL TECHNICAL PASS; các giới hạn ghi ở mục 12 |
| P0.5.5.2 | Redis Live Integration | 67/67 checks PASS (LOCAL) |
| P0.5.5.3 | HTTPS Security Regression | 17/17 lab scenarios (LOCAL + CI), 44/44 HTTP live checks (LOCAL) |
| P0.5.5.4 | Observability & Shadow Verification | 12/12 terminal scenarios (LOCAL + CI), 6/6 monitoring checks, 10/10 panels quan sát được (LOCAL) |
| P0.5.5.5 | Final Acceptance & Documentation | Technical commit/push và Jenkins PASS; hồ sơ đang hoàn thiện |

**Ranh giới nghiệm thu:** `PASS` chỉ có nghĩa các assertion cụ thể đã đạt. Không suy rộng sang detector accuracy, zero collateral damage, zero bypass toàn hệ thống, production readiness, hiệu năng dưới tải tấn công hoặc ML inference đã triển khai.

## 2. Kiến trúc và security policy

### 2.1. Phân tách thẩm quyền

```text
HTTP request → OpenResty route-specific security pipeline
               → Detector signals + request-level decisions
               → Risk Engine (request score, eligible IP reputation)
               → Gateway enforcement: forward / 403 / 429 / 503
               → Security JSON + Prometheus + Shadow comparison
                                  └─ Correlator observations (shadow only)
                                     → verified evidence + NAT safety [chưa khả dụng]
                                     → IP Ban Authorizer → IP Ban Issuer → Redis
Existing authorized/manual/legacy bans → IP Blacklist enforcement
```

Django tiếp tục thực thi authorization, CSRF, HTTP method, session và login accounting. Các security modules được áp dụng theo route; sơ đồ không khẳng định mọi route có cùng pipeline. ML/Adaptive chưa tham gia quyết định trong checkpoint này.

| Quyết định | Phạm vi | Ý nghĩa |
|---|---|---|
| Forward | Request | Chuyển tới upstream; mã HTTP cuối do backend quyết định, không mặc định 200 |
| HTTP 403 | Request | Denial do policy/WAF/JWT/blacklist hoặc risk block theo route; không mặc nhiên tạo ban record |
| HTTP 429 | Request | Rate-only/limit hoặc account admission restriction tùy tầng; không mặc nhiên là IP ban |
| HTTP 503 | Request | Không thể thực hiện kiểm tra bảo mật bắt buộc một cách an toàn; không phải nhãn tấn công |
| Temporary IP ban | IP | Record hợp lệ trong Redis; từ chối các request trên route thực thi blacklist cho đến expiry |

### 2.2. IP ban, NAT-aware protection và reputation boundary

- Failed-login IP telemetry không còn tự khóa toàn IP khi đạt 5 lần sai. V3 accounting phân biệt account/source-pair; bounded backoff có thể ảnh hưởng tài khoản bị nhắm tới. Trạng thái feature flag phải kiểm tra riêng khi rollout; không suy từ unit tests rằng V3 luôn bật.
- Rate-only và context-only signals không tự ghi persistent reputation hoặc blacklist. JWT missing đơn độc vẫn có thể bị request block nhưng không phải căn cứ ban IP. Headless-only là request-scoped limit, không persistent reputation. Các tín hiệu WAF SQLi/XSS và scanner UA là nhóm được xét reputation; scanner UA không đồng nghĩa confirmed exploit.
- Manual blacklist (`blacklist_ips`), legacy TTL blacklist (`blacklist:<ip>`) và authorized ban (`ban:v2:ip:<ip>`) là các nguồn trạng thái riêng. Risk Engine không có quyền phát hành IP ban; Redis CAS script yêu cầu `write_ban=0`.
- Authorizer yêu cầu trusted peer/issuer, verified incident, independent evidence, tối thiểu 8 confirmed exploit events, 3 windows, 2 classes, timespan ≥120s và `low_collateral_verified` cùng `shared_ip_observed=false`. TTL hợp lệ được giới hạn tối đa 300s; issuer xác minh lại, ghi nguyên tử `SET NX EX`, không tự gia hạn record trùng.
- Correlator Shadow đếm observations WAF đủ điều kiện, dedup theo request ID, 5 buckets 60s, TTL trạng thái 360s; ngưỡng 8/3/2 chỉ cho shadow suspicion. `verify()` fail-closed do chưa có independent evidence và NAT assessment. Không phát hành automatic ban từ Correlator. Ban lifecycle E2E dùng record synthetic.
- Tấn công chỉ trong một window vẫn được xử lý theo request/rate policy. Không đạt tiêu chí thời gian không có nghĩa bỏ qua attack signal. NAT-aware không loại bỏ shared-IP rate quota hoặc cạn kiệt tài nguyên Gateway; phải đo availability under attack ở P0.7.

## 3. Risk Configuration Policy & Deployment Preflight

### 3.1. Explicit configuration contract

| Biến | Reference baseline | Validation |
|---|---|---|
| `RISK_LIMIT_THRESHOLD` | 50 | Finite, `0 < limit < block <= 100` |
| `RISK_BLOCK_THRESHOLD` | 80 | Kiểm tra đồng thời với limit, không chấp nhận ngưỡng đảo |
| `RISK_DECAY_ENABLED` | Production reference `false` | `true`/`false` rõ ràng, không phân biệt hoa thường, không dùng synonym |
| `RISK_DECAY_FACTOR` | 0.1 | Finite decimal trong [0,1] |

```dotenv
RISK_LIMIT_THRESHOLD=50
RISK_BLOCK_THRESHOLD=80
RISK_DECAY_ENABLED=false
RISK_DECAY_FACTOR=0.1
```

Đây là reference production contract, không phải snapshot của EC2 đang chạy. Cả `.env.example` và `.env.local.example` tại `71eafdf` có `50/80/false/0.1`; `.env.local` thực tế đã báo cáo trước đây bật decay (`true`). Không suy ra template và env đang dùng luôn giống nhau; không sửa env tự động.

Runtime `get_config()` dùng default 50/80/true/0.1 khi cần fallback và cảnh báo lỗi theo từng loại cấu hình tối đa một lần/worker; giữ hợp đồng clamp factor ở runtime. Strict preflight từ chối missing/invalid/duplicate/malformed assignments, NaN/Infinity, thresholds đảo hoặc factor ngoài [0,1] (ví dụ 2.5); production không dùng runtime clamp thay cho preflight. Factor 1.0 hợp lệ về toán học nhưng xóa toàn bộ prior reputation sau một eligible period, chỉ chọn khi có phê duyệt chính sách.

### 3.2. Reputation, decay, TTL và CAS

| Thuộc tính | Contract/ý nghĩa |
|---|---|
| Request risk | Score dựa trên security signals; không thay thế hard block của detector |
| Reputation eligibility | Chỉ nhóm tín hiệu mạnh được chọn; clean/context-only traffic không đọc/ghi reputation qua nhánh này |
| Risk cap | 100 |
| Reputation TTL | 3600s normal, 7200s nếu final risk ≥ limit threshold |
| Time decay | Mỗi chu kỳ đủ 300s, đánh giá trên sự kiện reputation-worthy kế tiếp |
| Atomic CAS | So sánh snapshot score, last_seen và brute-force history; retry khi xung đột; fallback nếu lỗi/hết retry |
| Redis write boundary | Chỉ ghi score và timestamp khi hợp lệ; cấm blacklist write trong CAS |

Khi decay bật, với timestamp hợp lệ và `now > last_seen`, `periods = floor((now-last_seen)/300)`; prior reputation được nhân với `(1-factor)^periods`, giá trị nhỏ hơn 1 về 0. Đây là decay theo chu kỳ thời gian, không phải theo mỗi clean request hay mỗi giờ. Clean requests không refresh timestamp/TTL. Legacy score thiếu timestamp được giữ tới expiry hoặc sự kiện đủ điều kiện tạo timestamp. `false` tắt decay có chủ đích.

Reputation và base score được kết hợp có cap; code có nhánh giữ reputation đã đạt block threshold thay vì luôn cộng. Brute-force history chỉ là CAS snapshot, không cộng persistent punishment do shared-IP login failures. Redis Lua atomicity không đồng nghĩa tự rollback khi script phát sinh lỗi. Khi Redis lỗi/malformed, dùng request-only fallback và bảo toàn hard block/rate decision phù hợp; không ghi detached blacklist.

Lưu ý source: `AUTOMATIC_BLOCK_TTL=900` và tham số legacy còn xuất hiện trong `risk_engine.lua` vì tương thích interface, nhưng `write_ban=0` và Redis script từ chối mọi giá trị khác 0. Không diễn giải 900s là auto-ban policy đang hoạt động. TTL ban V2 là contract riêng tối đa 300s.

### 3.3. Validator và lệnh tái lập (read-only)

`tests/check_risk_config.py` và `tests/test_check_risk_config.py` đã có trong repository; dùng Python standard library. Validator không source env, không hiện giá trị secret, không truy cập Redis, không rewrite file. Chỉ kiểm tra bốn biến risk, không thay thế validation toàn bộ application settings.

```bash
python3 -m unittest discover -s tests -p 'test_check_risk_config.py' -v
python3 tests/check_risk_config.py --env-file .env.example
python3 tests/check_risk_config.py --env-file .env.local.example
python3 tests/check_risk_config.py --env-file .env.local
```

Windows Git Bash có thể dùng `python` nếu đó là Python >=3.10 đã xác minh. Lệnh cuối chạy trên env local của owner, không gửi nội dung env. Negative tests dùng synthetic file; không sửa production `.env` để tạo lỗi. CI thực tế đã chạy 15/15 validator tests, gồm missing file, invalid values và valid/invalid exit behavior; cả hai templates strict PASS.

### 3.4. Jenkins integration thực tế tại `71eafdf`

Đã đối chiếu `Jenkinsfile` và production Compose ở chế độ read-only. Các snippet dưới đây mô tả source đã có, không phải yêu cầu chèn lại patch cũ tại `f9cc652`.

| Gate | Vị trí thực tế | Security contract |
|---|---|---|
| Pre-build Checks | Jenkinsfile khoảng L113–165 | Required files, Python >=3.10, validator tests và hai templates trước build |
| Database Migration | L594–647 | Checkout verified release; định nghĩa `restore_source`; validate `$ENV_PATH` trước pull/migrate; fail và restore source khi validation lỗi |
| Deploy & Verify | L739–797 | Xác minh `FETCH_HEAD = SOURCE_COMMIT`; trích validator từ verified release bằng `git show` vào temp file, trap cleanup, chạy strict validation trước phát hiện/tag/pull/start images; fail nếu invalid |
| Production env file | `docker-compose.yml` L126–127 | Gateway sử dụng `/home/ubuntu/appointment-web/.env`; phải xác minh đúng env path khi nghiệm thu thực tế |

```bash
# Logic chính của production re-check hiện tại (trích lược, không phải lệnh chạy độc lập).
P05_VALIDATOR_TMP="$(mktemp)" || fail 'Cannot create temporary preflight file'
trap 'rm -f -- "$P05_VALIDATOR_TMP"' EXIT
if ! git show "${SOURCE_COMMIT}:tests/check_risk_config.py" > "$P05_VALIDATOR_TMP"; then
    fail 'Risk config validator missing from verified release'
fi
if ! python3 "$P05_VALIDATOR_TMP" --env-file "$ENV_PATH"; then
    fail 'Invalid production Risk Engine config; deployment rejected'
fi
rm -f -- "$P05_VALIDATOR_TMP"
```

Hai production gates là defense in depth chống drift giữa migration và restart. Không chứng minh migration rollback của database; source restoration khác DB rollback. Python phải khả dụng trên EC2. Không thêm lệnh stop/down tùy tiện. Theo dõi runtime warning/mismatch và lưu PASS/FAIL đã redacted.

### 3.5. CFG disposition

| Issue | Kết quả nghiệm thu | Việc còn lại |
|---|---|---|
| CFG-01 — invalid/missing config | Validator + CI templates PASS; production gates CODE verified | P1: thực thi trên đúng deployed env trước migration/restart, lưu log không lộ secrets |
| CFG-02 — comment decay sai ngữ nghĩa | `.env.example` tại `71eafdf` đã ghi đúng 300s, eligible event, clean không refresh và explicit toggle | CLOSED về source documentation |
| CFG-03 — out-of-range decay | Strict validator rejects, runtime clamp contract được giữ; tests PASS | P1: production gate runtime verification |
| CFG-04 — per-request ENV access | Không thay đổi trong P0.5; documented/accepted limitation | P0.7: đo overhead trước khi tối ưu |

Không đánh dấu CFG-01/03 production closure chỉ vì CI PASS. Không đánh dấu CFG-04 performance PASS.

## 4. Gateway Fault Guard và final decision observability (AUD-01)

### 4.1. Failure handling contract

| Tình huống | Hành vi dự kiến theo route | Giá trị |
|---|---|---|
| Required security control exception (XFF, blacklist, Geo, WAF, JWT khi được phân loại required) | Fail-closed 503 nếu chưa có denial mạnh hơn | Không bypass vì lỗi thực thi |
| Optional Bad Bot exception | Degraded, tiếp tục các lớp còn lại | Hạn chế gián đoạn không cần thiết |
| Một lớp L1/L2 limiter lỗi | Dùng lớp còn hoạt động | Defense in depth |
| Cả hai limiter lỗi/unavailable | 503 hoặc bảo toàn denial đã thiết lập | Không forward khi không còn lớp bảo vệ rate cần thiết |
| Risk Engine exception | 503 nếu chưa xác lập denial; giữ 403/429 đã xác lập | Không downgrade quyết định |
| Prelogin accounting unavailable | 503 | Không tiếp tục luồng login không an toàn |

Guard kiểm tra wrapper/module `pcall` và known silent error flags của hai rate limiters. Không mặc định fail-closed cho mọi dependency failure: uncached blacklist Redis failure và GeoIP lookup degradation có fallback hiện hành riêng. Cached confirmed ban vẫn được bảo toàn khi Redis lỗi theo policy. Route static/media có block-only behavior; không suy rộng rate-limit action trên mọi route.

### 4.2. AUD-01 source change

| File | Trách nhiệm |
|---|---|
| `nginx/nginx.conf` | Terminal Decision Recorder trước exit; action/reason/status, request ID, metric attribution; loại 503 terminal unavailable khỏi risk histogram |
| `nginx/lua/security_shadow.lua` | Live terminal status/action attribution; partial trace và đối chiếu Shadow |
| `tests/gateway_fault_lab/fault_worker.lua` | Bổ sung E2E-14–17 |
| `tests/gateway_fault_lab/run_lab.py` | Extended matrix, source fingerprints, JSON/Shadow/metrics assertions |
| `tests/gateway_fault_lab/test_lab_helpers.py` | Parser và observability regression (21 tests) |
| `tests/test_gateway_fault_wiring.py` | Static contracts trên sáu routes (10 tests) |

Commit `71eafdf`: 6 technical files, +1139/-25; parent `1cce9d5`. Không mở thêm auto-ban policy. `record_gateway_termination` ghi terminal action/reason, JSON vars và decision counter; Shadow phản ánh live terminal decision nhưng vẫn chỉ quan sát policy mới. `nginx_security_decisions_total{action,reason}`, `nginx_http_requests_total{status}`, `nginx_security_risk_score{action}` và latency histogram dùng bounded labels; không dùng IP/Host làm metric labels. JSON log là nguồn truy xuất từng request; raw logs còn cần privacy audit P0.6.

## 5. Phương pháp thực nghiệm HTTPS Fault Lab (runbook)

### 5.1. File và isolation contract

Các file đã có trong source (không cài lại archive chuẩn bị ban đầu):

```text
tests/gateway_fault_lab/run_lab.py
tests/gateway_fault_lab/fault_worker.lua
tests/gateway_fault_lab/mock_backend.py
tests/gateway_fault_lab/test_lab_helpers.py
tests/test_gateway_fault_wiring.py
```

- Python >=3.10, Docker CLI/Engine, images có sẵn; `--pull never`. Không đọc/truyền `.env` hoặc `.env.local`, không cần production credentials. App image chỉ làm Python interpreter cho mock backend, không chạy Django/MySQL thật.
- Random internal Docker network, bốn role cô lập: mock backend `docapp_django:8000`, Redis `redis:6379`, client và fresh Gateway `gateway:443` theo từng case. Không host port publish, host bind mount, existing named volume hoặc existing Compose network. Redis tạm, persistence disabled. Không `FLUSHALL`/production Redis commands; cleanup đúng tên/label đã tạo, gồm anonymous volumes.
- Runner đối chiếu inspected Gateway Image ID với expected ID đã nghiệm thu, so sánh baked config + 13 Lua files với working tree (normalize CRLF cho text comparison), lưu SHA-256 và fingerprint fixture/runner/mock. Không coi đây là full image attestation.
- Copy cấu hình thật chỉ đổi worker count=1, error log stderr và fixed `init_worker_by_lua_block` fixture. Sáu access route blocks, guard và production modules vẫn được giữ. Một case/fresh worker, single client gửi tuần tự, Host localhost và browser UA. `curl -k` chỉ dùng trong lab self-signed. Không đặt fixture trong `nginx/lua/`, không đóng gói test-only config vào release, không tạo request-controlled fault hook/header/endpoint/flag trong production.
- E2E-09 là selective dependency failure: thay Redis helper trong real Redis limiter; blacklist/prelogin dùng Redis healthy. Không mô phỏng full Redis outage. E2E-11 là synthetic established WAF denial, không phải exploit payload detection. E2E-12 dùng real local limiter và real risk classification trước exception.

### 5.2. Tái lập trên LOCAL (chỉ khi cần, không phải yêu cầu chạy lại)

Chạy từ Git Bash tại main worktree đúng source kỹ thuật `71eafdf` (hoặc đúng nội dung technical files khi có docs-only commit). Nếu source/image đổi, review và nghiệm thu lại expected identity; không ghi đè ID một cách mù quáng. Local candidate đã nghiệm thu ngày 26/11:

```bash
set -o pipefail
(
  set -e
  test "$(docker context show)" = desktop-linux
  python --version
  python -m unittest discover -s tests/gateway_fault_lab -p 'test_lab_helpers.py' -v
  python -m unittest discover -s tests -p 'test_gateway_fault_wiring.py' -v
  EXPECTED_ID='sha256:25a2335bbf1601ace899a2fe097c7c9ae8af31a9ee5b2f501f6a7b903fe84df8'
  test "$(docker image inspect --format '{{.Id}}' adaptive-security-gateway:local)" = "$EXPECTED_ID"
  python tests/gateway_fault_lab/run_lab.py \
    --gateway-image adaptive-security-gateway:local \
    --app-image adaptive-security-app:local \
    --redis-image redis@sha256:7b1753b4c5ad8458906c272a8132b8c15f5557b000379eb115fb239706a384b7 \
    --expected-image-id "$EXPECTED_ID" \
    --output "gateway-fault-lab-results-$(date +%Y%m%d-%H%M%S)"
) 2>&1 | tee "gateway-fault-lab-$(date +%Y%m%d-%H%M%S).log"
```

`--output` phải là thư mục mới; runner fail-fast, giữ evidence và cố cleanup khi lỗi. Exit 0 chỉ khi 17/17 PASS và không cleanup errors. Nếu thất bại, đọc summary/case folder trước rerun. Nếu agent/daemon bị kill, finally không đảm bảo; kiểm tra đúng lab label/name trong manifest. Không broad prune, không xóa containers/volumes thật. Không commit evidence directories/logs chưa redacted vào source.

### 5.3. Matrix — kết quả quan sát, không phải expected-only

Nguồn: local run ngày 26/11 (owner-supplied), Jenkins #6 `summary.json`, `runner.log` và raw headers. Upstream delta là primary probe; E2E-01/13 còn có profile probe riêng +1 mỗi case.

| Case | Route / fault | HTTP kỳ vọng | LOCAL / CI thực tế | Upstream delta | Ý nghĩa / assessment |
|---|---|---:|---|---:|---|
| E2E-01 | POST `/doLogin/`, GET `/profile/`; no fault | 200 | 200 / 200 | 1 | Baseline forwarding PASS |
| E2E-02 | POST `/doLogin/`; blacklist exception | 503 | 503 / 503 | 0 | Required module fail-closed PASS |
| E2E-03 | GET `/profile/`; WAF exception | 503 | 503 / 503 | 0 | Required WAF fail-closed PASS |
| E2E-04 | GET `/profile/`; JWT module exception | 503 | 503 / 503 | 0 | Module failure không bypass PASS |
| E2E-05 | POST `/doLogin/`; Bad Bot exception | 200 | 200 / 200 | 1 | Optional degradation PASS |
| E2E-06 | POST `/doLogin/`; L1 exception, real L2 | 200 | 200 / 200 | 1 | Redis fallback PASS |
| E2E-07 | POST `/doLogin/`; L2 exception, real L1 | 200 | 200 / 200 | 1 | Local fallback PASS |
| E2E-08 | POST `/doLogin/`; L1+L2 exceptions | 503 | 503 / 503 | 0 | Dual failure fail-closed PASS |
| E2E-09 | POST `/doLogin/`; L1 init nil + L2 connection nil | 503 | 503 / 503 | 0 | Known silent failures PASS |
| E2E-10 | POST `/doLogin/`; Risk Engine exception before decision | 503 | 503 / 503 | 0 | Unknown decision fail-closed PASS |
| E2E-11 | GET `/profile/`; synthetic WAF hard deny + risk exception | 403 | 403 / 403 | 0 | Preserve established block PASS |
| E2E-12 | POST `/doLogin/`; real rate-only decision + risk exception | 429 | 429 / 429 | 0 | Preserve established limit PASS |
| E2E-13 | POST `/doLogin/`, GET `/profile/`; fresh clean worker | 200 | 200 / 200 | 1 | Clean-worker recovery PASS |
| E2E-14 | GET static route; blacklist exception | 503 | 503 / 503 | 0 | Asset required control PASS |
| E2E-15 | GET media route; blacklist exception | 503 | 503 / 503 | 0 | Media required control PASS |
| E2E-16 | GET `/login/`; prelogin accounting returns nil,error | 503 | 503 / 503 | 0 | Login availability boundary PASS |
| E2E-17 | POST `/doLogin/`; prelogin accounting returns nil,error | 503 | 503 / 503 | 0 | Authentication availability boundary PASS |

**Primary probes:** 5 × 200, 1 × 403, 1 × 429, 10 × 503; 12/12 denied probes không đến mock backend. Hai profile probes bổ sung trả 200 (mock), không thay thế Django authorization 302 evidence. POST synthetic không mang credentials/không kiểm tra CSRF/authentication Django thật. E2E-04 kiểm tra JWT module exception trên session route, không phải protected API token verification. E2E-13 chứng minh fresh-worker recovery, không phải self-healing crashed worker hoặc Redis reconnect.

### 5.4. Acceptance assertions

- HTTP expected status, upstream marker và exact backend delta; intended fault trigger và guard logs phải xuất hiện đúng scope; silent dual case không bị quy thành exception.
- E2E-06 kiểm tra Redis rate entries tăng 2; E2E-07 real local limiter; E2E-09 hai real error flags; E2E-12 rate-only decision trước crash.
- Redis DB0 snapshots trong lab chỉ có `rrl:*` keys, không unexpected reputation/blacklist/login accounting keys và không nonzero DB theo runner contract. Snapshot không chứng minh mọi write trong lịch sử đều không xảy ra.
- 12 terminal scenarios: unique request ID, JSON/action/reason/status, terminal decision record, Shadow legacy status/action/reason + partial/final_http; expected counter +1, total decision +1, HTTP target status +1; 503 risk count delta=0, 403/429 risk count delta=1. Không tuyên bố sum/bucket/score equality cho mọi trường hợp.

## 6. Kết quả observability và audit raw evidence

| Cases | HTTP / action | Reason | Decision / total decision / HTTP delta (mỗi case) | Risk count delta | Kết quả |
|---|---|---|---|---:|---|
| 02,03,04,08,09,10,14,15 | 503 / unavailable | `gateway_unavailable` | 1 / 1 / 1 | 0 | 8/8 PASS |
| 16,17 | 503 / unavailable | `login_accounting_unavailable` | 1 / 1 / 1 | 0 | 2/2 PASS |
| 11 | 403 / block | `waf_sqli` | 1 / 1 / 1 | 1 | PASS |
| 12 | 429 / limit | `rate_limit_hard` | 1 / 1 / 1 | 1 | PASS |

Tổng 12/12 terminal attribution, 10/10 unavailable exclusion, 2/2 preserved-decision sample-count positive controls. Audit ngày 27/11 đọc ZIP trực tiếp, đối chiếu 17 status headers, 17 primary request IDs riêng, cumulative backend logs (bỏ health, tách profile probes), 12 JSON/decision/Shadow records và tính lại metrics before/after. Kết quả phù hợp summary. Các kiểm tra trong bảng là các thuộc tính chồng lặp của cùng 12 cases, không cộng thành số test độc lập.

**Ví dụ CI E2E-02:** request ID `19d4ffbcdd580c496df7b94e065ab282`, POST `/doLogin/`, HTTP 503, action unavailable, reason gateway_unavailable, JSON risk 15 (partial), Shadow legacy UNAVAILABLE/503, partial=true, final_http=503. Counter delta 1, histogram sample delta 0. Không đưa lỗi availability vào nhãn attack.

**Giới hạn cần xử lý trước ML:** E2E-11 JSON risk=15 nhưng histogram sum delta=0, count delta=1; E2E-12 JSON risk=35 và sum delta=35, count delta=1. Đây là khác biệt partial/final score khi Risk Engine exception, không phải lỗi counter count contract đã nghiệm thu. Không sử dụng các risk values này làm feature/ground truth trước khi quy định score validity (partial/final/unavailable), regression và schema phù hợp.

**Shadow divergence:** 9/12 terminal cases có `status_diff=true`: E2E-02/04/08/09/10 và 14–17; live 503 trong khi Shadow forward. E2E-03/11/12 khớp HTTP status. Attribution của live decision PASS không đồng nghĩa policy parity. Giữ Shadow mode, không promote sang enforcement trước khi giải quyết divergence và kiểm thử lại.

## 7. Local integration và regression evidence

Các số liệu LOCAL dưới đây là kết quả thực thi owner đã gửi trong các lượt nghiệm thu trước; không phải tác giả báo cáo chạy Docker lại ngày 27/11. CI evidence được kiểm tra trực tiếp ở mục 9.

| Bộ kiểm thử | Kết quả | Chức năng và ý nghĩa |
|---|---:|---|
| Risk Configuration | 15/15 | Strict config contract, invalid/missing input |
| Gateway Wiring | 10/10 | Sáu routes, guard wiring, terminal recorder trước exit |
| Fault Lab Helpers | 21/21 | Parsing/correlation/metric assertions |
| LuaJIT Regression | 347/347 (19 suites) | Rule policy, risk, ban boundaries, JWT, fault handling |
| Redis blacklist lifecycle | 17/17 | Manual/legacy/V2 scope, TTL và cache/degradation contracts |
| Redis atomic reputation EVAL | 21/21 | Score/timestamp writes, invalid TTL và ban write bị từ chối |
| Redis CAS concurrency | 16/16 | Reject stale snapshots, retry giữ concurrent increments |
| Redis isolated AOF recovery | 13/13 | Synthetic state/TTL qua SIGKILL/restart; không phải prod RPO/RTO |
| HTTPS Fault Lab extended | 17/17 | Runtime enforcement, fallback, no upstream cho denial |
| Terminal observability | 12/12 | JSON/Shadow/metrics attribution |
| HTTP NAT-aware telemetry | 16/16 | 5 failed logins 302, Redis count, không IP lockout, account thứ hai không bị khóa |
| HTTP blacklist lifecycle | 13/13 | Manual ban/unban, legacy TTL expiry, 403→200 |
| HTTP authorized ban | 10/10 | Synthetic EVAL, bounded TTL, idempotent, enforcement/expiry |
| HTTP Security JSON | 5/5 | 403 jwt_missing, numeric risk/time, escaping, query/secret exclusion trong probe |
| Monitoring integration | 6/6 | Prometheus/Grafana health, scrape, 200/403, metrics labels, mounts |
| Grafana/Prometheus UI | 10/10 panels; 1/1 target UP | Hiển thị trực quan; không phải benchmark |

Redis live integration: 4 suites/67 checks. HTTP live integration: 4 suites/44 checks. Monitoring: 1 suite/6 checks. Các script local kiểm tra loopback Compose guard và service health; không mặc nhiên coi CI đã chạy các live suites. Không cộng tests lặp giữa LOCAL/CI hoặc assertions nằm trong scenarios.

Lệnh tái lập (nếu cần sau source change): `bash tests/run-integration.sh redis`, `bash tests/run-integration.sh http`, `bash tests/run-integration.sh monitoring`; chạy trên local-only Compose, kiểm tra service healthy và synthetic-state cleanup. Các log ngày 26/11: `gateway-http-integration-final.log`, `gateway-monitoring-integration-final.log`, `gateway-runtime-sync-final.log`, `gateway-rollback-verification.log`. Grafana tại `http://127.0.0.1:3000/d/asg-security-overview`, Prometheus Targets tại `http://127.0.0.1:9090/targets`.

Grafana: scrape UP, requests/s, 403+429/s, security decisions/s, throughput by status, latency p50/p95, actions, reasons, risk p50/p90, rejection ratio. 403+429 ratio không phải FPR; 503 availability không nằm trong panel rejection ratio. UI quan sát 200/302/403; 429/503/unavailable đã kiểm tra ở isolated lab, không cố tạo fault trên main Gateway. Không đánh giá latency dưới tải từ UI traffic nhẹ.

## 8. Rollback và runtime synchronization

| Checkpoint / image | Kết quả |
|---|---|
| Original running Gateway `sha256:8bca0a00b55c71f40d3bc06c5f3f7369d08b619cdd7747cef5c7908802bf15b8` | Image record không truy xuất được từ Docker CLI; không khẳng định nguyên nhân GC |
| Source-based rollback `adaptive-security-gateway:local-rollback-1cce9d5` | `sha256:b1dbb1f8666150d2aabf73f0ee80487bb3d5869a0ae14f01c842f0990198792b` |
| Rollback evidence | Detached worktree `../ASG-rollback-1cce9d5`, source `1cce9d5`, OCI revision, syntax và 13/13 old-matrix PASS, cleanup PASS |
| AUD-01 local candidate | `sha256:25a2335bbf1601ace899a2fe097c7c9ae8af31a9ee5b2f501f6a7b903fe84df8` |
| Runtime synchronization | 26/11: chỉ recreate Gateway; actual image ID khớp candidate; syntax, healthy, `/health/` và `/userbase/` 200 |
| Dependencies | App/Redis/DB container identities giữ nguyên; rollback tag vẫn khả dụng; lab containers/networks không còn theo filter |

Rollback là candidate build lại từ source checkpoint đã kiểm thử, **không phải original image được khôi phục byte-for-byte**. Base digest pin không cố định mọi dependency và generated certificate. Chưa diễn tập chuyển main Gateway trở lại rollback image sau sync; chỉ xác minh rollback candidate cô lập. Không xóa worktree/image hoặc prune trước khi owner quyết định retention. Không suy ra production rollback PASS.

## 9. Jenkins CI & Artifact Acceptance

### 9.1. Build identity và CI isolation

- Build: [PR-29 #6](https://jenkins-datn.duckdns.org/job/asg-multibranch/job/PR-29/6/), 26/11/2026, hoàn tất khoảng 16:41 GMT+7; khoảng 4 phút theo GitHub Checks.
- Source commit: `71eafdf7503d5af21cd541f63487eef492a2e5cc`; `source-commit.txt` và Gateway/App OCI revision khớp. Checkout đầu console cung cấp bị thiếu, nhưng build args/revisions và artifact source SHA xác nhận checkpoint thực tế.
- 8 successful checks (6 technical stages + ASG CI + Jenkins PR Head), 6 skipped, 0 failed. Skip publish develop/release/latest, verify release, migration, AWS deploy là đúng phạm vi PR; không có production acceptance.

| Stage | Kết quả thực tế | Ý nghĩa |
|---|---|---|
| Checkout | SUCCESS theo GitHub Checks | Source được chuẩn bị; SHA đối chiếu ở artifact/build |
| Pre-build Checks | parity 19 suites; Python >=3.10; config 15/15; wiring 10/10; helpers 21/21; templates PASS | Catch config/wiring/tool regressions |
| Build Images | Gateway/App build SUCCESS | Package đúng OCI revision |
| Unit Regression | Lua 347/347; Django 114 discovered, 102 PASS, 12 skipped, 0 failure/error | Offline regression, không thay thế Redis live |
| Smoke Test | OpenResty syntax + Lua dependencies PASS | Image nạp được cấu hình và dependencies |
| Gateway HTTPS Fault Lab | 17/17 + 12 terminal observability PASS; cleanup PASS | Mandatory runtime gate trước publication/deployment |

Django 26.102s, system check 0 issues, in-memory regression. Log warning/error từ negative/fault tests không phải pipeline failure; missing-file validator negative test báo FAIL rồi unittest `ok`. Console không liệt kê chi tiết lý do 12 skipped tests; không ghi 114/114 PASS. SSL stapling warning (issuer certificate not found) trong self-signed test image không làm syntax fail, nhưng production TLS/OCSP chưa được xác minh.

### 9.2. 19 LuaJIT suites tại CI (tất cả PASS)

| Suite | Cases | Security value |
|---|---:|---|
| IP blacklist | 22 | TTL, cache, manual/legacy/V2, Redis degradation |
| IP ban authorizer | 24 | Trusted evidence, NAT, bounded TTL, no raw-score authority |
| IP ban issuer | 12 | Verification, atomic idempotent issue, fail-closed |
| Security correlator | 23 | Dedup, windows, provenance, shadow-only |
| Security policy | 47 | Decision precedence, request scope, no ML-only ban |
| Security shadow | 23 | Observation, error/partial handling, no live enforcement |
| Security signal adapter | 55 | Trusted provenance, normalized signals, route mode |
| Telegram alert | 5 | Dedup và simulated delivery |
| Brute force login | 16 | NAT-safe telemetry, accounting health |
| JWT auth | 12 | Signature, cache, time/identity/algorithm contracts |
| Metrics labels | 9 | Bounded reason/action |
| Local rate limit | 5 | Burst, reject, error not false rejection |
| Redis rate limit | 7 | Realistic mock reply validation, outage flags |
| Rate-only guard | 7 | No persistent IP punishment |
| Risk decay | 8 | Time-based decay và timestamp/TTL |
| Risk engine | 23 | Threshold, CAS fallback, reputation boundary |
| Risk Redis failure | 11 | Preserve request decision without unsafe writes |
| Risk reputation TTL | 5 | Bounded reputation, no automatic ban |
| Gateway fault guard | 33 | Fail-closed, graceful degradation, decision preservation |
| **Total** | **347** | **19 suites, 0 failed** |

### 9.3. Artifact inventory và fingerprints

Lab ID `asg-fault-lab-9cb09cf185d4`, directory `gateway-fault-lab-results-ci-Ee4mUNOd`, khoảng 127s runtime. ZIP có 142 files, CRC PASS; `summary.json` error=null, cleanup_errors=[]. Runner log xác nhận image/source match và exit success. ZIP CRC/hash dùng để kiểm tra integrity của bản lưu, không phải chữ ký xác thực độc lập của Jenkins.

| Image | CI ID |
|---|---|
| Gateway | `sha256:d5a9eeca073ea97d9b22bef87a419d2767c9160b50903057b74c67dd565d26ff` |
| App | `sha256:95062f2a0842540a2bf57a3e08ff5918b595a5782bec7e0b4139a9dbdf774cab` |
| Redis | `sha256:7b1753b4c5ad8458906c272a8132b8c15f5557b000379eb115fb239706a384b7` |

CI image tag `ci-PR-29-6-71eafdf7503d`. Gateway/App IDs khác LOCAL do rebuild; OCI revision + source fingerprints là contract truy xuất. Manifest 14 Gateway files và 3 harness files. Các hash quan trọng trùng bằng chứng LOCAL đã lưu; runner/fixture files đã cung cấp cũng được hash lại trực tiếp và match CI manifest. Không khẳng định full-image byte reproducibility.

| Artifact | Số file | Nội dung |
|---|---:|---|
| ci-unit.log, source-commit.txt, runner.log, manifest.json, summary.json | 5 | Build/test/source identity |
| gateway.log, backend.log, gateway-fault-lab.conf, response.headers.txt, redis-state.json | 85 | 5 file × 17 cases |
| metrics-before.prom, metrics-after.prom | 24 | 12 cặp |
| observability.json, security.json.log | 24 | 2 file × 12 terminal cases |
| profile.headers.txt, redis-state-after-profile.json | 4 | E2E-01/13 |
| **Total** | **142** | **Đầy đủ theo inventory đã đọc** |

Pipeline archive toàn evidence directory và ci-unit.log; nonzero runner exit làm CI gate fail, không đi tới publication/deploy. CI images được dọn sau build. Forced termination vẫn có thể ngắt cleanup; không dùng broad prune.

### 9.4. CI acceptance checklist

| Gate | Bằng chứng | Assessment |
|---|---|---|
| CI-01 GitHub checks | 8 success/6 skip | PASS |
| CI-02 PR head identity | 71eafdf | PASS |
| CI-03 Build number | PR-29 #6 | PASS |
| CI-04 Technical stages | 6/6 | PASS |
| CI-05 Deployment isolation | 6 skipped | PASS |
| CI-06 Source/OCI revision | source-commit + build console | PASS |
| CI-07 Unit regression | 347 Lua; Django 102 PASS/12 skip | PASS within executed scope |
| CI-08 HTTPS | 17/17 | PASS |
| CI-09 Observability | 12/12, raw metrics/records | PASS within defined contract |
| CI-10 Source/image match | manifest + runner | PASS within selected file scope |
| CI-11 Cleanup | cleanup_errors=[] | PASS (runner evidence) |
| CI-12 Archiving | 142 files, CRC intact | PASS |

## 10. Security invariants đã kiểm chứng

| Invariant | Evidence |
|---|---|
| Không ban IP từ risk score/failed login/rate-only/ML-only | Authorizer/issuer/policy/rate-only tests |
| Shared NAT không tự bị IP-wide lockout sau 5 failed logins | NAT-aware live 16/16 + accounting tests |
| Redis reputation CAS không được ghi ban | Atomic EVAL/CAS live + unit |
| Manual/legacy/authorized ban enforcement và expiry đúng scope | HTTP blacklist 13/13 + authorized 10/10 |
| Required exceptions không chuyển request xuống backend trong matrix | 12 denial scenarios, mock upstream delta=0 |
| Một limiter còn hoạt động có thể fallback; cả hai lỗi phải deny theo route | E2E-06–09 |
| Established 403/429 không downgrade khi risk exception | E2E-11/12 |
| Availability failure không làm nhiễu risk histogram sample count | 10/10 503 exclusion |
| Terminal decision có thể truy xuất qua request ID | 12/12 JSON/Shadow/decision correlation |

## 11. Evidence retention và nguồn tham chiếu

1. Hai tài liệu đầu vào: `GATEWAY_HTTPS_FAULT_LAB.md` (113 dòng), `P0_5_RISK_CONFIGURATION_POLICY.md` (129 dòng). Giữ phương pháp, safety contracts và CFG disposition; cập nhật status/CLI example/17-case matrix theo nghiệm thu mới.
2. Source read-only tại `71eafdf`: [Jenkinsfile](https://github.com/NTNguyen055/Adaptive-Security-Gateway/blob/71eafdf7503d5af21cd541f63487eef492a2e5cc/Jenkinsfile), [risk_engine.lua](https://github.com/NTNguyen055/Adaptive-Security-Gateway/blob/71eafdf7503d5af21cd541f63487eef492a2e5cc/nginx/lua/risk_engine.lua), `.env.example`, `.env.local.example`, `docker-compose.yml`; tham chiếu old checkpoint `1cce9d5` cho rollback.
3. Local outputs: 25–26/11/2026, extended lab `gateway-fault-lab-results-20261126-001430`, local regression, Redis/HTTP/monitoring, rollback/sync, Git preflight/commit/push và ảnh dashboard. Owner lưu bản gốc; báo cáo không đính kèm secrets/raw logs.
4. Jenkins console do owner cung cấp (`Markdown đã dán (1)(4).md`), ZIP `artifacts.zip` của PR-29 #6. SHA-256 của bản tải đã đọc bên dưới; không sửa file gốc. Lưu ngoài Git source hoặc nơi evidence được bảo vệ, kiểm tra privacy trước khi chia sẻ.
5. Báo cáo P0.2/P0.3/P0.4 và kế hoạch tổng thể hiện hành là nguồn lịch sử riêng; không thay SHA nghiệm thu cũ bằng `71eafdf`. P0.5 không thay thế các hồ sơ đó.

| Evidence | SHA-256 |
|---|---|
| `artifacts.zip` | `99b8513e32ff656fdb9f7cec9a135b7c2ac0873cc0e3ea069072ff01029ce663` |
| `Markdown đã dán (1)(4).md` | `72b831077e61f9f18092342149a9e0043c3981476555e28df847b4c7978e307a` |

### 11.1. Source fingerprints từ manifest CI

| File / component | SHA-256 |
|---|---|
| `nginx/nginx.conf` | `c04ff0c02f1374c0285eeabc4354ba1133d503292969f5a45a2892228fdaae22` |
| `nginx/lua/gateway_fault_guard.lua` | `b66b86e51318aedc49c48c69f86f3deadc5d7d9e803d81d0d7b995de5e19af80` |
| `nginx/lua/rate_limit.lua` | `c639d5292ffb5b582141e02abdf8dda89d39848cd3015d85f6f0cfea2c8de738` |
| `nginx/lua/rate_limit_redis.lua` | `9e35480f0229ae288034aae1512fb2199c809ba0595a9fc63f4fe26f8a436079` |
| `nginx/lua/risk_engine.lua` | `38e004a532a09c67c7969d86de5bdbabc3a31594d9937155295ab3badb405ce8` |
| `nginx/lua/security_shadow.lua` | `ee71ba4b3565a09dd898dddbce595363137f132d05bbae7adb003b73bb1700ad` |
| `nginx/lua/ip_blacklist.lua` | `9b118b9b15876080e775d405dc44d2208a851cd62bea871738aaa5bbd2d7d099` |
| `nginx/lua/xff_guard.lua` | `d16bd52359c2f8f70b196d1aec066d325d9cf753fb75edfa3f4b7d57721c760a` |
| `nginx/lua/geo_block.lua` | `ea94fd86aba280fbbbbad32d9d2e185cf75d67e99ba84d0f405f9903e0b8f81d` |
| `nginx/lua/bad_bot.lua` | `63ea95923a1d1d1ffd2beb92303280bfb1a85dc2b300ae46c45c18ba95839c5e` |
| `nginx/lua/waf_sqli_xss.lua` | `d461f018bf7ecc17383efae2ac684489f8abc2d85ffd6083e81c280506d15f47` |
| `nginx/lua/jwt_auth.lua` | `1d88c74d03e74c16f453290d134b7068a21302a4505b357397982574fc7cae1c` |
| `nginx/lua/redis_helper.lua` | `4c1967bed1a62b88a81fabccb7caad691a43f115810de8c1f522fdac13655d2e` |
| `nginx/lua/brute_force_login.lua` | `478ca4dfffffe59fbce45138397b694ce33e3935ed16be94d89732749a5b61cd` |
| `fixture_sha256` | `79cac9c20e9ef7cc6bf27e79973e01941557b548b6da8f6396b93c8e20733fff` |
| `runner_sha256` | `1f6a9e433183b34f36061079043a347914049b4ee06e46c557bcd564c6c775f0` |
| `mock_backend_sha256` | `04d25f45fccc9ce07c44f5dc94bfb467baaa95e2afb60f095b74ecae4cb2c0ac` |

## 12. Limitations, residual risks và kế hoạch tiếp theo

| Vấn đề | Giới hạn/ảnh hưởng | Gate xử lý |
|---|---|---|
| Shadow/live divergence | 9/12 terminal status mismatch; Shadow vẫn không enforce | P4: reconcile policy + regression trước promotion |
| Partial risk semantics | E2E-11 JSON 15 vs histogram 0; chưa kiểm tra toàn bộ score equality | P0.7/P2: schema validity + test trước risk benchmark/dataset/ML |
| Detector false positives và privacy | Lab synthetic fault không đo WAF accuracy; error log có thể chứa query/payload/IP/UA | P0.6: false-positive corpus, redaction, retention và privacy regression |
| Attack intensity và NAT | Burst trong 1 window chưa đủ điều kiện ban; shared-IP quota/account backoff và saturation có thể ảnh hưởng legitimate clients | P0.7: legitimate burst, attack burst, same/different IP, availability under attack |
| Auto-ban verifier | Chưa có independent confirmed evidence/NAT low-collateral assessment | Giữ fail-closed; nghiên cứu P4 nếu đủ thời gian và evidence; không tự bật chỉ vì có ML |
| Dependency degradation | Known exceptions và dual limiter silent errors được cover; không universal fail-closed cho mọi lỗi Redis/Geo | Rà soát availability policy và test nếu đổi requirement |
| Lab representativeness | Single worker, sequential client, mock backend, selective Redis fault, self-signed TLS | P0.7/P1: multi-worker/load, real dependencies, production TLS/recovery chọn lọc |
| Redis snapshots | Không chứng minh không có transient historical writes | Giữ phạm vi assertion; mở rộng audit nếu có yêu cầu |
| Benchmark | Chưa đo RPS/p95/p99/CPU/RAM/FPR, ENV access overhead | P0.7, có ground truth và controlled workloads |
| Build reproducibility | Base digests và selected source hashes không pin toàn bộ dependency/cert | P0.8/P1: versioned config/manifest, dependency review và release record |
| Production | CFG-01/03 runtime gates chưa chạy trên EC2 ở lần này, production migration/rollback/TLS chưa nghiệm thu | P1: thực thi đúng release/env, redacted evidence; không sửa live env để negative test |
| Django skipped tests | 12 skipped trong offline CI, không tuyên bố PASS cho các test đó | Giữ phân loại và integration evidence riêng |

Các ngưỡng 50/80, 8/3/2/120/300 là policy baseline hiện hành, chưa được chứng minh tối ưu. Không dùng rejection ratio làm FPR; ML feature không được dùng response tương lai, partial risk hoặc fault-generated 503 làm attack ground truth. ML không tự cấp IP ban; Rule-Based luôn độc lập, inference failure phải fallback. So sánh A/B/C0/C1/D theo kế hoạch, cùng workload/seed/hardware, ghi precision/recall/F1/FPR, p50/p95/p99, throughput, CPU/RAM/Redis và legitimate-client success/collateral. Chưa đạt Baseline Ready khi P0.6–P0.8 chưa đóng.

## 13. Formal acceptance và quản trị tài liệu

| Bước P0.5.5.5 | Trạng thái lúc lập báo cáo |
|---|---|
| 1. Final Grafana UI Verification | DONE |
| 2. Final Git Validation | DONE (9 tracked files, exact scope, whitespace PASS) |
| 3. Technical Commit | DONE (`71eafdf`, 6 files) |
| 4. Push Feature Branch | DONE (local SHA=remote SHA) |
| 5. Jenkins CI & Artifact Verification | DONE (12/12 gate criteria trong phạm vi nêu) |
| 6. Consolidated Acceptance Report | PREPARED — chờ owner review/accept |
| 7. Documentation Synchronization | PENDING — cập nhật kế hoạch, tham chiếu và commit/push docs |
| 8. Final P0.5 Closure | PENDING — owner xác nhận sau bước 6/7; production runtime obligations giữ ở P1 |

**Quy trình:** chủ dự án đặt file này tại `docs/`, rà soát tài liệu cũ và inbound links (kể cả README/plan/reports), chuyển tham chiếu sang báo cáo mới trước khi loại bỏ hai file độc lập; không xóa test source/harness/config validator. Ba docs đang chỉnh sửa từ P0.2/plan vẫn được review và stage rõ phạm vi trong documentation commit riêng. Không merge develop/main, không publish/deploy, không chạy lại test đã đạt chỉ vì đổi Markdown. CI docs-only commit nếu tự kích hoạt phải lưu SHA riêng, không thay lịch sử technical acceptance `71eafdf`. Nếu phát hiện đổi code, mở lại gate liên quan.

**Kết luận kỹ thuật:** P0.5 đạt TECHNICAL ACCEPTANCE PASS (LOCAL + CI) cho phạm vi Risk Configuration, Reputation, Fault Handling, HTTPS enforcement và terminal observability đã nêu; không có blocker kỹ thuật mới buộc rebuild/rerun trong phạm vi đó. Formal closure chưa xác nhận tại thời điểm lập file. Sau khi owner phê duyệt và đồng bộ hồ sơ, ghi ngày/commit documentation thực tế rồi chuyển P0.6. Nếu ngày đóng hồ sơ khác ngày lập file, giữ rõ hai mốc hoặc đổi tên theo quy ước owner trước khi commit và cập nhật liên kết.

**Owner acceptance:** chưa xác nhận — ngày đóng hồ sơ và documentation commit SHA sẽ được ghi khi thực tế có bằng chứng.
