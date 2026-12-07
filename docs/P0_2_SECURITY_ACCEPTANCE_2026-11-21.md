# BÁO CÁO NGHIỆM THU KỸ THUẬT P0.2

**Adaptive Security Gateway + Machine Learning for Layer 7**  
**Chuyên ngành:** An toàn thông tin – Đồ án tốt nghiệp  
**Mã báo cáo:** ASG/P0.2/ACC-01 | **Phiên bản:** 1.1
**Ngày lập:** 21/11/2026 | **Cập nhật hồ sơ:** 25/11/2026 | **Môi trường:** Local Docker Compose / OpenResty / Django / Redis / MySQL
**Kết luận:** **TECHNICAL ACCEPTANCE: PASS (LOCAL/SHADOW)**;
**FORMAL ACCEPTANCE: PASS (LOCAL/SHADOW) — 22/11/2026**.

Bản 1.1 hợp nhất tài liệu kỹ thuật `SECURITY_CORRELATOR.md` vào báo cáo này; đồng bộ trạng thái theo kết quả đối chiếu ngày 22/11/2026. Không chạy thêm kiểm thử trong lần cập nhật tài liệu.

Không bao gồm production readiness, automatic IP-ban issuance,
performance benchmarking hoặc nghiệm thu Redis production recovery.

> **Ranh giới tuyên bố:** Báo cáo xác nhận các chức năng đã được triển khai và kiểm thử trong local lab; không xác nhận khả năng vận hành production, kết quả benchmark hiệu năng, hay quyền tự động cấp IP ban từ correlator thực tế. Số liệu chạy thử đến từ log do người thực hiện cung cấp; đối chiếu source/commit trên GitHub ngày 21/11/2026. Không đính kèm secret, IP cá nhân, request thực hoặc dữ liệu tài khoản.

## 1. Thông tin checkpoint và xuất xứ bằng chứng

| Trường | Giá trị |
|---|---|
| Repository | `NTNguyen055/Adaptive-Security-Gateway` |
| Nhánh | `feature/p0-security-baseline` |
| Remote HEAD tại thời điểm nghiệm thu P0.2 | `4e7b350c6e7adc0a9ee2920be29eaf70622ffd21` |
| Commit message | `feat(security): add authorized ban persistence and shadow correlator` |
| Commit cha | `263ea9eb834c8027a75a8d30555acbcffbcecda5` (A3.3) |
| Thay đổi trong A3.4 | 14 file: 8 file mới, 6 file chỉnh sửa; 1.974 dòng thêm, 173 dòng xóa (theo Git commit) |
| Ngày Git commit | 21/11/2026 (GitHub ghi `2026-11-21T16:10:19Z`) |
| Trạng thái Git local sau push ngày 21/11 (lịch sử) | **Có 1 file còn chỉnh sửa chưa commit:** `docs/SECURITY_CORRELATOR.md` |
| Phạm vi ghi nhận | Kiểm thử local; feature branch; cơ chế automatic issuance vẫn fail-closed |

**Xác minh lịch sử:** Tại ngày 21/11/2026, GitHub API xác nhận nhánh `refs/heads/feature/p0-security-baseline` trỏ tới `4e7b350`. Commit gồm `ip_ban_issuer.lua`, `security_correlator.lua`, cập nhật `ip_blacklist.lua`, `security_shadow.lua`, `nginx.conf`, tài liệu và các bài test. Khi đó còn tài liệu local chưa commit. **Cập nhật 22/11/2026:** remote branch đã tiến tới `7c51a35` sau khi nghiệm thu P0.3. **Mốc kiểm thử P0.2 vẫn là `4e7b350`**; việc tiến branch không chứng minh P0.2 đã được kiểm thử lại trên source mới.

## 2. Mục tiêu P0.2 và phạm vi nghiệm thu

P0.2 giải quyết an toàn luồng đăng nhập Layer 7 qua Gateway, phân biệt tín hiệu request/risk với quyền phạt IP, đồng thời bảo đảm tương thích NAT/CGNAT, trạng thái Redis nhất quán và có cơ chế quan sát hành vi nhiều request.

**Các tiêu chí chính:**

1. `POST /doLogin/` được kiểm soát bằng Django CSRF và xác thực; tín hiệu kế toán nội bộ không lộ ra client.
2. Account-Aware Login Accounting V3 được bảo vệ bằng feature flag, có Redis Lua atomic `admit/finalize`, không tự tạo blacklist IP từ mật khẩu sai.
3. Manual ban, ban Legacy có TTL và Authorized Ban V2 được thực thi tách biệt; khả năng tự hết hạn, unban và xử lý Redis lỗi có kiểm thử.
4. `security_correlator` đếm tín hiệu WAF đã gắn nguồn qua nhiều request/cửa sổ; chỉ phát hiện `SUSPICIOUS_SHADOW`, không biến quan sát thành quyền ban.
5. Nghiệm thu local E2E, rollback, regression và lưu chứng cứ truy xuất được đến commit.

**Ngoài phạm vi của PASS:** automatic ban production, chứng minh exploit thành công, xác minh độc lập nhiều nguồn, chứng minh một IP không thuộc NAT dùng chung, long-term audit, toàn bộ CSRF/P0.3, Jenkins CI/P0.4, benchmark/P0.7 và phát hành baseline P0.8.

## 3. Kiến trúc sau P0.2

**Luồng đăng nhập:** Client → OpenResty (trusted peer IP, rate limit, blacklist, WAF) → Django `/doLogin/` (CSRF + authenticate) → LoginAccounting V3 `admit/finalize` (khi flag ON) → Django session / HTTP result. Gateway xóa các internal headers `X-Login-Status`, `X-Login-Accounting`, `X-Login-Alert` trước khi trả về client.

**Luồng ban:** Security detector → Security Signal Adapter → Security Correlator (Shadow) → `verify()` **từ chối** vì thiếu xác minh độc lập/NAT. Tách biệt với nhánh issuer dành cho tương lai: verified evidence → `ip_ban_authorizer.lua` → `ip_ban_issuer.lua` → Redis `ban:v2:ip:<ip>` → `ip_blacklist.lua` → HTTP 403.

| Thành phần | Dữ liệu / chức năng | Ranh giới tin cậy |
|---|---|---|
| Login Accounting V3 | `bf:v3:*`, HMAC định danh tài khoản/nguồn, atomic `admit/finalize` | OFF mặc định; fail-closed khi không xác nhận được admission/finalization; không ban IP |
| `ip_ban_authorizer.lua` | Policy cấp ban tối đa 300 giây | Đòi bằng chứng exploit được xác minh + độc lập + đánh giá NAT mức ảnh hưởng thấp |
| `ip_ban_issuer.lua` | Redis `SET NX EX`, metadata và TTL cùng một giá trị | Gọi `correlator.verify()` và tự kiểm tra lại policy tại writer; không tin `approved=true` |
| `ip_blacklist.lua` | `blacklist_ips`, `blacklist:<ip>`, `ban:v2:ip:<ip>` | Manual/Legacy/V2 tách biệt; positive cache revalidate; negative cache tối đa 5 giây |
| `security_correlator.lua` | `ngx.shared.security_correlator_cache`, trạng thái shadow | Theo dõi WAF SQLi/XSS đã gắn nguồn; không phát hành IP ban |
| `security_shadow.lua` | Hook log-phase, gọi correlator | Quan sát không tác động HTTP; WAF bị chặn sớm vẫn được tính nếu WAF đã chạy hợp lệ |

**Ngưỡng thử nghiệm correlator:** ≥8 WAF-observed requests trong ≥3 buckets 60 giây, ≥2 class SQLi/XSS, xem trong 5 buckets gần nhất. Một request được tính tối đa một sự kiện; có dedup theo request ID. Lưu ý: 2 WAF classes không phải 2 nguồn độc lập.

### 3.1. Security Correlator — hợp đồng Shadow và ranh giới tin cậy

Đặc tả dưới đây được hợp nhất từ `SECURITY_CORRELATOR.md`, tại checkpoint `4e7b350c6e7adc0a9ee2920be29eaf70622ffd21`. Đây là mô tả tích hợp tại mốc nghiệm thu lịch sử, không phải xác nhận source mới nhất đã được audit lại.

- Quan sát đi qua `security_shadow.log()` và trace do server sở hữu của `security_signal_adapter`. Chỉ chấp nhận `waf_sqli` và `waf_xss` được gắn đúng nguồn `waf_sqli_xss`; risk score, JWT rejection, rate limit, brute-force counter, header không tin cậy hoặc nhãn WAF do detector khác tự khai không phải bằng chứng confirmed exploit.
- Định danh nguồn là TCP peer `ngx.var.remote_addr`, dedup theo `ngx.var.request_id`; không tin `X-Real-IP`/XFF do client cung cấp. `ngx.md5(peer_ip)` chỉ rút gọn key nội bộ, không dùng như cơ chế xác thực mật mã.
- State nằm trong `ngx.shared.security_correlator_cache` (5 MB), TTL từng key tối đa 360 giây, lookback 5 buckets × 60 giây. Restart/eviction có thể làm mất state; đây không phải kho audit bền vững.
- Một request có cả SQLi và XSS chỉ được tính một lần, SQLi ưu tiên theo source tại checkpoint. Ngưỡng ≥8 request quan sát được, ≥3 buckets và ≥2 lớp tạo `SUSPICIOUS_SHADOW`, không phải xác nhận khai thác thành công hoặc corroboration độc lập.
- `security_correlator.verify()` luôn trả `nil, "independent_evidence_and_nat_assessment_unavailable"`. Đây là ranh giới authorization chủ đích, không phải lỗi runtime cần bỏ qua. Không gọi issuer tự động từ `SUSPICIOUS_SHADOW`.

### 3.2. Điều kiện cấp ban và tách biệt quyền ghi Redis

`ip_ban_authorizer.lua` yêu cầu đồng thời:

1. Confirmed exploit events đã được server xác minh; không sử dụng raw WAF matches hoặc risk score tích lũy.
2. Nguồn bằng chứng corroboration được xác minh độc lập; SQLi và XSS từ cùng một WAF không phải hai nguồn độc lập.
3. Tối thiểu 8 verified exploit events, 3 cửa sổ riêng, 2 lớp tấn công, verified event span tối thiểu 120 giây.
4. Canonical trusted peer IP, `nat_assessment = "low_collateral_verified"` và `shared_ip_observed = false`, được xác minh; không suy ra IP an toàn chỉ vì chưa quan sát chia sẻ NAT/CGNAT.
5. Trusted in-process issuer và reauthorization tại Redis writer; TTL cap 300 giây.

Correlator hiện không có independent exploit verifier hay NAT assessment producer đáng tin, nên đường phát hành ban từ correlator vẫn fail-closed. `ip_ban_issuer.lua` gọi lại `ip_ban_authorizer.authorize()` trước Redis action; `approved=true` giả không cấp quyền ghi. Redis `SET NX EX` lưu state enforcement và provenance với TTL giới hạn, không phải audit log bất biến dài hạn. Manual SET `blacklist_ips`, Legacy `blacklist:<ip>` và V2 `ban:v2:ip:<ip>` tách biệt. `test_authorized_ban_live.sh` trích `ISSUE_SCRIPT` thực tế và gọi trực tiếp với dữ liệu synthetic, không chứng minh production correlator cấp ban.

### 3.3. Tích hợp OpenResty tại checkpoint `4e7b350`

Các chỉ thị dưới đây đã có tại checkpoint, không thêm trùng:

```nginx
env SECURITY_SHADOW_ENABLED;
env SECURITY_SHADOW_LOG_ALL;
env SECURITY_CORRELATOR_SHADOW_ENABLED;
```

```nginx
lua_shared_dict brute_force_cache    5m;
lua_shared_dict security_correlator_cache 5m;
```

Local Compose truyền `.env.local` qua `env_file`. Cờ correlator chỉ bật tạm thời trong thử nghiệm có kiểm soát. Hook `security_shadow.log()` chạy ở `log_by_lua_block`, sau `adapter.finish()` và trước logic suppression/early return của policy report. Đoạn mã lịch sử được bảo toàn nguyên văn:

```lua
if (os.getenv("SECURITY_CORRELATOR_SHADOW_ENABLED") or "false"):lower() == "true" then
    local call_ok, summary, correlation_err = pcall(
        correlator.observe,
        {
            trace = state.trace,
            peer_ip = ngx.var.remote_addr,
            request_id = ngx.var.request_id,
            -- An earlier WAF block may intentionally skip downstream JWT.
            -- Correlator still requires a completed, attributed WAF step.
            partial = state.instrumentation_error ~= nil
                or state.trace.required_control_failed == true
                or #report.errors > 0
                or state.trace.seen.waf_sqli_xss ~= true,
        }
    )

    if not call_ok then
        log_error("correlator_crashed")
    elseif not summary then
        log_error("correlator_error: " .. tostring(correlation_err))
    elseif summary.notify then
        ngx.log(
            ngx.WARN,
            "[SECURITY_CORRELATOR] status=SUSPICIOUS_SHADOW",
            " events=", summary.event_count,
            " windows=", summary.distinct_windows,
            " classes=", summary.distinct_attack_classes,
            " automatic_ban=disabled"
        )
    end
end
```

Điểm sửa quan trọng: không dùng `skipped_required` trong biểu thức `partial` riêng của correlator. WAF block sớm có thể bỏ qua JWT downstream hợp lệ. Điều kiện vẫn đòi WAF step đã chạy và gắn nguồn, adapter/trace không lỗi; không thay đổi `partial` của Security Policy Shadow report hoặc bỏ qua WAF, JWT, manual bans hay live controls khác.

### 3.4. Unit contract và observability

`tests/run-unit.sh` đăng ký `test_security_correlator:security_correlator` và `test_ip_ban_issuer:ip_ban_issuer`. Correlator 23/23 kiểm tra source attribution, dedup, expiry, shared-dict failure và fail-closed; issuer 12/12 kiểm tra từ chối incident chưa xác minh và không ghi Redis khi `approved=true` giả. Đây là các nhóm con của 145/145, không cộng lặp.

`security_shadow.log()` chỉ phát Correlator warning khi `summary.notify=true`; trước ngưỡng, `OBSERVED` có thể không xuất hiện ở WARN logs. Không có dòng grep không tự chứng minh module lỗi. Shadow Policy từng so sánh live 403 với policy 503 do short-circuit WAF trước JWT; đó là mismatch quan sát/attribution, không phải bằng chứng Gateway trả 503 thực tế.

## 4. Ma trận kết quả kiểm thử

| Hạng mục và bài kiểm thử | Kết quả được báo cáo | Điều đã chứng minh | Giới hạn |
|---|---|---|---|
| Gateway LuaJIT, `tests/run-unit.sh gateway` | **13 suites / 145 cases PASS** | Blacklist, issuer, correlator và các module security không phát hiện lỗi trong bộ unit | Mock/unit, không chứng minh toàn bộ production traffic |
| `test_security_correlator` | **23/23 PASS** (nằm trong 145) | Chống đếm trùng, tách IP, hạn chế cache, không giả mạo bằng chứng | Không phải độc lập nhiều nguồn |
| `test_ip_ban_issuer` | **12/12 PASS** (nằm trong 145) | Fail-closed, không tin approved giả, không gia hạn ban | Verified candidate có trong mock, không có correlator production |
| `test_authorized_ban_live.sh` | **10/10 PASS** | Redis TTL atomic, ban không bị gia hạn, HTTP 403 rồi trở về 200 | Sử dụng trực tiếp Redis EVAL với synthetic incident, không đi qua correlator thật |
| `test_blacklist_http_live.sh` | **13/13 PASS** | Manual ban/unban, Legacy TTL, HTTP enforcement, cache lifecycle | Local Docker client, không đo độ trễ ở quy mô lớn |
| `test_reputation_cas_live.sh` | **16/16 PASS** | Stale-write rejection, retry, tính toàn vẹn score/metadata, không đụng manual ban | Bộ test concurrency chọn lọc |
| `test_login_success_v3_e2e.sh` (tên tại checkpoint `4e7b350`; dự kiến đổi tên thành `test_successful_login_accounting_e2e.sh`) | **9/9 PASS ngày 21/11** | Tài khoản synthetic local, CSRF token, session, V3 success marker, chống giả `X-Real-IP`, rollback | Kết quả lịch sử thuộc source tại `4e7b350`; không mặc nhiên xem là kết quả chạy lại bản sau đổi tên/hardening |
| HTTP Correlator Shadow | **PASS: 8 events / 3 windows / 2 classes** | Tích lũy SQLi/XSS qua 3 khoảng thời gian; log `SUSPICIOUS_SHADOW` | `automatic_ban=disabled`; không chứng minh confirmed exploits |
| Feature flag và vận hành local | **3/3 Healthy; Correlator=false; V3=False** | Gateway/Redis/App healthy và rollback sau thử nghiệm | Snapshot ở thời điểm người dùng kiểm tra |
| Lua/HTTP NAT-aware V3 ở giai đoạn A3.3 | **Đã báo PASS ở checkpoint trước** | Tài khoản và nguồn được tính riêng; không tự khóa IP dùng chung | Cần bảo quản log gốc kèm hồ sơ nếu dùng trong luận văn |

**Không cộng 23/23 và 12/12 thêm vào 145/145:** đây là các nhóm con của Gateway Unit Regression. Các bài E2E độc lập cũng không nên cộng thành một “tỷ lệ kiểm thử toàn hệ thống” vì phạm vi và phương pháp khác nhau.

### 4.1. Bằng chứng Correlator thực tế

Các request local đều trả HTTP 403 do WAF; Docker logs xác nhận cả `[WAF][SQLi]` và `[WAF][XSS]`. Sau ba batch (22:17:26–27; 22:18:33; 22:19:39, ngày 21/11/2026), Gateway ghi:

```text
[SECURITY_CORRELATOR] status=SUSPICIOUS_SHADOW events=8 windows=3 classes=2 automatic_ban=disabled
```

DB0 scan sau thử nghiệm không quan sát thấy key `ban:v2:ip:*`; do không có pre-test baseline trong cùng artifact, chỉ kết luận không thấy key ở thời điểm scan, không chứng minh tuyệt đối không có write.

Kiểm tra nhãn Docker Compose cho Gateway xác nhận `project=adaptive-security-local`, image `adaptive-security-gateway:local`, và port 80/443 chỉ bind `127.0.0.1`.

### 4.2. Sự cố phát hiện và hướng xử lý

- **`AppRegistryNotReady`**: Python `-c` trực tiếp chưa gọi Django setup trong script tạo/xóa test account. Khắc phục bằng `python manage.py shell -c`; sau đó Valid-Account E2E 9/9 PASS.
- **Correlator không phát log lúc đầu**: trong log-phase, `skipped_required` làm WAF event bị coi là incomplete khi JWT chưa chạy vì WAF đã chặn sớm. Sửa `partial` theo tình trạng bước WAF đã quan sát hợp lệ, giữ kiểm tra lỗi adapter/trace. Sau sửa, Correlator E2E PASS.
- **Đọc log sai nguồn**: đọc `error.log` trong container không ra bản ghi; `docker logs openresty_gateway` hiển thị log thực tế. Quy trình nghiệm thu dùng Docker logs.
- **Cảnh báo OCSP self-signed**: `ssl_stapling` warning trong local, `openresty -t` vẫn PASS; không phải bằng chứng TLS production đạt chuẩn.

### 4.3. Reconciliation — HTTP Contract và Redis AOF Recovery

**Ngày đối chiếu:** 22/11/2026.

#### HTTP Method/Status Contract

Các kết quả HTTP lịch sử của P0.2 được đối chiếu với
bằng chứng HTTP Method Inventory, CSRF/Auth và HTTPS E2E
đã nghiệm thu trong P0.3:

| Trường hợp | HTTP Status |
|---|---|
| GET /doLogin/ | 405 |
| POST /doLogin/ thiếu CSRF hợp lệ | 403 |
| POST /doLogin/ với credentials sai, request hợp lệ | 302 |

Bằng chứng P0.3 bổ sung xác nhận hợp đồng bảo mật
trên phiên bản đã hardening; không ghi đè kết quả lịch sử P0.2.

#### Redis Isolated Crash/AOF Recovery

- Script: `tests/helpers/redis-recovery.sh`
- Ngày kiểm thử: 22/11/2026
- Image: Redis 7.4.12 (`redis:7-alpine`)
- Persistence: AOF enabled, appendfsync=always
- Failure injection: SIGKILL Redis process
- Recovery: Restart từ cùng isolated Docker volume
- Kết quả: **13/13 PASS, 0 FAIL**
- Evidence: `p02-redis-aof-recovery.log`

Các key synthetic được khôi phục:
manual blacklist, temporary ban, reputation.

TTL của temporary ban được bảo toàn trong giới hạn kiểm thử.
Manual unban tiếp tục hoạt động sau recovery.

Bài thử sử dụng container/volume riêng, không truy cập
Redis production hoặc database thật của Gateway.

#### Formal Closure Decision

**P0.2 FORMAL ACCEPTANCE: PASS (LOCAL/SHADOW).**

Các yêu cầu nghiệm thu kỹ thuật và đối chiếu bằng chứng
trong phạm vi P0.2 đã hoàn thành.

Security Correlator vẫn SHADOW-ONLY;
automatic IP-ban issuance vẫn DISABLED/FAIL-CLOSED.

Production validation, Redis full recovery/RTO/RPO và
Rule-Based benchmark vẫn là các workstream riêng.

## 5. Đánh giá điều kiện P0.2.1–P0.2.4

| Mốc | Đánh giá kỹ thuật lịch sử đến 21/11/2026 | Trạng thái sau đối chiếu 22/11/2026 |
|---|---|---|
| P0.2.1 – Django login signal | **PASS theo log regression giai đoạn trước** | `@require_POST`, authenticated/failed signals; V3 success E2E bổ sung bằng chứng |
| P0.2.2 – OpenResty login contract | **PASS trong phạm vi đã kiểm chứng** | HTTP contract 405/403/302 đã đối chiếu tại mục 4.3; giữ log nguyên văn nếu cần audit lại |
| P0.2.3 – Brute-force/account accounting | **PASS theo thiết kế NAT-Aware cập nhật** | IP lockout kiểu cũ không còn là mục tiêu: per-account/per-pair telemetry, bounded backoff, Redis atomic |
| P0.2.4 – Redis/E2E/ban/shadow | **PASS trong local scope** | Authorized ban, legacy blacklist, concurrency CAS, legitimate login và shadow correlation có bằng chứng; AOF recovery cô lập 13/13 PASS ngày 22/11 (mục 4.3); giữ log riêng |
| P0.2 tổng thể | **TECHNICAL ACCEPTANCE: PASS (LOCAL/SHADOW)** | **FORMAL ACCEPTANCE: PASS (LOCAL/SHADOW)** — 22/11/2026, theo kết quả đối chiếu mục 4.3 |

Bản kế hoạch cũ trước mốc 21/11 có kỳ vọng IP-only lockout và trạng thái P0.2 chưa cập nhật; bản kế hoạch v2.1 đã điều chỉnh theo NAT-aware safety, bản v2.2 bổ sung nghiệm thu P0.3 (22/11). Không khôi phục IP-only lockout và không suy ra P0.2 FORMAL PASS chỉ từ việc đồng bộ tài liệu.

## 6. Rủi ro còn mở và giới hạn kết luận

| Mã | Rủi ro / hạn chế | Xử lý tiếp theo |
|---|---|---|
| R-01 | `security_correlator.verify()` luôn fail-closed vì thiếu verified exploit evidence và NAT assessment | Chỉ đánh giá/tương quan ở Shadow; giữ automatic issuance OFF; thiết kế bộ verifier sau khi có bằng chứng độc lập đáng tin |
| R-02 | Shadow Policy có thể báo khác biệt 403/503 khi WAF chặn trước JWT bắt buộc | Ghi nhận mismatch do short-circuit; bổ sung integration regression trong workstream policy, không thay đổi live enforcement tùy tiện |
| R-03 | State correlator volatile, eviction/restart hoặc va chạm key có thể làm giảm số quan sát; không có immutable audit store | Giữ Shadow-only; phân biệt telemetry với chứng cứ forensic; không khẳng định độ bền state |
| R-04 | Hai nhóm evidence lịch sử đã được đối chiếu 22/11 theo mục 4.3; file log gốc cần lưu để truy xuất | Đồng bộ kế hoạch và link báo cáo; lần hợp nhất này không tái thực thi test |
| R-05 | AOF recovery cô lập PASS không chứng minh recovery production/RTO/RPO; Jenkins, benchmark và false positive nằm ngoài checkpoint P0.2 | Không suy rộng; theo dõi tại các workstream tương ứng |
| R-06 | WAF error logs có thể chứa request URI/query/payload nhạy cảm | P0.6: redaction, log format, retention và quyền truy cập; không đính kèm raw request chứa secrets |
| R-07 | Secret local đã được chia sẻ ngoài file `.env.local`; chưa có bằng chứng rotation | Rotate khi thích hợp, không đưa vào Git/log/report; thay mật khẩu MySQL cùng state database, không chỉ sửa env |
| R-08 | Negative cache blacklist có cửa sổ nhìn thấy ban mới tối đa 5 giây | Giữ trong threat model; đo và ghi rõ khi đánh giá mitigation latency |

Giữ `SECURITY_CORRELATOR_SHADOW_ENABLED=false` và `LOGIN_ACCOUNTING_ENABLED=False` ở trạng thái rollback local đã ghi nhận; `SECURITY_SHADOW_ENABLED=true` có thể duy trì cho policy shadow rộng hơn. Chỉ bật tạm thời theo thử nghiệm được ủy quyền. Correlator warning không chứa raw IP/payload/account, nhưng các log WAF/OpenResty cùng stream có thể chứa dữ liệu này. Không suy ra FPR, hiệu năng, attack efficacy hay production reliability từ thử nghiệm tám request.

## 7. Kết luận nghiệm thu và quyết định dự án

**Kết luận kỹ thuật:** P0.2 đạt TECHNICAL ACCEPTANCE: PASS (LOCAL/SHADOW) tại checkpoint `4e7b350` ngày 21/11/2026, với Rule-Based, NAT-Aware Login Accounting, Authorized Ban storage và Correlator Shadow.

**Kết luận hồ sơ:** Ngày 22/11/2026, hai nhóm evidence HTTP method/status và Redis crash/AOF recovery cô lập được ghi nhận đã đối chiếu tại mục 4.3. P0.3 có checkpoint riêng `b510488` (tài liệu tại `7c51a35`); bằng chứng bổ sung không thay thế lịch sử P0.2. Lần chuẩn hóa 25/11 chỉ hợp nhất tài liệu, không chạy lại test hoặc kiểm tra độc lập log gốc.

**Quyết định:** `P0.2 = TECHNICAL PASS / FORMAL ACCEPTANCE PASS (LOCAL/SHADOW)` — formal closure 22/11/2026 theo hồ sơ nguồn. Không đồng nghĩa production readiness, production recovery, confirmed exploitation, automatic ban issuance hoặc bật V3 production. Correlator giữ SHADOW-ONLY và `verify()` fail-closed.

## 8. Danh mục bằng chứng và cách tái hiện

### 8.1. Các tập tin nguồn trọng yếu tại commit `4e7b350`

- `nginx/lua/security_signal_adapter.lua`, `nginx/lua/security_shadow.lua`, `nginx/lua/security_correlator.lua`
- `nginx/lua/ip_ban_authorizer.lua`, `nginx/lua/ip_ban_issuer.lua`, `nginx/lua/ip_blacklist.lua`
- `docappsystem/docappsystem/login_accounting.py`, `docappsystem/docappsystem/views.py`
- `nginx/tests/test_security_correlator.lua`, `nginx/tests/test_ip_ban_issuer.lua`, `nginx/tests/test_authorized_ban_live.sh`
- `nginx/tests/test_login_success_v3_e2e.sh` (**tên ở checkpoint lịch sử `4e7b350`; bản làm việc mới đặt `test_successful_login_accounting_e2e.sh`**), `nginx/tests/test_blacklist_http_live.sh`, `nginx/tests/test_reputation_cas_live.sh`
- `tests/run-unit.sh`, `tests/run-integration.sh`, `scripts/audit_legacy_bans.py`
- `docs/SECURITY_CORRELATOR.md` (đường dẫn lịch sử tại checkpoint; nội dung hợp nhất vào mục 3, 4, 6, 8 của bản này), `docs/Ke_hoach_tong_the_ASG_ML.md`

### 8.2. Lệnh tái hiện tại môi trường local được ủy quyền

```bash
# Unit regression
bash tests/run-unit.sh gateway

# Kiểm tra cấu hình và health local
docker compose --env-file .env.local -f docker-compose.dev.yml exec -T gateway openresty -t
docker compose --env-file .env.local -f docker-compose.dev.yml ps app gateway redis

# Redis / HTTP acceptance: chỉ chạy tại local lab
bash nginx/tests/test_authorized_ban_live.sh
bash nginx/tests/test_blacklist_http_live.sh
bash nginx/tests/test_reputation_cas_live.sh

# Valid login E2E: tạo/xóa user synthetic, tạm recreate app/gateway
# Chỉ chạy sau khi xác minh môi trường local và cờ V3 OFF
bash nginx/tests/test_successful_login_accounting_e2e.sh

# Phân định phiên bản checkpoint
git rev-parse HEAD
git status --short
```

**Điều kiện an toàn:** `docker-compose.dev.yml`, HTTPS gateway bind loopback, DB local, test clients tách biệt, không `FLUSHDB`, không xóa key theo prefix, không chạy E2E có side effects trên shared/production. Bản script mới đổi tên có thể có thêm runtime guard/cleanup hardening; trước khi coi là kiểm thử lại phải chạy và lưu log trên local. Correlator Shadow dùng payload synthetic và rollback `SECURITY_CORRELATOR_SHADOW_ENABLED=false` sau thử nghiệm.

**Đọc log Correlator trong local lab:**

```bash
docker logs openresty_gateway 2>&1 | grep -E 'SECURITY_CORRELATOR|correlator_error|correlator_crashed' | tail -n 30
```

Đây là nguồn log quan sát được trong deployment lịch sử, không khẳng định mọi môi trường đều ghi stdout/stderr. Nếu thực hiện Shadow trial mới, lưu trạng thái cờ trước thử nghiệm, bật hai cờ Shadow tạm thời trong local lab, recreate gateway local theo Compose, thu bằng chứng synthetic, khôi phục cấu hình trước đó và xác nhận health. Không bật issuer từ suspicion.

### 8.3. Liên kết tham chiếu cố định

- Commit A3.4: https://github.com/NTNguyen055/Adaptive-Security-Gateway/commit/4e7b350
- Branch: https://github.com/NTNguyen055/Adaptive-Security-Gateway/tree/feature/p0-security-baseline
- Correlator source: https://github.com/NTNguyen055/Adaptive-Security-Gateway/blob/4e7b350/nginx/lua/security_correlator.lua
- Policy Authorizer: https://github.com/NTNguyen055/Adaptive-Security-Gateway/blob/4e7b350/nginx/lua/ip_ban_authorizer.lua
- Report scope: local testing outputs furnished by project owner on 21/11/2026; not a GitHub CI artifact.

## 9. Đồng bộ hồ sơ và lịch sử phiên bản

| Ngày | Mốc | Ý nghĩa |
|---|---|---|
| 21/11/2026 | `4e7b350` | Technical acceptance P0.2; Shadow E2E PASS, còn hai nhóm evidence cần đối chiếu |
| 22/11/2026 | P0.3 `b510488`, docs `7c51a35`; P0.2 reconciliation | HTTP contract đối chiếu và Redis AOF cô lập 13/13 PASS; formal acceptance P0.2 trong local/shadow |
| 25/11/2026 | Báo cáo v1.1 | Hợp nhất `SECURITY_CORRELATOR.md`, đồng bộ trạng thái; không thay đổi checkpoint test |

Báo cáo chuẩn hóa đặt tại `docs/P0_2_SECURITY_ACCEPTANCE_2026-11-21.md`. Tài liệu HTTP Method Inventory thuộc báo cáo [P0.3](P0_3_SECURITY_ACCEPTANCE_2026-11-22.md); giữ phân biệt phạm vi nghiệm thu. Chủ dự án review, cập nhật link đang trỏ đến tài liệu cũ, rồi tự commit/push; không có thay đổi GitHub từ bên review. File tài liệu nguồn chỉ được loại bỏ sau khi chủ dự án xác nhận nội dung hợp nhất và kiểm tra tham chiếu. Script rename/hardening không biến kết quả 9/9 ngày 21/11 thành kết quả chạy lại phiên bản mới. Lưu evidence đã che dữ liệu nhạy cảm, SHA, config snapshot không chứa secret và log `p02-redis-aof-recovery.log`.

**Review giá trị khoa học:** P0.2 tạo baseline có thể tái hiện cho so sánh các chính sách phản ứng Layer 7 về sau: đếm theo tài khoản/nguồn, giới hạn ảnh hưởng NAT, state atomic/TTL, ranh giới authorization và tương quan WAF Shadow. Nó **không** phải bằng chứng hiệu năng, tỷ lệ false positive toàn diện, hay tác dụng của mô hình Machine Learning.
