# P2.6.2 · Nghiệm thu cơ chế phòng vệ Gateway

Ngày 24/12/2026 (UTC+7). Mã Gateway tại `0c6cc50` trùng với `origin/main` trong bản sao local ở thư mục nginx. Kiểm thử offline bằng image `adaptive-security-gateway:local`, Docker không có mạng, gắn mã Lua và dữ liệu kiểm thử chỉ đọc. Không gửi request thử nghiệm tới production, dùng Redis thật hay gửi Telegram thật.

## Phạm vi bằng chứng

| Nhóm | Bài kiểm thử trong [nginx/tests](../../nginx/tests) | Nội dung xác minh |
|---|---|---|
| Lưu lượng hợp lệ | test_waf_sqli_xss | Đối chứng với tập dữ liệu hợp lệ và tình huống theo ngữ cảnh |
| SQL injection | test_waf_sqli_xss, test_waf_normalization | Nhận diện theo bộ mẫu WAF |
| XSS | test_waf_sqli_xss, test_waf_inspection_safety | Xử lý đầu vào và quyết định theo mẫu |
| Bad Bot | test_gateway_log_privacy, test_security_policy | Phân biệt scanner với UA chưa biết. Chặn request scanner không đồng nghĩa cấm IP |
| Brute Force | test_brute_force_login | Logic bảo vệ đăng nhập với dữ liệu mô phỏng |
| Rate Limit | test_rate_limit, test_rate_limit_redis | Giới hạn và tương tác Redis mô phỏng |
| IP Blacklist | test_ip_blacklist, test_ip_ban_authorizer, test_ip_ban_issuer | Kiểm tra danh sách và điều kiện cấp lệnh cấm |
| Geo Block | test_security_policy | Chặn khi nhận tín hiệu geo_block. Chưa kiểm thử tra cứu MaxMind đầu cuối |
| JWT | test_jwt_auth | Chính sách xác thực theo các ca của module |
| X-Forwarded-For | test_gateway_log_privacy, test_security_policy | Kiểm tra tín hiệu chuỗi proxy. Riêng xff_spoof được quan sát, không mặc định chặn |
| Risk Engine | test_risk_engine, test_risk_request_isolation, test_risk_decision_contract | Điểm rủi ro, cách ly trạng thái và quyết định |
| ML Shadow | test_adaptive_policy, test_ml_window_and_cache | Giữ quyết định theo rule khi ghi nhận bất thường ở Shadow. Chưa đánh giá độ chính xác mô hình |

## Đối chiếu production

Trong cửa sổ 6 giờ đã ghi nhận ở [P2.1](P2_PRODUCTION_VALIDATION.md), Loki có 15 sự kiện chặn theo địa lý và 1 sự kiện thiếu JWT. Prometheus ước tính tương ứng 15,004 và 1,000. Hai nguồn khớp sau làm tròn theo nhóm. Đây là dữ liệu lịch sử, chưa đối chiếu từng request. Loại phản hồi 403 do ứng dụng yêu cầu xác minh ở [P2.6.1](P2_WEBSITE_VALIDATION.md) khỏi bằng chứng WAF.

## Kết quả và cách chạy lại

Lần đầu chạy script local dừng vì thừa ký tự f sau tên module của test_waf_multipart_auth. Đã sửa [runner local](../../tests/run-unit.sh) khớp Jenkins, giữ nguyên dữ liệu và kỳ vọng của test. Kết quả chạy lại toàn bộ từ thư mục gốc bằng Git Bash với image có sẵn:

```text
$ bash tests/ci/check-ci-suite-parity.sh
PASS: Local/CI Lua suite parity (34 suites, all Lua tests accounted for)
$ bash tests/run-unit.sh gateway
Gateway LOCAL regression: 34 suites, 793 cases PASS
Gateway LOCAL invocations: 36
UNIT REGRESSION RUNNER: PASS (gateway)
```

## Kết luận đưa vào báo cáo

Gateway đạt 793/793 ca hồi quy trong 34 bộ kiểm thử cô lập. Có 36 lượt chạy do bộ SQLi/XSS chạy riêng ba tập dữ liệu. Tổng này bao gồm cả các ca hỗ trợ như bảo vệ log, đo lường và xử lý thông báo. Kết quả xác nhận hành vi theo các ca đã định nghĩa. Dữ liệu vận hành bổ sung bằng chứng cho hai lý do chặn Geo Block và JWT thiếu. Chưa đủ cơ sở kết luận cả 12 nhóm đã được kiểm chứng đầu cuối trên production hoặc suy ra tỷ lệ phát hiện ngoài thực tế.
