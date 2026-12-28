# P6.1 · Nghiệm thu tính điểm rủi ro theo request

**Đạt trong phạm vi sửa lỗi, hồi quy CI và kiểm tra sau triển khai ngày 28/12/2026.** Mốc phát hành Jenkins main #21, commit `b7867de390dc412f75239f6805cb4eef5ffd35c5`. Bản sửa [03a8d51](https://github.com/NTNguyen055/Adaptive-Security-Gateway/commit/03a8d51) đã qua PR #52 và #53. Git tree của bản sửa và main trùng nhau.

## Sai lệch và cách sửa

Detector đã ghi điểm vào `security.risk` và phát tín hiệu. [Risk Engine](../nginx/lua/risk_engine.lua) cũ cộng lại theo tên tín hiệu. Khử trùng tên trong danh sách vẫn để lại lần cộng thứ hai này. Bản sửa bỏ bảng SIGNAL_BONUS, lấy tổng từ detector, giữ trần 100 và các điều kiện chặn bắt buộc. Ngưỡng 50/80 chỉ áp dụng ở nhánh dùng điểm.

| Trường hợp riêng lẻ | Trước | Sau |
|---|---:|---:|
| XFF spoof | 45 | 20 |
| XFF malformed | 40 | 30 |
| XFF private chain | 40 | 15 |
| Headless | 70 | 60 |
| SQLi hoặc XSS | 100 | 80 |

Đây là ví dụ theo mã khi điểm ban đầu bằng 0. WAF vẫn chặn khi có cờ xác nhận. [JWT](../nginx/lua/jwt_auth.lua) tự cộng 15 cho replay từ cache. Rate hard vẫn nhận 15 tại Risk Engine vì detector không cộng điểm. Bỏ phần cộng trùng cho SQLi + scanner, rate hard + geo, XSS + JWT missing. Giữ các tương tác JWT invalid + rate hard, headless + SQLi và private client + JWT invalid. Chưa hiệu chuẩn lại trọng số.

## Bằng chứng

- [Hồ sơ CI](P6_P13_ROADMAP.md) ghi SHA artifact và số liệu main. Gateway 793/793 trong 34 bộ, HTTPS Fault Lab 17/17, cleanup đạt. Các test trọng tâm gồm [điểm và ngưỡng](../nginx/tests/test_risk_engine.lua), [cách ly request](../nginx/tests/test_risk_request_isolation.lua), [JWT](../nginx/tests/test_jwt_auth.lua) và [WAF](../nginx/tests/test_waf_reputation_isolation.lua). Kỳ vọng điểm được cập nhật theo hợp đồng mới.
- EC2 lúc 21:38:54 UTC+7 qua SSM chỉ đọc. HEAD và nhãn revision của Gateway, Django, ML trùng SHA main. Ba image mang tag `ci-main-21-b7867de390dc`, healthy, restart count 0, uptime khoảng 11 phút. Redis và collector sự kiện healthy.
- SHA-256 tính trực tiếp trong Gateway khớp blob Git của bản phát hành cho cả hai tệp.

| Tệp | SHA-256 |
|---|---|
| risk_engine.lua | `db20d1f431f63d3cd68f8b633529e25b5ef425eb0e9ab7f84c5f18c85dd52005` |
| jwt_auth.lua | `e3b4e8a7a086c1fbd16d6378f7162a6f81ca3cff56669cb0673fd8a71d595d3d` |

- Biến môi trường Gateway xác nhận ngưỡng 50/80, ML shadow, refresh 1000 ms, hysteresis 2/4. ML health OK, model `p3-benign-run-v3`, schema `behavioral-v1`, freeze `a6447c7e6ddd45c8153d689962cae760bc148c550cec7c9c0ed43cf9520ad349`.
- Prometheus Gateway up. Grafana Viewer ghi nhận database OK, 5 dashboard, 5 datasource, 13 rule inactive. Website health và Redis info success bằng 1, số dịch vụ healthy bằng 5. Không thấy dòng khớp risk_engine.lua, adaptive_policy.lua, module not found hoặc lua entry thread aborted trong Docker logs Gateway hiện tại với bộ lọc một giờ. Container mới chạy khoảng 11 phút.

## Giới hạn và bước kế tiếp

Đây là ảnh chụp sau CD. Không gửi traffic thử nghiệm bảo mật, không gửi Telegram, không thử rollback và chưa đo lại tỷ lệ can thiệp nhầm. Trạng thái inactive không xác nhận giao nhận Telegram. Giữ SHADOW trên production. Tiếp tục P6.2A trong lab, sau đó đối chứng E1, E2 và vùng dưới ngưỡng ở P6.4.
