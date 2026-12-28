# P2.2 · Đánh giá 13 quy tắc cảnh báo ASG Operations

**Kết luận ngày 24/12/2026** · Giữ nguyên 13 quy tắc cho giai đoạn quan sát tiếp theo. Các điều kiện và thời gian chờ hoạt động đúng trong bộ thử. Dữ liệu tải thấp chưa đủ để xác định ngưỡng tối ưu hoặc tỷ lệ cảnh báo giả trên production.

## Nội dung có thể sử dụng trong báo cáo

Nhóm đối chiếu 13 quy tắc Grafana với cấu hình đang triển khai và phát lại biểu thức PromQL trên lịch sử sáu giờ với bước 30 giây. Tại 14:35 giờ Việt Nam, hai điều kiện GatewayDown và HealthIncomplete xuất hiện trong một mốc đánh giá, ngắn hơn thời gian chờ tương ứng 3 và 5 phút. Trong môi trường cô lập, Promtool kiểm tra 64 trường hợp, gồm 46 trường hợp kỳ vọng không phát cảnh báo và 18 trường hợp kỳ vọng phát cảnh báo. Tất cả kết quả tại mốc kiểm tra đều phù hợp với kỳ vọng. Kết quả cho thấy cơ chế lọc theo thời gian và cỡ mẫu hoạt động trong các tình huống đã thử. Đánh giá này chưa đo được tỷ lệ cảnh báo giả dài hạn hoặc độ trễ gửi tin Telegram.

## Phương pháp và dữ liệu

- EC2 t3.medium, commit `a3367cd`, UTC+7. Dùng Grafana Viewer chạy [kiểm tra cấu hình](../../monitoring/release/verify.py) và đọc truy vấn A của từng rule từ API provisioning. Đối chiếu với [nguồn quy tắc](../../monitoring/alerts/grafana_rules.py). Tại thời điểm kiểm tra cả 13 rule đều inactive, trạng thái đánh giá hợp lệ.
- Gọi query_range trên đúng datasource từ 09:53 đến 15:53, ngày 24/12/2026, gồm cả hai đầu, 721 mốc mỗi rule. Đếm các mốc A > 0 và chuỗi liên tiếp dài nhất. Đây là phát lại biểu thức trên dữ liệu lưu trữ, không phải lịch sử tin nhắn hoặc lịch sử trạng thái Grafana. Lưới thời gian có thể lệch với scheduler thật.
- Từ lúc [P2.0](../../monitoring/validation/README.md) bắt đầu 15:37:37 đến 15:53, không có điều kiện nào dương trên 31 mốc mỗi rule. Cửa sổ 6 giờ chứa thời gian trước khi EC2 khởi động khoảng 10:13. [P2.1](P2_PRODUCTION_VALIDATION.md) kết thúc sớm hơn nên số request khác nhau.

## Ma trận quyết định

Mỗi dòng giữ nguyên ngưỡng. Hai cột cuối đếm số ca mô phỏng theo trạng thái kỳ vọng tại mốc kiểm tra. Down yêu cầu giá trị 0, Unknown dùng -1 cho dịch vụ.

| Rule | Điều kiện và thời gian chờ | Quan sát và căn cứ | Không phát | Phát |
|---|---|---|---:|---:|
| WebsiteDown | Probe = 0 trong 3 phút | 1.279 mẫu có giá trị thấp nhất 1. Tách mất mẫu khỏi lỗi HTTP | 3 | 1 |
| ProbeMissing | Thiếu chuỗi probe 3 phút | 81 mốc đầu đến 10:33 thiếu dữ liệu. Kiểm tra đường truyền sau khởi động | 3 | 1 |
| GatewayScrapeLost | Không có scrape thành công mới hơn 45 giây trong 2 phút | 42 mốc đầu đến 10:13:30. Giữ phát hiện mất giám sát | 2 | 2 |
| HealthIncomplete | Thiếu chuỗi, dưới 5 dịch vụ hoặc có Unknown trong 5 phút | 47 mốc đầu đến 10:16 và một mốc lúc 14:35. Lọc gián đoạn ngắn | 3 | 3 |
| GatewayDown | Down 3 phút | Một mốc lúc 14:35, chưa đủ thời gian chờ | 4 | 1 |
| DjangoDown | Down 3 phút | Từng Unknown, không thấy Down trên lưới đánh giá | 4 | 1 |
| MysqlDown | Down 3 phút | Từng Unknown, theo dõi riêng với hiệu năng RDS | 4 | 1 |
| RedisDown | Down 3 phút | Giá trị nhỏ nhất 1, chưa có căn cứ hạ ngưỡng | 4 | 1 |
| MlDown | Down 3 phút | Từng Unknown. Ít lượt predict không đồng nghĩa dịch vụ lỗi | 4 | 1 |
| CpuHigh | ≥ 85% trong 10 phút | Đỉnh 65,50%, cách ngưỡng 19,50 điểm phần trăm | 3 | 1 |
| MemoryHigh | ≥ 85% trong 10 phút | Đỉnh 34,83%, còn dư 50,17 điểm phần trăm | 3 | 1 |
| DiskUsedHigh | ≥ 80% trong 15 phút | Đỉnh 48,57%. Cần thêm xu hướng tăng từ P2.4 | 3 | 1 |
| ServerErrors | 10 phút có ≥ 20 request, ≥ 5 lỗi 5xx, tỷ lệ ≥ 5%, giữ 2 phút | Khoảng 46 request ứng dụng trong 6 giờ, 0 lỗi 5xx. Giữ chặn mẫu nhỏ | 6 | 3 |
| **Tổng** | | | **46** | **18** |

**Khoảng thiếu lịch sử.** Ba chuỗi thiếu dữ liệu ở đầu cửa sổ đủ dài để thỏa thời gian chờ trong phép phát lại. Không thể suy ra Grafana thực sự gửi cảnh báo khi chính máy giám sát chưa hoạt động. ProbeMissing còn phụ thuộc thời gian hết hạn mẫu 150 giây. Khi cả EC2 và Grafana ngừng, cần kênh giám sát độc lập nếu muốn báo mất máy. Không kéo dài thời gian chờ để che khoảng trống này.

## Kết quả thử nghiệm cô lập

Chạy `python -B monitoring/validation/check_thresholds.py` từ thư mục gốc với image `prom/prometheus:v3.4.2` có sẵn. [Mã kiểm thử](../../monitoring/validation/check_thresholds.py) lấy biểu thức A và thời gian chờ từ profile 13 rule, kiểm tra phép so sánh B lớn hơn 0 rồi thực thi bằng Promtool, dữ liệu cách 15 giây, đánh giá mỗi 30 giây. Mỗi ca kiểm tra một rule tại một thời điểm. Không gửi thông báo, không thay đổi production.

- 46/46 ca âm và 18/18 ca dương đạt kỳ vọng. Ca âm bao gồm cả thời điểm ngay trước khi đủ thời gian chờ. Không diễn giải các con số này thành độ chính xác phát hiện tấn công.
- Kiểm tra sát ngưỡng CPU, RAM, đĩa, đỉnh ngắn, chuỗi thiếu, Unknown, mất scrape, thời điểm ngay trước và khi đủ thời gian chờ. Dịch vụ lỗi đã biết không tự kích hoạt HealthIncomplete nếu vẫn đủ 5 trạng thái hợp lệ.
- HTTP 1/1, 5/19, 4/24 và 5/101 không phát. HTTP 5/100 và 5/20 phát khi đủ điều kiện. Thử 35 và 36 lượt scrape thành công trên lịch 40 mẫu, cùng trường hợp scrape cuối lỗi. Tổng và tỷ lệ thực tế dựa trên increase có ngoại suy biên.
- **Đánh đổi:** Một đợt 5 lỗi ngắn có thể nằm trong cửa sổ trượt đủ 2 phút để phát. Ngược lại, website rất ít truy cập có thể gặp lỗi nghiệp vụ mà không đủ 20 request. Probe /health/ không bao phủ giao dịch đặt lịch. Chỉ xem xét bổ sung probe nghiệp vụ hoặc thay đổi rule sau khi có tình huống thực tế được xác nhận.

P2.3 tiếp tục kiểm tra diễn tiến trạng thái, số lần gửi và phục hồi. Theo dõi dài hạn cần đối chiếu nhật ký sự cố có xác nhận, thời gian bảo trì và lịch sử thông báo trước khi hiệu chỉnh.
