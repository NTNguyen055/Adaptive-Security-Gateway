# P2.3 · Mô phỏng sự cố và phục hồi

Ngày 24/12/2026. Phạm vi gồm 16 kịch bản trong lab Docker không kết nối mạng ngoài. Hai lớp thử độc lập giúp tách thời gian chờ theo cấu hình khỏi thời gian chuyển thông báo qua Grafana. Không thay đổi EC2, gửi Telegram, tác động luồng bảo mật, ML hoặc chạy ASG-Benchmark.

## INC-01 đến INC-14 · Logic phát hiện

[Promtool](../../monitoring/validation/check_incidents.py) v3.4.2 đọc PromQL và thời gian chờ từ profile 13 rule đã [đối chiếu production](P2_ALERT_VALIDATION.md). Dữ liệu tổng hợp mỗi 15 giây. Sự cố bắt đầu tại giây 600 của đồng hồ mô phỏng, trùng mốc đánh giá 30 giây. Kiểm tra cả hai trạng thái Pending và Firing của rule mục tiêu ở từng nhịp, từ 30 giây trước đến 90 giây sau khi điều kiện hết hiệu lực. Normal nghĩa là không còn trạng thái nào trong hai trạng thái đó. Tổng cộng 508 phép kiểm tra đạt.

| Mã | Rule và tín hiệu đầu vào | Firing từ T+ | Normal lại tại T+ |
|---|---|---:|---:|
| INC-01 | WebsiteDown · probe báo 0 | 180 s | 270 s |
| INC-02 | GatewayDown · gateway báo 0 | 180 s | 270 s |
| INC-03 | DjangoDown · django báo 0 | 180 s | 270 s |
| INC-04 | MysqlDown · mysql báo 0 | 180 s | 270 s |
| INC-05 | RedisDown · redis báo 0 | 180 s | 270 s |
| INC-06 | MlDown · ml báo 0 | 180 s | 270 s |
| INC-07 | CpuHigh · CPU 92% | 600 s | 690 s |
| INC-08 | MemoryHigh · RAM 92% | 600 s | 690 s |
| INC-09 | DiskUsedHigh · đĩa 92% | 900 s | 990 s |
| INC-10 | ServerErrors · 6 HTTP 503 và 24 HTTP 200 cùng đợt | 120 s | 600 s |
| INC-11 | GatewayScrapeLost · up bằng 0 | 120 s | 210 s |
| INC-12 | ProbeMissing · chuỗi probe chuyển stale | 180 s | 270 s |
| INC-13 | HealthIncomplete · ML chuyển Unknown trong 5 dịch vụ | 300 s | 390 s |
| INC-14 | WebsiteDown · lỗi ngắn 60 giây | Không phát | 60 s |

T là lúc **tín hiệu đã vào rule**. Các thời điểm này không bao gồm độ trễ trước khi collector nhận ra lỗi, thời gian chờ mẫu hết hạn, lệch pha đánh giá hoặc truyền tin. INC-10 cho thấy một đợt lỗi ngắn đủ lớn vẫn có thể phát cảnh báo sau 2 phút và chỉ trở lại Normal sau 10 phút do cửa sổ trượt. INC-14 có Pending nhưng không Firing.

## INC-15 và INC-16 · Vận chuyển thông báo

[Grafana lab](../../monitoring/alerts/check_delivery.py) dùng image ghim của dự án và webhook loopback. Tạo lại container với cùng volume trước khi thử, xác nhận còn 13 rule và receiver. Thay truy vấn A bằng tín hiệu toán học 0 → 1 → 0 cho cả 13 rule, giữ bước so sánh B. Cấu hình lab đánh giá mỗi 10 giây, giữ điều kiện 20 giây, chờ gom nhóm 15 giây, cập nhật nhóm 10 giây, nhắc lại 120 giây.

- **INC-15 đạt.** Sau khoảng 80 giây giữ tín hiệu lỗi, webhook nhận 13 FIRING cho 13 tên rule riêng biệt. Không có bản ghi lặp. Các rule khác tên vẫn có thể thông báo riêng khi cùng nguyên nhân gốc.
- **INC-16 đạt.** Sau khi hạ tín hiệu và chờ 40 giây có tổng cộng 26 bản ghi. Mỗi cặp tên rule và fingerprint có đúng một FIRING và một RESOLVED. Không thiếu thông báo phục hồi.
- Đồng hồ thực tính từ lúc bắt đầu yêu cầu cập nhật cả nhóm sang từng trạng thái tới lúc webhook nhận từng cảnh báo. Bao gồm thời gian cập nhật API, chờ đánh giá và định tuyến. Cột RESOLVED đo từ lệnh hạ tín hiệu, không phải thời gian sửa dịch vụ.

| Rule | FIRING (s) | RESOLVED (s) |
|---|---:|---:|
| CpuHigh | 42.87 | 12.54 |
| DiskUsedHigh | 43.62 | 13.30 |
| DjangoDown | 44.39 | 14.07 |
| GatewayDown | 45.16 | 14.84 |
| GatewayScrapeLost | 45.94 | 15.62 |
| HealthIncomplete | 46.72 | 16.39 |
| MemoryHigh | 47.48 | 17.16 |
| MlDown | 48.26 | 17.93 |
| MysqlDown | 49.02 | 18.70 |
| ProbeMissing | 49.77 | 19.45 |
| RedisDown | 50.55 | 20.22 |
| ServerErrors | 51.33 | 21.00 |
| WebsiteDown | 52.08 | 21.76 |
| **Trung bình** | **47.48** | **17.15** |

## Đoạn đề xuất cho báo cáo

Trong 16 kịch bản kiểm thử cô lập, 13 tình huống lỗi duy trì đủ lâu đều đạt trạng thái Firing theo thời gian chờ quy định trên dữ liệu mô phỏng. Lỗi website 60 giây kết thúc trước ngưỡng nên không kích hoạt Firing. Hai kịch bản kiểm tra gửi và phục hồi bằng Grafana ghi nhận 13 cặp thông báo khớp mã nhận diện, không phát hiện bản sao trong khoảng quan sát. Kết quả chỉ áp dụng cho tập tình huống đã thử. Lab chưa kiểm chứng chính sách nhắc lại 1 giờ và 4 giờ, lỗi mạng khi gửi, hoặc thời gian chuyển tin Telegram thực tế.

## Tái hiện từ thư mục gốc

Cần Docker với các image Grafana đã ghim, python:3.12-slim và prom/prometheus:v3.4.2 có sẵn. Các lệnh sau không tải image.

```sh
python -B monitoring/validation/check_incidents.py
python -B monitoring/alerts/check_delivery.py --incidents
```
