# Sổ tay vận hành ASG

Áp dụng cho EC2 Prod, Grafana và hai bot Telegram. Bắt đầu với quyền Viewer. Không đưa token, IP, dữ liệu bệnh nhân, nội dung request hoặc log thô vào báo cáo. Dùng giờ Việt Nam và ghi rõ UTC+7 khi đối chiếu.

## 1. Tiếp nhận và phân loại

1. Ghi giờ đầu tiên, tên rule, trạng thái, service, mức độ, phạm vi ảnh hưởng và commit vừa triển khai. Chọn cùng khoảng thời gian trên mọi dashboard, mở rộng ít nhất 10 phút trước sự cố.
2. Mở **01 System Overview**. Kiểm tra Website Availability, Service Health và Active Alerts. Đối chiếu **05 Monitoring Health** trước khi diễn giải số 0. Khi Grafana không truy cập được, kiểm tra trạng thái EC2, probe ngoài máy và lần triển khai gần nhất.
3. Với sự cố Critical, báo người phụ trách vận hành và kiểm tra ảnh hưởng người dùng ngay. Với Warning, kiểm tra xu hướng, chuyển cấp nếu kéo dài, tăng nhanh hoặc ảnh hưởng chức năng. Chỉ thay đổi production theo quy trình đã duyệt.

## 2. Xử lý theo nhóm

| Rule | Xác minh đầu tiên | Xử lý và điều kiện phục hồi |
|---|---|---|
| WebsiteDown | 01.1, mã HTTPS, tuổi probe, 05.1 | Khoanh vùng DNS/TLS, Gateway và phụ thuộc. Xác nhận lại probe mới, trang chủ và chức năng bị ảnh hưởng |
| ProbeMissing | Kiểm tra máy Jenkins, kết quả probe, chuyển HTTPS nội bộ và timer pull | Khôi phục đường lấy mẫu. Kiểm tra timestamp tiến lên và trạng thái hết Unknown |
| GatewayScrapeLost | 05.10, target Prometheus, tuổi mẫu và lần CD | Kiểm tra exporter và đường scrape nội bộ. Xác nhận mẫu mới liên tiếp, không mở cổng public |
| HealthIncomplete | 05.1, tuổi dữ liệu, lỗi textfile và timer dịch vụ | Phân biệt Unknown với Down. Xác nhận đủ 5 trạng thái hợp lệ |
| GatewayDown, DjangoDown | 05.1, 02.6, tình trạng container và image release | Nếu lỗi trùng CD, kiểm tra release và phối hợp rollback. Xác nhận HTTPS và 5xx trở lại bình thường |
| MysqlDown, RedisDown | 05.9 CloudWatch hoặc 05.8 Redis, tình trạng kết nối và cache | Kiểm tra phụ thuộc, giới hạn kết nối, bộ nhớ và đường mạng. Không tự động restart hoặc xóa cache. Xác nhận ứng dụng kết nối lại |
| MlDown | 04.1, mode, lỗi predict, timeout và fallback | Kiểm tra tiến trình inference và phiên bản. Xác nhận health và lượt predict hợp lệ khi có tải. Không đổi chế độ bảo mật để xử lý cảnh báo |
| CpuHigh, MemoryHigh | 05.2–05.3 và 05.6, load, swap, OOM | Xác định container gây tải + đối chiếu lịch deploy. Kiểm tra mức dùng giảm ổn định và không có OOM mới |
| DiskUsedHigh | 05.4, inode, volume, image và file log | Đánh giá tốc độ tăng, giữ image rollback và bằng chứng. Chỉ dọn sau khi duyệt. Xác nhận còn dung lượng và dữ liệu vẫn được ghi |
| ServerErrors | 02.4, 02.6, upstream, số mẫu và tỷ lệ 5xx | Phân biệt lỗi backend với lỗi Gateway. Theo dõi hết cửa sổ 10 phút và kiểm tra giao dịch thật bị ảnh hưởng |

Các lệnh chỉ đọc dưới đây dùng trên EC2 bằng tài khoản vận hành có quyền phù hợp.

```bash
cd /home/ubuntu/appointment-web/Adaptive-Security-Gateway
git rev-parse HEAD
docker ps --format '{{.Names}} {{.Status}}'
docker stats --no-stream
free -m
df -h /
df -i /
docker system df
systemctl list-timers --all | grep -E 'asg-|logrotate'
python3 -B scripts/log_rotation/ec2_logs.py check
```

## 3. Phân biệt hai luồng Telegram

- **Security** nhận sự kiện đủ điều kiện từ [Gateway](../../nginx/lua/security_event.lua). Mở 03 Security Monitoring, đối chiếu mã HTTP, action, reason và sự kiện Loki. Kiểm tra [chính sách gửi](../../nginx/lua/telegram_alert.lua) trước khi kết luận mất tin. Đối chiếu request ID trong nguồn được phép nếu có. Một block không mặc nhiên tương ứng một tin Telegram.
- **Operations** nhận cảnh báo Grafana. Mở Alerting → Alert rules → ASG Alerts, kiểm tra nhóm asg-production, trạng thái đánh giá và Contact points → ASG Telegram. Kiểm tra route, silence, thời gian chờ và cờ gửi phục hồi. Nhắc lại Critical sau 1 giờ và Warning sau 4 giờ. Hai tên rule khác nhau có thể gửi riêng. Xem [cấu hình và lab](../../monitoring/alerts/README.md).
- Khi không thấy tin, xác định rule đã Firing chưa, kiểm tra lỗi giao nhận và xác nhận với người nhận. Chỉ dùng tín hiệu TEST đã được cho phép. Không gửi token vào chat hoặc đổi khóa mà chưa cập nhật contact point. Khi cả EC2 ngừng, Grafana cùng máy không thể tự gửi cảnh báo.

## 4. Đóng sự cố và kiểm tra sau CD

Xác nhận chức năng phục hồi, dữ liệu đủ mới và rule trở về Normal. Với Operations đã gửi FIRING, kiểm tra RESOLVED cùng fingerprint nếu có. Nếu mất dữ liệu, không dùng việc cảnh báo biến mất làm bằng chứng phục hồi. Ghi giờ phát hiện, xử lý, phục hồi, nguyên nhân, người phụ trách và hành động tiếp theo.

Sau CD đối chiếu SHA, 5 dashboard, 5 datasource, 13 rule, route và receiver theo [release checks](../../monitoring/release/README.md). Bảo toàn volume Grafana, khóa mã hóa, checkpoint và archive. Khi sai lệch, giữ bằng chứng đã lọc và kiểm tra thủ tục rollback trong Jenkins trước khi can thiệp.
