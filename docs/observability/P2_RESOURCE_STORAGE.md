# P2.4 · Dung lượng, lưu trữ và xoay log

**Báo cáo cuối phiên ngày 24/12/2026, UTC+7.** EC2 t3.medium chạy bản `a3367cd`. Kiểm tra chỉ đọc qua SSM. Không xoay, xóa log hoặc khởi động lại dịch vụ. Mốc đầu và cách đọc JSONL nằm trong [P2.0](../../monitoring/validation/README.md). Lịch đã được kéo dài đến 22:30.

## 1. Chính sách thực tế

| Thành phần | Kết quả kiểm tra từ 16:07 đến 16:09 | Đánh giá |
|---|---|---|
| Prometheus | API status/flags và runtimeinfo cùng báo 15 ngày. Giới hạn kích thước 0B | Chỉ giới hạn theo thời gian. Có thể hết đĩa trước hạn nếu lượng dữ liệu tăng |
| Loki | /ready HTTP 200. /config có limits_config 3 ngày, compactor bật retention, chu kỳ 10 phút, trì hoãn xóa 2 giờ | 23 thao tác áp dụng retention thành công. Chưa chứng minh dữ liệu đã bị xóa sau 72 giờ |
| Docker | 8 container chạy với json-file. Gateway, Django, Redis, Grafana, Prometheus dùng 20m × 5. ML dùng 10m × 3. Loki và reader dùng 5m × 2 | Có giới hạn log stdout/stderr. Chưa thấy file đã xoay ở lần kiểm tra |
| Gateway | Timer hệ thống logrotate có hoạt động. Không tìm thấy asg-rotate.timer, lịch liên quan trong crontab root/ubuntu hoặc mục trỏ đến log ASG trong logrotate.d | Chưa xác nhận xoay tự động cho hai file telemetry và audit |

Loki dùng TSDB và compactor. Tham số table_manager.retention_period bằng 0s thuộc cơ chế khác. Giới hạn tuổi mẫu đầu vào và thời hạn giữ log có ý nghĩa khác nhau. Không suy ra thời điểm giải phóng dung lượng chính xác từ thời gian trì hoãn xóa.

## 2. Kiểm tra Gateway

Thư mục logs/nginx có chủ sở hữu 0:101 và quyền 0750. File security.v2.json.log có 101:101, 0640 và kích thước 280.735 byte. File legacy và error.log có quyền 0600. Thư mục checkpoint reader có 65532:101 và 0700.

Chạy `python3 -B scripts/log_rotation/ec2_logs.py check` báo `t:bootstrap, a:bootstrap`, không có archive đủ điều kiện dọn. Đây là điều kiện xoay lần đầu, không phải bằng chứng đã xoay. Theo [quy trình vận hành](../../monitoring/release/README.md), những lần sau xét tuổi một ngày hoặc telemetry 20 MiB, audit 10 MiB. Timer tùy chọn kiểm tra mỗi 15 phút và không tự dọn archive.

**Việc còn mở trước khi chạy dài hạn:** kiểm thử xoay trên staging trong khung bảo trì, xác minh descriptor, quyền archive, reader tiếp tục đọc và Loki không mất hoặc lặp sự kiện. Sau đó mới quyết định lịch production và chính sách dọn archive. Không áp thời hạn Loki cho file log gốc.

## 3. Đo dung lượng

So sánh các mẫu cùng công cụ du, đơn vị byte cấp phát. Không cộng các mục này vào tổng đĩa đã dùng.

| Thành phần | 15:37:37 | 16:00:01 | Chênh lệch |
|---|---:|---:|---:|
| Đĩa gốc đã dùng | 19.456.479.232 | 19.457.462.272 | +983.040 |
| Prometheus | 3.665.920 | 3.772.416 | +106.496 |
| Grafana | 53.800.960 | 53.800.960 | 0 |
| Loki | 200.704 | 237.568 | +36.864 |
| Gateway audit | 16.384 | 16.384 | 0 |
| Nginx logs | 573.440 | 577.536 | +4.096 |

Lúc 16:07:30, đĩa gốc dùng 19.458.441.216/40.483.942.400 byte (48,06%), còn 21.008.723.968 byte, inode dùng khoảng 10%. Docker báo 40 image chiếm 10,98 GB, 5 volume dùng 59,08 MB. Phần image Docker đánh dấu có thể thu hồi là 6,847 GB, cần giữ image phục vụ rollback. Nhật ký hệ thống dùng 240,7 MiB. Tổng 8 file log Docker đang ghi tăng từ 44.098 byte lúc 15:39 lên 49.512 byte lúc 16:07:30. Đây là kích thước file hiện hành, không đo tổng byte đã ghi qua các lần xoay.

## 4. Chốt phiên lúc 22:30

Đến 16:07:30 đã có 4/4 mẫu dự kiến, không có lỗi. Mỗi cửa sổ 10 phút ghi nhận 40 lượt scrape thành công. Hai cửa sổ đầu chồng lấn. File JSONL thuộc root, quyền 0600. Lịch tạm không tự khôi phục sau reboot.

Mẫu thứ 5 lúc 16:10:00 không có lỗi, đĩa dùng 19.458.678.784 byte, Prometheus dùng 4.247.552 byte. CPU mẫu một giây lúc 16:00:01 đạt 89,35%. Trong khoảng 15:55–16:05, chuỗi CPU trung bình trượt một phút trên Prometheus có trung bình 8,09% và cao nhất 13,16%. Không có bằng chứng CPU duy trì trên 85% trong 10 phút.

**Đủ 43/43 mẫu** từ 15:37:37 đến 22:30:00 (6 giờ 52 phút 23 giây). Sau mẫu đầu, cả 42 mẫu định kỳ từ 15:40 đều lệch lịch tối đa 1 giây. Timer thu thập đã ngừng. Không lỗi, không trùng mốc hoặc khoảng trống trên 11 phút. Cả 43 mẫu có up=1 và 40 lượt scrape thành công trong 10 phút trước đó. Không cộng các cửa sổ chồng lấn.

| Dung lượng (byte) | Đầu phiên | 22:30 | Thay đổi |
|---|---:|---:|---:|
| Đĩa đã dùng | 19.456.479.232 | 19.462.963.200 | +6.483.968 |
| Prometheus | 3.665.920 | 5.652.480 | +1.986.560 |
| Grafana | 53.800.960 | 53.800.960 | 0 |
| Loki | 200.704 | 258.048 | +57.344 |
| Gateway audit | 16.384 | 20.480 | +4.096 |
| Nginx logs | 573.440 | 634.880 | +61.440 |

Cuối phiên đĩa còn 21.004.201.984 byte. RAM khả dụng thấp nhất 2.700.267.520 byte, cuối phiên 2.730.061.824 byte. Swap dùng 278.528 byte cuối phiên. CPU mẫu một giây dao động 1,01–89,35%, cuối phiên 11,63%.

**Kiểm tra riêng lúc 22:32:36.** Tám file log Docker hiện hành có tổng 146.928 byte, tăng 102.830 byte so với 15:39. Không thấy file xoay cùng tiền tố bên cạnh tám file hiện hành. Timer asg-rotate.timer ở trạng thái inactive. Chưa xác nhận xoay tự động log Gateway hay việc xóa log Loki sau 72 giờ. Phiên ngắn không đủ để dự báo tăng trưởng dài hạn.
