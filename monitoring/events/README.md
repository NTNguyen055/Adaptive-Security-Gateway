# P1.2.5 · Recent Security Events và Active Alerts

Trạng thái local. [Overlay](compose.yml) chỉ bật khi chỉ định rõ cả hai file Compose. Không thay đổi Compose cơ sở, Jenkins CD, Prometheus Gateway, ASG-Benchmark, ML hoặc enforcement. [Kế hoạch dashboard](../../docs/observability/P1_DASHBOARD_PLAN.md) xếp phần hiển thị vào P1.3 và gửi thông báo vào P2.

## 03.12 · Recent Security Events

[Reader](events.py) chỉ mở security.v2.json.log trong thư mục telemetry. Chỉ nhận schema_version 3 với cặp action/status hợp lệ và reason, route_class thuộc danh sách cố định đối chiếu với Lua và Nginx. Không suy diễn từ HTTP đơn thuần. Bỏ pass và not_evaluated. Chỉ gửi các trường sau đến Loki.

| Grafana | JSON | Ý nghĩa |
|---|---|---|
| Time | timestamp | UTC, hiển thị theo timezone trình duyệt |
| Reason | reason | Lý do quyết định cuối |
| Action | action | block, limit, reject hoặc unavailable |
| HTTP | status | Mã phản hồi |
| Route | route_class | Nhóm tuyến đã chuẩn hóa |

Không chuyển request ID, địa chỉ IP, URI, thông tin tài khoản, token, query string hoặc input thô. Chỉ có hai nhãn cố định service_name và schema. Không mount volume gateway_audit. Thư mục logs/nginx chỉ đọc, vẫn cần giới hạn quyền đọc các file khác trong thư mục. Không thêm Docker socket. Không dùng dữ liệu sự kiện để thay thế tổng số quyết định của Prometheus. Có tuyến không ghi telemetry và unavailable không đồng nghĩa có tấn công.

Dùng [event_target](panels.py) cho UID asg-events, truy vấn range backward, lọc trước khi giới hạn 50 dòng. Các nhóm bad_bot, brute_force, ip_blacklist, sql_injection, xss, geo tương ứng 03.4–03.9, giữ riêng. Truyền cùng from/to, lọc theo action hoặc reason trong danh sách. Khi chưa bật nguồn hiển thị **Not configured**, khi không kết nối được hiển thị **Unknown**. Chỉ dùng **No matching events** cho truy vấn thành công và nguồn đã xác minh. Không lấy bảng trống làm bằng chứng an toàn.

### Độ trễ, rotation và lưu trữ

- Lần chạy đầu bắt đầu từ cuối file. Nginx flush sau tối đa khoảng 5 giây theo cấu hình, reader poll 2 giây khi rảnh, tối đa 500 dòng/lượt. Timestamp gốc chính xác đến giây. Phần nano theo vị trí byte trong file giúp giữ các sự kiện cùng giây và tạo lại cùng giá trị khi retry. Đây chỉ là thứ tự trong file.
- Checkpoint chứa device, inode và offset, ghi thay thế sau khi Loki trả 204. Lỗi kết nối dùng backoff 1–30 giây. Cùng một file và offset tạo lại cùng timestamp và payload. Không cam kết exactly-once khi mất checkpoint, thay file hoặc trùng timestamp. Khi lỗi kéo dài kiểm tra event_delivery_failed và tình trạng dung lượng. Không bỏ qua một batch chưa xác nhận.
- Khi log được rename và Nginx reopen, giữ descriptor cũ đến khi yên 10 giây rồi đọc file mới từ đầu. Nếu tiến trình dừng qua nhiều lần rotation, log cũ bị thu hồi quyền hoặc phát sinh ghi quá muộn có thể mất dòng. Theo dõi possible_gap và invalid. Không thay quyền archive, không đọc stream audit để bù.
- Loki đơn node trên mạng events nội bộ, không publish cổng. Auth Loki tắt nên chỉ cho Grafana, reader và Loki dùng mạng này. Dữ liệu lưu volume event_data, retention đề xuất 72 giờ, compactor xóa bất đồng bộ với độ trễ 2 giờ. Không phải giới hạn cứng của dung lượng hoặc thời điểm xóa. Không thay retention log gốc. Cần chốt thời hạn lưu và đo dung lượng ở P1.2.6.
- Giới hạn thử nghiệm 384 MiB/0,5 core cho Loki và 64 MiB/0,25 core cho reader. Đây là trần cấu hình, chưa đo overhead EC2. Chọn Python thay cho thêm Alloy để kiểm soát chặt phép chiếu 5 trường, dùng lại image Python thử nghiệm và dễ kiểm thử rotation.

## 01.8 · Active Alerts

Nguồn là Grafana Alerting. Chỉ lấy rule của project=asg. Giữ nhãn service trong danh sách SERVICES và severity warning/critical. Annotations __dashboardUid__ và __panelId__ liên kết panel đích. Kiểm tra ID thật sau khi generator P1.3 cố định vị trí. Alert list hiển thị theo instance, gồm pending, firing, error và no data. Xác nhận tên dịch vụ, severity, since và link trong kiểm thử giao diện.

Đọc GET /api/prometheus/grafana/api/v1/rules bằng phiên đã được phép xem đầy đủ rule trong tổ chức. Đưa JSON qua stdin của python monitoring/events/panels.py trong môi trường quản trị. Chỉ xuất trạng thái và số đếm. Không lưu response vào Git. Tài khoản bị lọc quyền có thể trả về danh sách thiếu. Không dùng kết quả đó để xác nhận chưa cấu hình.

| Trạng thái | Điều kiện |
|---|---|
| Not configured | Đã xác minh không có rule ASG |
| Unknown | API lỗi, dữ liệu thiếu, rule paused, lỗi đánh giá, chậm quá 3 kỳ hoặc thiếu liên kết hợp lệ |
| Active alerts | Có pending hoặc firing. Kiểm tra thêm bộ đếm invalid khi có rule khác lỗi |
| No active alerts | Có rule hợp lệ, vừa đánh giá thành công và tất cả inactive |

Dùng alert_panel với kết quả kiểm tra mới để chọn placeholder hoặc panel alertlist thật. Không lưu trạng thái xanh tĩnh. Cần xác minh lại inventory khi thay đổi rule. Chưa tạo contact point, rule cảnh báo hay notification policy. Recording rule Prometheus không tính là alert rule.

## Kiểm tra cách ly và triển khai sau này

Từ thư mục gốc, với image có sẵn trên Docker local.

```sh
python -B -m unittest discover -s monitoring/events -p 'test_*.py'
python -B monitoring/events/check_stack.py
docker compose -f docker-compose.yml -f monitoring/events/compose.yml config --no-env-resolution --quiet
```

Smoke test chạy Grafana 12.0.2, Loki 3.5.8 và Python trong network namespace chỉ có loopback, thay địa chỉ Loki bằng loopback trong file tạm. Chỉ test bật Anonymous Viewer để đọc synthetic data. Dùng volume tạm, không mở cổng. Gửi lại 55 sự kiện cùng giây, kiểm tra 50 timestamp riêng, thứ tự, 5 trường và trạng thái không có rule. Linux chạy thêm test rename khi file đang mở.

Trước khi bật trên máy thử riêng, chuẩn bị logs/asg-events-state cho UID/GID 101:101, quyền 0700. Xác nhận UID 101 đọc được file telemetry trước và sau rotation. Chạy Docker Compose cùng project và env-file như stack gốc, thêm -f monitoring/events/compose.yml sau -f docker-compose.yml. Chỉ khởi động asg-loki, asg-events và recreate grafana khi có lịch bảo trì. Không áp dụng overlay cho benchmark. Kiểm tra mạng, volume, 3 datasource provisioned, UID mặc định, rule và mất nguồn. Jenkins hiện chưa dùng overlay. Phải tích hợp đồng nhất deploy và rollback trước khi bật lâu dài vì --remove-orphans có thể dừng hai container bổ sung.

Quay lui bằng cách dừng hai service bổ sung và khôi phục Grafana với cấu hình gốc, kiểm tra datasource asg-events còn tồn tại trước khi dọn theo UID. Giữ checkpoint và volume, không xóa dữ liệu hay dừng Gateway.
