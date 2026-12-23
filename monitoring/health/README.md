# P1.2.1 · Website Availability và Service Health

Hai chương trình chạy theo lịch bằng cùng [collect.py](collect.py) trên hai máy Linux độc lập. Mỗi lần chạy ghi đè nguyên tử một file Prometheus textfile. Chưa kích hoạt trên production. Xem [khảo sát nguồn](../../docs/observability/P1_2_PRODUCTION_BASELINE.md).

| Vị trí | Timer | File | Dữ liệu |
|---|---|---|---|
| Máy giám sát bên ngoài EC2 | asg-health@website.timer, 60 giây | asg_website.prom | GET HTTPS trang chủ, xác minh TLS, 200, HTML tối đa 512 KiB và title Doctor Appointment System. Không theo redirect |
| Host Docker ASG | asg-health@services.timer, 15 giây | asg_services.prom | Docker inspect bốn container hiện có và một GET /health tới ML khi Docker báo healthy |

**Ảnh hưởng** · Không thay đổi Gateway, Compose, ML hoặc [Prometheus của benchmark](../../prometheus/prometheus.yml). [Benchmark](../../tests/benchmark/harness/monitoring_contract.py) yêu cầu đúng một target. Máy probe phát sinh tối đa khoảng 1.440 GET / mỗi ngày ở nhịp mặc định. Gateway vẫn xử lý như request bình thường, có thể tính vào traffic, rate limit và ML. Không miễn kiểm tra theo User-Agent. Chưa bật khi đo baseline hoặc chạy ASG-Benchmark. Chọn tần suất theo lưu lượng thực và ghi lại giờ bật. Probe không đăng nhập, không thực hiện đặt lịch.

## Ý nghĩa của từng trạng thái

| Service | Dấu hiệu | Giới hạn |
|---|---|---|
| gateway | Healthcheck Gateway và JSON healthy với db/cache ok | Phản ánh cả đường tới Django. HTTP 503 có thể do phụ thuộc |
| django | Kết quả healthcheck Django trong Docker | Bao gồm kiểm tra DB và cache. Lỗi không chứng minh process đã dừng |
| redis | Docker Redis PING | Dùng thêm asg:cache:health để phân biệt lỗi ghi/đọc cache phía ứng dụng |
| mysql | checks.db từ GET /health/ sẵn có của Gateway, qua Django SELECT 1 | curl -f có thể bỏ body lỗi. Thiếu bằng chứng thì Unknown |
| ml | Docker health và GET /health trên bridge 172.20.0.0/24, status ok và model_version đúng p3-benign-run-v3 | Cập nhật hằng MODEL khi đổi model. Không gọi /predict |

Collector không gọi lại Django /health/ và không tạo thêm thao tác ghi Redis. Cache là chẩn đoán riêng, không tính thành dịch vụ thứ sáu. Không xuất IP, nội dung health log, URL động hoặc thông tin môi trường. Collector chỉ đọc Docker inspect với danh sách cố định. Quyền nhóm docker trên host rất rộng. Chỉ cấu hình trên host ASG với code và unit thuộc root, tách tài khoản chạy và đánh giá quyền trước khi triển khai. Không chuyển Docker socket cho Node Exporter, Grafana hoặc Prometheus.

## Tích hợp thử nghiệm trên Linux

Cần Python 3.10+, systemd, CA tin cậy, đồng bộ thời gian và Node Exporter textfile (P1.2.2). Máy dịch vụ cần Docker CLI và socket cục bộ. Chọn đúng một vai trò cho mỗi máy. Chạy từ thư mục này với quyền quản trị khi chuẩn bị máy thử riêng. Không chạy trên máy benchmark.

```sh
# Set role to website on the independent host, services on the ASG host.
case "$role" in website|services) ;; *) exit 1 ;; esac
id asg-health >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin asg-health
install -d -o asg-health -g asg-health -m 0755 /var/lib/asg-health
install -D -m 0644 collect.py /opt/asg-health/collect.py
install -m 0644 asg-health@.service "asg-health@$role.timer" /etc/systemd/system/
if [ "$role" = services ]; then
  install -D -m 0644 asg-health@services.service.d/docker.conf /etc/systemd/system/asg-health@services.service.d/docker.conf
fi
systemctl daemon-reload
systemctl start "asg-health@$role.service"
cat "/var/lib/asg-health/asg_$role.prom"
```

Chỉ bật lịch bằng `systemctl enable --now "asg-health@$role.timer"` sau khi xác nhận kết quả chạy một lần và nơi lưu dữ liệu độc lập. Dùng Node Exporter với `--collector.textfile.directory=/var/lib/asg-health` và `--web.listen-address=127.0.0.1:9100`. Trên máy probe chỉ cần textfile với `--collector.disable-defaults --collector.textfile`.

[Prometheus mẫu](prometheus.yml) và [recording rules](health.rules.yml) dùng cho máy thu riêng chạy cùng network namespace với Node Exporter, ví dụ Prometheus chạy trực tiếp trên host, cổng loopback và thư mục TSDB riêng. Giữ hai nguồn riêng biệt. Không ghi đè config hay volume hiện tại. Loopback trong container không trỏ tới host. Cần chọn đường kết nối riêng của Grafana tới từng nguồn, giới hạn lưu trữ và đo overhead trước CD. Máy ngoài cần lưu lịch sử độc lập ngay cả khi EC2 dừng. Lịch cảnh báo và gửi thông báo chưa nằm trong phần này.

## Hợp đồng với Grafana

Dùng Instant tại cuối khoảng chọn. Không dùng last non-null kéo dài trạng thái cũ. Mất series, -1 hoặc nguồn lỗi hiển thị Unknown. Giá trị 1 là Healthy, 0 là Failed. Không cộng các lỗi của Gateway, Django và MySQL thành ba sự cố độc lập.

| Panel | Truy vấn ở datasource tương ứng |
|---|---|
| 01.1 Website Availability | `asg:website:health` tại máy ngoài. Xem thêm `asg_website_result == 1`, HTTP code và duration khi mẫu còn mới |
| 01.2 Service Health | `asg:services:healthy` trên 5 và `asg:services:unknown`. Ví dụ 3 healthy, 1 unknown suy ra 1 failed |
| 04.1 ML Service Health | `asg:service:health{service="ml"}` |
| 05.1 Service Status | `asg:service:health` kèm `asg_service_checked_timestamp_seconds`, `asg:cache:health` và `asg_services_inventory_complete` |

Mốc Docker tối đa theo service là Gateway 60s, Django 90s, Redis 35s, ML 50s. Bỏ health log trước lần start mới nhất hoặc từ tương lai. Docker đang starting hoặc thiếu container cho Unknown. Container đã dừng cho Failed. Kết quả check gần nhất thất bại có thể báo Failed trước khi Docker hết số lần retry. Các rule bỏ mẫu khi thu thập services quá 45s, website quá 150s, scrape lỗi hoặc lỗi đọc textfile. Timeout systemd 15s bảo vệ trường hợp trình thu bị treo. Nếu không hoàn thành, file cũ sẽ hết hạn.

## Kiểm thử và quay lui

```sh
python3 -B -m unittest discover -s . -p test_collect.py
promtool check config prometheus.yml
promtool test rules health.test.yml
```

Trên máy thử, so thời điểm health với Docker, dừng timer riêng và xác nhận mất dữ liệu chuyển Unknown. Kiểm tra dữ liệu máy ngoài còn truy cập được khi ngắt nguồn nội bộ. Quay lui bằng `systemctl disable --now "asg-health@$role.timer"`, dừng unit đang chạy, tách rule và nguồn thử khỏi Grafana, giữ TSDB phục vụ đối soát. Không dừng Prometheus Gateway.
