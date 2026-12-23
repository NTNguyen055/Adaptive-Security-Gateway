# P1.2.1–P1.2.3 · Website, Service Health, tài nguyên và Redis

Ba lịch chạy dùng chung [collect.py](collect.py) trên hai máy Linux độc lập. Mỗi lần chạy ghi đè nguyên tử một file Prometheus textfile. Chưa kích hoạt trên production. Xem [khảo sát nguồn](../../docs/observability/P1_2_PRODUCTION_BASELINE.md).

| Vị trí | Timer | File | Dữ liệu |
|---|---|---|---|
| Máy giám sát bên ngoài EC2 | asg-health@website.timer, 60 giây | asg_website.prom | GET HTTPS trang chủ, xác minh TLS, 200, HTML tối đa 512 KiB và title Doctor Appointment System. Không theo redirect |
| Host Docker ASG | asg-health@services.timer, 15 giây | asg_services.prom | Một lần Docker inspect cho 6 container, đọc cgroup v2 và một GET /health tới ML khi Docker báo healthy |
| Host Docker ASG | asg-health@redis.timer, 30 giây | asg_redis.prom | Một lệnh Redis INFO chọn 6 section, không lấy key |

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

## P1.2.2 · Host và container trên máy ASG

[Unit Node Exporter](asg-node-exporter.service) chạy bằng tài khoản tạm không có quyền Docker. Chỉ bật CPU, meminfo, filesystem, netdev và textfile trên loopback. Chạy trên host Linux để quan sát đúng máy chủ. Không dùng unit này trên máy probe ngoài. Giữ chu kỳ scrape 15 giây hiện có của job asg_health để dùng chung với health và có bốn mẫu mỗi phút. Không thêm target vào Prometheus Gateway.

Trước khi bật trên máy thử, xác minh `ip route show default`, `df -h / /var/lib/docker` và `stat -fc %T /sys/fs/cgroup`. Theo [khảo sát](../../docs/observability/P1_2_PRODUCTION_BASELINE.md), ens5 là interface chính, Docker và root cùng filesystem. Nếu layout khác, điều chỉnh cả bộ lọc unit và rules. Chỉ dùng một instance Node Exporter trên cổng 9100. Cài binary Linux phù hợp kiến trúc và đã kiểm tra nguồn tại /usr/local/bin/node_exporter. Phiên bản đã thử là 1.9.1, digest image ghi trong [smoke test](check_resources.py).

```sh
# On the isolated Linux test host with the services collector already prepared
install -m 0644 asg-node-exporter.service /etc/systemd/system/
systemd-analyze verify /etc/systemd/system/asg-node-exporter.service
systemctl daemon-reload
systemctl start asg-node-exporter.service
curl -fsS http://127.0.0.1:9100/metrics | grep -E '^(node_scrape_collector_success|node_textfile_scrape_error|asg_container_resources_available|node_network_receive_bytes_total|node_filesystem_avail_bytes)'
```

Cần 5 collector thành công, textfile error bằng 0, network có ens5, disk có root và 6 mẫu resources_available bằng 1 khi cả 6 container chạy. Cài cả health.rules.yml và [resources.rules.yml](resources.rules.yml) cạnh prometheus.yml của nguồn riêng. Đối soát sau khi có ít nhất một phút dữ liệu. Chỉ bật khởi động cùng máy sau khi đo chi phí và kiểm tra mất target. Đường đọc cgroup hỗ trợ system.slice/docker-ID.scope và docker/ID. Khi thiếu quyền, cgroup v1, đường dẫn khác hoặc container dừng, giữ metadata có thể xác minh và bỏ số liệu tài nguyên. Không lấy tài nguyên host thay thế. Không dùng ID, PID hoặc image làm label.

| Panel | Nguồn và cách đọc |
|---|---|
| 05.2 CPU Utilization | `asg:host:cpu_percent` tính 100 × (1 − trung bình tốc độ idle theo core), cửa sổ 1 phút |
| 05.3 Memory Utilization | `asg:host:memory_percent` dùng MemAvailable/MemTotal, lấy GiB còn lại từ node_memory_MemAvailable_bytes |
| 05.4 Disk Usage | `asg:host:disk_used_percent` theo phần không khả dụng với user thường, kể cả block dành riêng. Lấy GiB còn lại từ node_filesystem_avail_bytes trên / |
| 05.5 Network Traffic | `asg:host:receive_bytes_per_second`, `asg:host:transmit_bytes_per_second` chỉ ens5 |
| 05.6 Container Resource Usage | `asg:container:cpu_cores`, `asg:container:memory_working_set_bytes` theo service. 1 core tương ứng 100% trong docker stats. Working set bằng memory.current trừ inactive_file, tối thiểu 0 |
| 05.7 Container Restarts | `asg:container:restart_count` là RestartCount của container hiện tại. `asg:container:recreations_5m` đếm thay đổi thời điểm tạo quan sát được trong 5 phút. Không cộng hai số này |

Ghép giới hạn asg_container_cpu_limit_cores và asg_container_memory_limit_bytes với `and on(job,instance,service) asg:container:fresh`. Khi resources_available bằng 1 và quota vắng, hiển thị No limit cho cgroup đó. Khi không đọc được mẫu thì Unknown. Các gauge started_timestamp_seconds, created_timestamp_seconds và oom_killed có cùng tiền tố asg_container_ và cần cùng điều kiện freshness. Phân biệt container được thay mới với start lại cùng container. RestartCount có thể reset. Không dùng increase cho gauge này. Không suy ra CD từ recreate, cần dấu phát hành riêng. Các lần restart giữa hai mẫu có thể không quan sát hết.

## P1.2.3 · Redis Performance (05.8)

Exporter dùng định dạng textfile của Node Exporter. Cài thêm [redis.rules.yml](redis.rules.yml) cạnh hai file rules hiện có khi cập nhật cấu hình Prometheus riêng. Không thêm scrape target, volume, cổng, image chạy nền hay thay đổi cấu hình Redis. Redis PING của 05.1 và cache check của Django vẫn giữ nguyên.

Trên host thử đã cài phần services và Node Exporter, dùng bản collect.py từ cùng commit. Chạy từ thư mục này. Không chạy trên máy probe hoặc máy benchmark.

```sh
install -m 0644 collect.py /opt/asg-health/collect.py
install -m 0644 asg-health@redis.timer /etc/systemd/system/
install -D -m 0644 asg-health@redis.service.d/docker.conf /etc/systemd/system/asg-health@redis.service.d/docker.conf
systemctl daemon-reload
systemctl start asg-health@redis.service
cat /var/lib/asg-health/asg_redis.prom
curl -fsS http://127.0.0.1:9100/metrics | grep -E '^(node_textfile_scrape_error|asg_redis_)'
```

Đối chiếu INFO với cùng mốc thời gian trước khi bật lịch bằng `systemctl enable --now asg-health@redis.timer`. Unit dùng nhóm docker như collector services. Quyền này rộng trên host, cần giới hạn quyền sửa script và unit cho root. Lệnh trong container chạy với user redis, cố định docapp_redis, chỉ gọi `redis-cli --raw INFO server clients memory stats commandstats errorstats`. Yêu cầu Redis 7 hỗ trợ nhiều section và quyền INFO trên kết nối nội bộ sẵn có. Không truyền thông tin đăng nhập, không tự đổi ACL hay retry nếu bị từ chối. Mỗi lượt có một kết nối và một INFO, làm tăng tổng command và có thể xuất hiện trong số client. Cần đo CPU, RAM và latency khi bật lịch, đặc biệt vì redis-cli chạy trong cùng cgroup Redis.

| Mục đích | Nguồn cho Grafana |
|---|---|
| Memory pressure | `asg:redis:memory_percent` bằng phần used_memory sau khi trừ mem_not_counted_for_evict chia maxmemory. Không dùng RSS hay giới hạn container làm mẫu số. Khi maxmemory bằng 0 hiển thị No limit nếu INFO thành công |
| Connections | `asg:redis:connected_clients`, kèm blocked_clients và rejected_connections_per_second khi điều tra |
| Command latency | `asg:redis:command_mean_seconds` theo get/set. Chia chênh lệch tổng thời gian xử lý cho chênh lệch số lần gọi. Đây là trung bình phía Redis, không bao gồm mạng. Không có lệnh thì không có latency |
| Throughput | `asg:redis:commands_per_second` gồm cả giám sát, không suy ra số request web |
| Write pressure | `asg:redis:error_replies_per_second` và `asg:redis:oom_replies_per_second`. OOM là tập con, không cộng hai số. Khi noeviction, evicted_keys bằng 0 vẫn có thể gặp lỗi ghi |

Ưu tiên trình bày 05.8 theo bảng có đơn vị từng cột. Khi dùng metric thô, lọc theo `and on(job,instance) (asg:redis:info_success == 1)`. INFO thành công cho 1, lỗi đọc cho 0, thiếu dữ liệu hoặc quá 90 giây cho Unknown. Không kết luận Redis dừng từ lỗi exporter. Chỉ xuất nhãn command cố định get/set. Không xuất INFO thô, key, địa chỉ client hoặc chuỗi lỗi.

Prometheus đọc file mỗi 15 giây, Redis được đo mỗi 30 giây. Tốc độ dùng chênh lệch counter chia số giây thực giữa hai quan sát cách nhau khoảng 5 phút (240–360 giây). Yêu cầu ít nhất 8 lần thay đổi timestamp trong cửa sổ, không có mẫu INFO lỗi, Redis đã chạy ít nhất 300 giây và không phát hiện reset. Chờ đủ lịch sử trước khi đọc tốc độ. Không điền 0 thay cho dữ liệu thiếu.

Để quay lui riêng Redis, tắt `asg-health@redis.timer`, dừng `asg-health@redis.service`, chuyển asg_redis.prom ra ngoài thư mục textfile và khôi phục config Prometheus riêng trước đó. Giữ nguyên lịch services, Node Exporter, Prometheus Gateway và dữ liệu Redis.

## Kiểm thử và quay lui

```sh
python3 -B -m unittest discover -s . -p 'test_*.py'
promtool check config prometheus.yml
promtool test rules health.test.yml resources.test.yml redis.test.yml
# Optional, with local python:3.12-slim and pinned Node Exporter image
python3 -B check_resources.py
# Optional, with the Redis image pinned in Compose and prom/prometheus:v3.4.2
python3 -B check_redis.py
```

Smoke test tài nguyên kiểm tra Docker có và không có healthcheck, parse textfile bằng Node Exporter thật với dữ liệu tài nguyên giả lập. Smoke test Redis tạo container tạm không mạng, dữ liệu trong tmpfs, đối chiếu commandstats trước và sau khi xuất metric rồi kiểm tra bằng promtool. Chạy riêng trên máy thử, không kiểm tra layout EC2. Quay lui P1.2.2 bằng cách khôi phục config Prometheus riêng và collector trước đó. Dừng unit asg-node-exporter chỉ khi không còn nguồn dùng chung textfile. Nếu dừng nguồn thu, cả health và tài nguyên phải về Unknown.

Trên máy thử, so thời điểm health với Docker, dừng timer riêng và xác nhận mất dữ liệu chuyển Unknown. Kiểm tra dữ liệu máy ngoài còn truy cập được khi ngắt nguồn nội bộ. Quay lui bằng `systemctl disable --now "asg-health@$role.timer"`, dừng unit đang chạy, tách rule và nguồn thử khỏi Grafana, giữ TSDB phục vụ đối soát. Không dừng Prometheus Gateway.
