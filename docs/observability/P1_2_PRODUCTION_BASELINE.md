# P1.2 · Nguồn dữ liệu vận hành website

Khảo sát ngày 23/12/2026, 14:52–14:55 UTC+7, ap-southeast-1. Gateway, Django và ML chạy image Main #15 `ci-main-15-c7fd80b76c9d`. P1.1 mới có ở local. Đây là ảnh chụp trước tích hợp cho [kế hoạch 5 dashboard](P1_DASHBOARD_PLAN.md). Chưa cài collector, tạo rule, mở cổng hoặc thay đổi cấu hình production.

## Website và đường đi của request

GET từ máy làm việc ngoài EC2 lúc 14:52:58, không bỏ qua xác minh TLS. Mỗi dòng là một lần đo độc lập.

| URL | Kết quả | TTFB | Tổng |
|---|---|---:|---:|
| http://asg-datn.duckdns.org/ | 301 đến đúng HTTPS cùng tên miền | 389 ms | 389 ms |
| https://asg-datn.duckdns.org/ | 200, HTML 27.015 byte, TLS hợp lệ | 427 ms | 427 ms |
| https://asg-datn.duckdns.org/health/ | 200, JSON 60 byte | 191 ms | 191 ms |

Lần GET trang chủ tiếp theo lúc 14:54 xác nhận tiêu đề **Doctor Appointment System**. Chưa kiểm tra đăng nhập, đặt lịch, độ sẵn sàng liên tục hay nhiều vùng địa lý. Các request thử có thể xuất hiện trong traffic, log và thống kê ML. [Health check Django](../../docappsystem/docappsystem/urls.py) thực hiện SELECT 1, ghi rồi đọc khóa cache thử với TTL 5 giây.

Gateway healthcheck có sẵn lúc 14:53:52 trả healthy, db và cache đều ok. Django trỏ đúng RDS đã đo. ML nội bộ trả status ok, model_version `p3-benign-run-v3`. Khi DB lỗi, health tổng hợp có thể trả 503 dù Django vẫn trả lời. Hiển thị riêng khả năng kết nối, trạng thái phụ thuộc và tuổi mẫu.

## EC2 và Docker

AWS EC2 và SSM, 14:52:57. t3.medium running, kiểm tra system và instance đều OK. Uptime 1 giờ 36 phút. Load 1/5/15 phút là 0,05 / 0,06 / 0,05. RAM available 2.827/3.832 MiB, sử dụng theo available khoảng 26,2%. Swap dùng 0/4.095 MiB. Root và Docker cùng filesystem 38 GiB, dùng 41%, còn khoảng 23 GiB. Một interface EC2, tuyến mặc định qua ens5. Cgroup v2.

CloudWatch GetMetricData trong 35 phút trước 14:53, AWS/EC2 theo InstanceId, 7 điểm 300 giây. Mốc cuối 14:48 có CPU trung bình 3,98% (cao nhất trong cửa sổ 4,33%), CPUCreditBalance 185,01, NetworkIn/Out tổng 55.139/34.107 byte, StatusCheckFailed tối đa 0. Detailed monitoring tắt. CloudWatch Agent inactive, không tìm thấy metric CWAgent theo InstanceId này. Không nội suy thành dữ liệu một phút.

Docker stats một lần và inspect cùng đợt. CPU 100% tương ứng một core. RAM là số Docker hiển thị. Dấu — nghĩa là chưa đặt giới hạn tương ứng qua Memory/NanoCpus.

| Container | Health | CPU | RAM MiB | Giới hạn core / MiB |
|---|---|---:|---:|---|
| openresty_gateway | healthy | 0,40% | 35,98 | — / — |
| docapp_django | healthy | 0,04% | 187,3 | 1 / 512 |
| asg_ml_inference | healthy | 0,77% | 170,2 | 0,5 / 512 |
| docapp_redis | healthy | 0,61% | 13,82 | 0,5 / 192 |
| prometheus | running | 0,00% | 90,6 | — / — |
| grafana | running | 0,22% | 305 | — / — |

6/6 running, RestartCount 0 và OOMKilled false trên các container hiện tại, cùng start khoảng 13:16:59. Không suy ra lịch sử trước recreate. Prometheus và Grafana có API phản hồi, không có Docker healthcheck trong Compose.

## Redis và MySQL

- Redis 7.4.12, PING trả PONG. INFO lúc 14:53 ghi nhận 4 client, 0 blocked, 12 ops/s, used_memory 1,31 MiB, RSS 8,59 MiB, maxmemory 128 MiB, noeviction. Rejected connections, evicted keys và error replies đều 0. Cần theo dõi lỗi ghi khi gần đầy kể cả khi evictions bằng 0.
- INFO commandstats lúc 14:53:57 cho GET/SET trung bình 5,07/12,21 µs mỗi lệnh. INFO latencystats lúc 14:54:41 cho p99 GET/SET 14,015/38,143 µs. Đây là thống kê phía Redis tích lũy, không đo thời gian khứ hồi từ Django. Số client có thể gồm kết nối kiểm tra.
- RDS MySQL 8.4.11, db.t4g.micro, gp3 20 GiB, available, Single-AZ. Enhanced Monitoring tắt, PerformanceInsightsEnabled false. CloudWatch AWS/RDS theo DBInstanceIdentifier, Average 60 giây, cùng cửa sổ 35 phút.

| Metric RDS | Mẫu gần nhất 14:52 | Cao nhất trong cửa sổ |
|---|---:|---:|
| DatabaseConnections | 4 | 5 |
| CPUUtilization (mẫu cuối 14:51) | 3,45% | 6,63% |
| FreeableMemory | 166,75 MiB | 175,55 MiB |
| FreeStorageSpace | 18,16 GiB | 18,16 GiB |
| ReadIOPS / WriteIOPS | 0 / 0,483 | 0,317 / 0,917 |
| ReadLatency / WriteLatency | 0 / 1,33 ms | 2,50 / 1,62 ms |

ReadIOPS bằng 0 nên hiển thị độ trễ đọc là N/A tại mẫu đó. ReadLatency và WriteLatency đo I/O lưu trữ. Nếu cần thời gian SQL từ ứng dụng, đo riêng tại Django. Chưa có bằng chứng về hiệu năng khi tải cao.

## Đối soát monitoring

- Prometheus lúc 14:53:57 có đúng một target Gateway UP, 15 giây/lần. `sum_over_time(up[1h])` và `count_over_time(up[1h])` cùng 240. Scrape gần nhất 237 mẫu, nginx_metric_errors_total bằng 0, tổng increase của HTTP application 5xx trong giờ bằng 0. Head có 242 series lúc 14:54:41. Scrape thành công không chứng minh website truy cập được từ ngoài.
- Grafana 12.0.2 báo database ok. API rule không đăng nhập trả 401. Truy vấn SQLite chỉ đọc theo số lượng xác nhận 0 alert rule, 2 datasource Prometheus cùng tổ chức và cùng URL sau khi bỏ dấu / cuối. UID mặc định provisioned asg-prometheus xuất hiện trong 3 dashboard, UID còn lại trong 1 dashboard theo tìm kiếm chuỗi JSON. Chưa chứng minh dashboard trùng hay truy vấn bị cộng đôi. Kiểm tra biến, quyền và tham chiếu trước khi dọn ở P1.6.
- Prometheus có 0 rule group. Không thấy CloudWatch metric alarm gắn trực tiếp hai dimension tài nguyên, Route 53 health check khớp FQDN hoặc Synthetics canary tại vùng đang kiểm tra. Chưa loại trừ giám sát bên thứ ba. 01.8 dùng **Not configured** đến khi có rule.
- 100/100 dòng cuối security.v2.json.log có đủ timestamp, reason, action, status, route_class. Log còn có request_id. Chỉ chuyển 5 trường cho phép sau khi lọc tại nguồn, giới hạn sự kiện cuối và loại dòng sai schema. Chưa có datasource log. P1.2b cần thử rotation, khử trùng khi đọc lại, chi phí và thời hạn lưu.

## Đề xuất theo thứ tự triển khai

| Trang | Nguồn ưu tiên | Cách nghiệm thu |
|---|---|---|
| 01.1 | Probe HTTPS độc lập ngoài EC2 mỗi 60 giây. Dùng dịch vụ ngoài có lịch sử và cảnh báo độc lập hoặc Blackbox Exporter ở máy khác với bộ thu độc lập | Kiểm tra TLS, 200 và title trên /, ghi thời gian, tuổi mẫu. Thử sai nội dung và mất kết nối ở local. Không mở Prometheus công khai |
| 01.2, 04.1, 05.1, 05.6–7 | Một collector host lấy kết quả health, timestamp, RestartCount, start time và cgroup CPU/RAM cho 6 service. Xuất file tổng hợp nguyên tử qua textfile của Node Exporter. Đọc status/model_version ML nội bộ, đối chiếu DB/cache từ health sẵn có | Đối chiếu stats/inspect và health cùng thời điểm. Dùng danh sách service cố định. Kiểm thử stale, restart và recreate. Không chuyển output thô, biến môi trường hoặc socket Docker vào Grafana/Prometheus |
| 05.2–5 | Node Exporter trên host, chu kỳ 30 giây, chỉ thu CPU, memory, filesystem, network và textfile cần thiết | So với free, df, ens5. Một root filesystem. Dùng CloudWatch để đối chiếu CPU 5 phút và credit, tránh hai đường CPU trùng nghĩa |
| 05.8 | Redis Exporter trong mạng nội bộ, chu kỳ 30 giây, chỉ số INFO, không quét key | So PING, memory, clients, errors. Kiểm tra bản exporter có số lần và tổng thời gian GET/SET. Tính tốc độ tăng thời gian chia tốc độ tăng số lệnh khi mẫu đủ và mẫu số dương |
| 05.9 | Grafana CloudWatch datasource truy vấn RDS trực tiếp mỗi 60 giây, dùng quyền đọc giới hạn và kiểm tra chi phí API | Khớp connections, IOPS và latency cùng khoảng UTC. Tách đơn vị, tránh gắn nhãn query latency. Chưa cần MySQL Exporter hoặc CloudWatch Exporter |

**Điều kiện trước khi bật** · Chọn nơi đặt probe độc lập. Đánh giá ảnh hưởng GET / lên traffic và ML vì website ít lượt truy cập. Giữ nguyên kiểm soát bảo mật. Không miễn kiểm tra theo User-Agent. Tách probe bằng nguồn xác thực được hoặc ghi rõ ảnh hưởng khi chưa tách. Số liệu ngoài EC2 phải còn truy cập được nếu máy ASG dừng.

Giới hạn quyền collector host, cố định trường được đọc và kiểm tra độ mới của file. Nếu không cho phép đọc Docker trên host, thử cAdvisor cho tài nguyên riêng và giải quyết nguồn restart/health trước khi nghiệm thu. Không cài cả hai để đo cùng mục. Chưa xác nhận quyền CloudWatch từ Grafana, chi phí hoặc nơi đặt probe. Mỗi bước chạy local trước, đo CPU, RAM, số series và dung lượng lưu trước/sau, kiểm tra mất nguồn hiện Unknown, thử rollback rồi mới đề nghị triển khai. Không thay đổi ASG-Benchmark.
