# P1.2.6 · Regression & Resource Overhead

Ngày 23/12/2026 · `codex/observability-p1` tại `0886dc6` · đối chứng main #15 `c7fd80b`.

## Phạm vi và quyết định

Có thể tiếp tục thiết kế dashboard P1.3 với trạng thái nguồn thiếu rõ ràng. Chưa bật overlay, timer hay datasource mới trên production. Chưa đủ bằng chứng để kết luận chi phí bằng 0, xác nhận SLO dưới tải đỉnh hoặc đưa kết quả lab vào ASG-Benchmark.

## EC2 đang phục vụ website

SSM chỉ đọc lúc 20:19:49 và 20:27:25 UTC+7. Máy t3.medium mới chạy khoảng 41 phút ở lần đầu. Đây là baseline main trước khi bật P1.2, không phải số đo sau triển khai.

| Chỉ số | Kết quả |
| --- | --- |
| Load 1/5/15 phút | 0,01 / 0,02 / 0,00 |
| CPU CloudWatch trong giờ gần nhất | 9 điểm, trung bình 3,38%, cao nhất 4,33%. 8 điểm CPUCreditBalance, thấp nhất 218,5. Cửa sổ chưa đầy đủ |
| RAM khả dụng | 2.895 rồi 2.885 MiB trên 3.832 MiB. Swap dùng 0 trên 4.095 MiB |
| Root và Docker | Chung filesystem, dùng 41%, còn 22,51 GiB. Prometheus dùng 1.064 KiB, log telemetry 230.917 byte |
| Prometheus Gateway | 120/120 scrape thành công trong 30 phút, 184 mẫu ở lần cuối, 189 head series, nginx_metric_errors_total = 0 |
| Hoạt động trong 30 phút | increase ước tính 5,01 request ứng dụng và 1,00 quyết định bảo mật |

| Container | CPU theo một core, ảnh chụp | Working set MiB | Giới hạn riêng MiB |
| --- | ---: | ---: | ---: |
| Gateway | 0,02% | 32,47 | — |
| Django | 0,04% | 138,90 | 512 |
| ML | 0,15% | 169,80 | 512 |
| Redis | 4,03% | 13,42 | 192 |
| Grafana | 0,16% | 297,30 | — |
| Prometheus | 0,01% | 86,34 | — |

Cả sáu có RestartCount = 0 và OOMKilled = false lúc kiểm tra. CPU tức thời không thể dùng để suy ra chi phí trung bình. Không cộng trực tiếp số Docker Desktop vào EC2 để dự báo dung lượng.

## Phương pháp

Docker Desktop Linux cgroup v2, 2 CPU, khoảng 3,83 GiB. Giữ các container có sẵn. Mỗi lượt khởi tạo một nhóm mới dùng chung loopback với network none, không publish cổng, volume tạm, không mount socket. Docker CLI trên máy chạy lab thực hiện inspect, exec và stats.

- A lấy nginx.conf và Lua từ main bằng git archive. B dùng cùng image với mã P1 hiện tại. C thêm các nguồn theo dõi, ML chỉ gọi /health. C dùng Prometheus riêng cho Node Exporter. Prometheus chính của benchmark không tham gia.
- Mỗi lượt nhắm 40 GET/s qua HTTPS keepalive, bỏ 40 lần làm nóng, đo 300 lần lặp một file tĩnh và 300 URL tĩnh mới qua backend giả chờ 5 ms. Mỗi GET đi kèm một Redis PING độc lập. Kiểm tra nội dung, mã HTTP, counter theo traffic, histogram cũ, lỗi metric và cặp timing mới. Backend giả chạy cùng cgroup với Gateway. Không mô phỏng Django, người dùng thật, inference hoặc toàn bộ tuyến bảo mật.
- C chạy collector 15 giây, Redis INFO 30 giây, scrape và đánh giá rule mỗi 15 giây. Đọc inspect sáu container lab và dùng tên tương ứng, số liệu cgroup giả lập cho kích thước scrape. Không coi giá trị này là tài nguyên thật. Đo tài nguyên riêng bằng Docker stats và cpu.stat. Node Exporter thấy môi trường Docker, không có ens5 của EC2.
- C ghi 500 dòng tổng hợp mỗi 15 giây, 118 dòng can thiệp dựa theo tỷ lệ mẫu P1.2.5. Đây là kiểm tra lượng log lớn hơn lưu lượng thực đã quan sát. Không dùng log thật. Số sự kiện lấy từ Loki bằng count_over_time, không dùng số dòng làm số cuộc tấn công.
- CPU trung bình tính theo một core từ chênh lệch usage_usec, gồm một phần chi phí exec. Loki dùng process_cpu_seconds_total. Working set lấy mẫu mỗi chu kỳ, có thể bỏ sót đỉnh. Chi phí Windows, daemon Docker, probe ngoài máy và truy vấn dashboard không nằm trong tổng của bốn container bổ sung. RDS dùng CloudWatch trực tiếp qua Grafana, không có exporter nền. Cần đo truy vấn khi P1.3 có panel.

## Hồi quy và độ trễ

[Hướng dẫn chạy lại](../../monitoring/regression/README.md). Sau A1/B1, lần khởi tạo C đầu dừng do lab inspect trước khi Prometheus được tạo. Đã sửa thứ tự, chạy C độc lập trong 331,4 giây rồi chạy B2/A2. Mỗi dòng là một lượt riêng. Đơn vị ms trừ cột CPU.

| Lượt | Static p95 | Proxy p50 | Proxy p95 | Proxy p99 | Redis PING p95 | CPU Gateway |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| A1 | 3,67 | 8,25 | 13,06 | 34,34 | 1,36 | 5,104% |
| B1 | 3,84 | 8,17 | 14,41 | 21,98 | 2,41 | 4,686% |
| C1 | 8,00 | 8,41 | 27,66 | 41,74 | 5,09 | — |
| C2 | 1,76 | 8,04 | 9,07 | 11,45 | 0,53 | — |
| C3 | 1,65 | 8,00 | 8,93 | 12,25 | 0,48 | — |
| B2 | 2,66 | 8,31 | 13,64 | 19,96 | 2,11 | 4,858% |
| A2 | 4,29 | 8,22 | 13,65 | 18,86 | 2,57 | 4,917% |

4.200/4.200 phản hồi sau làm nóng có HTTP 200 và đúng nội dung, counter khớp, không lỗi metric. Gateway xuất 138 → 185 series và 10.977 → 14.616–14.617 byte ở A/B, tăng khoảng 33% kích thước mỗi scrape trong fixture. Trung bình CPU Gateway A 5,011%, B 4,772%. Chưa đủ số lượt để khẳng định cải thiện. P95 proxy B1 tăng 1,34 ms so với A1, B2 gần bằng A2. C1 có dao động đồng thời trên cả ba đường đo. Chưa xác định nguyên nhân. Cần lặp cold start và steady state trên staging trước khi chốt ngân sách latency.

Probe website riêng đạt 20/20 lần qua TLS loopback, 11 series, CPU luồng client trung bình 28,91 ms/lần trên Windows với HTML 27.015 byte. Chi phí khởi động Python, DNS và xử lý trên website chưa được đo. Reader UID/GID 101 khôi phục checkpoint qua các tiến trình Linux độc lập, nhận file thay thế mode 0640 và báo possible_gap khi inode đổi trong lúc dừng. Không đảm bảo khôi phục các dòng còn sót trên inode cũ.

Chạy lại riêng --quick sau khi siết kiểm tra hai histogram và số scrape. Thêm 1.200/1.200 phản hồi đúng, 236/236 sự kiện, 5/5 scrape. P95 proxy 16,51 rồi 8,71 ms. Lượt đầu tiếp tục cao hơn lượt sau. Phép thử ngắn 39,1 giây không kiểm tra rate Redis 5 phút và không gộp vào bảng trên.

## Chi phí các nguồn trong C

| Thành phần mới | CPU trung bình, % một core | Working set lớn nhất lấy mẫu, MiB |
| --- | ---: | ---: |
| Node Exporter | 0,070 | 7,06 |
| Prometheus riêng | 0,164 | 46,38 |
| Reader | 0,077 | 15,17 |
| Loki | 1,104 | 54,31 |
| Tổng | 1,415 | 122,92 |

Tổng RAM là tổng các đỉnh lấy mẫu riêng lẻ. RSS tiến trình Loki cuối kỳ khoảng 125,7 MiB, cao hơn working set do cách tính bộ nhớ khác nhau. Không đặt giới hạn RAM bằng working set đã đo. Working set Loki tăng từ 30,07 MiB khi bắt đầu lên khoảng 54 MiB, cần theo dõi dài hơn. Giới hạn cấu hình cho Loki và reader cộng lại là 448 MiB và 0,75 core.

- Sau 22 chu kỳ, Loki nhận 2.596/2.596 sự kiện kỳ vọng từ 11.000 dòng. Dung lượng volume Loki 100 → 512 KiB, Prometheus 40 → 88 KiB. Chưa bao gồm đầy đủ index, nén, retention hay chi phí sau khởi động lại. Không ngoại suy tuyến tính.
- 24/24 scrape thành công kể cả giai đoạn khởi động. Tối đa 67,9 ms trên timeout 5 giây, 180 mẫu lần cuối, 236 head series, không lỗi textfile và rule khi kết thúc. Redis commands_per_second xuất hiện sau cửa sổ 5 phút.
- Thời gian trung bình / cao nhất, ms. Inspect và ghi file 105,5 / 141 (22 lần), GET ML health 25,9 / 48,8 (22 lần), Redis INFO và ghi file 159,1 / 218 (11 lần). Đây là thời gian trôi qua có cả chi phí gọi CLI cho inspect và Redis.
- Trong C, Gateway, Redis và ML lần lượt đạt đỉnh lấy mẫu 27,17 / 5,12 / 102,10 MiB và trung bình 0,870 / 0,692 / 0,241% một core. C có thời gian nhàn rỗi giữa các lượt, không so CPU trung bình này với A và B chạy liên tục.

## Kiểm thử đã chạy

- 280 ca Python qua kiểm tra, tính mỗi ca một lần. Gồm 54 ca health/RDS/events, 136 ca offline thuộc test_monitoring*, test_waf_live_contract và test_security_load_review_contract, 37 ca gateway fault helpers/wiring và 53 ca log rotation. Ca rename bị bỏ qua trên Windows đã chạy cùng toàn bộ 15 ca events trên Linux.
- 61 ca Lua qua kiểm tra. Gồm 17 ca ML window/cache, 26 ca terminal decision, 11 ca log privacy và 7 ca adaptive policy. Đã kiểm tra off, shadow, enforce, fallback và ưu tiên của chính sách bắt buộc.
- Smoke OpenResty kiểm tra lỗi telemetry. Fixture ML cục bộ ghi nhận một predict thành công, một timeout và không lỗi metric. Redis INFO khớp 19 series. Docker inspect và Node Exporter đọc được textfile. Promtool kiểm tra 26 rule và ba bộ dữ liệu thử.
- Grafana generator --check đạt. Grafana 12.0.2 giữ Prometheus mặc định, fixture CloudWatch nhận một GetMetricData cho 5 metric và 2 biểu thức. Loki/Grafana trả đúng 50 sự kiện gần nhất từ 55 sự kiện cùng giây với 5 trường cho phép. Chưa cấu hình alert.

## ASG-Benchmark

Git diff từ c7fd80b cho tests/benchmark, ml, docker-compose* và prometheus trống. Chạy `python -B tests/benchmark/harness/monitoring_contract.py` riêng vẫn dừng ở `monitor_source_changed:docker-compose.benchmark.yml`. Cả main và P1 có SHA-256 chuẩn hóa LF bắt đầu 39fc8729, trong khi checkpoint a9db30f yêu cầu 9b788c47. Commit bc6e9cc thêm hai dòng chú thích và hai dòng trống. So sánh bằng yaml.safe_load cho kết quả bằng nhau. Fingerprint Prometheus và script k6 khớp. Giữ nguyên chốt kiểm tra và bằng chứng lịch sử. Cần xử lý bằng thay đổi benchmark riêng được review trước khi chạy WP4. Không sử dụng kết quả lab thay thế phép thử OFF/ON chuẩn.

## Điều kiện trước khi bật trên máy thử

1. Giữ probe ngoài máy và tắt khi chạy ASG-Benchmark. GET / mỗi phút sẽ thêm 30 request trên nền khoảng 5 request/30 phút, chiếm gần 86% tổng nếu traffic giữ nguyên. Probe đi qua chính sách thật và có thể ảnh hưởng ML. Không miễn kiểm tra theo User-Agent.
2. UID 101 đọc được log đang hoạt động trên EC2. Thư mục là 1000:1000 mode 0775, file 0:0 mode 0644. [Script rotation](../../scripts/log_rotation/rotate_gateway_logs.py) yêu cầu thư mục 0:101 mode 0750 và file 101:101 mode 0640. Preflight hiện sẽ từ chối. Cần kiểm tra cả audit và quy trình tạo file khi redeploy trên staging. Không tự đổi quyền hoặc xoay log đang phục vụ.
3. Docker và logrotate.timer được enable. Gateway, Grafana và Prometheus dùng unless-stopped. Điều này chưa xác minh rotation riêng của ASG hay phục hồi qua reboot. Kiểm tra trên staging với checkpoint bền vững khi reader dừng, USR1, thay inode, reboot máy và rollback Jenkins. Xử lý possible_gap, kiểm tra số lượng sự kiện, không đọc bù audit. Overlay chưa được Jenkins quản lý, có nguy cơ bị remove-orphans.
4. Trên máy tương đương EC2, đo baseline cùng tải rồi thêm lần lượt Node Exporter, services, Redis, Prometheus riêng và Loki. Theo dõi tối thiểu một chu kỳ retention 72 giờ của Loki gồm WAL, compaction, CPU credit, I/O và dung lượng chung. Chốt trần lưu trữ, hạn mức CPU/RAM và SLO trước CD. Dừng thử nghiệm nếu có OOM, restart ngoài dự kiến, lỗi rule, mất scrape, chênh quyết định hoặc mất dữ liệu. Tắt riêng nguồn mới và giữ nguyên target benchmark.
