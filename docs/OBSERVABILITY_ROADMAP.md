# Kế hoạch triển khai Prometheus và Grafana cho ASG

**Trạng thái** · Đã kiểm tra [P0.0 trên EC2 sau main #14](observability/EC2_BASELINE_2026-12-23_main-14.md) tại `main@8bdb858`. P0.1–P0.3 đã triển khai và kiểm thử local. Chưa deploy hoặc nghiệm thu P0.4 trên EC2. P0–P2 bên dưới là độ ưu tiên của công việc monitoring, độc lập với các giai đoạn nghiên cứu đã nghiệm thu.

Mục tiêu đầu tiên là biết website có phục vụ được người dùng, số liệu có đáng tin và ML có gặp lỗi thật hay không. Giữ nguyên chính sách xử lý request, ML_MODE và model trong các đợt thay đổi telemetry.

## 1. Thứ tự triển khai

| Đợt | Phụ trách đề xuất | Đầu ra bắt buộc trước khi chuyển đợt |
|---|---|---|
| P0.0 · EC2 trước thay đổi | Vận hành | Biên bản baseline, tình trạng dữ liệu và danh sách giả thuyết đã kiểm chứng |
| P0.1 · Traffic | Gateway | Phân loại HTTP, histogram tương ứng và đối soát với counter cũ |
| P0.2 · ML | Gateway + ML | Phân biệt cache, kết quả đánh giá, lỗi gọi dịch vụ và hành động cuối |
| P0.3 · PromQL | Monitoring | Sửa 3 dashboard hiện có, tách panel bảo mật, kiểm thử reset và mất dữ liệu |
| P0.4 · Nghiệm thu EC2 | Vận hành + QA | So sánh trước và sau CD, ghi rõ giới hạn còn lại |
| P1 · Năm dashboard | Monitoring + Backend | Bổ sung nguồn dữ liệu còn thiếu, chuyển đổi dashboard, kiểm thử điều hướng |
| P2 · Vận hành dài hạn | Vận hành | Cảnh báo, hướng dẫn xử lý, kiểm tra chi phí và diễn tập khôi phục |

## 2. P0.0 — Kiểm tra EC2 trước mọi thay đổi

### 2.1 Xác nhận đúng môi trường

1. Dùng phiên quản trị EC2 hoặc tunnel riêng đã được cấu hình cho ASG. Compose production bind Prometheus và Grafana vào loopback. Giữ nguyên phạm vi truy cập. Nếu chưa có kết nối, ghi trạng thái **chưa xác minh**, không dùng số local thay thế.
2. Ghi giờ UTC và UTC+7, mã Jenkins build, SHA triển khai, thời điểm CD hoàn tất, image digest, thời điểm khởi động và restart count từng container. Đối chiếu với `git rev-parse HEAD`, `docker compose ps` và thông tin release. Chỉ lấy các trường cần thiết.
3. Kiểm tra mount và cấu hình thực tế của Prometheus, Grafana, Gateway. Đối chiếu datasource UID, folder, UID và phiên bản dashboard. Hồ sơ [P1](P1_PRODUCTION_ACCEPTANCE_2026-12-08.md) từng ghi nhận import thủ công. Kiểm tra cả bản import cũ lẫn bản provision trong `grafana/dashboards/` trước khi kết luận có trùng.
4. Chọn cùng mốc kết thúc tuyệt đối cho các truy vấn. Dùng 30 phút gần nhất để chẩn đoán, 6 giờ để so với ảnh và 24 giờ để tìm restart nếu còn dữ liệu. Tách phần trước và sau CD. Không restart, reload, chạy benchmark hay tạo traffic thử trong lúc lấy baseline.

### 2.2 Kiểm tra trực tiếp bằng Prometheus

Mở Targets và chạy các truy vấn sau ở chế độ Instant tại cùng mốc T. Kiểm tra cả danh sách endpoint thực tế giữa các job để phát hiện cùng một endpoint bị scrape nhiều lần. Một dashboard xuất hiện hai lần trong Grafana không tự làm tăng counter.

~~~promql
count by (job, instance) (up)
up{job="adaptive_security_gateway"}
time() - timestamp(up{job="adaptive_security_gateway"})
sum by (job, instance) (resets(nginx_http_requests_total[6h]))
sum by (job, instance, status) (increase(nginx_http_requests_total[30m]))
sum by (action, reason) (increase(nginx_security_decisions_total{job="adaptive_security_gateway"}[6h]))
sum by (mode, outcome, fallback) (increase(nginx_ml_decisions_total{job="adaptive_security_gateway"}[6h]))
~~~

Kỳ vọng theo [cấu hình](../prometheus/prometheus.yml) là một target Gateway, chu kỳ 15 giây, timeout 5 giây. Xem thêm lỗi scrape, khoảng trống, sample cuối của từng họ metric và biểu đồ `up` suốt khoảng khảo sát. `up=1` chỉ xác nhận scrape. Nếu sai target, dữ liệu cũ hoặc scrape gián đoạn, khắc phục đường thu thập trước khi so số.

### 2.3 Ba câu hỏi phải trả lời bằng bằng chứng

| Câu hỏi | Cách đối chiếu | Khi thiếu bằng chứng |
|---|---|---|
| 0,116 req/s đến từ đâu? | Kiểm tra interval đang chạy. 30 phút lý tưởng có khoảng 120 scrape và 90 healthcheck Docker. So với lượt HTTP theo nhóm endpoint trong log nếu có, cộng riêng các probe Jenkins và nguồn khác. | Metric cũ chỉ có status. Không trừ cố định 0,1167 và không suy ra số người dùng. Xác minh bằng P0.1. |
| Hai ô cùng hiển thị 4 có trùng sự kiện? | So bảng action × reason tại T với truy vấn gốc từng panel, sau đó so mức tăng cùng khoảng. Đối chiếu log quyết định cuối đã tổng hợp nếu có. | Chỉ kết luận chồng lấn tập thống kê. Không cộng hai ô, không suy ra danh tính từng request từ Prometheus. |
| 4 fallback có phải 4 lần mất dịch vụ? | So thời điểm khởi động, log tổng hợp ML_ADAPTIVE theo reason, health ML, lỗi client, số lần gọi và kết quả /predict. Kiểm tra có verdict hợp lệ sau lần miss đầu hay không. | Ghi “chưa xác định” nếu chỉ có lý do gộp hoặc thiếu log. Thực hiện P0.2 rồi đo lại. |

Lưu biên bản tại `docs/observability/EC2_BASELINE_<ngày>_<build>.md` khi có dữ liệu. Mỗi dòng ghi khoảng đo, nguồn, truy vấn, giá trị, giới hạn, kết luận và việc tiếp theo. Chỉ lưu tổng hợp, không đưa log thô, IP, thông tin đăng nhập hay biến môi trường vào Git.

## 3. Xử lý P0

### P0.1 — Tách traffic và latency

**Quy ước đã triển khai** · Phân nhóm theo cổng nhận request và `$uri` đã chuẩn hóa, bỏ query string. Cấu hình hiện không rewrite đường dẫn. Cập nhật map và bài kiểm thử cùng lúc nếu thay đổi listener, location hoặc thêm internal redirect.

| Nhãn | Phạm vi |
|---|---|
| metrics | Cổng 9145, prefix /metrics theo location hiện tại |
| health | Cổng 80 hoặc 443, đúng /health/ |
| application | Các đường dẫn web còn lại trên 80/443 ngoài ACME HTTP, gồm redirect, static, media, request bị chặn và HTTP lỗi |
| other | ACME challenge trên HTTP, đường dẫn khác trên 9145 và trường hợp còn lại |

Chạy `python nginx/tests/check_http_traffic.py` với image local `adaptive-security-gateway:local` hoặc đặt `ASG_TEST_GATEWAY_IMAGE`. Container không mở port, dùng backend giả lập và Redis không khả dụng. [Test](../../nginx/tests/check_http_traffic.py) đối soát từng status và từng bucket, count, sum. Snapshot chỉ có probe ghi 2 health + 1 metrics. Snapshot hỗn hợp ghi 6 application + 2 health + 2 metrics + 2 other. Lượt lấy snapshot được ghi ở log phase sau khi phản hồi, nên xuất hiện trong lần đọc tiếp theo. Bucket hữu hạn chưa có quan sát có thể chưa được xuất. Không tự điền 0 khi mất scrape.

Truy vấn kiểm tra sau triển khai, lần lượt cho lưu lượng từng nhóm và p95 của riêng ứng dụng tính bằng giây.

~~~promql
sum by (traffic_class) (rate(asg_http_requests_total{job="adaptive_security_gateway"}[5m]))
histogram_quantile(0.95, sum by (le) (rate(asg_http_request_duration_seconds_bucket{job="adaptive_security_gateway",traffic_class="application"}[5m])))
~~~

So sánh hai họ metric tại các mốc ổn định sau khi worker đồng bộ. Không cộng hai họ với nhau. Nếu Gateway reload giữ shared dict, dùng delta trên cùng khoảng sau khi metric mới hoạt động. Việc đổi dashboard và kiểm tra chi phí thực tế trên EC2 còn chờ P0.3–P0.4.

- Trong [nginx.conf](../nginx/nginx.conf), giữ nguyên `nginx_http_requests_total{status}` và histogram cũ để đối soát và duy trì tương thích benchmark. Bổ sung `asg_http_requests_total{traffic_class,status}` và `asg_http_request_duration_seconds_bucket{traffic_class,le}`. Dùng cùng điểm ghi nhận cuối request và cùng bucket thời gian trong đợt đầu.
- Gán đúng một nhóm cho mỗi request theo listener, location và đường dẫn gốc đã chuẩn hóa. Dùng `metrics` cho endpoint thu thập, `health` cho health endpoint, `application` cho traffic ứng dụng và `other` cho phần còn lại. Ghi rõ health có thể gồm cả probe bên ngoài. Traffic ứng dụng có thể gồm bot, tài nguyên tĩnh và dịch vụ nội bộ.
- Kiểm tra HTTP, HTTPS, redirect, query string, route không tồn tại, static và proxy. Không bỏ qua các bước ghi log, đánh giá hoặc xử lý bảo mật vì phân nhóm monitoring.
- Nghiệm thu local bằng lượng request đã biết sau khi khởi tạo counter. Tổng delta các nhóm bằng delta cũ theo status trên cùng hai snapshot ổn định. Histogram count khớp số request được đo. Chỉ chạy probe nội bộ thì nhóm ứng dụng không tăng. Kiểm tra thêm bộ nhớ shared dict và số series.

### P0.2 — Giải thích và xử lý fallback

[Hook](../nginx/lua/ml_adaptive_hook.lua) đọc verdict đã cache trước khi lập lịch dự đoán qua [client](../nginx/lua/ml_inference_client.lua). Một lần dự đoán có thể phục vụ nhiều request. Request bị luật chặn sớm có thể chưa đi qua hook.

| Điểm đo | Đơn vị | Ý nghĩa |
|---|---|---|
| `asg_ml_cache_lookups_total{result}` | Lượt đọc | hit, miss, invalid |
| `asg_ml_refresh_total{result}` | Lượt lập lịch | scheduled, schedule_error, skipped theo quy ước cố định |
| `asg_ml_predict_total{result}` | Lần gọi HTTP hoàn tất | success, timeout, transport_error, http_error, invalid_response, abstention |
| `asg_ml_predict_duration_seconds` | Giây mỗi lần gọi | Đo tại client, tránh tính lặp latency từ verdict được dùng lại |
| `asg_ml_fallback_total{mode,reason}` | Lượt đánh giá dự phòng | no_verdict, invalid_cache, invalid_verdict, abstention, previous_timeout, previous_transport_error, previous_http_error, previous_invalid_response, previous_client_error, other |
| `asg_ml_refresh_errors_total{stage}` | Lỗi xử lý ngoài kết quả HTTP | client, encode, error_write, verdict_write, verdict_encode, callback |
| `nginx_ml_decisions_total` | Lượt hook ghi outcome | Giữ để đối soát, phân theo mode và outcome |

**Cách đọc** · Cache hit gồm cả verdict abstention, khi model chủ động không kết luận. Một cache miss không cho biết khóa chưa từng tồn tại hay đã hết TTL. Nhãn `previous_*` cho biết lần đánh giá thiếu verdict có dấu vết lỗi còn lưu từ lần refresh trước. Một timeout có thể đi kèm nhiều lượt fallback, hoặc không có fallback nếu còn verdict hợp lệ. Không cộng hai chỉ số. Ở mode off, hook thoát trước khi đọc cache. Các lỗi client trước lúc gửi HTTP không thuộc số lần gọi HTTP hoàn tất.

Đếm lỗi gọi HTTP bằng nhóm `timeout|transport_error|http_error|invalid_response`. Theo dõi abstention riêng. Histogram mới đo thời gian từ lúc client gọi đến khi xử lý kết quả, gồm cả lỗi. Histogram cũ tiếp tục ghi latency có trong verdict được dùng, có thể lặp. Các series chỉ xuất hiện khi có quan sát. Không suy ra số 0 từ series vắng mặt.

**Kiểm thử local** · [Bộ test Lua](../nginx/tests/test_ml_window_and_cache.lua) chạy cùng CI. [Test OpenResty](../nginx/tests/check_ml_telemetry.sh) chạy bằng lệnh PowerShell dưới đây. Fixture tạo một timeout có chủ đích. Kỳ vọng 4 lượt đọc (3 miss, 1 hit), 2 lần gọi (1 success, 1 timeout), 3 fallback (2 no_verdict, 1 previous_timeout) và 0 lỗi exporter.

~~~powershell
docker run --rm --pull never --network none -v "$PWD/nginx/lua:/test-lua:ro" -v "$PWD/nginx/tests/check_ml_telemetry.sh:/check.sh:ro" --entrypoint sh adaptive-security-gateway:local /check.sh
~~~

- Đối chiếu [adaptive_policy.lua](../nginx/lua/adaptive_policy.lua) với logic thực thi. Tách lỗi lập lịch, ghi cache thất bại và lỗi inference. Không gán lỗi refresh trước đó cho mọi request sau đó. Không đổi timeout, TTL hoặc enforcement chỉ vì nhìn thấy fallback.
- Nếu có lỗi thật, xác định thành phần lỗi và sửa riêng theo nguyên nhân đã tái hiện. Nếu chỉ là cache lạnh, sửa nhãn và chỉ số, theo dõi tỷ lệ sau khi cache ấm. Nếu chưa đủ mẫu, ghi số mẫu và tiếp tục quan sát.
- Kiểm thử local bằng stub cho cache lạnh → cache hit, verdict lỗi, timeout có và không có cache hợp lệ, timer lỗi, mode off/shadow/enforce. Xác nhận shadow không làm thay đổi HTTP. Đối chiếu số callback và số lần dùng cache độc lập.
- Tỷ lệ fallback = lượt fallback / tổng outcome cùng mode. Tỷ lệ lỗi dịch vụ dùng số lần gọi thực tế làm mẫu số. Mẫu số bằng 0 hiển thị “Chưa có lượt đánh giá” hoặc “Chưa gọi ML”.

### P0.3 — Chuẩn hóa PromQL và sửa ngay các panel dễ hiểu sai

**Bản local** · Giữ UID và tên file của ba trang provision. Dùng số 01, 03, 04 theo kế hoạch năm trang P1. Chưa thay đổi bản import thủ công, datasource cũ hoặc lưu trữ production.

| Trang | Đọc số liệu |
|---|---|
| 01 · Tổng quan Gateway | Tách application, metrics, health, other. Tỷ lệ 403 và 429 dùng riêng mẫu số application. Đối soát HTTP cũ với tổng bốn nhóm. |
| 03 · Quyết định bảo mật | Tổng can thiệp gồm block, limit, reject. Unavailable tách riêng. Các nhóm lý do chỉ phân loại lại cùng quyết định. Ô block tích lũy ở cuối trang phục vụ đối chiếu từ khi khởi tạo counter. |
| 04 · ML và Adaptive | Phân biệt mode cuối khoảng qua `asg_ml_mode` (0 off, 1 shadow, 2 enforce), cache, fallback, refresh, kết quả gọi predict và thời gian tại client. Timeout nằm trong tổng lỗi predict. |

**Cách xử lý counter** · Khi khởi tạo worker, tăng thêm 0 cho các cặp action/reason hữu hạn, mã HTTP phổ biến trên metric phân nhóm và chuỗi ML của mode hiện hành. Cách này giữ số liệu qua reload nếu shared dict còn tồn tại. Không tạo mẫu giả cho histogram. Số series tăng, cần kiểm tra chi phí sau CD. Các mã HTTP ít gặp, histogram, chuỗi chưa scrape trước sự kiện và dữ liệu cũ vẫn có thể mất phần tăng đầu. Độ phủ scrape đo khả năng lấy dữ liệu của Gateway, không bảo đảm từng metric đã tồn tại suốt khoảng chọn. Trạng thái scrape cũ hơn 45 giây bị ẩn. Khi scrape thất bại, các chỉ số nghiệp vụ tại mốc đó để trống.

Ô “chuỗi mới thiếu mốc 0” đếm chuỗi quyết định còn hiện diện cuối khoảng, vắng ở đầu và có giá trị nhỏ nhất dương. Đây là dấu hiệu cần kiểm tra log. Không tự cộng giá trị đầu vì có thể gồm cả sự kiện trước khoảng đo. Không thể sửa ngược bốn sự kiện lịch sử chỉ với PromQL.

**Bảo trì** · Sửa [generate.py](../grafana/generate.py) rồi chạy `python -B grafana/generate.py` và commit cả JSON. Jenkins kiểm tra bằng `python3 -B grafana/generate.py --check`. Chạy riêng `python -B grafana/test_promql.py` với image local `prom/prometheus:v3.4.2` để kiểm tra cú pháp và fixture bằng promtool. Đã chạy 77 truy vấn và 12 kịch bản, gồm cửa sổ 30 phút, 6 giờ, 24 giờ, reset, series muộn và mất scrape. Grafana 12.0.2 local đã nhận đủ 18, 27 và 30 panel, gồm cả ba ô hướng dẫn. Đã kiểm tra qua API. Cần xác minh hiển thị trình duyệt và số liệu production trong P0.4.

1. Mặc định 6 giờ, tự làm mới 30 giây, cùng timezone và khoảng thời gian khi chuyển trang. Cấu hình datasource theo scrape thực tế. Stat tổng trong khoảng dùng Instant tại cuối khoảng. Đồ thị tốc độ dùng cùng cửa sổ 5 phút, ưu tiên lượt/phút khi traffic thấp.
2. Áp dụng `increase` hoặc `rate` cho từng series trước khi cộng. Counter thô chỉ dành cho chẩn đoán từ lần reset. `increase` có ngoại suy và có thể bỏ sót sự kiện đầu tiên của series mới. Dùng log tổng hợp cho kiểm đếm chính xác nếu nguồn đầy đủ.
3. Phân biệt số 0 có quan sát, chưa phát sinh series, không đủ mẫu, mất scrape và ML tắt. Bỏ `or vector(0)` vô điều kiện. Hiển thị độ phủ dữ liệu và số mẫu bên cạnh phân vị. Không hiển thị tỷ lệ 0% khi mẫu số bằng 0.
4. Tách block, limit, reject và unavailable theo [security_terminal.lua](../nginx/lua/security_terminal.lua). Tách 403, 429, 503 theo HTTP ở trang hiệu năng. Đổi tên “ML Outage Fallbacks” thành “Lượt dùng phương án dự phòng”. Panel Shadow phải lọc đúng mode.
5. **Bad Bot, Brute Force và IP Blacklist là ba panel Stat riêng**, kể cả trong bản sửa tạm dashboard hiện tại. Geo Block và XFF cũng độc lập. Dùng [danh sách reason](../nginx/lua/metrics_labels.lua) và cùng bộ lọc action. Không tính các nhóm này như số cuộc tấn công duy nhất.

~~~promql
# Bad Bot
sum(increase(nginx_security_decisions_total{job="adaptive_security_gateway",action=~"block|limit|reject",reason=~"bad_bot_scanner|bad_bot_headless"}[$__range]))
# Brute Force
sum(increase(nginx_security_decisions_total{job="adaptive_security_gateway",action=~"block|limit|reject",reason="brute_force_attack"}[$__range]))
# IP Blacklist
sum(increase(nginx_security_decisions_total{job="adaptive_security_gateway",action=~"block|limit|reject",reason=~"ip_blacklist(_manual|_auto|_cached)?"}[$__range]))
~~~

Mỗi panel có mô tả tiếng Việt về đơn vị, phạm vi, nguồn, mẫu số, cách đọc khi thiếu dữ liệu và liên kết tới trang chi tiết. Kiểm thử fixture đã có mốc 0 gồm 3 scanner + 1 geo. Kỳ vọng tổng block 4, Bad Bot 3, Geo Block 1. Brute Force và IP Blacklist chỉ hiện 0 nếu có chuỗi đủ mẫu xác nhận. Thêm fixture riêng cho từng biến thể blacklist, brute force, XFF và trường hợp có nhiều tín hiệu nhưng chỉ một reason cuối.

### P0.4 — Điều kiện chuyển sang P1

- Chạy lại mục 2 sau CD tại cùng độ dài cửa sổ, so các nhóm cùng thời điểm. Không so trực tiếp tổng hai khoảng có lượng truy cập khác nhau. Ghi mốc bắt đầu metric mới, không dựng lịch sử giả.
- Không còn scrape trùng ngoài dự kiến. Traffic kiểm tra được tách khỏi số liệu ứng dụng. Có phân biệt thiếu verdict và lỗi gọi ML. Mọi lỗi vận hành đã xác nhận phải có kết quả xử lý và kiểm tra lại.
- Kiểm tra dashboard với 30 phút, 6 giờ và 24 giờ, bao gồm dữ liệu thưa. Test restart, mất scrape và lỗi dịch vụ ở local. Nếu production thiếu mẫu, ghi rõ mục chưa xác minh và lịch đo lại, không đánh dấu đạt toàn bộ.

## 4. P1 — Thiết kế năm dashboard

| Trang và câu hỏi | Hàng đầu | Chi tiết và điều hướng | Phụ thuộc mới |
|---|---|---|---|
| 01 · Tổng quan — Website có phục vụ được không? | Probe web, scrape, request ứng dụng, 5xx, p95, quyết định chặn | Tóm tắt trạng thái từng dịch vụ, thời điểm CD, liên kết 02–05 | Probe bên ngoài có kiểm soát, health từng dịch vụ |
| 02 · Traffic và hiệu năng — Chậm ở đâu? | Lượt ứng dụng, health, metrics, other | Status, method, nhóm route, p50/p95/p99 Gateway và upstream, byte vào/ra, kết nối | Phân nhóm P0.1, đo upstream và kết nối. Phân biệt request và lần thử upstream |
| 03 · Bảo mật — Gateway can thiệp vì sao? | Block, limit, reject, unavailable | Các panel nguyên nhân riêng, action × reason, risk p50/p95 và số mẫu, bảng nguồn quyết định | Ghi nguồn quyết định cuối và tín hiệu riêng |
| 04 · ML và Adaptive — ML đóng góp gì? | Mode, model, health, lượt đánh giá, tỷ lệ fallback | Cache, lỗi predict, latency, IF score, shadow anomaly, hành động thực thi, mức bao phủ | P0.2 và đối chiếu rule/ML trên cùng request |
| 05 · Hạ tầng — Thành phần nào có vấn đề? | EC2 CPU, RAM, disk, container health, restart | Network, Redis, MySQL, Django, ML, tình trạng scrape, dung lượng Prometheus | Kiểm kê nguồn sẵn có, thêm exporter hoặc metrics dịch vụ theo nhu cầu |

### Quy tắc riêng cho trang 03 và 04

- Hàng nguyên nhân thứ nhất gồm **Bad Bot | Brute Force | IP Blacklist**. Mỗi ô có tổng và diễn biến riêng. Phân rã scanner/headless và manual/auto/cached ở bảng dưới.
- Hàng kế tiếp gồm Geo Block, XFF, SQLi, XSS, JWT, Rate Limit và nhóm còn lại. Hiển thị riêng lỗi inspection và unavailable. Dùng một ánh xạ duy nhất để không chồng nhóm. Mỗi quyết định cuối chỉ có một reason theo thứ tự ưu tiên. Số lần kích hoạt tín hiệu có thể nhiều hơn số quyết định.
- Bổ sung counter quyết định cuối có nguồn hữu hạn như rule, adaptive, inspection, fault, unknown. Xác minh nguồn tại điểm quyết định và status cuối. Không suy ra nguồn từ mã HTTP. Chỉ hiển thị “được cho qua” khi có số đo pass trực tiếp cùng phạm vi.
- Với ML, ghi bảng chéo kết quả rule và ML ngay trên cùng request đủ điều kiện, kèm số lượt chưa đánh giá. Không suy ra độ chính xác, false positive hoặc số tấn công thật khi thiếu nhãn chuẩn. Không chạy thêm inference trên request bị chặn chỉ để lấp biểu đồ.

### Nguồn và chi phí

Django cấu hình [MySQL](../docappsystem/docappsystem/settings.py). Xác minh vị trí DB trên EC2 trước khi chọn CloudWatch hoặc exporter phù hợp. Ưu tiên nguồn sẵn có. Chỉ thêm node exporter, nguồn container, Redis/MySQL exporter hoặc probe khi đã xác định quyền, chi phí và nhu cầu. Kiểm tra bên ngoài cần điểm đo bên ngoài EC2. Khi chưa có nguồn, ghi rõ “Chưa cấu hình”.

Đo số series, thời gian scrape, lỗi ghi metric, CPU/RAM, tăng trưởng ổ đĩa và p95 trước/sau từng đợt. Chọn retention theo dung lượng thực tế. Dùng danh sách nhãn hữu hạn. Không dùng IP, user ID, request ID, URI thô, cache key hoặc chuỗi lỗi tự do làm label.

## 5. Kiểm thử, phát hành và quay lui

1. **PR 1** — Baseline đã lược bỏ thông tin nhạy cảm, định nghĩa metric và fixture. **PR 2** — HTTP và ML instrumentation kèm test. **PR 3** — Sửa PromQL và ba dashboard hiện tại. Nghiệm thu P0 trên EC2 trước khi chuyển sang năm trang.
2. **PR 4** — Nguồn mới và recording rules cho truy vấn lặp lại nếu cần. **PR 5** — Dashboard 01–05. Giữ UID và đường dẫn ba dashboard cũ khi đổi nội dung, thêm hai UID mới. Kiểm tra trùng UID với bản import trước CD. Không xóa bản thủ công hoặc volume khi chưa sao lưu và xác nhận chuyển đổi.
3. **CI/local** — Kiểm tra Lua, cấu hình Nginx, Compose, `promtool check config`, kiểm thử rules bằng fixture khi có, JSON và UID, datasource, truy vấn đã thay biến, [smoke monitoring](../nginx/tests/test_monitoring_live.sh) và tương thích benchmark. So sánh kết quả Grafana với Prometheus tại cùng T. Kiểm tra hiển thị tiếng Việt, đơn vị, tooltip và liên kết giữ time range.
4. **CD** — Theo luồng feature → develop → main → Jenkins. Lưu SHA, digest, cấu hình và dashboard có thể khôi phục trước CD. Kiểm tra nội dung mount thực tế sau checkout, reload cấu hình Prometheus khi cần, kiểm tra Grafana sau ít nhất một chu kỳ provision 30 giây. Xác minh health website, target, query và log provisioning. Kiểm tra ngay sau deploy, sau 30 phút và sau 24 giờ.
5. **Quay lui** — Nếu website suy giảm, quyết định bảo mật thay đổi, mất scrape hoặc dashboard chính hỏng, dừng đợt tiếp theo. Khôi phục bản dashboard/rules tương thích trước khi bỏ metric mới, khôi phục source và image đã biết tốt nếu cần, xác minh lại mục 2. Giữ dữ liệu Prometheus và Grafana. Không dựa riêng vào rollback image của Jenkins cho file bind mount.
6. **P2** — Bổ sung cảnh báo scrape mất, website probe lỗi, tăng 5xx, p95 bất thường, lỗi gọi ML kéo dài và thiếu tài nguyên. Chọn ngưỡng từ baseline có đủ mẫu, đặt thời gian duy trì và điều kiện phục hồi. Kiểm thử bằng dữ liệu giả lập trước khi bật gửi thông báo. Mỗi cảnh báo có người phụ trách, liên kết dashboard và hướng dẫn xử lý.

**Hoàn thành** khi năm dashboard có nguồn dữ liệu được xác minh hoặc giới hạn được ghi rõ, số liệu P0 đối soát được, ba panel Bad Bot / Brute Force / IP Blacklist độc lập, không còn dashboard trùng gây nhầm lẫn trong thư mục chính và có biên bản kiểm tra sau CD cùng kết quả diễn tập quay lui.
