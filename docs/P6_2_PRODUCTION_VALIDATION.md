# P6.2A và P6.2B · Nghiệm thu triển khai EC2

## P6.2B · Đạt kiểm tra kích hoạt Shadow Simulation

Ngày 29/12/2026 (UTC+7), người vận hành tạo lại riêng Gateway lúc 01:49:35. Từ 01:53:42 đến 01:54:21, kiểm tra SSM chỉ đọc xác nhận tag main #23 không đổi, Gateway, Django và ML healthy, restart 0. ML_MODE=shadow, ASG_ML_SHADOW_SIMULATION_ENABLED=true. Gateway 0,01% CPU và 11,39 MiB RAM, ML 0,15% và 89,44 MiB trước probe. Cache mới khởi tạo nên không so chi phí với mẫu trước.

Counter ban đầu chưa ghi nhận dự đoán. Một GET /health/ và 5 GET / qua HTTPS loopback cách nhau khoảng 0,5 giây đều trả 200. Chỉ 5 GET / vào hook. Đọc trực tiếp exporter lúc 01:53:58 và đối chiếu Prometheus sau scrape lúc 01:54:21.

| Chỉ số | Kết quả |
|---|---|
| Cache | 1 miss, 4 hit |
| Refresh | 3 scheduled, 2 skipped, 0 lỗi |
| Predict | 3 success, 0 lỗi, trung bình 22 ms |
| Mô phỏng | 4 allow, 1 fallback no_verdict, 0 throttle, 0 block |
| State | 2 processed, 2 duplicate_or_older, 1 fallback, 0 busy/stale |
| Tuổi verdict | 4 mẫu, tổng 3,075 s, trung bình 769 ms |
| Quyết định thực tế nguồn adaptive | 0, chuỗi tồn tại |
| Monitoring | up=1, ML mode=1, 0 alert active, Redis eviction và rejected connection đều 0 |

Inference bất đồng bộ. Ba lần dự đoán thành công không đòi hỏi ba lần processed trong cùng mẫu vì kết quả cần request sau để đọc. Hai lượt duplicate_or_older phù hợp với bỏ qua verdict đã xử lý hoặc cũ hơn. Không thấy lỗi Lua nghiêm trọng trong log đã lọc. Truy vấn transitions trả tập rỗng. Chưa xác nhận chuyển mức, chịu tải, độ chính xác hay hành vi dài hạn. Dùng counter từ lúc tạo lại, chưa đủ 15 phút cho cửa sổ riêng. Tiếp tục xem [PromQL](P6_2B_SHADOW_SIMULATION.md) khi có traffic tự nhiên.

SSM theo thứ tự baseline, GET và Prometheus
- `4100ea07-5238-4164-a4a0-7cad3f6f7065`
- `10986e80-20fe-4a58-8681-90dea7be2355`
- `540a3b72-c146-481b-b29b-52db682a500b`

## P6.2A · Trước kích hoạt

**Đạt kiểm tra triển khai và smoke ở Shadow** trong khoảng 01:40:10–01:41:29 ngày 29/12/2026 (UTC+7). Jenkins main #23, PR #56, HEAD EC2 `0e56c2b2a4557395a25ba96e23903a96b87e559c`. SSM chỉ đọc. Không thay đổi cấu hình, image hay container. Các GET phát sinh log, cache và metric bình thường.

- Gateway, Django, ML cùng revision với HEAD, tag `ci-main-23-0e56c2b2a455`, healthy, restart 0, uptime khoảng 17 phút. SHA-256 trong Gateway trùng với các blob Git hotfix d752af0 của adaptive_policy, ml_adaptive_hook, ml_inference_client, ml_telemetry, ml_verdict_order và ml_window_tracker.
- Shadow, simulation false, timeout 80 ms, refresh 1000 ms, hysteresis 2/4. HTTP và HTTPS /health/ đều 200 qua loopback. Trước probe, cache và prediction bằng 0. Ba GET / qua HTTPS cách nhau khoảng một giây trả 200. Tổng miss 1, hit 2, fallback no_verdict 1, scheduled 3, predict success 3. Prometheus sau scrape xác nhận success 3, lỗi prediction 0, lỗi refresh 0, quyết định nguồn adaptive 0. Chưa có chuỗi shadow_decisions khi cờ tắt.
- Prometheus target Gateway up, không có alert active tại lần đọc, Grafana database ok. Redis healthy, 1,31 MiB, eviction và rejected connections 0. RAM khả dụng 2639 MiB, đĩa dùng 51%. Gateway 0,02% CPU và 52,3 MiB, ML 0,16% và 89,4 MiB tại mẫu trước probe. Không thấy traceback, Lua thread abort, emerg hoặc crit trong docker logs Gateway 15 phút trước probe.
- SSM command ID lần lượt cho release, checksum, GET và xác nhận sau scrape
  - `f23a6e13-6288-4925-900d-e7c7e879ad17`
  - `0b117ddd-4205-4532-87c4-341b122d7771`
  - `9d752e9b-7c53-49ff-9865-0cc16ca31bb3`
  - `5b3db686-c03d-4f0b-a0a4-f4f51db7588f`

Đây là mẫu nhỏ cùng IP nội bộ. Kiểm chứng xử lý một lần và concurrency vẫn dựa trên [lab P6.2A](P6_2A_ADAPTIVE_ACCEPTANCE.md). Chưa đo tỷ lệ can thiệp nhầm, tải hay ENFORCE trên production.

## Bật P6.2B thủ công trên đúng main #23

Đã kích hoạt, không chạy lại. Lưu để tham chiếu và rollback cho main #23. Gateway đơn có thể gián đoạn và mất cache trong lúc tạo lại. Dùng Bash trên EC2 với quyền Docker và quyền đọc .env. Không dùng lại cho release khác.

```bash
base=/home/ubuntu/appointment-web
cd "$base/Adaptive-Security-Gateway" || exit 1
sha=$(git -c safe.directory="$PWD" rev-parse HEAD)
[ "$sha" = 0e56c2b2a4557395a25ba96e23903a96b87e559c ] || exit 1
export ASG_PROFILE_DIR="$base/observability/$sha"
export ASG_PROVISIONING_REV=$(git -c safe.directory="$PWD" rev-parse "$sha:grafana/provisioning")
export APP_IMAGE_TAG=ci-main-23-0e56c2b2a455 GW_IMAGE_TAG=ci-main-23-0e56c2b2a455 ML_IMAGE_TAG=ci-main-23-0e56c2b2a455
dc() {
  docker compose --env-file "$base/.env" -f docker-compose.yml -f monitoring/events/compose.yml -f monitoring/release/compose.yml -f /opt/asg-health/bridge.yml "$@"
}
```

Dùng `sudoedit /home/ubuntu/appointment-web/.env` để đặt duy nhất một dòng `ASG_ML_SHADOW_SIMULATION_ENABLED=true`, giữ `ML_MODE=shadow`. Không thay tag trong .env. Trong cùng shell chạy kiểm tra sau, chỉ tiếp tục nếu lệnh thành công.

```bash
unset ASG_ML_SHADOW_SIMULATION_ENABLED ML_MODE
dc config --format json | python3 -c 'import json,sys; g=json.load(sys.stdin)["services"]["gateway"]; e=g["environment"]; print(g["image"],e["ML_MODE"],e["ASG_ML_SHADOW_SIMULATION_ENABLED"])'
```

Phải thấy đúng image Gateway tag ci-main-23-0e56c2b2a455, shadow true. Nếu sai, dừng và khôi phục .env. Khi đúng, chạy riêng Gateway.

```bash
dc up -d --no-deps --no-build --pull never --force-recreate --wait gateway
docker inspect -f '{{.Config.Image}} {{.State.Health.Status}}' openresty_gateway
docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' openresty_gateway | grep -E '^(ML_MODE|ASG_ML_SHADOW_SIMULATION_ENABLED)='
for proto in http https; do curl -sS --max-time 5 --resolve asg-datn.duckdns.org:443:127.0.0.1 --resolve asg-datn.duckdns.org:80:127.0.0.1 -o /dev/null -w "$proto health %{http_code}\n" "$proto://asg-datn.duckdns.org/health/"; done
for i in 1 2 3; do curl -sS --max-time 5 --resolve asg-datn.duckdns.org:443:127.0.0.1 -o /dev/null -w "GET / %{http_code}\n" https://asg-datn.duckdns.org/; sleep 1; done
docker exec openresty_gateway sh -c 'wget -qO- http://127.0.0.1:9145/metrics' | grep -E '^asg_ml_(mode|cache_lookups|fallback|refresh|predict_total)' | grep -v ' 0$'
date -Is
```

Xác nhận healthy, đúng image, shadow true, HTTP 200. Đợi scrape mới. Đọc [truy vấn P6.2B](P6_2B_SHADOW_SIMULATION.md) với cửa sổ nằm sau lúc tạo lại. Kiểm tra thêm `sum(increase(asg_final_decisions_total{source="adaptive"}[15m]))` phải bằng 0 với target up. Phân biệt chuỗi thiếu với giá trị 0. Chờ lưu lượng hợp lệ nếu chưa có mẫu. Không cần kích thích block hay throttle trên production.

Rollback nếu health lỗi, có can thiệp Adaptive thật, tăng lỗi hoặc timeout kéo dài. Đặt cờ false trong .env, kiểm tra render shadow false và chạy lại các bước tạo Gateway, kiểm tra health và metric. Nếu đã có release mới thì dùng quy trình của release đó.
