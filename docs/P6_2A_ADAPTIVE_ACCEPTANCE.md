# P6.2A · Vòng đời dự đoán và quyết định Adaptive

**Phạm vi** — Nhánh `codex/adaptive-verdict-correctness`, lab Docker local. Đối chứng [P6.1](P6_1_RISK_ACCEPTANCE.md) tại `b7867de`, cùng Git tree với develop `0082fb1`. Model v3, Rate Guard 9/63, hysteresis 2/4, cooldown 2 dự đoán bình thường hoặc giảm một mức sau 60 giây nghỉ. TTL cache 120 giây, state 180 giây. Đã [nghiệm thu EC2](P6_2_PRODUCTION_VALIDATION.md) sau main #23.

## Lỗi và cách sửa

Hai ca hồi quy mới cùng thất bại trên mã gốc. Đọc cùng một kết quả nhiều lần có thể tăng mức can thiệp hoặc phục hồi quá nhanh. Kiểm thử mới yêu cầu một dự đoán bất thường đọc lại 100 lần vẫn chỉ tăng streak một lần, không kéo dài thời hạn state.

| Tình huống | Quy tắc trong bản sửa |
|---|---|
| Hai worker cùng ghi cửa sổ hoặc refresh | [Tracker](../nginx/lua/ml_window_tracker.lua) khóa từng nhóm cho thao tác đọc, sửa và ghi. Nếu bận khi ghi mẫu, đợi 1 ms tối đa 3 lần rồi bỏ mẫu nếu vẫn bận. |
| Bộ đếm bị mất hoặc đồng hồ lùi | [Client](../nginx/lua/ml_inference_client.lua) dùng thời điểm snapshot tính bằng ms làm thứ tự trong từng nhóm. Chấp nhận tối đa một dự đoán cho mỗi ms. Từ chối thời điểm cũ hoặc bằng mốc còn lưu. Không còn bộ đếm toàn cục. |
| Callback cũ về muộn | Phải khớp mốc đặt lịch gần nhất. Nếu mất mốc hoặc đã lên lịch lượt mới hơn, bỏ kết quả. Nếu khóa bận, thử ghi lại tối đa hai lần, không gọi HTTP lần nữa. |
| State mất trước verdict | [Hook](../nginx/lua/ml_adaptive_hook.lua) yêu cầu kiểm tra lại cache dưới khóa. Đánh dấu đã xử lý trước khi lưu state, giữ thời hạn còn lại. Mất state dẫn tới fallback cho verdict đã đánh dấu. |
| Lỗi ghi hoặc thiếu bộ nhớ | Dùng safe_add và safe_set để tránh đẩy dữ liệu đang sống ra khỏi cache. Ưu tiên không đếm hai lần. Một số dự đoán có thể bị bỏ qua khi ghi thất bại. |
| Đổi phiên bản model, thiếu metadata, timeout | [Policy](../nginx/lua/adaptive_policy.lua) bắt đầu streak mới khi đổi model, bỏ qua verdict thiếu thứ tự hoặc quá hạn trong ENFORCE. Timeout giữ kết quả còn hạn, không cộng streak lặp. |

Khi khóa đang bận, quyết định dùng state đã lưu, có thể chậm hơn một cập nhật đang diễn ra. Khóa chỉ áp dụng trong cùng instance. Shared dict được giữ qua graceful reload nếu tên và kích thước không đổi. Khởi động lại toàn bộ container tạo cache lạnh. Các dự đoán mới vẫn có thể dựa trên cửa sổ thời gian chồng lấn.

## Concurrency và vòng đời

[Chương trình Python](../tests/ml_integration/run_adaptive_workers.py) chạy [Lua](../tests/ml_integration/adaptive_workers.lua) trong OpenResty không mạng. Bốn worker có rào đồng bộ giữa các lượt, 80 dự đoán, mỗi worker đọc 25 lần mỗi lượt. Kết quả phiên đo chính:

- 8.000 lần xử lý gồm 80 lần cập nhật, 6.949 lần nhận ra kết quả đã xử lý và 971 lần gặp khóa bận. Đây là số lần đọc gặp tranh chấp, không phải 971 dự đoán bị mất.
- 80/80 lượt giành quyền refresh đúng một lần. 320/320 mẫu cửa sổ được giữ. Chuỗi mức 0, 1, 1, 2, 2, 1, 1, 0 lặp đúng 10 chu kỳ.
- State TTL rút ngắn còn 50 ms trong ca hết hạn. Sau 100 ms, verdict còn cache không khôi phục lại streak. Dict riêng 128 KiB đầy đã từ chối ghi mà giữ khóa dữ liệu đối chứng. Sau HUP, bốn worker mới đọc lại dự đoán 80 và giữ nguyên thời điểm state.

## Chi phí CPU

Mỗi cặp chạy trên cùng worker, đổi thứ tự trước/sau qua từng vòng, bỏ một vòng làm nóng rồi lấy trung vị 10 vòng. Dùng os.clock, 10.000 lần decide mỗi nhánh mỗi vòng với dự đoán bình thường và 2.000 lần cập nhật cửa sổ + kiểm tra refresh ở nhịp mô phỏng 1 giây. Đo riêng các thành phần, không cộng các trung vị để suy ra độ trễ HTTP.

| Thành phần | P6.1 (µs CPU/lượt) | P6.2A | Chênh lệch từ số gốc |
|---|---:|---:|---:|
| Quyết định với dự đoán mới | 4,948 | 9,866 | +4,918 |
| Đọc lại cùng dự đoán | 4,313 | 3,706 | −0,607 |
| Ghi cửa sổ và kiểm tra refresh | 18,802 | 19,518 | +0,715 |

Đoạn xử lý dự đoán mới tốn gần gấp đôi CPU do kiểm tra và ghi thêm cache. Phép đo không gồm thời gian chờ khóa, TLS, inference, lập lịch hoặc backend. Chênh lệch nhỏ có thể dao động giữa các phiên. Không suy ra lợi ích throughput hoặc SLO production.

## Nghiệm thu local

**Đạt trong phạm vi lab.** Gateway đạt 805/805 ca thuộc 34 bộ, 36 lượt chạy, gồm Adaptive Policy 12/12 và ML Window & Cache 24/24. So với P6.1 tăng 12 ca. Cần chạy Jenkins trên commit mới trước khi phát hành.

E2E dùng OpenResty, Redis, ML v3 thật và backend HTTP Python mô phỏng. Gateway chỉ mở cổng loopback. Rate limit lab 200 RPS, burst 400, Redis 1000/60s. Timeout ML 80 ms. P95 là phần tử có chỉ số bắt đầu từ 0 bằng floor(0,95 × (n−1)) sau sắp tăng. Chỉ dùng số đo dưới đây để mô tả phiên chạy. Hai lần chạy khác số mẫu và có tác vụ khác dùng chung máy.

| Refresh | Pha | HTTP 200 | HTTP 429 | HTTP 403 | Trung bình ms | P95 ms |
|---|---|---:|---:|---:|---:|---:|
| 100 ms | OFF | 15 | 0 | 0 | 21,24 | 36,61 |
| 100 ms | SHADOW | 25 | 0 | 0 | 38,35 | 57,24 |
| 100 ms | ENFORCE | 4 | 4 | 22 | 27,93 | 39,79 |
| 1.000 ms | OFF | 15 | 0 | 0 | 19,00 | 35,65 |
| 1.000 ms | SHADOW | 25 | 0 | 0 | 46,25 | 72,72 |
| 1.000 ms | ENFORCE | 8 | 15 | 42 | 24,99 | 37,13 |

Cả hai lần đều thấy 200 rồi 429 rồi 403 theo thứ tự xuất hiện đầu tiên. Khi tắt ML và tạo lại Gateway để có cache lạnh, mỗi lần có 11/11 HTTP 200 và log fallback. Khởi động lại ML, cả hai lần đều thấy model v3 và HTTP 403 trở lại mà không khởi động lại Gateway lần nữa. Cache ấm khi timeout được kiểm tra riêng bằng timer giả lập. Script hạ stack sau mỗi phiên.

Chưa đo FPR, thông lượng chịu tải, tỷ lệ mất mẫu khi tranh chấp kéo dài hoặc tác động trên Django thật. Thời hạn 120 giây là giới hạn kế thừa, chưa phải ngưỡng tối ưu cho sự cố. Không dùng bảng này để kết luận hiệu quả ML so với đếm request.

## Tái lập

Chạy từ thư mục gốc bằng PowerShell. Cần Git có baseline, image Gateway local, image ML production đã build, Redis đúng digest trong Compose, python:3.12-slim và model v3 ở đường dẫn mount. Dùng project lab riêng trống vì script tạo lại rồi hạ stack. Cổng 18443 chỉ bind loopback.

```powershell
python -B tests/ml_integration/run_adaptive_workers.py
$env:COMPOSE_PROJECT_NAME = 'asg-p62a-local'
$env:ASG_LAB_ML_IMAGE = 'asg-ml-inference:precommit-path-check'
foreach ($ms in 100,1000) {
    $env:ASG_ML_REFRESH_MS = "$ms"
    python -B tests/ml_integration/run_adaptive_e2e.py
    if ($LASTEXITCODE) { throw 'Adaptive E2E failed' }
}
```

Hồi quy Gateway chạy bằng Git Bash với `bash tests/run-unit.sh gateway`. Các biến trên chỉ dành cho terminal lab.
