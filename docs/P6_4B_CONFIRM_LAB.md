# P6.4B · Phân nguồn E2 và kiểm chứng Confirm trong lab

Ngày 29/12/2026, nhánh local codex/p63-decision-audit. So sánh P6.3 với P6.3 + Confirm. Đối chứng main #23 đã có ở [P6.4](P6_4_PAIRED_VALIDATION.md). Không đổi mã nginx production, cấu hình EC2, model, ngưỡng IF, Rate Guard hoặc hysteresis. Không dùng tập test khóa của v3.

## Cách ly và cơ chế

[Runner HTTPS](../tests/ml_integration/run_p64b_lab.py) tạo project Docker riêng, chỉ xuất HTTPS loopback, dùng bản sao tạm của Lua. Cả hai bản ghi bộ đếm IP và IP+URI ngay sau pipeline Redis thành công. Chỉ bản thử nghiệm nạp [confirm_lab.lua](../tests/ml_integration/confirm_lab.lua). Khi kết thúc, runner hạ project và bỏ bản sao. Không có cờ nào bật được thử nghiệm này trên EC2.

- Dùng lịch sử hợp lệ P6.3. Span = (n60 − 1) × khoảng cách trung bình. Nếu span <100 ms và n10 ≤9, xử lý theo rule, không lookup hoặc refresh. Lý do được gộp vào insufficient_history. Request vẫn được ghi vào lịch sử.
- Khi khoảng cách trung bình ≤200 ms và mức trước đó là 0, giảm khoảng refresh từ 1000 xuống 500 ms. Khi đã can thiệp, trở về 1000 ms. Việc chọn cadence diễn ra trước khi tiêu thụ verdict trong request hiện tại. Đây là tăng tốc theo mật độ, không cần có sẵn một anomaly.
- Đọc bản ghi mla theo nhóm từ shared dict, không dùng biến toàn cục lưu level trong worker. Tách nhóm Shadow và ENFORCE như hook gốc. Quyền lên lịch vẫn phải qua khóa của tracker. Đọc level và giành quyền refresh là hai thao tác riêng nên có thể dùng mức cũ khi chuyển trạng thái đồng thời. Sau 60 s không cập nhật xem nhóm đủ điều kiện cadence nhanh nếu có lịch sử dày mới. Không tự xóa hoặc hạ mức thực thi của policy.
- Tham số chốt từ P6.4 trước khi thử lịch mới. Thiếu lịch sử vẫn phải đi qua các kiểm soát bắt buộc. Cửa sổ cực ngắn có thể khiến hook tạm bỏ qua verdict đã có, cần thử riêng với cache nóng trước khi đưa ra ngoài lab.

## Phân nguồn E2

[rate_limit.lua](../nginx/lua/rate_limit.lua) gọi resty.limit.req:incoming với commit=true. Với một IP, khi còn dư địa burst, thư viện trả số giây cần chờ. Gateway từ chối ngay mọi delay dương, kể cả khi còn dư burst. Lượt này đã cập nhật trạng thái. Khi cờ block đã bật, [gateway_fault_guard.lua](../nginx/lua/gateway_fault_guard.lua) dừng vòng module. Rate-only được kết thúc bằng HTTP 429 trước ML. Mã nguồn thư viện có lưu ý về khoảng tranh chấp giữa get và set, các mẫu này không chứng minh có race.

Tại lab 200 RPS, khoảng cách danh nghĩa là 5 ms. Với thời điểm 0, 0, 5, 10, 20 ms trên đồng hồ giả lập, kết quả lần lượt là cho phép, burst, burst, burst, cho phép. Tăng burst từ 400 lên 800 không thay đổi kết quả. Tại 30 RPS, hai lần đến cách 33 ms bị giới hạn ở lần hai, 34 ms thì qua. Đây là kiểm tra logic trong image local, không phải phép đo EC2.

[rate_limit_redis.lua](../nginx/lua/rate_limit_redis.lua) chỉ thấy lượt qua L1. L2 so sánh nghiêm ngặt > với ngưỡng IP và floor(0,7 × limit) cho IP+URI. Các giới hạn lab là 1000 và 700 trong 60 s. Kiểm thử biên bằng phản hồi pipeline giả lập cho cả 150/105 và 1000/700. Các phiên HTTPS dùng Redis thật của lab, cùng project qua các lượt nên số đếm có thể bao gồm lượt trước.

[Kiểm tra đối soát](../tests/ml_integration/summarize_p64b.py) yêu cầu tổng request = số bị L1 từ chối + số log L2, số log L2 = vượt L2 + số hook, nguồn rule = L1 + vượt L2, tổng HTTP từ chối = rule + adaptive. Đây là đối soát theo phiên, không ghép timestamp từng request đồng thời. Không dùng kết quả mới để gán lại nguồn L1/L2 cho các lượt cũ thiếu log.

## Kết quả 18 lượt HTTPS

Seed 81400–81402, đảo thứ tự từng cặp, tạo mới Gateway mỗi lần, readiness GET /health/ không làm nóng ML. Lịch E1 gồm 15 GET cách 820–1230 ms, E2 hai cụm 6 GET tối đa 3 đồng thời cách 1,35–1,65 s sau khi cụm đầu kết thúc. Fast gồm 50 GET cách 132–172 ms. Tổng 462 GET đo. Không so trực tiếp với P6.4 dùng readiness và lịch khác.

| Ca | Phiên bản | 200 | L1 burst | L2 chặn | Hook | Adaptive can thiệp | Gọi ML | Timeout |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| E1 | P6.3 | 45 | 0 | 0 | 45 | 0 | 24 | 0 |
| E1 | Confirm | 45 | 0 | 0 | 45 | 0 | 24 | 1 |
| E2 | P6.3 | 22 | 12 | 0 | 24 | 2 | 4 | 0 |
| E2 | Confirm | 22 | 14 | 0 | 22 | 0 | 3 | 0 |
| Fast | P6.3 | 40 | 0 | 0 | 150 | 110 | 21 | 4 |
| Fast | Confirm | 24 | 0 | 0 | 150 | 126 | 24 | 0 |

E2 có 28 HTTP 429 trên 72 GET. 26/28 (92,86%) đến từ L1 với delay 1–10 ms, 2 từ Adaptive. Không có hard reject. L2 đạt tối đa 107 ở cả hai bộ đếm E2, không vượt 1000/700. Khác biệt giữa 12 và 14 L1 có thể do lịch tới và concurrency, không thể quy cho Confirm nằm phía sau. Tỷ lệ từ chối tổng E2 bằng nhau 14/36. Cần tách thử nghiệm burst ở L1, không nâng REDIS_RATE_LIMIT dựa vào dữ liệu này.

Fast có 18/11/11 request trước 429 ở P6.3, 8/8/8 ở Confirm. Trung vị thời điểm bắt đầu GET đầu nhận 429 từ 1684,77 xuống 1239,98 ms, 403 từ 3893,79 xuống 3299,38 ms. Số lần gọi ML tăng 14,3%. P6.3 có 4 timeout ở Fast, Confirm không có. Mẫu nhỏ, tải Docker có nhiễu nên kiểm tra thêm bằng replay không timeout.

## Replay kiểm định ngoài tập chọn tham số

[Runner](../tests/ml_integration/run_p64b_validation.py) dùng đúng hai bản sao hook như HTTPS, bỏ log đo L2. 50 seed mới 91500–91549 mỗi ca, 7 ca, hai bản, callback sau 18/55/78 ms. 2.100 lượt chạy trace tương ứng 87.600 lần vào hook, 10.379 vector phân biệt. Mỗi cặp dùng cùng timestamp và cùng model v3. Không chọn lại tham số trên các seed này. Đây là dữ liệu tổng hợp, không phải người dùng thật. Ba độ trễ dùng lại cùng lịch nên không xem là ba tập độc lập.

| Ca ở 55 ms | P6.3 | Confirm |
|---|---:|---:|
| E1 can thiệp | 36/750 | 36/750 |
| E2 can thiệp | 82/600 | 3/600 |
| Dưới ngưỡng Rate Guard | 0/1500 | 0/1500 |
| Fast trung vị trước 429 | 11 | 8 |
| Fast tới 429 | 1704 ms | 1234,5 ms |
| Fast tới 403 | 3875,5 ms | 3397 ms |
| Fast gọi ML | 455 | 496 |
| Hai luồng E1 chung IP | 769/1500 | 769/1500 |
| Mixed, riêng luồng chậm | 400/500 | 431/500 |
| Mất ML 4 s đầu, tới 429 kể từ mốc 4 s | 2025 ms | 952 ms |
| Mất ML, số lần thử gọi | 455 | 634 |

Fast có cùng trung vị ở cả ba độ trễ. Mixed tại 18 và 78 ms, Confirm lần lượt tác động 434 và 426 trên 500, so với 400 ở cả hai mốc cho P6.3. E2 ở hai mốc này giảm từ 150 xuống 6 và từ 48 xuống 3 trên 600. Replay bỏ qua các tầng trước ML, nên kết quả riêng hook E2 không đồng nghĩa giảm từ chối đầu cuối. Khi outage, mọi lần đến trong 4 s đầu đều đi qua và mọi trace có 429 sau phục hồi. Chưa kiểm chứng backoff khi dịch vụ ML lỗi kéo dài.

## Concurrency và chi phí

[Fixture L1/L2](../tests/ml_integration/p64b_limits.lua) đạt 6/6 và 8/8. [OpenResty](../tests/ml_integration/p64b_workers.lua) 4 worker, 100 vòng đồng bộ mỗi 500 ms, level tổng hợp đổi 0/1 sau mỗi 10 vòng. Có đúng 75 lần giành quyền refresh trong 400 lần thử, kiểm tra sau từng vòng và sau HUP. Qua ca TTL, cooldown, tách nhóm và state bất thường. Đây là kiểm tra bộ chọn cadence và khóa, không phải đo toàn bộ pipeline dưới tải.

Trung vị 10 cặp, 10.000 phép/lượt, luân phiên thứ tự, bỏ khởi động. CPU cho một lần kiểm tra refresh từ 0,274 lên 1,199 µs (+0,925 µs) ở nhóm dày có state. Không gồm HTTP, suy luận và đợi I/O. Các CSV lưu cả p50/p95 HTTP từng lượt, gồm cả phản hồi kết thúc sớm.

## Kết luận và bước tiếp theo

**Chỉ đạt thử nghiệm lab, chưa đạt điều kiện triển khai.** Confirm giảm thời gian phản ứng nhưng trượt tiêu chí không tăng can thiệp với luồng chậm chung NAT, tăng số lần thử trong outage và chưa giảm tổng 429 E2. Giữ production Shadow và tách ba nhánh kiểm chứng trước khi xét phát hành:

1. So sánh chính sách từ chối ngay với chờ có giới hạn cho burst hợp lệ trong lab. Giữ nguyên trần cứng và kiểm tra chi phí chờ cùng L2 trước khi chọn.
2. So sánh nhóm theo phiên được xác thực phía server với nhóm IP hiện tại. Giữ hàng rào IP và fallback riêng cho khách chưa xác thực. Không tin định danh do client tự khai. Đo lại mixed và shared.
3. Đánh giá trở về cadence nền khi inference lỗi liên tiếp, kiểm tra cache nóng và tranh chấp khi level đổi giữa đọc và claim.

## Tái lập

[HTTPS](evidence/p64b/https.csv) · [Replay](evidence/p64b/validation.csv) · [CPU](evidence/p64b/workers.json) · [Hash đầu vào và bằng chứng](evidence/p64b/manifest.json). File gốc ngoài Git ở `D:/ASG-Benchmark/P64B-248a2455`. Cần image lab và model như [P6.4](P6_4_PAIRED_VALIDATION.md), cổng loopback 18443 và subnet lab trống. Dùng Python bình thường, không dùng -O. Chạy từ gốc repo bằng PowerShell.

```powershell
$scripts = (Resolve-Path tests/ml_integration).Path
$out = New-Item -ItemType Directory -Path ("D:/ASG-Benchmark/P64B-" + [guid]::NewGuid())
Push-Location $out
try {
    foreach ($file in @("run_p64b_lab", "summarize_p64b", "run_p64b_validation", "run_p64b_workers")) {
        python -B -u "$scripts/$file.py"
        if ($LASTEXITCODE) { throw "$file failed" }
    }
} finally { Pop-Location }
```
