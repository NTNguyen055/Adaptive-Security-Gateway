# P6.4H — Xác nhận trên lịch độc lập

29/12/2026. **Không cấu hình nào đạt toàn bộ tiêu chí.** Không đưa biến thể lab vào đường quyết định production. Giữ Shadow. P6.5 chỉ nên kiểm tra các thay đổi về tính đúng đắn sau khi rà diff, CI và phạm vi image. P6 chưa nghiệm thu production.

## Thiết kế đã khóa

[Giao thức](evidence/p64h/protocol.md) và [manifest](evidence/p64h/lock.json) được ghi trước lần chạy đầu tiên. SHA-256 lock.json lúc chạy là `fb73f758833a7add76fb553e90d95b3ef8b5c95745c8c8dba48f5c0938d33843`. 24 seed mới, 19 lịch mỗi seed, 456 lịch ghép cặp cho mỗi cấu hình, 1368 lượt replay và 91.872 sự kiện. Dùng cùng lịch đến và độ trễ callback trong từng cặp. Mẫu độc lập theo lịch phát triển mới, không độc lập về nguồn dữ liệu hay mô hình. Dùng lại lịch này chỉ để tái lập, cần bộ mới nếu điều chỉnh chính sách.

- **gap** là đối chứng lab P6.4E, không phải image main #23.
- **guarded** thêm giới hạn prediction đang chạy, backoff tính từ hoàn tất và hạ mức nhanh của P6.4G.
- **combined_guarded** thêm phân nhóm session, nhịp early cho tài khoản và confirm_rate. Chỉ chạy replay, dùng ánh xạ phiên tổng hợp của P6.4F.
- Replay bắt đầu sau rule, dùng hook Lua và bảng điểm v3. Không đo L1/L2, DNS, tranh chấp đồng thời hoặc TTL thực của shared dict. Các lịch tiếp tục sau khi bị từ chối. Không gộp HTTPS với replay. Một phần Docker và replay chạy đồng thời.

## E1 và E2

Mỗi ô ghi số request bị can thiệp và số lịch chịu ít nhất một can thiệp trên 24 lịch. E1-F gồm hai luồng hợp lệ trong cùng lịch.

| Nhóm | Request | gap | guarded | combined_guarded |
|---|---:|---:|---:|---:|
| A ngắn | 360 | 27 · 14 | 27 · 14 | 4 · 2 |
| B liên tục | 2160 | 1697 · 24 | 1676 · 24 | 1603 · 24 |
| C có nghỉ | 432 | 0 · 0 | 0 · 0 | 0 · 0 |
| D chuỗi thao tác | 480 | 12 · 5 | 12 · 5 | 12 · 5 |
| E phiên dài | 2904 | 0 · 0 | 0 · 0 | 0 · 0 |
| F chung NAT | 720 | 441 · 24 | 441 · 24 | 59 · 13 |
| E2 hai cụm | 288 | 0 · 0 | 0 · 0 | 0 · 0 |

E1-A tốt nhất 1,11%, còn vượt mục tiêu 1%. E1-B có 90 request cách 0,8–1,2 giây. E1-E có 121 request cách 2,6–6,9 giây, kéo dài 8,95–10,08 phút. Thời lượng phiên riêng lẻ không giải thích được kết quả. Cần dữ liệu ứng dụng ghép theo nhịp và thời lượng. E2 đạt mục tiêu quan sát nhưng 0/24 lịch không chứng minh xác suất ảnh hưởng ngoài thực tế dưới 5%.

### Giao dịch E1-D

Mỗi lịch có 20 bước giả lập. Nếu tất cả được phép, harness gọi view create_appointment của dự án qua Django Test Client, kiểm tra redirect và đúng một bản ghi SQLite đúng bác sĩ, ngày và giờ. Có giao dịch đối chứng trước thử. Cả ba đạt **19/24 (79,17%)** so với mục tiêu 99%. 5 lịch mỗi cấu hình bị chặn trước khi gọi view, 19 lượt được gọi đều tạo bản ghi. Không gửi thông tin đến bệnh viện hoặc production. Đây là kiểm tra ghép thành phần, chưa xác nhận giao dịch end-to-end qua HTTPS, CSRF, đăng nhập và giao diện thật.

## NAT

Số request luồng thưa bị can thiệp trên 336. Mỗi tổ hợp vẫn có can thiệp thưa ở cả 24 lịch.

| Nhóm | gap | guarded | combined_guarded |
|---|---:|---:|---:|
| JWT khác tài khoản | 48 | 48 | 48 |
| Django khác tài khoản | 296 | 296 | 48 |
| Hai khách có phiên | 296 | 296 | 48 |
| Không phiên | 296 | 296 | 296 |
| Cùng tài khoản Django | 296 | 296 | 312 |
| Cùng tài khoản JWT | 312 | 312 | 312 |

JWT 14,29% so với 3%. Không phiên 88,10% so với 15%. Với Django khác tài khoản, combined_guarded giảm can thiệp luồng thưa nhưng số lần gọi ML tăng 257 → 451, can thiệp luồng dày giảm 1200 → 1104 trên 1344. Không đủ cơ sở dùng cookie làm định danh tin cậy. Chưa kiểm tra thu hồi phiên trực tuyến.

## Độ trễ và phục hồi

Ba cấu hình có kết quả như nhau trên luồng dày và rất nhanh. Thời gian từ sự kiện đầu tới lần can thiệp đầu tính trên các lịch có can thiệp, đủ 24/24. Kết quả mô phỏng không phải độ trễ mạng.

| Nhóm | Can thiệp | Trung vị request trước can thiệp | Trung vị thời gian |
|---|---:|---:|---:|
| Dày | 1496/1680 (89,05%) | 8 | 1202,5 ms |
| Rất nhanh | 1260/1680 (75%) | 18 | 764,5 ms |
| Dày trở lại sau đoạn thưa | 512/864 (59,26%) | 15 | 2375,5 ms |

Luồng dày đạt cả hai mốc 85% và 8 request, luồng rất nhanh trượt cả hai dù thời gian tuyệt đối ngắn hơn. Sau chuyển sang nhịp thưa, guarded và combined_guarded giảm trung vị về ALLOW ổn định từ 19.862 xuống 15.356 ms, can thiệp còn 147/1056 thay vì 195/1056. Cả 24 lịch mỗi cấu hình đạt chuỗi ALLOW cuối ít nhất 3 request.

| Sự cố | gap | guarded và combined_guarded |
|---|---:|---:|
| Chưa có cache, can thiệp khi mất ML | 0/917 | 0/917 |
| Đã có cache, can thiệp khi mất ML | 1040/1040 | 1040/1040 |
| Lỗi gọi ML từng kịch bản | 72 | 96 |
| Trung vị tới callback thành công sau phục hồi khi chưa có cache | 1691 ms | 1915,5 ms |
| Tương tự khi có cache | 1145 ms | 1363 ms |

Trong kịch bản có cache luồng vẫn gửi dày, không quy tất cả can thiệp này thành lỗi. Không có cơ sở tuyên bố luôn cho qua khi ML lỗi. Guarded cải thiện hạ mức khi hành vi thay đổi nhưng số lần gọi lỗi replay tăng.

## HTTPS Docker local

8 lượt HTTPS, 290 request, một cặp mỗi kịch bản. Không chạy combined_guarded qua HTTPS. Mỗi cặp đều chạy gap trước, có thể chịu ảnh hưởng thứ tự. Upstream giả lập, E1-D kiểm tra riêng với Django. L1 30/60, L2 150/105.

| Chỉ số | gap | guarded |
|---|---:|---:|
| E1-A can thiệp và p95 | 2/15 · 130,14 ms | 2/15 · 138,81 ms |
| E2 can thiệp và p95 | 0/12 · 150,89 ms | 0/12 · 236,66 ms |
| JWT thưa / dày | 0/10 · 31/40 | 0/10 · 30/40 |
| Chưa cache và ML dừng | 48/48 HTTP 200 | 48/48 HTTP 200 |
| Số lỗi transport | 14 | 4 |
| Từ healthy đến request đầu nhận 403 | 3230,71 ms | 3230,32 ms |
| CPU cgroup Gateway đoạn mất ML | 286,50 ms | 267,26 ms |
| RAM cao nhất trong ba mẫu | 14,59 MiB | 14,52 MiB |

Cả hai phục hồi không restart Gateway. Docker có callback chồng lấn, replay giả định callback ngắn cố định. Không suy rộng phép đo một lượt thành lợi ích chung. p95 ở nhóm 12 request chính là giá trị lớn nhất.

## Quyết định nghiệm thu

- Giữ toàn bộ chính sách P6.4B–H trong lab. Không chọn biến thể thắng theo từng nhóm rồi gộp thành một chỉ số. Không chỉnh lại ngưỡng trên tập này.
- P6.5 kiểm tra riêng thay đổi tính đúng đắn P6.3 và chế độ Shadow, không đưa fixture, bảng session hay trace lab vào image. P6.6 cần bằng chứng đúng phiên bản, tách log 72 giờ main #23.
- P7 ưu tiên dữ liệu phiên hợp lệ đa nhịp, NAT ẩn danh, nhãn và kết quả đặt lịch. P8 đối chứng IF, Rate Guard, Hybrid và đếm request. P9 tiếp tục E1, độ trễ, tín hiệu sau nghỉ và chi phí chia nhóm. P12 vẫn khóa ENFORCE.

## Tái lập

Dùng đúng checkout với hash và line ending đã khóa, môi trường Docker P6.4G, Python có Django và PyJWT. Chạy từ gốc repo. Không chạy lại lệnh lock. Ghi kết quả tái lập vào thư mục mới.

```powershell
$lab = (Resolve-Path tests/ml_integration).Path
$out = New-Item -ItemType Directory -Path ("D:/ASG-Benchmark/P64H-" + [guid]::NewGuid())
Push-Location $out.FullName
try {
    foreach ($phase in @("verify","live","replay")) {
        python -B "$lab/run_p64h.py" $phase
        if ($LASTEXITCODE) { throw $phase }
    }
    python -B "$lab/business_p64h.py"
    if ($LASTEXITCODE) { throw "business" }
    python -B "$lab/summarize_independent.py" evidence
    if ($LASTEXITCODE) { throw "summary" }
} finally { Pop-Location }
```

Gốc tại D:/ASG-Benchmark/P64H-01. [Tổng hợp](evidence/p64h/summary.csv) · [Từng lịch](evidence/p64h/trials.csv) · [Giao dịch](evidence/p64h/business.csv) · [HTTPS](evidence/p64h/https.csv) · [Hash kết quả](evidence/p64h/results.json).
