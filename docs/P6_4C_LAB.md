# P6.4C — Burst, NAT-aware & Backoff

Ngày 29/12/2026. Đã chạy đối chứng local với [Confirm](P6_4B_CONFIRM_LAB.md). Chưa đủ điều kiện triển khai ENFORCE. Các thay đổi chính sách chỉ được chèn vào bản sao Lua tạm trong tests/ml_integration.

## Rà soát trước khi chạy

Đối chiếu mã với manifest P6.4 và P6.4B, kiểm tra checksum tập train và calibration v3 (752 và 356 cửa sổ). Kiểm tra EC2 chỉ đọc lúc 13:08 ICT ghi nhận 67 mẫu hợp lệ từ 02:05 đến 13:05, cách nhau 10 phút, không đứt quãng. Trong khoảng này up=1, không ghi nhận timeout ML hay can thiệp adaptive. Mốc 11 giờ vượt lần theo dõi 6 giờ 52 phút. Chờ kiểm tra log cuối kỳ 72 giờ, dự kiến 02:05 ICT ngày 01/01/2027. Không suy rộng kết quả lab sang EC2.

## Phương pháp

- L1 giữ 30 RPS, burst 60. Cho phép chờ khi thư viện trả delay dương tối đa 40 ms, 8 lượt đồng thời mỗi worker, thu hồi chỗ bỏ dở sau 1 giây. Nếu đầy, lỗi chờ hoặc vượt giới hạn thì vẫn từ chối. Kiểm thử Lua riêng dùng burst nhỏ để kiểm tra cả hai đường vượt ngưỡng.
- L1 và L2 vẫn theo IP. L2 lab 1000/700 cao hơn production 150/105. Chỉ tách lịch sử ML, cache và trạng thái Confirm theo IP và user_id nguyên dương từ JWT đã xác minh. Khách và đường dẫn không có JWT hợp lệ vẫn theo IP. Không tách các phiên chung tài khoản.
- Confirm giữ nhịp cơ sở 1000 ms, xác nhận nhanh 500 ms, ngưỡng 2/4, timeout 80 ms. Khi kết quả lỗi còn giữ ticket mới nhất, hoãn refresh nhóm 1/2/4 giây từ thời điểm snapshot, đặt lại sau khi lưu thành công. Bộ đếm hết hạn sau 30 giây. Cache hợp lệ vẫn có hiệu lực. Không có ngắt mạch toàn dịch vụ.
- [12 lượt HTTPS](evidence/p64c/https.csv) dùng seed 96400–96402, đảo thứ tự, gateway mới mỗi lượt, 372 request. E2 có hai cụm 6 request với 3 luồng, cách nhau 1,35–1,65 giây. Mixed dùng hai tài khoản JWT tổng hợp cùng IP, 50 request cách 160 ms, một trong năm thuộc luồng thưa.
- [Replay](evidence/p64c/comparison.csv) chạy 30 cặp mỗi kịch bản, seed 99000–99029, 33.300 sự kiện qua hook Lua, điểm model v3, giả lập phản hồi 55 ms. Không mô phỏng tranh chấp worker, DNS hoặc L1/L2. [Chi tiết từng seed](evidence/p64c/replay.csv).

## Kết quả HTTPS

| Chỉ số | Confirm | P6.4C |
|---|---:|---:|
| E2 bị 429 | 30/36 | 24/36 |
| Mixed thưa bị 403 hoặc 429 | 24/30 | 0/30 |
| Mixed dày bị 403 hoặc 429 | 98/120 | 80/120 |
| Mixed gọi ML | 24 | 35 |
| Mixed timeout | 1 | 0 |

Toàn bộ 429 E2 đến từ L1 burst. Sáu lượt được chờ với delay yêu cầu 22–34 ms. Sau lượt chờ đầu, các request có thể tiếp tục tích lũy delay vượt 40 ms. Không ghi nhận hard block, L2 hay Adaptive trong E2. Mixed chỉ ghi nhận Adaptive. Ba cặp chưa đủ kết luận tỷ lệ thực tế hoặc lợi ích về timeout.

## NAT và phục hồi

Trong replay hai tài khoản khác nhau, can thiệp luồng thưa giảm từ 334 xuống 30/390, luồng dày từ 1380 xuống 1203/1560. Trung vị số request trước can thiệp đầu tăng từ 8 lên 14, số lần gọi tăng từ 300 lên 433. Với khách ẩn danh hoặc chung tài khoản, cả hai cấu hình đều can thiệp 334/390 và 1380/1560. Cần đo thêm bộ nhớ khi số tài khoản tăng.

| ML gián đoạn | Lần gọi lỗi Confirm → P6.4C | Trung vị đến snapshot thành công đầu sau phục hồi (ms) |
|---|---:|---:|
| Từ đầu 4 giây | 181 → 90 | 161 → 3692,5 |
| Từ đầu 11 giây | 535 → 120 | 451 → 755 |
| Giây 5 đến 11 | 174 → 90 | 985 → 1682 |

Cộng 55 ms để tính lúc phản hồi giả lập về. Khi chưa có cache, không can thiệp trong thời gian lỗi. Khi đã có cache, mỗi cấu hình vẫn can thiệp 1140 lần trong thời gian lỗi.

[Thử dừng và bật lại ML Docker](evidence/p64c/recovery.csv) một lần mỗi cấu hình, giữ nguyên container gateway. Mỗi bên trả 200 cho 48/48 request trong khoảng 8 giây mất ML. Lỗi transport giảm từ 14 xuống 13, ghi nhận 4 lần bỏ refresh do backoff. Cả hai có 4 dự đoán thành công và 403 đầu tiên sau khoảng 3230 ms từ khi Compose báo ML healthy. Đây là mốc can thiệp, khác mốc snapshot trong replay. Chưa xác định nguyên nhân chênh lệch hiệu quả backoff. Cần đo thời gian hoàn tất từng lần gọi, ticket bị thay thế và lỗi ghi shared dict trước khi điều chỉnh.

## Tái lập

Dùng môi trường P6.4B có Docker, PyJWT và image local adaptive-security-gateway:local cùng asg-ml-inference:precommit-path-check. Từ thư mục gốc chạy PowerShell trong môi trường lab có cổng trống. Mỗi lần dùng thư mục đầu ra mới. Chế độ recovery dừng và bật lại ML trong project Compose tạm.

```powershell
$lab = (Resolve-Path tests/ml_integration).Path
$out = New-Item -ItemType Directory -Path ("D:/ASG-Benchmark/P64C-" + [guid]::NewGuid())
Push-Location $out.FullName
try {
    python -B "$lab/run_p64c_unit.py"
    python -B "$lab/run_p64c_lab.py"
    python -B "$lab/run_p64c_lab.py" --recovery
    python -B "$lab/run_p64c_replay.py"
    python -B "$lab/summarize_p64c.py"
} finally { Pop-Location }
```

Log gốc ở D:/ASG-Benchmark/P64C-d7c49630. [SHA-256](evidence/p64c/SHA256SUMS) ghi nhận log, CSV và mã P6.4C.

## Tiếp theo

Giữ Shadow. Tách thử nghiệm từng thay đổi, đo p95 và số chỗ chờ khi điều chỉnh L1, đo đồng thời can thiệp nhầm và độ trễ luồng dày khi tách nhóm. So sánh backoff trần 2 giây với 4 giây trên nhiều chu kỳ dừng thật. Chạy lại với L2 sát production trước khi chọn cấu hình.
