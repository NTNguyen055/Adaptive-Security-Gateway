# P6.4E — Giảm can thiệp nhầm khi truy cập theo cụm

Ngày 29/12/2026. Chọn gap để kiểm chứng tiếp trong lab. Đạt mục tiêu E2 ở các lịch đã chạy. E1 còn mở. Không thay đổi production, không chốt P6.5.

## Nguyên nhân E2

So sánh với early của [P6.4D](P6_4D_LAB.md) trên lịch mới. Không quy ngược từng quyết định của P6.4D vì bộ cũ thiếu trace snapshot. Trong ba lượt early mới, L1, L2 và timeout đều bằng 0 lần. Cả 14 lần can thiệp đều là Adaptive THROTTLE. [Trace từng hook](evidence/p64e/trace.csv) ghép vector khi lên lịch với dự đoán được đọc bằng timestamp snapshot. Thứ tự hook có thể khác thứ tự client do gửi đồng thời.

Ví dụ seed 98400, thời gian tương đối từ hook đầu.

| Hook | Mốc ms | Diễn biến |
|---|---:|---|
| 6 | 158 | Lên lịch với 5 mẫu, trung bình 31,25 ms, độ lệch chuẩn 1,92 ms. |
| 7 | 1698 | Đọc dự đoán đầu. IF 0,75425 vượt 0,73026, Rate Guard 0,55556 dưới 1. Tạo snapshot thứ hai trên 6 mẫu cũ. |
| 8 | 1726 | Đọc dự đoán thứ hai. IF 0,76091, Rate Guard 0,66667. Đủ hai dự đoán bất thường nên chuyển sang THROTTLE. |
| 9–12 | Sau đó | Giữ mức đã có, không cộng lại dự đoán cũ. |

Cửa sổ prior-only loại request đang xét. Tại hook đầu của cụm hai, vector của snapshot mới vẫn chỉ mô tả cụm một. Hai snapshot hợp lệ đã được tính thành hai lần xác nhận dù chưa có khoảng cách giữa hai cụm trong vector. Đây là lý do không sửa cơ chế chống đếm trùng P6.2A.

## Thay đổi ở bản sao Lua tạm

- **early** giữ mốc chờ L1 100 ms và nhịp của P6.4D. L1 30/60, L2 150/105 mỗi 60 giây, timeout 80 ms, hysteresis 2/4.
- **defer** hoãn refresh khi chưa có verdict, lịch sử dưới 250 ms và số request chưa vượt Rate Guard. Bỏ ứng viên vì làm chậm luồng rất nhanh.
- **gap** giữ lịch suy luận. Đánh dấu snapshot bất thường có Rate Guard ≤ 1 và độ dài lịch sử dưới 250 ms. Khi mức hiện tại là 0, chỉ có một lần bất thường như vậy và snapshot tiếp theo cách ít nhất 1000 ms, xóa lần xác nhận đơn lẻ trước khi xử lý dự đoán mới. Không hạ mức đang kích hoạt. Hai mốc là giả thuyết trong lab. Khoảng cách giữa snapshot chỉ là đại diện cho khoảng nghỉ, có thể dài do suy luận chậm. Phải kiểm tra thêm trong P6.4G.
- **border** thử riêng trên replay, thêm một lần xác nhận trước throttle khi chỉ điểm rate vượt nhẹ đến 11/9. Dùng ngưỡng IF cố định của v3. Không chọn triển khai vì chưa đạt E1, có thể trì hoãn xử lý và chưa kiểm chứng độc lập.

## HTTPS local

Ba seed 98400–98402. Hai cụm 6 GET, tối đa ba luồng, nghỉ 1,35–1,65 giây sau cụm đầu. Mixed gồm hai tài khoản JWT chung IP, 50 GET cách 160 ms mỗi lượt, một trong năm thuộc luồng thưa. Gateway mới và Redis tạm mỗi lượt. Early và defer đảo thứ tự, gap chạy bổ sung sau khi xem replay. Replay có chạy đồng thời một phần, không dùng các độ trễ local để dự báo production.

| Biến thể | E2 bị từ chối | Gọi ML E2 | Mixed thưa | Mixed dày | Timeout mixed |
|---|---:|---:|---:|---:|---:|
| early | 14/36 | 6 | 0/30 | 90/120 | 0 |
| defer | 0/36 | 3 | 0/30 | 91/120 | 0 |
| gap | 0/36 | 6 | 0/30 | 91/120 | 1 |

Mỗi biến thể mixed gọi ML 42 lần. Giữ cả lượt gap 98400 có một timeout. Chênh một lần can thiệp không chứng minh cải thiện luồng dày. Chưa có HTTPS E1 trong đợt này.

## Replay qua hook

30 seed 98500–98529, hai độ trễ callback 22/70 ms dùng chung lịch. 1200 lượt trên bốn biến thể. Tổng hợp dưới đây gộp hai callback, không coi hai lần chạy cùng lịch là hai mẫu độc lập. Lua dùng model v3 qua bảng điểm, không mô phỏng thời gian chờ L1, tranh chấp worker hay lỗi dịch vụ. Kết quả CSV của hai lần chạy trùng từng byte.

| Số can thiệp | early | defer | gap | border |
|---|---:|---:|---:|---:|
| E1, 900 request | 72 | 72 | 72 | 28 |
| E2, 720 request | 247 | 0 | 0 | 0 |
| Ba cụm, 1080 request | 607 | 0 | 0 | 0 |
| Dày 130–165 ms, 3900 request | 3420 | 3420 | 3420 | 3420 |
| Rất nhanh 35–45 ms, 3900 request | 2790 | 2560 | 2790 | 2790 |

Gap duy trì trung vị 8 request trước can thiệp ở luồng dày và 18/19 ở luồng rất nhanh theo callback 22/70 ms. Defer tăng lên 22/23 ở luồng rất nhanh. Gap giữ 87,69% can thiệp luồng dày nhưng luồng rất nhanh chỉ đạt 71,54%. Ba cụm không bị can thiệp cần được kiểm tra với nhãn độc lập. Không kết luận mọi cụm ngắn đều hợp lệ.

E1 có 15 lần đến cách 800–1200 ms, mục tiêu ≤ 1%. Trong 72 lần bị can thiệp của gap, dự đoán gần nhất có 66 lần chỉ rate vượt ngưỡng, 4 lần cả hai vượt và 2 lần cả hai dưới hoặc bằng ngưỡng nhưng chính sách còn giữ mức. Đây là điểm lúc quyết định, không nhất thiết là snapshot kích hoạt đầu tiên. Border còn 28/900. Giữ E1 mở để kiểm tra độ bền tín hiệu quanh ngưỡng, phục hồi mức và tác động lên luồng dày trước khi chốt chính sách.

## Tái lập

Dùng môi trường Docker và PyJWT như P6.4D. Cần cổng 18443 và subnet lab trống. Từ thư mục gốc chạy PowerShell trong thư mục đầu ra mới.

```powershell
$lab = (Resolve-Path tests/ml_integration).Path
$out = New-Item -ItemType Directory -Path ("D:/ASG-Benchmark/P64E-" + [guid]::NewGuid())
Push-Location $out.FullName
try {
    python -B "$lab/test_p64e.py"
    if ($LASTEXITCODE) { throw "unit" }
    python -B "$lab/run_p64e.py"
    if ($LASTEXITCODE) { throw "baseline" }
    python -B "$lab/replay_p64e.py"
    if ($LASTEXITCODE) { throw "replay" }
    python -B "$lab/run_p64e.py" --extra gap
    if ($LASTEXITCODE) { throw "gap" }
    python -B "$lab/summarize_p64e.py"
    if ($LASTEXITCODE) { throw "summary" }
} finally { Pop-Location }
```

Kiểm thử Lua đạt tại 999/1000 ms, dự đoán lặp, mức đã kích hoạt, tăng mức và snapshot không ngắn. File gốc dưới D:/ASG-Benchmark, gồm P64E-01/live.jsonl, P64E-02/gap.jsonl và P64E-03/replay.csv, e1.csv. Mã cuối đã sửa chọn cấu hình khi chạy riêng gap. File gap.jsonl rỗng trong P64E-01 từ lần lỗi khởi tạo bị loại.

[HTTPS](evidence/p64e/https.csv) · [Tổng hợp](evidence/p64e/summary.csv) · [Replay](evidence/p64e/replay.csv) · [Chi tiết E1](evidence/p64e/e1.csv) · [SHA-256](evidence/p64e/manifest.json)
