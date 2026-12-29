# P6.4E — E1 và Rate Guard v3

Ngày 29/12/2026. **Chưa nghiệm thu E1.** Giữ gap làm đối chứng của [P6.4E](P6_4E_LAB.md). Chỉ chạy confirm_rate trong bản sao Lua tạm. Không thay đổi production, model hay ngưỡng.

## Nguồn gốc của 9 và 63

[Audit v3](../ml/model_training/audit_v3.py) đối chiếu checksum bộ đóng băng, biên nhận fit và calibration, tập phát triển, dữ liệu nguồn và scaler. [Rate baseline](../ml/inference/models/p3-benign-run-v3/fit/rate-baseline.json) dùng cực đại từng cột trên 752 cửa sổ train.

| Phân tập | Nguồn | Số cửa sổ | Max 10 s | Max 60 s |
|---|---|---:|---:|---:|
| Train | Máy trạm CSE | 734 | 9 | 63 |
| Train | Lab | 18 | 4 | 8 |
| Validation | Máy trạm CSE | 350 | 7 | 18 |
| Validation | Lab | 6 | 4 | 8 |

Mỗi cực đại 9 và 63 chỉ xuất hiện một lần trong cột tương ứng ở train. Validation chỉ đạt điểm rate tối đa 7/9, không kiểm chứng được vùng sát ngưỡng. Kết quả 0/356 cảnh báo trên tập hiệu chuẩn không ước lượng được tỷ lệ can thiệp nhầm với người dùng ứng dụng.

[Predictor](../ml/inference/predictor.py) tính max(n10/9, n60/63) và so sánh **lớn hơn** 1. Vì vậy 9/63 chưa kích hoạt rate. 10/63 hoặc 9/64 đã kích hoạt. IF > 0,7302623067933338 cũng kích hoạt độc lập. Đây là số mẫu trong lịch sử trước request, không phải cấu hình RPS của L1. Lịch cách nhau 800–1200 ms thường có 10 mẫu trong 10 giây.

## Thử nghiệm confirm_rate

Khi chưa có can thiệp, chỉ yêu cầu thêm hai xác nhận cho chuỗi dự đoán liên tiếp chỉ vượt rate ở n10 = 10, n60 ≤ 63 và IF chưa vượt ngưỡng. Với cấu hình lab, THROTTLE ở dự đoán thứ tư, BLOCK ở thứ năm nếu chuỗi này kéo dài. Dự đoán mạnh hơn quay về logic 2/4, giữ bằng chứng trước đó. Không đặt lại mức đang hoạt động. Hai dự đoán sạch mới hạ một mức. Dự đoán cache lặp không tính thêm. Không đổi lịch gọi ML, L1 30/60, L2 150/105 hay nhịp early.

## Kết quả HTTPS

Ba lịch phát triển 98500, 98501, 98504 gồm hai lịch từng có can thiệp và một đối chứng. Mỗi lịch E1 gửi 15 GET theo mốc tuyệt đối, cùng lịch dự kiến cho hai biến thể. Thứ tự chạy đảo theo seed, gateway mới và Redis tạm từng lượt. Không dùng ba lịch này để ước lượng tỷ lệ ngoài thực tế.

| HTTPS | gap | confirm_rate |
|---|---:|---:|
| E1 bị can thiệp | 5/45 | 3/45 |
| E2 bị can thiệp | 0/36 | 0/36 |
| Mixed thưa | 0/30 | 0/30 |
| Mixed dày | 93/120 | 91/120 |
| Gọi ML E1 / E2 / Mixed | 24 / 6 / 41 | 25 / 6 / 42 |

18 lượt HTTPS, 462 request. Giữ hai timeout trong kết quả, một ở confirm_rate E1 seed 98501 và một ở gap Mixed seed 98504. Không có từ chối L1/L2. Mixed dày giảm hai lần can thiệp, vẫn đạt 75,83% ở mẫu này. Chưa chứng minh tương đương thống kê. Một phần replay chạy đồng thời trên máy local.

[Trace E1](evidence/p64e1/e1_trace.csv) cho thấy seed 98500 ở confirm_rate có ba IF score khoảng 0,733–0,741 đồng thời rate 10/9. Chính sách giữ can thiệp vì cả hai tín hiệu cùng vượt ngưỡng. Tại gap, lịch đến khác nhẹ làm IF dưới ngưỡng ở hai snapshot này. Ở hook 14 đã có dự đoán sạch đầu tiên nhưng mức 1 còn hiệu lực, đến hook 15 mới về 0.

[Phát lại mốc hook thực tế](evidence/p64e1/paired.csv) cho cả hai chính sách với giả định ML khỏe cho 11/90 → 3/90 ở mỗi callback 22 và 70 ms. Đây là cùng sáu lịch chạy lại, không cộng vào mẫu HTTPS. Phép đo này tách biến thiên lịch đến khỏi tác động của chính sách.

## Replay và hồi quy

30 seed mỗi bộ, hai callback 22/70 ms trên cùng lịch. Dưới đây gộp theo request, không coi hai callback là hai mẫu độc lập. Bộ mới 98600–98629 dùng 15 request đầu của phiên 90 request làm E1 ngắn. Không coi hai độ dài này độc lập. 300 bản ghi gap trên năm kịch bản P6.4E trước khớp hoàn toàn. Hai lượt chạy replay chính tạo cùng replay.csv.

| Kịch bản | gap | confirm_rate |
|---|---:|---:|
| E1 gốc | 72/900 | 8/900 |
| E1 seed mới | 76/900 | 4/900 |
| Cùng nhịp kéo dài 90 request | 4306/5400 | 4120/5400 |
| E2 | 0/720 | 0/720 |
| Ba cụm | 0/1080 | 0/1080 |
| Dày | 3420/3900 | 3420/3900 |
| Rất nhanh | 2790/3900 | 2790/3900 |

Số lần gọi ML không đổi trong replay. Trung vị trước can thiệp vẫn là 8 ở luồng dày và 18/19 theo callback ở luồng rất nhanh. Mức 71,54% của luồng rất nhanh vẫn dưới mục tiêu 75% nếu áp dụng riêng cho luồng này.

**Giới hạn quan trọng.** Cả 30 lịch dài đều có can thiệp ở cả hai callback. Trung vị số request trước can thiệp chỉ tăng từ 14 lên 19. Trong 4120 lần bị can thiệp của confirm_rate, 2080 lần chỉ IF vượt, 1768 lần cả hai vượt, 220 lần chỉ rate vượt và 52 lần dự đoán đã sạch nhưng mức chưa hạ hết. [Bảng tín hiệu](evidence/p64e1/signals.csv) dùng dự đoán gần nhất đã hoàn tất, không quy nguyên nhân khởi phát cho từng lần giữ mức. Replay tiếp tục cấp đủ 90 sự kiện dù bị từ chối. Đây là stress test hành vi lặp, không khẳng định phiên đó đại diện người thật.

Đề nghị giữ nguyên v3 làm đối chứng. P6.4G đo thời gian hạ mức sau khi nhịp thay đổi. P7 cần phiên hợp lệ theo nghiệp vụ và dài hơn 60 giây, có nhãn, tách theo nguồn. P8 đo đóng góp riêng IF và Rate Guard. P6.4H cần tập xác nhận mới trước khi chốt. Không tăng 9/63 dựa trên lịch đang dùng để phát triển.

## Kiểm chứng và tái lập

Đạt sáu ca predictor quanh biên. Lua kiểm tra dự đoán trùng, reset, tín hiệu mạnh, 999/1000 ms, giữ mức, tăng mức và hạ từ BLOCK về ALLOW sau bốn dự đoán sạch. Behavioral đạt 104/104. Các hàm lab P6.4C/E được bổ sung tham số tùy chọn, giữ mặc định cũ. Hash script lịch sử thay đổi. Dùng manifest mới cho lần này.

[HTTPS](evidence/p64e1/https.csv) · [Tổng hợp](evidence/p64e1/summary.csv) · [Replay](evidence/p64e1/replay.csv) · [SHA-256](evidence/p64e1/manifest.json)

Dữ liệu gốc tại D:/ASG-Benchmark/P64E1-01 (HTTPS), P64E1-02 (replay kèm tín hiệu), P64E1-03 (ghép cặp). Yêu cầu Docker và image như P6.4E. Từ gốc repo chạy PowerShell, dùng thư mục đầu ra mới.

```powershell
$lab = (Resolve-Path tests/ml_integration).Path
python -B ml/model_training/audit_v3.py D:/ASG-Benchmark/P2.3
if ($LASTEXITCODE) { throw "audit" }
python -B "$lab/test_p64e1.py"
if ($LASTEXITCODE) { throw "unit" }
$out = New-Item -ItemType Directory -Path ("D:/ASG-Benchmark/E1-" + [guid]::NewGuid())
Push-Location $out.FullName
try {
    python -B "$lab/run_p64e1.py"
    if ($LASTEXITCODE) { throw "HTTPS" }
    python -B "$lab/run_p64e1.py" --replay
    if ($LASTEXITCODE) { throw "replay" }
    New-Item -ItemType Directory paired
    Copy-Item live.jsonl paired
    Set-Location paired
    python -B "$lab/replay_p64e1_https.py"
    if ($LASTEXITCODE) { throw "paired" }
    python -B "$lab/summarize_p64e1.py" .. .. . ../evidence
    if ($LASTEXITCODE) { throw "summary" }
} finally { Pop-Location }
```
