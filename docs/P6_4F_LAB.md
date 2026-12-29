# P6.4F — Ảnh hưởng NAT theo danh tính

29/12/2026. Hoàn thành đối chứng lab. Giữ nguyên Shadow. Chưa đủ điều kiện triển khai phân nhóm theo session.

## Phạm vi và danh tính

[Ứng dụng](../docappsystem/docappsystem/views.py) gọi Django login, [settings](../docappsystem/docappsystem/settings.py) dùng session cache. [JWT gateway](../nginx/lua/jwt_auth.lua) bỏ qua xác thực JWT cho web công khai. Không có cơ chế xác minh Django session trực tiếp tại hook này.

- Baseline gap của P6.4E chia theo IP và tài khoản JWT hợp lệ, còn lại theo IP.
- session_groups chỉ thay khóa ML ở đường web công khai. Tài khoản Django đã xác minh dùng cùng không gian khóa với JWT theo IP và UID. Hai phiên cùng tài khoản chung nhóm. Khách có phiên được cấp nhóm riêng trong bảng thử. Phiên lạ, thiếu, cookie không đúng định dạng hoặc tra cứu lỗi quay về IP. L1/L2 giữ nguyên.
- combined chỉ replay, gộp confirm_rate từ [E1](P6_4E_E1_LAB.md) và nhịp early cho tài khoản Django. Không gán quyền JWT cho session.
- Tạo phiên thật bằng Django 4.2.23 với SQLite bộ nhớ và LocMemCache riêng, kiểm tra get_user trước khi chạy. Chỉ gắn bảng digest và mã nhóm tổng hợp vào bản sao Lua tạm. Gateway không truy vấn Django từng request. Upstream là stub. Chưa đo thời gian xác minh trực tuyến, thu hồi sau snapshot, nhiều worker/instance hay chi phí tăng số khóa.
- Chỉ nhận cookie đơn sessionid theo định dạng lab. Chưa hỗ trợ trình duyệt nhiều cookie. Phiên khách không chứng minh danh tính con người, có thể thay đổi hoặc được cấp lại. Không giả định website tự cấp phiên cho mọi khách. Trước khi cân nhắc triển khai phải xử lý vòng đời, giới hạn tài nguyên, thu hồi và ảnh hưởng khi chuyển nhóm. Không tin header do client tự khai.

## HTTPS loopback

12 lượt, 600 request. Hai lần mỗi cấu hình và kịch bản, đảo thứ tự theo mã lượt 99400–99401. Cùng lịch 50 GET cách 160 ms, 10 thưa và 40 dày, chung IP. Redis tạm và gateway mới từng lượt. Không timeout ML, không từ chối do L1/L2. Các giá trị ghi gap → session_groups.

| Cặp phiên | Luồng thưa bị can thiệp | Luồng dày bị can thiệp | Gọi ML |
|---|---:|---:|---:|
| Khác tài khoản | 16 → 0 / 20 | 68 → 58 / 80 | 16 → 22 |
| Hai khách có phiên | 16 → 0 / 20 | 68 → 50 / 80 | 16 → 24 |
| Cùng tài khoản | 16 → 16 / 20 | 68 → 68 / 80 | 16 → 16 |

Cả hai nhóm được tách đều giảm can thiệp trên luồng dày. Hai lượt không đủ để ước tính tỷ lệ ngoài thực tế. Không có giao dịch nghiệp vụ trong lab.

## Replay và hồi quy

2070 lượt, 99.900 sự kiện. 30 lịch mỗi nhóm NAT, 65 lần đến có 13 thưa và 52 dày, callback 55 ms. E1 NAT dùng hai tài khoản xen kẽ mỗi 500 ms, mỗi tài khoản đến đúng một lần mỗi giây trong 15 giây. Lịch định kỳ này giống nhau giữa 30 seed, chỉ là một kịch bản lặp. Mô phỏng sau L1/L2. LuaJIT độc lập dùng digest tính sẵn cho tập phiên giả, HTTPS dùng SHA-256 trong OpenResty. Loại lần chạy đầu do lookup luôn quay về IP. Hai phiên bản chính khớp 1380 dòng khi chạy lại có thêm combined.

| Luồng thưa bị can thiệp / 390 | gap | session_groups | combined |
|---|---:|---:|---:|
| JWT khác tài khoản | 30 | 30 | 30 |
| Django khác tài khoản | 334 | 30 | 30 |
| Khách có phiên | 334 | 30 | 30 |
| Không phiên hoặc phiên lạ, từng nhóm | 334 | 334 | 334 |
| Django cùng tài khoản | 334 | 334 | 360 |
| JWT cùng tài khoản | 360 | 360 | 360 |
| JWT dày và khách thưa | 30 | 30 | 30 |

Dù 30/390 tương ứng 7,69%, cả 30/30 lịch Django khác tài khoản vẫn có ít nhất một can thiệp luồng thưa. Luồng dày tương ứng 1380 → 1203 → 1264 / 1560, trung vị số request trước can thiệp 8 → 14 → 11, số gọi ML 300 → 433 → 498. Combined làm xấu trường hợp chung tài khoản. Giữ làm biến thể nghiên cứu.

E1 NAT giảm 600 → 300 / 900, tổng hai phía. Công cụ đối chiếu từng seed, độ trễ, số request, can thiệp, thời điểm đầu theo chỉ số request và số gọi với 840 dòng [baseline E1](evidence/p64e1/replay.csv). Gap và session_groups khớp gap, combined khớp confirm_rate. E2 vẫn 0/720. Phiên dài vẫn 4306/5400 hoặc 4120/5400 với combined. Hồi quy JWT và khách không có định danh không thay đổi giữa gap và session_groups. Unit kiểm tra ưu tiên JWT, đường công khai, cookie thiếu/lạ/trùng, lỗi lookup, phân tách nhóm và thu hồi trước snapshot. Behavioral 104/104 đạt.

## Tái lập

Dùng tiền điều kiện Docker P6.4E và Django 4.2.23. Từ gốc repo chạy PowerShell. Thư mục mới để tránh ghi đè dữ liệu.

```powershell
$lab = (Resolve-Path tests/ml_integration).Path
$out = New-Item -ItemType Directory -Path ("D:/ASG-Benchmark/P64F-" + [guid]::NewGuid())
Push-Location $out.FullName
try {
    foreach ($file in @("test_p64f","run_p64f","replay_p64f")) {
        python -B "$lab/$file.py"
        if ($LASTEXITCODE) { throw $file }
    }
    python -B "$lab/summarize_p64f.py" nat.jsonl nat.csv evidence
    if ($LASTEXITCODE) { throw "summary" }
} finally { Pop-Location }
```

Log HTTPS ở D:/ASG-Benchmark/P64F-01/nat.jsonl và replay cuối ở P64F-03/nat.csv. Helper P6.4C thêm tham số session tùy chọn. [HTTPS](evidence/p64f/https.csv) · [Tổng hợp](evidence/p64f/summary.csv) · [Replay](evidence/p64f/nat.csv) · [SHA-256](evidence/p64f/manifest.json)
