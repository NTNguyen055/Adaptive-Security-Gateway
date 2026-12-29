# P6.4G — Độ trễ, cache, backoff và phục hồi

29/12/2026. Hoàn tất đối chứng lab. Giữ gap làm baseline cho P6.4H và giữ Shadow trên production. Không chọn guarded làm mặc định.

## Vòng đời quyết định

[Hook](../nginx/lua/ml_adaptive_hook.lua) ghi lịch sử theo nhóm, đọc verdict cũ trước khi lên lịch bất đồng bộ. Dưới ba mẫu trước đó thì bỏ lookup. [Client](../nginx/lua/ml_inference_client.lua) đặt ticket trước timer, chỉ ticket mới nhất được ghi. Timestamp verdict là thời điểm snapshot. TTL lưu 120 giây, hook từ chối tuổi từ 60 giây và timestamp tương lai. [Adaptive](../nginx/lua/adaptive_policy.lua) đánh dấu đã tiêu thụ và kiểm tra sequence để không tăng bộ đếm khi đọc lại. State TTL 180 giây, sau 60 giây không cập nhật giảm một mức khi đọc. Lỗi gọi ML không xóa verdict còn hợp lệ.

Ở baseline lab P6.4C–F, callback bị thay thế không cập nhật backoff. Backoff còn tính từ snapshot nên có thể hết trước khi lỗi được ghi. Đo được độ trễ snapshot đến callback tới 4113 ms dù timeout cấu hình 80 ms. Khoảng này bao gồm cả chờ timer và các bước xử lý của client. Chưa cô lập DNS, kết nối hay lập lịch.

## Biến thể chỉ chạy trên bản sao Lua

- gap dùng chính sách P6.4E và backoff 1/2/4 giây.
- retry giữ chỗ cho một lần gọi mỗi nhóm tối đa 2 giây, chỉ callback đúng ticket giải phóng. Tính backoff từ khi nhận lỗi, trần 2 giây. Đây là giới hạn mềm, callback vẫn có thể chồng nhau khi quá hạn, hết bộ nhớ hoặc không ghi được khóa. Timer lỗi có thể giữ chỗ đến hết hạn.
- cool hạ BLOCK xuống THROTTLE sau dự đoán sạch mới đầu tiên và về ALLOW sau dự đoán sạch thứ hai. THROTTLE ban đầu vẫn cần hai dự đoán sạch. Baseline cần bốn dự đoán sạch từ BLOCK.
- guarded kết hợp retry và cool. idle_clean thử thêm về ALLOW khi đã qua cooldown và nhận dự đoán sạch mới. Khoảng trống giữa hai cập nhật có thể do sự cố ML, không chứng minh người dùng đã nghỉ. Chỉ replay idle_clean.

## Docker local

Sáu lượt xen kẽ gap và guarded, mỗi lượt gateway và Redis mới. Dừng ML lab, gửi 48 request cách 170 ms khi chưa có cache, bật lại ML và gửi tiếp đến 403. Không restart gateway trong lượt. Kiểm tra toàn bộ callback với snapshot đã lên lịch và đối chiếu mã HTTP với quyết định hook.

| Chỉ số | gap | guarded |
|---|---:|---:|
| HTTP 200 khi ML dừng | 144/144 | 144/144 |
| Tổng lỗi transport đo lúc dừng | 39 | 13 |
| Callback bị thay ticket trong toàn lượt | 33 | 7 |
| Tổng callback kể cả sau phục hồi | 52 | 27 |
| Trung vị từ hook đầu sau healthy đến callback thành công | 11 ms | 10 ms |
| Trung vị từ healthy đến lúc gửi request đầu nhận 429 | 1190,98 ms | 2210,26 ms |
| Trung vị tương tự cho 403 | 3230,25 ms | 4250,59 ms |
| CPU Gateway tích lũy trung vị đoạn mất ML | 270,35 ms | 280,54 ms |
| RAM cgroup lớn nhất trong các mẫu | 15,72 MiB | 14,92 MiB |

Cả sáu lượt đều lên lịch thành công ở hook đầu sau khi Compose báo healthy. Ba lượt có dự đoán đầu bình thường đều cần thêm một nhịp so với ba lượt có dự đoán đầu bất thường. Không thể quy toàn bộ chênh lệch 403 cho backoff. Cả hai chính sách có lượt nhanh và chậm. CPU tính bằng chênh usage_usec, RAM lấy ba mẫu đầu, sau đoạn dừng và cuối lượt. Đây không phải đỉnh RAM liên tục. Replay chạy song song một phần. Chưa chứng minh tiết kiệm CPU hoặc RAM.

## Replay phục hồi

5 biến thể × 6 kịch bản × 30 seed. Callback giả lập 55 ms. Khi đổi hành vi, gửi 36 request dày, sau đó 40 lần cách 2 hoặc 5 giây. Đo từ request dày cuối tới chuỗi ALLOW cuối không bị can thiệp lại trong lịch, tối thiểu ba lần. Số can thiệp gồm cả 429 và 403.

| Nhịp sau chuyển | Thời gian trung vị gap → guarded | Can thiệp gap → guarded | HTTP 403 gap → guarded |
|---|---:|---:|---:|
| 2 giây | 18 → 14 s | 240 → 180 / 1200 | 180 → 150 |
| 5 giây | 30 → 20 s | 150 → 90 / 1200 | 90 → 60 |

Sau khi nghỉ 61 giây rồi gửi tám request cách 2 giây, gap và guarded đều còn một lần 429 mỗi lịch. Ba request đầu thiếu lịch sử nên đi qua, sau đó mức cũ đã giảm từ BLOCK xuống THROTTLE vẫn có thể được áp dụng. idle_clean đạt 0/240 ở kịch bản này. Kiểm thử ban đầu giả định không còn can thiệp sau nghỉ đã phát hiện hiện tượng này. Bộ đo cuối giữ kiểm tra ba request đầu và đếm toàn bộ phần còn lại.

| Mất ML | Lần gọi lỗi gap → guarded | Trung vị tới snapshot thành công sau phục hồi |
|---|---:|---:|
| Từ đầu 4 s | 90 → 90 | 3692,5 → 1844 ms |
| Từ đầu 11 s | 120 → 180 | 755 → 1273 ms |
| Giây 5–11 | 90 → 120 | 1682 → 2000,5 ms |

Cộng 55 ms để tính mốc callback. Khi có cache trước sự cố, cả hai vẫn can thiệp 1140 lần trong khoảng mất ML. Giữ nguyên quy tắc freshness. Snapshot của replay và HTTP 403 Docker đo hai mốc khác nhau.

## Hồi quy và giới hạn

Áp dụng guarded lần lượt trên gap, session_groups và combined của [P6.4F](P6_4F_LAB.md). So 2070 dòng với baseline cùng seed, độ trễ và nhóm. 2030 dòng khớp toàn bộ. 40 dòng chỉ giảm số can thiệp E1 dài. Gap và session_groups từ 4306 xuống 4254/5400, combined từ 4120 xuống 4082/5400. E1 ngắn vẫn 72/900 trên gap và 8/900 trên combined. E2 giữ 0/720. NAT Django khác tài khoản giữ 30/390 ở luồng thưa của session_groups, khách thiếu phiên vẫn 334/390. Trung vị số request trước can thiệp ở hai tài khoản Django giữ 14 với session_groups và 11 với combined. Hồi quy là replay sau L1/L2, không gồm HTTPS NAT mới.

LuaJIT kiểm tra 1999/2000 ms giữ chỗ, callback cũ, reset backoff, hạ mức với đọc trùng, tuổi 59999/60000/60001 ms và timestamp tương lai. Behavioral 104/104. P6.4H cần kiểm tra độc lập chuỗi sạch ngắn xen kẽ bất thường, chi phí khi tăng số nhóm, sự cố kéo dài và rủi ro hạ mức quá sớm. Không đóng E1.

## Tái lập

Dùng Docker local và image như P6.4E. Từ gốc repo chạy PowerShell. run_p64g chỉ dừng ML của project tạm. Hàm phục hồi P6.4C và runner P6.4F có thêm tham số tùy chọn, mặc định cũ giữ nguyên.

```powershell
$lab = (Resolve-Path tests/ml_integration).Path
$out = New-Item -ItemType Directory -Path ("D:/ASG-Benchmark/P64G-" + [guid]::NewGuid())
Push-Location $out.FullName
try {
    foreach ($file in @("test_p64g","run_p64g","replay_p64g")) {
        python -B "$lab/$file.py"
        if ($LASTEXITCODE) { throw $file }
    }
    python -B "$lab/summarize_p64g.py" recovery.jsonl . evidence
    if ($LASTEXITCODE) { throw "summary" }
} finally { Pop-Location }
```

Dữ liệu gốc D:/ASG-Benchmark/P64G-01/recovery.jsonl và P64G-02/{behavior,regression}.csv. [Docker](evidence/p64g/live.csv) · [Callback](evidence/p64g/callbacks.csv) · [Tổng hợp](evidence/p64g/summary.csv) · [Từng lịch](evidence/p64g/behavior.csv) · [Thay đổi hồi quy](evidence/p64g/changes.csv) · [SHA-256](evidence/p64g/manifest.json)
