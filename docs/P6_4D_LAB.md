# P6.4D — Chốt thực nghiệm local và điều kiện nghiệm thu P6

Ngày 29/12/2026 trên nhánh codex/p63-decision-audit. Hoàn thành phạm vi đối chứng local. Giữ production ở Shadow. Chưa đủ bằng chứng để phát hành các biến thể hoặc bật ENFORCE.

## Thiết kế

So với [P6.4C](P6_4C_LAB.md), mọi lượt HTTPS đều dùng 30 RPS, burst 60, L2 150/IP và 105/IP + URI trong 60 giây, Redis riêng từng lượt, ML timeout 80 ms, model v3 và hysteresis 2/4. Kiểm tra log bộ đếm L2 từ 1, đối chiếu hook và nguồn từ chối với HTTP. Không lượt nào chạm trần L2. Thí nghiệm chỉ xác nhận hoạt động dưới ngưỡng với cấu hình tương ứng. Gateway chạy trên loopback với upstream giả lập và bản sao Lua tạm.

| Biến thể | Chờ L1 tối đa | Nhịp ML | Trần backoff |
|---|---:|---|---:|
| base | 40 ms | Confirm P6.4C | 4 s |
| mid | 100 ms | Confirm P6.4C | 4 s |
| fast | 180 ms | Tăng tốc khi đủ điều kiện | 4 s |
| cap2 | 180 ms | Như fast | 2 s |
| early | 100 ms | Tăng tốc khi cửa sổ 60 giây có tối đa 12 request trước đó | 4 s |

Tăng tốc đặt nhịp tối đa 300 ms khi có nhóm JWT đã xác minh, ít nhất 5 request trong 10 giây và khoảng cách trung bình tối đa 250 ms. Guest không kích hoạt nhánh này. Tất cả giữ tối đa 8 lượt chờ mỗi worker. Kiểm thử Lua 5/5 biến thể kiểm tra giới hạn chờ, giải phóng chỗ, từ chối vượt burst, backoff và reset. Bộ behavioral 104/104 đạt.

## E2 — Hai cụm sáu request với ba luồng

| Trần | Từ chối do L1 | Do Adaptive | Tổng từ chối | p95 HTTPS |
|---|---:|---:|---:|---:|
| 40 ms | 23 | 0 | 23/36 | 186,00 ms |
| 100 ms | 0 | 10 | 10/36 | 191,08 ms |
| 180 ms | 0 | 15 | 15/36 | 174,55 ms |

Trần 100 ms giảm 13/36 lần từ chối so với 40 ms. Khi L1 cho qua nhiều hơn, hook nhận thêm lịch sử cụm ngắn. Mọi lần từ chối còn lại ở 100 và 180 ms đều đến từ Adaptive. Delay yêu cầu cao nhất của hai nhóm này lần lượt là 88 và 89 ms. Chưa thể quy sự khác nhau giữa hai nhóm cho trần chờ. Dùng 100 ms làm ứng viên lab cho P9. p95 lấy thứ hạng làm tròn lên trên mọi phản hồi kể cả lỗi. Máy local có chạy replay một phần thời gian đo E2 nên không dùng p95 này để dự báo production.

## NAT và nhịp dự đoán

Hai tài khoản JWT cùng IP, mỗi lượt 50 request cách 160 ms, một trong năm thuộc luồng thưa.

| HTTPS | Can thiệp thưa | Can thiệp dày | Gọi ML | p95 |
|---|---:|---:|---:|---:|
| base | 0/30 | 79/120 | 35 | 58,24 ms |
| fast | 0/30 | 90/120 | 69 | 56,06 ms |
| early | 0/30 | 91/120 | 42 | 61,98 ms |

Không lượt mixed nào chờ L1 hoặc timeout ML. Ưu tiên đánh giá early trên dữ liệu độc lập. Chênh một request so với fast chưa đủ kết luận early can thiệp tốt hơn. Chi phí giảm 27 lần gọi trong 150 request. Luồng dày là lịch tổng hợp, chưa có nhãn tấn công thực tế.

Replay 30 lịch nhóm JWT riêng. Base can thiệp 1203/1560 request dày với 433 lần gọi. Fast và early cùng can thiệp 1264/1560, trung vị số request trước can thiệp giảm từ 14 xuống 11. Fast gọi 887 lần, early 498. Cả ba vẫn can thiệp 30/390 request thưa. Với khách hoặc cùng tài khoản, cả ba vẫn can thiệp 334/390 request thưa. Không tạo định danh từ header tùy ý. Đưa hạn chế này vào P7 và P9.

## Backoff và phục hồi

| Kịch bản replay | Số lỗi 4 s → 2 s | Trung vị đến snapshot thành công sau phục hồi 4 s → 2 s |
|---|---:|---:|
| Gián đoạn 4 s từ đầu | 90 → 90 | 3692,5 → 1691 ms |
| Gián đoạn 11 s từ đầu | 120 → 180 | 755 → 892 ms |
| Mất ML trong giây 5–11 | 90 → 120 | 1682 → 1771 ms |

Replay dùng callback 55 ms. Có 1140 lần can thiệp mỗi cấu hình trong đoạn mất ML khi đã có cache. Khi chưa có cache, không ghi nhận can thiệp trong đoạn mất ML.

Docker dừng và bật lại ML lab 3 lượt mỗi trần, không khởi động lại gateway. Mỗi trần đạt 144/144 HTTP 200 lúc chưa có cache, tổng lỗi transport 39 với 4 s và 41 với 2 s. Trung vị từ lúc Compose báo healthy đến lúc gửi request đầu nhận 403 là 3230,56 và 3230,41 ms. Đây là mốc block, không đo thời điểm dự đoán đầu hoặc HTTP 429 đầu. Giữ trần 4 s làm đối chứng lab. Cần đo ticket bị thay thế, thời gian hoàn tất và lỗi ghi cache để giải thích khác biệt với replay.

## Phạm vi chốt P6

- Đã có bằng chứng local cho [P6.3](P6_3_DECISION_AUDIT.md), [P6.4](P6_4_PAIRED_VALIDATION.md), [Confirm](P6_4B_CONFIRM_LAB.md), P6.4C và P6.4D. Các biến thể lab không sửa Lua production.
- Chưa chốt toàn bộ P6. Cần CI/CD trên SHA phát hành, xác minh image và Shadow sau triển khai, kiểm tra đủ log 72 giờ riêng cho main #23. Số đo main #23 không chứng minh bản P6.3 local đã chạy trên EC2.
- Cho phép chuẩn bị [P7](P7_DATASET_ENTRY.md) song song. P8 đối chứng với đếm request. P9 kiểm tra trên lịch độc lập, gồm luồng hợp lệ gửi cụm, NAT ẩn danh và tải sát trần L2. Chưa chấp nhận tỷ lệ can thiệp nhầm E2 hiện tại.

## Bằng chứng và tái lập

[HTTPS](evidence/p64d/https.csv) · [Từng lượt](evidence/p64d/trials.csv) · [Phục hồi](evidence/p64d/recovery.csv) · [Replay](evidence/p64d/replay.csv) · [SHA-256](evidence/p64d/manifest.json)

Dữ liệu gốc ở D:/ASG-Benchmark/P64D-01 (live.jsonl, early.jsonl) và P64D-02 (replay.jsonl). 540 bản ghi replay ban đầu khớp toàn bộ trước khi thêm early. Tổng hợp 720 lượt, 66.600 sự kiện, 30 seed 99000–99029 mỗi kịch bản và biến thể. HTTPS dùng seed 97400–97402 với cách tạo lịch như P6.4C. Lượt early bổ sung chạy riêng sau khi xem replay. Runner cuối đã gộp early vào mixed và đọc đủ log. Manifest ghi mã cuối cùng sau bổ sung. Không dùng thử nghiệm này để xác nhận độc lập.

Dùng điều kiện lab như P6.4C, từ gốc repo, cổng 18443 và subnet Docker lab trống.

```powershell
$lab = (Resolve-Path tests/ml_integration).Path
$out = New-Item -ItemType Directory -Path ("D:/ASG-Benchmark/P64D-" + [guid]::NewGuid())
Push-Location $out.FullName
try {
    python -B "$lab/test_p64d.py"
    if ($LASTEXITCODE) { throw "unit" }
    python -B "$lab/run_p64d.py" --replay
    if ($LASTEXITCODE) { throw "replay" }
    python -B "$lab/run_p64d.py"
    if ($LASTEXITCODE) { throw "live" }
    python -B "$lab/summarize_p64d.py" live.jsonl replay.jsonl
    if ($LASTEXITCODE) { throw "summary" }
} finally { Pop-Location }
```
