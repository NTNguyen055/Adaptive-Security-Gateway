# P6.4 · Đối chứng quyết định Adaptive

**Phạm vi.** Lab local ngày 29/12/2026. Baseline main #23 `0e56c2b2a4557395a25ba96e23903a96b87e559c` lấy từ Git archive. P6.3 là mã local trên nhánh codex/p63-decision-audit. Cùng model v3 freeze `a6447c7e6ddd45c8153d689962cae760bc148c550cec7c9c0ed43cf9520ad349`, hysteresis 2/4, timeout 80 ms. Không gửi traffic đến EC2, không sử dụng holdout. Không thay đổi chính sách production.

## HTTPS loopback, chuỗi nhanh

5 nhóm ghép cặp, mỗi nhóm chạy cả ba cấu hình theo thứ tự xáo trộn có seed. Mỗi lượt tạo Gateway mới, cùng ML và Redis lab trong một project. Backend Python trả 200. Giới hạn lab L1 200 RPS, L2 1000/60 s. Một GET / kiểm tra sẵn sàng đi qua hook như E2E trước, sau đó 65 GET tuần tự theo lịch 150 ms. Các mốc tính từ **sau** phản hồi readiness, lấy thời điểm bắt đầu request đầu tiên nhận 429 và 403. Số HTTP 200 không gồm readiness. Số inference và fallback gồm readiness. Log level được kiểm tra khớp mã HTTP trên cả 975 request đo.

| Bản | HTTP 200 trước 429 theo thứ tự 5 lượt | Trung bình | Trung vị trước 429 | 429 đầu | 403 đầu | Lần gọi ML/lượt | Timeout tổng |
|---|---|---:|---:|---:|---:|---:|---:|
| main 1000 ms | 7, 19, 7, 7, 14 | 10,8 | 7 | 1201 ms | 3300 ms | 10 | 1/50 |
| P6.3 1000 ms | 10, 10, 10, 10, 17 | 11,4 | 10 | 1651 ms | 3751 ms | 9 | 1/45 |
| P6.3 500 ms | 7, 7, 7, 7, 7 | 7 | 7 | 1200 ms | 2400 ms | 16 | 4/80 |

- Chênh lệch ghép cặp P6.3 − main theo số request là +3, −9, +3, +3, +3. Trung vị +3, trung bình +0,6. Chênh lệch +11 lần trước không phải hiệu ứng ổn định. Chỉ năm cặp, có nhiễu lập lịch trên máy Docker dùng chung và một phần thời gian chạy kiểm tra offline. Không suy ra ý nghĩa thống kê hay SLO.
- Trung vị p50/p95 HTTP theo lượt lần lượt 25,14/43,40 ms, 25,42/44,28 ms và 22,42/40,21 ms. p95 dùng nearest rank. HTTP 429/403 kết thúc sớm nên không so chi phí xử lý thuần theo p95 này. CPU/RAM trong CSV là một mẫu **sau** mỗi lượt, không dùng làm giá trị đỉnh hay trung bình tải.
- Tổng 200/429/403 lần lượt 54/70/201, 57/77/191 và 35/44/246. 500 ms cần thêm 7 lần gọi mỗi lượt (+77,8% so với P6.3 1000 ms). Các timeout được giữ trong số liệu.

## Vì sao có chênh lệch

1. Main chấm cả vector lạnh [1,1,0,0], IF 0,752208 vượt 0,730262. P6.3 chờ ba mốc trước đó để tính hai khoảng cách. Ở nhịp 150 ms, chi phí ban đầu điển hình là 450 ms. Trở lại vector lạnh sẽ tạo lại tín hiệu thiếu cơ sở.
2. Lịch refresh xét trên request, không chạy đúng mỗi giây độc lập. Khi các GET cách nhau 150 ms, phải qua 7 khoảng (1050 ms) mới đủ 1000 ms. Inference bất đồng bộ, verdict cần request sau đọc. Một lần đánh giá không tương đương một lần tăng streak.
3. P6.3 lượt 5 có IF đầu 0,728721, rate 0,3333, dưới ngưỡng. Hai verdict tiếp theo đạt IF 0,740355 và 0,749934. Phải chờ thêm một chu kỳ nên 10 thành 17, không timeout. Request thứ ba mất 298 ms làm lịch gửi trễ tối đa 148,54 ms. Không có bằng chứng cho rằng chính độ trễ phản hồi thứ ba gây IF đầu thấp.
4. Main lượt 2 có chuỗi IF 0,752208 → 0,715842 → 0,744373 → 0,751966 (làm tròn). Verdict sạch đặt lại streak, tới request thứ 20 mới có 429. Main lượt 5 có timeout và 14 request trước 429. Không loại các lượt này khỏi đối chứng.
5. Replay giữ bước sau đầu ở 150 ms, chỉ đổi khoảng đầu 50–340 ms mỗi 10 ms. P6.3 1000 ms khi callback 22 ms cho qua 11 request ở 17 lịch và 18 ở 13 lịch, tính cả mốc đầu. Tại 210 → 220 ms, IF chuyển từ 0,73433 xuống 0,72774, chuỗi cần thêm một refresh. Mốc này chỉ thuộc dữ liệu thử. Lần cũ dùng sleep 120 ms **sau** phản hồi và loại readiness, nên không quy nguyên nhân duy nhất cho lượt cũ nếu không có trace gốc.

## Phương pháp replay

[Runner Python](../tests/ml_integration/run_p64_replay.py) lấy vector từ tracker Lua. Model đã kiểm checksum chấm theo lô, kiểm tra chéo một mẫu với predictor. [Fixture Lua](../tests/ml_integration/p64_replay.lua) chạy lại hook, lịch refresh, cache và adaptive policy với đồng hồ, timer và HTTP giả lập. Một nhóm IP mỗi trace, chạy sạch từ đầu, không mô phỏng TTL vượt 120 giây, tranh chấp worker, network hay rule trước hook. Đây là can thiệp dự kiến của hook, không phải HTTP thực tế.

Mỗi cấu hình có 30 lịch ghép cặp trên 8 kịch bản và hai độ trễ callback cố định 22/70 ms. Seed 6400–6429. E1 là 15 request cách 800–1200 ms, E2 là 2 cụm 6 lần đến, dưới ngưỡng là 30 lần cách 1150–1400 ms. Shared ghép hai luồng E1. Fast là 65 lần cách 130–165 ms. Mixed ghép fast và 10 lần đến chậm cùng IP. Outage giả lập không có verdict thành công trong 4 giây đầu của fast. Startup kiểm tra độ nhạy theo khoảng đầu. Chỉ số thời gian trong replay tính từ mốc đầu. Trung vị có điều kiện trên lượt có can thiệp, luôn xem kèm số lượt có 429.

Không dùng tỷ lệ can thiệp trên dữ liệu tổng hợp làm FPR người dùng thật. Cấu hình thử nghiệm chỉ tồn tại trong harness. Chưa thay đổi tham số Gateway hoặc model.

## E1 và E2 qua HTTPS

Ba lượt mỗi bản ở 1000 ms, Gateway mới mỗi ca, readiness /health/ không đi qua hook. E1 dùng 15 GET tuần tự, nghỉ 0,8–1,2 s sau phản hồi với seed 20261219 đến 20261221. E2 gồm hai cụm 6 GET, tối đa 3 đồng thời, cách nhau 1,5 s. Đối chiếu tổng từ chối với asg_final_decisions_total và số log hook. Một lần chạy thử ban đầu dừng vì giả định sai rằng mọi GET đều đến hook, đã loại trước khi chạy đủ ma trận.

| Ca | Bản | HTTP 200 | Rule giới hạn | Adaptive can thiệp | Số tới hook |
|---|---|---:|---:|---:|---:|
| E1 | main | 33/45 | 0 | 12 (4, 4, 4) | 45 |
| E1 | P6.3 | 42/45 | 0 | 3 (0, 0, 3) | 45 |
| E2 | main | 29/36 | 7 | 0 | 29 |
| E2 | P6.3 | 23/36 | 12 | 1 | 24 |

E1 giảm 20 điểm phần trăm. Lượt cuối P6.3 có hai rate_score 1,1111 liên tiếp, IF dưới ngưỡng, sau đó cần cooldown. E2 tăng 6 lần can thiệp, trong đó thêm 5 từ rule trước ML. Không quy chênh lệch rule cho model. Thời điểm tới thực tế và cạnh tranh worker khác nhau giữa lượt. Chưa phân giải từng module L1/L2.

## Phương án thử trong replay

3.360 trace, 149.940 lượt vào hook, 9.351 vector phân biệt. Mỗi cột dưới đây dùng cùng 30 lịch với callback sau 22 ms. Hai bản 500 ms toàn cục và ba phương án cục bộ chỉ là thí nghiệm. Các phương án cục bộ dựa trên P6.3, nền 1000 ms.

- **selective** dùng 500 ms nếu khoảng cách trung bình ≤200 ms.
- **pilot** như selective, thêm điều kiện chờ khi lịch sử trải dưới 100 ms và count10 ≤9. Trong fixture, chờ đồng nghĩa fallback, không dùng verdict cache.
- **confirm** như pilot nhưng chỉ dùng 500 ms nếu mức Adaptive của request trước bằng 0, sau khi lên mức giới hạn quay về 1000 ms. Không đổi hysteresis 2/4. Chưa có bản hiện thực đa worker. Mốc 100 và 200 ms là giả thuyết chọn sau khi thấy E2, cần kiểm định ngoài mẫu.

| Chỉ số | main 1000 | P6.3 1000 | P6.3 500 | confirm |
|---|---:|---:|---:|---:|
| Fast, trung vị số request trước 429 | 8 | 11 | 8 | 8 |
| Fast, trung vị tới 429 (ms) | 1189,5 | 1637 | 1184,5 | 1184,5 |
| Fast, trung vị tới 403 (ms) | 3287,5 | 3693 | 2357,5 | 3274 |
| Fast, số lần gọi ML | 291 | 270 | 480 | 291 |
| E1, can thiệp /450 | 98 | 30 | 47 | 30 |
| E2, can thiệp /360 | 0 | 90 | 90 | 0 |
| Dưới ngưỡng Rate Guard, can thiệp /900 | 125 | 18 | 18 | 18 |
| Hai người dùng chung IP, can thiệp /900 | 488 | 455 | 507 | 455 |
| Mixed, can thiệp riêng luồng chậm /300 | 240 | 240 | 268 | 268 |
| Outage, trung vị tới 429 sau mốc 4 s (ms) | 1383,5 | 1784 | 1181,5 | 1181,5 |

E2 với callback 70 ms có 0 can thiệp ở cả bốn cấu hình, vì verdict thứ hai đến sau cụm cuối. Không suy ra rằng inference chậm an toàn hơn. Mixed ở 70 ms vẫn có 259/300 lượt luồng chậm bị ảnh hưởng với confirm. Outage là mất kết quả ML từ đầu, không có cache nóng. Trong replay mọi request đến hết giây thứ 4 đều được phép, tất cả lượt phục hồi có 429 sau đó. Đã kiểm chứng stop/start container riêng ở P6.3.

**Khuyến nghị** giữ P6.3 1000 ms làm đối chứng và đánh giá confirm ở Shadow lab. Chưa phát hành ENFORCE. Trước khi chọn chính sách cần tách nhóm theo danh tính đã xác thực với cơ chế bảo vệ IP chung, kiểm thử fallback khi thiếu định danh, phân nguồn rule E2, đo timeout và CPU trong tải, lặp trên dữ liệu độc lập. Điều kiện tối thiểu là không tăng can thiệp ở E1/E2 hoặc luồng chậm chung NAT so với P6.3. Confirm đang trượt điều kiện NAT. Chưa sửa logic sản phẩm.

## Bằng chứng và chạy lại

[HTTPS nhanh](evidence/p64/pairs.csv) · [E1/E2 HTTPS](evidence/p64/benign.csv) · [112 tổ hợp replay](evidence/p64/replay.csv) · [SHA-256](evidence/p64/manifest.json). JSONL gốc nằm ngoài Git tại `D:/ASG-Benchmark/P64-013a1452/final/verified`. Chỉ dùng thư mục verified cho số liệu cuối.

PowerShell tại gốc repo, Docker local và image như [P6.2A](P6_2A_ADAPTIVE_ACCEPTANCE.md), model ngoài repo đúng D:/ASG-Benchmark/P2.3. Dành riêng 18443 và subnet lab. Chạy tuần tự trong thư mục trống. Không dùng Python -O vì runner có assertion.

```powershell
$scripts = (Resolve-Path tests/ml_integration).Path
$out = New-Item -ItemType Directory -Path ("D:/ASG-Benchmark/P64-" + [guid]::NewGuid())
Push-Location $out
try {
    python -B "$scripts/run_p64_pairs.py"
    if ($LASTEXITCODE) { throw "pairs failed" }
    python -B "$scripts/run_p64_pairs.py" --benign
    if ($LASTEXITCODE) { throw "benign failed" }
    python -B "$scripts/run_p64_replay.py"
    if ($LASTEXITCODE) { throw "replay failed" }
    python -B "$scripts/summarize_p64.py"
    if ($LASTEXITCODE) { throw "summary failed" }
} finally { Pop-Location }
```
