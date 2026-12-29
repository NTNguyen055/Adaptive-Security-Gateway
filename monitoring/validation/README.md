# Theo dõi tài nguyên và Shadow trên EC2

## Phiên 72 giờ · P6.2B main #23

Mốc đầu 29/12/2026 02:05:08 UTC+7, mốc cuối dự kiến 01/01/2027 02:05:08 UTC+7. Timer tạm `asg-p63-72h.timer` đã khởi chạy một lần service `asg-p63-72h.service`. Service dùng đồng hồ monotonic, mốc 0 đến 432 cách nhau 600 s. Tự thoát sau mẫu cuối, giới hạn cứng 72 giờ 2 phút. Không tự khôi phục sau reboot. Bản chụp riêng của sample.py và observe.py trong thư mục root 0700, log chỉ chứa tổng hợp. Không phụ thuộc máy cá nhân. Không thay đổi ứng dụng. Đây là baseline main #23, không đo mã P6.3 local.

Hai mẫu đầu 02:05:08, 02:15:08 không lỗi, mỗi mẫu up=1 và 40/40 scrapes, mode=1, adaptive_total=0. Chưa nghiệm thu 72 giờ. Để kiểm tra qua SSM chạy lệnh chỉ đọc:

```sh
systemctl show asg-p63-72h.service -p ActiveState -p RuntimeMaxUSec
wc -l /var/lib/asg-p63-72h/samples.jsonl
tail -1 /var/lib/asg-p63-72h/samples.jsonl
```

Sau khi kết thúc, dùng bản summarize.py của nhánh P6.3 với bản sao log qua stdin. Đọc `continuity.complete_72h`, `longest_shadow_seconds` và `breaks`. Không ghép qua reboot, restart Gateway, reset đếm, sample lỗi hoặc thiếu scrape. Độ liên tục ở mức lấy mẫu không chứng minh tuyệt đối không có gián đoạn giữa hai scrape. Nếu cần dừng sớm, dùng `sudo systemctl stop asg-p63-72h.service`. Giữ log sau khi dừng, không tạo lại trên cùng file.

## P2.0 · Phiên đo ngắn ngày 24/12/2026

EC2 Prod giữ nguyên t3.medium và commit `a3367cd`. Múi giờ Việt Nam UTC+7. Mẫu thủ công 15:37:37, tiếp theo 15:40 và mỗi 10 phút đến hết 22:30. Thu đủ 43 dòng gồm 1 mẫu đầu và 42 mẫu theo lịch. Lịch systemd tạm trong /run không tự khôi phục sau reboot. Timer đã ngừng sau phiên đo.

## Điểm xuất phát

| Nguồn | Kết quả |
|---|---|
| EC2 | Đĩa dùng 19.456.479.232 byte, còn 21.010.685.952 byte. RAM khả dụng 2.756.661.248 byte. CPU bận 1,01% trong một giây |
| Volume | Prometheus 3.665.920 byte, Grafana 53.800.960 byte, Loki 200.704 byte, audit 16.384 byte, log Nginx 573.440 byte |
| Gateway | 40/40 scrape thành công trong 10 phút. Counter tích lũy gồm 5 request ứng dụng, 0 HTTP 5xx, 0 block và 1 predict |
| Grafana Viewer lúc 15:37:59 | 5 dashboard, 5 datasource, 13 rule đã kiểm tra cấu hình. 5 dịch vụ khỏe, 6 container có dữ liệu mới, Redis INFO thành công, probe HTTP 200 khoảng 444 ms |

Lúc 15:39, Prometheus báo retention theo thời gian 15 ngày, giới hạn theo kích thước 0B (tắt giới hạn theo dung lượng). Tổng kích thước 8 file log Docker đang ghi là 44.098 byte, chưa tính file đã xoay. Docker dùng json-file với cấu hình max-size/max-file lần lượt 10m/3 cho ML, 5m/2 cho Loki và reader, 20m/5 cho các container còn lại. Xem [kết quả cuối phiên](../../docs/observability/P2_RESOURCE_STORAGE.md).

## Kiểm tra và lấy số liệu

Trên EC2, dùng các lệnh chỉ đọc sau. File JSONL nằm ngoài checkout, quyền root 0600. Không lưu token, dữ liệu người dùng hoặc nội dung log. Các lệnh xem timer chỉ áp dụng khi lịch còn hoạt động.

```bash
systemctl list-timers --all asg-p2-20261224.timer
sudo journalctl -u asg-p2-20261224.service --no-pager -n 12
sudo wc -l /var/lib/asg-p2-20261224/samples.jsonl
sudo tail -n 1 /var/lib/asg-p2-20261224/samples.jsonl
```

Sau khi lấy bản sao JSONL qua kênh quản trị, chạy trên máy phân tích bằng PowerShell trong thư mục repository.

```powershell
Get-Content -LiteralPath ./samples.jsonl | python -B monitoring/validation/summarize.py
```

Kiểm tra số dòng, thời điểm đầu/cuối, gaps và errors trước khi kết luận. Các trường bộ nhớ và đĩa dùng byte. Volume dùng du theo block cấp phát. Không cộng dung lượng volume vào tổng đĩa đã dùng. CPU một giây chỉ là mẫu điểm. Dùng lịch sử Prometheus cho xu hướng CPU, container, website, Redis và dịch vụ. Dùng increase theo từng series cho lưu lượng trong đúng khoảng đo, vì counter có thể reset. Hai cửa sổ scrape đầu chồng lấn. Không suy rộng kết quả thành tốc độ tăng trưởng dài hạn hay xác nhận retention 72 giờ.

Service chạy ưu tiên thấp, CPUQuota 15% của một core, MemoryMax 96 MiB, giới hạn 50 giây mỗi lần, chỉ kết nối localhost. Để dừng sớm nếu cần, dùng `sudo systemctl stop asg-p2-20261224.timer`. Không tác động các timer asg-health đang phục vụ production.
