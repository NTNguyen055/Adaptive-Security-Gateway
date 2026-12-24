# P1.5 · Production readiness and release validation

## P1.5.6.7 · Shared host metrics and release profiles

The active #18 manifest is stored outside Git in the deployment account's observability directory, named after the full release SHA. The deployed configuration is:

```json
{"health":"https://host.asg.internal:9444","website":"https://website.asg.internal:9444","events":true}
```

These two datasource aliases preserve the dashboard UIDs. They share the host TSDB, not independent failure domains. Only the HTTPS readiness check runs outside the application host. If the application host stops, local Grafana and the TSDB are also unavailable. No additional scrape job is added to the Gateway Prometheus.

* Jenkins host: systemd/asg-probe-export.service runs /opt/asg-probe/website_https.py. It serves only four gauges from the existing probe sample. TCP 9443 accepts the application private IPv4 /32 only. The private key stays on Jenkins. Copy only the public export.crt to /opt/asg-health/probe.crt on the app host.
* Application host: systemd/asg-pull-probe.timer runs pull_probe.py every 20 seconds. The check timestamp is preserved. Stale data becomes Unknown after 150 seconds. The puller does not call the website. The previous sample is preserved on validation failure.
* The external Docker network asg-host-link is internal, subnet 172.29.44.0/29. The systemd bridge uses 172.29.44.1:9444 and accepts only Grafana at 172.29.44.2. The TLS certificate covers both DNS aliases. Prometheus listens on 127.0.0.1:9091. The bridge does not grant Docker access. Grafana trusts a bundle of system CAs and the bridge public certificate. Never export the private key.
* Both leaf certificates expire 2027-12-24 UTC. Rotate before expiry and refresh the bundle when system trust changes. Validate both DNS names and the probe IP SAN. Stage replacements before restarting the corresponding units. Verify the timer, website sample age and Viewer queries afterwards.

For each new release, Jenkins carries forward the validated previous manifest only if no explicit target manifest exists. A pre-created target takes precedence. Missing manifests with an existing rendered directory fail closed. Keep prior manifests, directories and the root-owned /opt/asg-health/bridge.yml for rollback. Jenkins verifies the overlay against the release Git blob even when rolling back to #18. Update the host overlay in a coordinated maintenance window if its content changes. Never run base Compose with --remove-orphans against this installation. Use the full pipeline including migration. To disable a source, explicitly provide a new SHA manifest omitting it, verify the release, then stop its collector. An empty object selects base dashboards. Do not erase data volumes.

The source copies of the systemd units are in systemd/ beside this document. They require the matching host addresses and existing P1.5.6 collectors. Do not install on benchmark hosts. The current installation predates the Jenkins inheritance change. Merge this branch through develop before starting a new main deployment.

## P1.5.3 · Recovery from main build 17

- Run the full main pipeline. Migration extracts the verified Compose and validation files into a temporary directory. The application checkout remains in place. Compose uses the original project directory and runs migration with stdin closed. A successful migration writes a private, per-build baseline outside Git. The deploy stage checks it again under the deployment lock. Restarting at Deploy without a matching baseline is unsupported.
- The only supported mixed state is commit `5a37317` with the exact three main #15 image IDs and the original App and Gateway labels recorded in `baseline.py`. The old ML image has no revision label. For that combination only, expect `Validated rollback target: c7fd80b...`. A successful deploy moves all services forward. If activation fails, recovery uses the verified P0 commit and image IDs. Pre-activation checks leave the original checkout in place. Any other mixed state requires investigation before migration.
- Check the migration success line, target SHA, running revision labels and Gateway read-only mounts. The verifier compares live nginx.conf and Lua checksums after activation and rollback. A Compose rollback does not reverse database migrations. If recovery fails, stop automated retries and preserve the baseline and logs.
- The Grafana service label tracks the Git tree of `grafana/provisioning`. A changed tree triggers Compose recreation with the existing data volume. A changed release profile also changes the mount source. Dashboard files continue to use provisioning polling. Test with `python -B monitoring/release/check_upgrade.py` in a full local clone with the pinned Grafana image and python:3.12-slim cached.
- The isolated upgrade lab observed 3 → 5 → 5 → 3 dashboards. CloudWatch registration persisted on rollback. The existing standalone dashboard and second Prometheus UID are outside the managed set. Preserve both until dashboard and alert dependencies have been audited. Do not delete the Grafana volume to clear registrations.

Nhánh P1 đã kiểm thử bằng Docker cách ly. Không có timer, collector hay overlay nào được tự bật trên EC2 khi tạo nhánh.

## Trước khi merge vào main

Trên EC2 đã chạy Grafana, tạo service account riêng trong tổ chức chứa dashboard ASG với vai trò Viewer, có quyền xem dashboard và truy vấn datasource. Lưu token ở máy deploy, ngoài checkout và ngoài manifest. Không đưa token vào Git, lệnh shell, log Jenkins hay đoạn chat. Với tài khoản deploy và Bash, dùng các lệnh dưới đây cho lần tạo đầu tiên. Dòng nhập token được ẩn.

```bash
(
  set -euC
  umask 077
  cd /home/ubuntu/appointment-web
  read -rs -p 'Grafana Viewer token > ' token
  test -n "$token"
  printf '%s\n' "$token" > grafana-viewer.token
)
```

File phải thuộc tài khoản deploy, mode 0600, không dùng symlink. Kiểm tra trước từ checkout P1 trên host bằng `python3 -B monitoring/release/verify.py /home/ubuntu/appointment-web --preflight`. Trên bản cũ chưa có script, Jenkins thực hiện bước này từ commit release trước migration. Nếu token hết hạn hoặc Grafana không truy cập được, khôi phục quyền Viewer trước khi chạy lại. Bootstrap khi chưa có container chỉ dùng cấu hình cơ sở, kiểm tra Grafana database và Prometheus trực tiếp. Sau bootstrap, tạo token rồi chạy lại lệnh trên bỏ `--preflight` để xác nhận đủ dashboard.

CD lấy ID thực tế của container App, Gateway và ML đang chạy. Trạng thái thiếu một trong ba hoặc Docker không trả về inventory sẽ chặn deploy. Jenkins so sánh OCI revision của cả ba image với SHA release. Sau rollback, ID của từng container phải trùng snapshot. Rollback Compose không hoàn tác database migration hay nới quyền log.

Trước khi cập nhật tag latest, Jenkins đợi tối đa 185 giây cho bước xác minh. Kiểm tra Grafana database, cấu trúc năm dashboard, datasource, Prometheus readiness và scrape Gateway mới qua Grafana. CloudWatch chỉ kiểm tra đăng ký datasource, cần kiểm tra dữ liệu RDS và IAM riêng. Profile health yêu cầu đủ Node, sáu container, năm trạng thái dịch vụ và Redis INFO. Profile website cần một probe định kỳ thành công sau khi bắt đầu xác minh, không phát thêm request. Profile events cần reader hoạt động, Loki ready và đọc lại đúng canary qua Grafana. Canary chỉ chứa mốc thời gian, thuộc stream riêng `asg-release-check`. Lỗi sau kích hoạt dẫn đến rollback kể cả khi nguyên nhân thuộc nguồn giám sát ngoài EC2. Xác nhận lịch collector, DNS, TLS và đồng bộ giờ trước khi bật profile.

## 1. Hiện trạng và phạm vi thay đổi

Ngày 23/12/2026 lúc 21:27 UTC+7, kiểm tra metadata EC2 qua SSM. Project adaptive-security-gateway có Gateway UID/GID 101:101. Thư mục telemetry bind mount 1000:1000 mode 0775 và file security.v2.json.log 0:0 mode 0644 che quyền đã thiết lập trong image. Volume audit đúng chuẩn. PID 1 và ba tiến trình con đều mở cả hai stream, không còn dùng file legacy. Chưa chạy migration, USR1 hay thay quyền trên máy thật.

Probe HTTPS công khai thử một lần nhận HTTP 200 sau 485 ms và nội dung healthy với DB và cache ok. Đây là một mẫu tại thời điểm thử. Không suy ra uptime hay tốc độ của trang chủ.

## 2. Log Gateway

- Jenkins khóa thư mục BASE_DIR bằng flock trong từng stage migration và deploy. Sau Compose up thành công, trước khi xác nhận release, [ec2_logs.py](../../scripts/log_rotation/ec2_logs.py) chạy prepare. Công cụ kiểm tra project, ID, StartedAt, hai mount, UID, file thường, số hard link, trạng thái khóa và quyền audit. Chỉ hỗ trợ Docker Linux local trên EC2 đúng layout. Controller LOCAL vẫn giữ nguyên.
- Kết quả mong đợi là thư mục telemetry 0:101 mode 0750 và file đang ghi 101:101 mode 0640. Giữ inode và nội dung. File legacy và error.log có mode 0600. OpenResty có thể đổi chủ error.log sang worker khi reopen. Reader dùng UID 65532, GID 101, mount chỉ đọc. Không cấp cho reader volume audit hoặc Docker socket.
- Lỗi sau khi khởi động kích hoạt rollback Compose. Các quyền đã siết được giữ nguyên, không mở rộng trở lại. Nếu xảy ra lỗi giữa chừng, kiểm tra metadata, dung lượng, transaction lock và descriptor trước khi retry. Không xóa khóa, archive hay checkpoint để ép chạy.
- Jenkins không gửi USR1. Sau CD, chạy kiểm tra chỉ đọc từ thư mục project EC2 bằng `python3 -B scripts/log_rotation/ec2_logs.py check`. Nếu cần xoay log, dùng riêng chế độ `rotate-if-due` trong khung bảo trì. Hai file được đổi tên cùng giao dịch. Xác minh descriptor của master và worker, rồi khóa archive 0:0 mode 0600. Lần đầu có dữ liệu và chưa có archive sẽ kích hoạt rotation. Các lần sau theo tuổi một ngày hoặc dung lượng 20 MiB telemetry, 10 MiB audit.
- [Service](../../scripts/log_rotation/asg-rotate.service) và [timer](../../scripts/log_rotation/asg-rotate.timer) là tùy chọn. Xác nhận tài khoản ubuntu, nhóm docker và đường dẫn Jenkins. Chỉ cài ở máy thử sau khi check thành công. Tài khoản điều khiển Docker có quyền lớn, bảo vệ Git checkout và các unit. Timer kiểm tra 15 phút một lần, không xóa archive. Cần có kế hoạch lưu trữ và cảnh báo dung lượng trước khi chạy lâu dài. Để dừng lịch, dùng `systemctl disable --now asg-rotate.timer` và chờ giao dịch đang chạy hoàn tất.

## 3. Website và Prometheus

Dùng [lịch và rule](../health/README.md) cho hai máy độc lập. Probe định kỳ gọi HTTPS /health/ đúng một lần, không redirect, xác minh certificate, hostname, HTTP 200 và JSON tối đa 4096 byte. Mẫu cũ hơn 150 giây bị loại. Từ chối JSON trùng khóa. HTTP tổng cũ vẫn bao gồm health. Bộ đếm và histogram ứng dụng loại health theo đường dẫn có sẵn. Không tin vào header nhận dạng probe. Mỗi lần gọi vẫn thực hiện SELECT 1 và thao tác cache của Django.

Trang chủ có thể lỗi dù /health/ thành công. Kiểm tra HTML riêng bằng website(homepage=True) ngoài benchmark. Không đưa thao tác này vào lịch hoặc ghi kết quả vào textfile định kỳ. Không chạy bộ thu hoặc lưu lượng kiểm thử trên ASG-Benchmark.

## 4. Chọn nguồn theo release

Mặc định không có manifest và Jenkins giữ bộ dashboard P1.3 cơ sở. Các nguồn bổ sung cần chuẩn bị trước. Trên host thử, dùng thư mục /home/ubuntu/appointment-web/observability do tài khoản deploy quản lý, mode 0700. Đặt file JSON tên <40 ký tự SHA của commit main>.json mode 0600, không dùng symlink. Cấu hình dưới đây dùng tên DNS giả định.

```json
{
  "health": "https://host-metrics.internal",
  "website": "https://website-metrics.internal",
  "events": true
}
```

Chỉ thêm trường khi nguồn đã sẵn sàng. Hai endpoint là Prometheus riêng truy cập qua HTTPS từ Grafana. Cần DNS riêng, đường mạng hạn chế và CA được Grafana tin cậy. Bộ sinh chỉ kiểm tra định dạng URL, không kiểm tra DNS, quyền truy cập hoặc chứng nhận thực tế. Không dùng URL ví dụ trên production, không đưa credential vào file. Không mở public port cho Prometheus hay Node Exporter.

Trước khi bật events, nghiệm thu quyền rotation ở release cơ sở. Chuẩn bị thư mục logs/asg-events-state riêng cho 65532:101 mode 0700. Nếu đã có reader, dừng trước khi chuyển quyền, giữ nguyên checkpoint và xác nhận file offset.json đọc được bởi UID mới. Không dùng chung state giữa hai reader. Kiểm tra dung lượng và retention 72 giờ của Loki.

Jenkins tạo thư mục cấu hình theo SHA bên cạnh manifest. Không sửa tại chỗ profile đã sinh. Jenkins kế thừa manifest cũ khi chưa có file mới. Để quay về cấu hình cơ sở, tạo manifest {} cho SHA tiếp theo. Giữ các file phiên bản cũ để rollback. Khi có lỗi, Jenkins dùng overlay hiện tại để down rồi chọn lại cấu hình theo commit trước. Kiểm tra cả app, Gateway và image ML đã lưu. Kiểm tra datasource cũ còn tồn tại sau khi gỡ overlay. Không tự động xóa dữ liệu hoặc datasource. Chưa cấu hình thông báo alert.

## 5. Nghiệm thu

- Lab ngắn 39 giây với reader 65532:101 nhận đủ 236/236 sự kiện, 4/4 scrape và 1.200/1.200 phản hồi HTTP 200 sau khởi động. Tổng CPU trung bình của Node Exporter, Prometheus riêng, reader và Loki là 1,587% một core. Tổng các đỉnh working set lấy mẫu riêng lẻ là 82,77 MiB. P95 proxy hai lượt là 13,79 và 8,88 ms. Thời gian chờ ML sẵn sàng không tính vào phép đo. Cửa sổ này quá ngắn để kiểm tra rate Redis 5 phút, không dùng để kết luận mức tiêu thụ dài hạn.
- Đã chạy kiểm tra migration trên Linux, rotation OpenResty thật trong lab, restart reader, fixture TLS, đối soát HTTP, ML, security, fingerprint và regression offline của benchmark. Đã thử Grafana 12 và Loki với năm dashboard, năm UID datasource và sự kiện tổng hợp. Endpoint health/website trong smoke test là tên giả, không phải xác minh kết nối từ Grafana đến hai máy thật.
- Đã kiểm tra Bash và mô phỏng đường rollback bằng lệnh Docker và Git giả. Chưa chạy Jenkins thật. Sau CD trên staging, kiểm tra 01.1, 01.2, 03.12, 04.1, 05.1–10. Đối chiếu thời gian scrape và cờ Unknown khi nguồn ngừng, không suy ra Healthy từ dữ liệu thiếu.
- Trên staging cần kiểm tra log sau recreate/reboot, mất kết nối Loki, cursor khi inode thay đổi, rollback qua hai commit, chi phí CPU/RAM/disk và độ trễ dưới tải đại diện qua ít nhất một chu kỳ retention. Không dùng kết quả lab ngắn để ký duyệt SLO production.
