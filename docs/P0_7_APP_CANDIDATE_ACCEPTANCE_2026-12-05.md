# P0.7 — App Candidate Qualification and Frontend Acceptance

**Ngày:** 2026-12-05 (Asia/Ho_Chi_Minh)  
**Branch:** `feature/p0-security-baseline`  
**Kết luận kỹ thuật:** `PASS_WITH_LIMITATIONS`  
**Benchmark identity requalification:** ACCEPTED (read-only preflight).  
**Benchmark activation:** REVIEWED FOR LOCAL PILOT — local activation verification pending; execution requires explicit operator approval.

## 1. Phạm vi và identity

| Thành phần | Identity |
| --- | --- |
| Source FE-01–FE-05 | `74537e159e0592b6af8595677adae7ba1bca70ba` |
| Source FE-06 | `82cfbbb2797110583b8affe4cbcc9016afc73153` |
| Development parent: `adaptive-security-app:local` | `sha256:55f75aadd97eaf6cf3d24f0bebfd02dc3c6b81d73666f5f5f98e853091327901` |
| Historical App: `adaptive-security-app:benchmark-static-v2` | `sha256:49ff8208d5e0e8f8cdbafbd447f60c72d58e8beb92e12106d3248f9d7959f916` |
| Qualified benchmark App: `adaptive-security-app:benchmark-static-v3` | `sha256:779a86cee7a090a3f42dabb4292ae1322b407efa0343262a91614706972d66ea` |
| Gateway: `adaptive-security-gateway:benchmark-waf-v2` | `sha256:00337adb9644f51e6a39b1c747b7eedb4733b0baa59cc22ff0556acc39b89d64` |

V3 được build từ Development parent đã kiểm tra identity, với static tree và template tree từ source checkpoint FE-06. Không cài dependencies mới. Collectstatic chạy trong build; runtime UID 1001, DEBUG=False, USE_S3=False trong lab. Development parent và historical candidate v2 được xác nhận giữ nguyên sau build.

## 2. Findings và remediation

FE-01–FE-05: giữ nguyên phạm vi remediation và bằng chứng lịch sử của candidate v2. FE-06: v2 ghi nhận TypeError tại dòng 115 của `script.92fb35e236d7.js` trên `/admin/doctor-list/` và `/doctor/report/`. Source và manifest review xác định DataTables assets tồn tại nhưng initialization không có dependency được nạp. Hai phiên bản cũ được loại bỏ thay vì kích hoạt lại.

Commit FE-06 thay đổi 21 files (+16/-403): 16 template class markers, một JavaScript initialization block, ba CSS rules và ba DataTables assets. Native HTML tables, Django template logic và server-side pagination được giữ nguyên. Không bổ sung client-side sorting/pagination của DataTables.

## 3. Kết quả thực nghiệm

| Verification | Kết quả | Phạm vi |
| --- | --- | --- |
| V2 Django regression (historical) | 119 PASS, 12 skipped, 0 failure/error | Không phải regression suite thực thi trên v3 |
| V2 HTTP qualification | 352/352 | Historical evidence |
| V2 diagnostic browser | 26/28, hai JS exceptions | Admin và Doctor |
| V3 build | PASS | 312 static files copied, 844 post-processed |
| V3 offline manifest | 187/187 application assets; 312/312 manifest targets | 35 HTML templates; DataTables absent |
| V3 source-to-image parity | 222/222 SHA-256 matches | 187 static files và 35 templates; không kiểm tra toàn bộ backend |
| V3 HTTP exposure | 357/357 | 293 removed originals; 5 historical manifest URLs; 46 retained CSS/JS; 6 fonts; 5 public pages; 2 controls |
| V3 browser Admin | 17/17, PASS_WITH_LIMITATIONS | Headed Edge, synthetic account |
| V3 browser Doctor | 17/17, PASS_WITH_LIMITATIONS | Headed Edge, synthetic account |
| V3 visual review | 4/4 trong phạm vi quan sát; Doctor có FE-07 | Reviewer đọc screenshots người dùng cung cấp |

JavaScript manifest v3: `assets/js/script.1352f51ccfa6.js`. CSS manifest v3: `assets/css/style.6548c1268e37.css`. Không quan sát uncaught JavaScript exceptions trong hai role v3; FE-06 được chấp nhận kỹ thuật trong phạm vi regression. Hai harness v2/v3 có số checks khác nhau; không dùng tỷ lệ PASS để đo security effectiveness hoặc performance.

### Visual review

- `admin-dashboard.png`: icon sidebar, user-circle fallback, hai cards thống kê 1 Doctor/1 Specialization, bố cục và tiếng Việt hiển thị được.
- `admin-sidebar.png`: danh sách Doctor hiển thị một bản ghi synthetic, trạng thái và nút Xem; có thanh cuộn ngang.
- `doctor-dashboard.png`: các icon hiển thị, năm counters bằng 0 phù hợp dataset; avatar hỏng, alt text hiện ra.
- `doctor-sidebar.png`: form báo cáo với hai date inputs hiển thị; chưa có dữ liệu kết quả; avatar hỏng như đã biết.

Visual verdict được ghi tại tài liệu này, không sửa field `visual_glyph_review` trong JSON evidence gốc do harness tạo. Screenshots không chứng minh mọi glyph, responsive layout, thao tác lọc báo cáo hoặc mọi chức năng nghiệp vụ.

## 4. Residual findings và giới hạn

| Vấn đề | Disposition đề xuất | Trạng thái |
| --- | --- | --- |
| FE-07: local avatar HTTP 404 với DEBUG=False, USE_S3=False | Loại uploaded-media serving khỏi benchmark hiện tại; không mở route thiếu access policy | OPEN; accepted residual for scoped LOCAL benchmark |
| External resources | Harness chặn external origins; không chứng minh external resource availability | Lab limitation |
| Lab TLS | Self-signed certificate hết hạn được quan sát ở v2; certificate fingerprint guard v3 PASS; không coi smoke HTTPS là PKI trust validation | Lab limitation |
| Headless GET /login/ HTTP 429 (v2) | Giữ lịch sử; không suy diễn đây là nhãn attack/ML ground truth; nguyên nhân bad_bot_headless chưa được xác nhận bằng terminal telemetry | Historical observation |
| LOG-03 và residual WAF findings | Bảo toàn các technical reviews và risk register trước đó; không đánh dấu owner acceptance thay người dùng | Accepted residual for scoped LOCAL benchmark; review again before P0.8 |
| Parent image layers | Assets không còn ở merged filesystem và các URL kiểm tra; không chứng minh bytes lịch sử bị xóa khỏi mọi layer | Evidence limitation |

Không có bằng chứng rằng mọi URL thay thế, toàn bộ dependency inventory hoặc toàn bộ ứng dụng đều an toàn. Không thực hiện full Django suite hoặc WAF corpus trên v3; các kết quả trước đó giữ nguyên identity và phạm vi. Smoke dataset nhỏ, không dùng làm dữ liệu đo hiệu năng.

## 5. Evidence registry

Root v2: `D:/ASG-Benchmark/frontend-app-image-v2/`

- `asg-static-smoke-20261205000149/http-qualification.json`
- `asg-static-smoke-20261205000149/browser-qualification/` (headless 429)
- `asg-static-smoke-20261205000149/browser-qualification-headed/`
- `asg-static-smoke-20261205000149/browser-qualification-diagnostic/`

Root v3: `D:/ASG-Benchmark/frontend-app-image-v3/`

- `build.log`, `source-commit.txt`, `candidate-image-id.txt`, `dockerfile.sha256`
- `initial-offline-qualification.log`, `source-image-parity.json`
- `asg-static-v3-smoke-20261205101114/http-qualification.json`
- `asg-static-v3-smoke-20261205101114/browser-qualification/browser-qualification.json`
- Bốn PNG screenshots trong thư mục browser qualification trên.

Harness SHA-256:

- HTTP v3: `fee864ea698f3a7d6ff11c65b5209bf5584f3b0854cfc017867f2aa7245e59ad`
- Browser v3: `02b5b6b0b26e59f56292250039e32f6f8be88de44674f886651560c62c91d4c7`

Báo cáo dựa trên transcript kiểm thử của người thực hiện và bốn screenshots đã review; chưa độc lập kiểm tra raw JSON/log files trên máy local. Không chứa credentials, dữ liệu bệnh nhân thật hoặc raw security logs.

## 6. Handoff và closure gates

| Checkpoint | Status |
| --- | --- |
| P0.7.2.7.6.5d — App/HTTP/Browser qualification | Technical acceptance with limitations |
| FE-01–FE-06 | Technical acceptance trong phạm vi evidence |
| Smoke runtime cleanup | ACCEPTED theo transcript ngày 2026-12-05 |
| P0.7.2.7.6.5e — Benchmark App Identity Requalification | ACCEPTED — 224/224 local unit tests; read-only preflight PASS |
| P0.7.2.7.6.6 — Final Documentation & Closure | Owner disposition and activation review recorded; local activation verification pending |
| P0.7.3 — Performance Benchmark | NOT AUTHORIZED |

Cleanup hai smoke projects đã hoàn thành: 8 containers, 8 named synthetic volumes,
2 project networks bị loại bỏ; hai file `smoke.env` đã được xóa; log/status export
và kiểm tra không còn resources theo Compose project đều báo PASS. Sáu Development
containers vẫn chạy (App, Gateway, DB, Redis healthy); App local, Static v2/v3,
Gateway local và WAF v2 còn tồn tại theo image inventory. Không sử dụng global prune.
Raw logs vẫn cần quản lý privacy ở local; việc xóa credentials không phải forensic erasure.

Các evidence bổ sung tại từng smoke directory: `runtime-final-status.txt`,
`runtime-final.log`, `gateway-security-final.jsonl`. Giữ nguyên JSON/screenshot
historical evidence. Các lệnh lưu log thành công theo transcript, chưa kiểm tra
độc lập nội dung logs.

Benchmark guards đã được cập nhật và kiểm thử tại local; App v3 identity riêng cho cả hai arms được xác minh bằng read-only preflight. Historical/development identities và predecessor receipts được giữ nguyên. Gateway WAF v2 không đổi. Chưa cấp quyền thực thi workload; không thay thế identity toàn cục, không sửa evidence cũ hoặc nới safety guards.

**Owner disposition (2026-12-05):** chấp nhận có điều kiện các residual findings trong phạm vi benchmark LOCAL synthetic; không phải production acceptance. Xem Mục 8.


## 7. Benchmark App Identity Requalification — 2026-12-05

Patch `asg-app-v3-identity-transition.patch` đã áp dụng thành công tại local:
13 files (+625/-38), `git apply --check` và hai kiểm tra whitespace không báo lỗi.
SHA-256 patch: `6e7a716c6c495bf76a054a0b6b15dd78b2c86965911be48a456af431eddad779`.

Local unit regression: **224/224 PASS** trong 6.046 giây, khớp kết quả offline
trước khi bàn giao. Dòng `DENIED: live_integration_not_approved` là kết quả
negative test được mong đợi; test kết thúc `ok`. Không phải lỗi suite.

Read-only command:

```bash
PYTHONDONTWRITEBYTECODE=1 python tests/benchmark/harness/pilot_runner.py \
  --verify-app-transition \
  --predecessor-batch 20261204T134336Z-14956ace16c840b2
```

| Preflight verification | Observed result |
| --- | --- |
| Kind | `app_image_transition_preflight` |
| App candidate | `static-v3`; `PASS_WITH_LIMITATIONS` |
| App source-to-image / HTTP / browser | 222 / 357 / 34 checks |
| Gateway candidate | `v2`; 47 runtime source parity files |
| Gateway source revision | `a6bee40328e5dc839e855d2e90899fbc086fdd2f` |
| Predecessor batch | `20261204T134336Z-14956ace16c840b2` |
| Corrected WAF acceptance | `BENCH-EXEC-16`; `accepted: true` |
| Original WAF verdict retained | `FAIL`; `live_block_reached_upstream` |
| Historical WAF control cases | 2 benign passed, 2 SQLi blocked, 1 XSS blocked |
| Historical terminal / audit records joined | 5 / 3 |
| Historical persistent reputation keys | 0 |
| Historical privacy schema/marker | `PASS` |
| Benchmark TLS | `chain_ip_dns_and_key_match` |
| Development preserved | `true` |
| Benchmark ports closed | `true` |
| Workload authorized | `false` |

Arm A và Arm B cùng sử dụng chính xác App Static v3 image ID tại Mục 1.
Kết quả xác minh identity policy trước khi chạy, không phải runtime lifecycle
của một A/B performance run mới. Predecessor lịch sử được phân loại rõ là
`not_performance_experiment`; corrected WAF receipt không phải một lần kiểm
thử WAF mới trên App v3.

Preflight trả về SHA-256 của 11 App evidence files, bao gồm hai harnesses,
các parity/HTTP/browser reports và bốn screenshots. Một số giá trị từ receipt:

| Evidence | SHA-256 |
| --- | --- |
| Source-to-image parity JSON | `d50ba1381185d8101714baf4199cf1afdb8affad201b25dd65fd759eea03fbe9` |
| HTTP qualification JSON | `0a21fe5e88bc986d864fd4ae3763dcf5d97bf37c3123cbba24fecd1a61dfbfdd` |
| Browser qualification JSON | `d2d81cb24ecc44b573e304d81387d7ba91aa02e2590d4b4c6d07ccc76b3dcd16` |
| Gateway evidence manifest | `bc8f4a37cc3c2bd21aef7e6c3b4f96fc999bd73f39c815f8ab05e7ad34bdb39b` |

Nguồn evidence: terminal transcript người thực hiện cung cấp ngày 2026-12-05
(11:11 ICT). Preflight báo cáo việc xác minh các local receipts; tài liệu này
không trực tiếp kiểm tra raw files trên máy người thực hiện. Unit tests và
read-only checks không phải phép đo hiệu năng hoặc bằng chứng hệ thống không
còn lỗ hổng.

**Kết luận kỹ thuật:** P0.7.2.7.6.5e ACCEPTED. Không cần thêm frontend tests,
WAF corpus hoặc image rebuild cho checkpoint này. P0.7.2 closure được tiếp tục tại Mục 8. Tài liệu này không tự cấp quyền
chạy pilot; explicit operator approval và runtime safety gates vẫn bắt buộc.


## 8. Final Documentation & Closure — 2026-12-05

Chủ dự án đồng ý tiếp tục theo disposition đã đề xuất, giới hạn ở LOCAL lab
và dữ liệu synthetic. Không coi quyết định này là production risk acceptance.

| Finding | Disposition |
| --- | --- |
| FE-01–FE-06 | CLOSED trong phạm vi technical acceptance đã xác minh |
| FE-07 | OPEN residual; loại uploaded-media workload khỏi benchmark |
| LOG-03 | MITIGATED / OPEN residual; bounded logging, hạn chế truy cập; native logs không dùng làm ML dataset |
| WAF-EVAL-02 | OPEN residual; dialect-specific SQLi; 4 FN/40 theo hồ sơ đánh giá trước |
| WAF-EVAL-03 | OPEN residual; direct JavaScript expressions; 8 FN/20 theo hồ sơ đánh giá trước |
| External fonts, smoke TLS | Known lab limitations; không đánh đồng với benchmark TLS |
| Historical headless 429 | Historical observation; không dùng làm ML ground truth |

Giữ nguyên corpus, source revisions, evidence, ngưỡng và security policies.
Không suy diễn residual acceptance thành remediation; xem lại các residual
risks trước P0.8 và trước triển khai thực tế. Không dùng held-out corpus để
tuning rồi báo lại kết quả trên cùng tập như đánh giá độc lập.

### Activation review

Source policy `WAF_V2_INTEGRATION_ACCEPTED = True` được review chỉ cho E1 L2
LOCAL pilot có giới hạn, trên App Static v3 và Gateway WAF v2; không phải
main-run, attack-workload hoặc production authorization. Guard không tự chạy
traffic. `--approve-pilot` vẫn là thao tác phê duyệt thực thi riêng biệt của
operator, có maintenance window cho Development và scheduler. Các kiểm tra
identity, sealed predecessor, TLS, resource floors, evidence integrity,
exclusive marker và watchdog được giữ nguyên.

Predecessor hiện tại: `20261204T134336Z-14956ace16c840b2`. Read-only admission
check (không HTTP workload) và explicit pilot command được ghi ở
`tests/benchmark/docs/PILOT_RUNNER.md`. Không replay các batch lịch sử.

**Local activation verification:** PENDING. Sau targeted unit tests và
read-only admission PASS, cập nhật kết quả thực tế tại đây. P0.7.3 chỉ bắt đầu
với một cặp E1 L2 candidate và đánh giá evidence trước khi đo chính thức.
