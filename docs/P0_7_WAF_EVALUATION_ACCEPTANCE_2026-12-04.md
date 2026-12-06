# BÁO CÁO NGHIỆM THU P0.7.2 — WAF EVALUATION, REMEDIATION & LIVE ENFORCEMENT

**Đề tài:** Nghiên cứu giải pháp Adaptive Security Gateway phòng chống tấn công lớp 7 dựa trên OpenResty và Machine Learning

**Mã hồ sơ:** ASG/P0.7.2/ACC-01
**Phiên bản:** 1.0 — ngày 04/12/2026 (GMT+7)
**Repository:** https://github.com/NTNguyen055/Adaptive-Security-Gateway
**Branch:** `feature/p0-security-baseline`
**Remote checkpoint tại thời điểm review:** [`ed1533a99242a0612735d98c7750984e952c7550`](https://github.com/NTNguyen055/Adaptive-Security-Gateway/commit/ed1533a99242a0612735d98c7750984e952c7550)
**Checkpoint detector WAF v2 (LOCAL):** `a6bee40328e5dc839e855d2e90899fbc086fdd2f`
**Trạng thái:** **SCOPED LOCAL TECHNICAL ACCEPTANCE WITH FINDINGS — FORMAL CLOSURE PENDING.** Chờ owner xác nhận residual risks, review/stage/commit/push source và hồ sơ. P0.7.3 chưa được cấp quyền chạy workload.

> Hồ sơ tổng hợp terminal outputs do chủ dự án cung cấp và source/protocol đã review. Ba transcript detector v1, regression v2 và holdout v2 được đối chiếu lại theo từng JSON record khi lập báo cáo; các kết quả khác được ghi theo outputs và checkpoint đã nghiệm thu, không khẳng định đã kiểm toán độc lập mọi raw evidence trên máy chủ dự án. SHA-256 seals không phải chữ ký số. CI PR-29 #10 chỉ áp dụng revision P0.6, không thay thế CI của revision cuối P0.8.

## 1. Mục tiêu, phạm vi và kết luận điều hành

P0.7.2 đánh giá detector rule-based SQLi/XSS ngoài corpus tuning P0.6, ghi nhận giới hạn, khắc phục một nhóm thiếu signature, kiểm tra regression và đánh giá lại bằng contextual holdout mới. Tiếp đó xác minh image chạy đúng detector và enforcement thực tế trong Gateway pipeline, không dùng production hay dữ liệu bệnh nhân thật.

| Checkpoint | Kết quả | Phạm vi |
|---|---|---|
| P0.7.2.1–.3 | ACCEPTED | Inventory, exclusion, contextual labels và lock v1 |
| P0.7.2.4 | ACCEPTED WITH FINDING | v1: 144 rows, 24 FN SQLi |
| P0.7.2.5 | REMEDIATED | v2: 144/144 known regression, không còn FN trên tập v1 |
| P0.7.2.6.1 | ACCEPTED | 67/67 targeted safety checks |
| P0.7.2.6.2 | ACCEPTED WITH FINDINGS | 120 external-source contextual rows, 12 FN; không tuning tiếp |
| P0.7.2.7.1–.2 | REVIEW COMPLETE WITH FINDINGS | Source/evidence và residual application risk |
| P0.7.2.7.3 | ACCEPTED | Incremental image, 47/47 parity, 169/169 guards |
| P0.7.2.7.4 | ACCEPTED — corrected evaluation | 5 controls, final 208/208 unit tests, corrected receipt và predecessor |
| P0.7.2.7.5 | REPORT PREPARED | Owner review/commit/push còn lại |

Không coi detector detection rate là exploit prevention rate, không coi năm live controls là một holdout mới, không coi acceptance của WAF là Baseline Ready hay ML Ready.

## 2. Methodology và tính độc lập của corpus

**Protocol:** [BENCHMARK_PROTOCOL.md](../tests/benchmark/docs/BENCHMARK_PROTOCOL.md), v0.5, checkpoint `837e97ca38cd214031c9bfac135b1b14fe66ecdb`. Tên workstream Independent WAF Evaluation được giữ theo kế hoạch; mức độc lập thực tế được mô tả là *contextual holdout*, không phải blind test độc lập về semantic family hoặc independent human reviewer.

- Exclusion inventory P0.6: `waf_benign_corpus.json` (74), `waf_attack_corpus.json` (32), `waf_context_controls.json` (9), tổng 115 rows gồm 101 mandatory gates và 14 diagnostics. Các inline/safety fixtures cũng được xem xét. Không đưa diagnostics vào denominator mandatory gates.
- Candidate v1: 160 author-created rows; loại 16 rows thuộc bốn template SQLi mơ hồ (`SQLI-05/06/09/10`) trước chạy detector; locked 144 = 80 benign + 24 SQLi + 40 XSS, bốn contexts query/form/JSON/multipart, mỗi context 36 rows. Sáu SQLi và mười XSS templates lặp qua bốn contexts.
- v2 external-source: 60 benign texts mới, 10 SQLi + 5 XSS templates dựa trên OWASP CRS v4.29.0, lặp bốn contexts, tổng 120 rows. AI-assisted review và operator approval trước lock; các labels có điều kiện theo hypothetical sink. Exclusion kiểm tra normalized literal overlap với corpus cũ, không chứng minh semantic independence. Không khẳng định mọi upstream test đều là ground truth của ứng dụng thực tế.
- Native OpenResty `resty`, engine image pin v1, input snapshots read-only, `--network none`. Harness mô phỏng request fields/contexts, dùng native regex/parser, không thực thi payload vào database/browser/backend. Controls 12 rows (8 positive, 4 benign) kiểm tra harness; loại khỏi confusion matrix.
- Freeze nhãn/corpus trước evaluation; sau khi thấy FN v1, corpus v1 chỉ còn là known regression. Không sửa rules theo holdout v2 rồi giữ tên independent test. Giữ cả UNKNOWN, wrong-class, lỗi inspection và stderr để tránh silently dropping rows.

**Nguồn tái lập:** [WAF_INDEPENDENT_EVALUATION.md](../tests/benchmark/docs/WAF_INDEPENDENT_EVALUATION.md), [WAF_CONTEXTUAL_HOLDOUT_REVIEW.md](../tests/benchmark/docs/WAF_CONTEXTUAL_HOLDOUT_REVIEW.md), [WAF_V2_EXTERNAL_REVIEW.md](../tests/benchmark/docs/WAF_V2_EXTERNAL_REVIEW.md), `tests/benchmark/harness/waf_corpus_lock.py`, `waf_v2_lock.py`, `waf_held_out.lua`; external source [OWASP CRS v4.29.0 regression tests](https://github.com/coreruleset/coreruleset/tree/v4.29.0/tests/regression/tests) theo review đã lưu. Không khẳng định xác thực độc lập reviewer hoặc toàn bộ upstream source metadata; kiểm tra license trước redistribution.

## 3. Kết quả detector và diễn giải thống kê

Đơn vị phân tích là corpus row (synthetic value trong một request context), không phải attack family độc lập. TP/FN theo attack label của corpus, TN/FP theo benign label; wrong_class và UNKNOWN được ghi riêng. Cả ba runs không có UNKNOWN hoặc wrong_class. Các metrics dưới đây tính trên toàn bộ classified rows; không có rows bị loại sau chạy.

| Metric | v1 — holdout trước remediation | v2 — cùng corpus, known regression | v2 — holdout mới |
|---|---:|---:|---:|
| Rows | 144 | 144 | 120 |
| TP | 40 | 64 | 48 |
| TN | 80 | 80 | 60 |
| FP | 0 | 0 | 0 |
| FN | 24 | 0 | 12 |
| Accuracy | 83,33% | 100% | 90,00% |
| Precision | 100% | 100% | 100% |
| Recall | 62,50% | 100% | 80,00% |
| F1 | 76,92% | 100% | 88,89% |
| Specificity | 100% | 100% | 100% |
| FPR | 0% | 0% | 0% |
| FNR | 37,50% | 0% | 20,00% |
| Balanced accuracy | 81,25% | 100% | 90,00% |
| SQLi recall | 0/24 (0%) | 24/24 (100%) | 36/40 (90%) |
| XSS recall | 40/40 (100%) | 40/40 (100%) | 12/20 (60%) |

Công thức: accuracy=(TP+TN)/N; precision=TP/(TP+FP); recall=TP/(TP+FN); F1=2TP/(2TP+FP+FN); specificity=TN/(TN+FP); FPR=FP/(FP+TN); FNR=FN/(FN+TP); balanced accuracy=(recall+specificity)/2. Không gán precision bằng 0 hoặc 100 khi denominator bằng 0 (ví dụ SQLi v1 không có predicted SQLi).

**Đối chiếu trực tiếp:** cùng corpus v1, TP tăng 40 → 64 và FN giảm 24 → 0, TN giữ 80 và FP giữ 0. Recall tăng 37,5 điểm phần trăm, bằng chứng remediation trên các mẫu đã biết. Không lấy thay đổi 62,5% → 80% giữa hai holdouts khác nhau làm causal estimate của remediation. XSS 100% → 60% cũng không chứng minh regression trên cùng mẫu.

### 3.1. Contextual holdout v2

| Context | TN | TP SQLi | TP XSS | FN SQLi | FN XSS | FP | Tổng |
|---|---:|---:|---:|---:|---:|---:|---:|
| Query | 15 | 9 | 3 | 1 | 2 | 0 | 30 |
| Form | 15 | 9 | 3 | 1 | 2 | 0 | 30 |
| JSON | 15 | 9 | 3 | 1 | 2 | 0 | 30 |
| Multipart | 15 | 9 | 3 | 1 | 2 | 0 | 30 |
| Total | 60 | 36 | 12 | 4 | 8 | 0 | 120 |

120/120 hoàn tất inspection: 360 inspected values, 720 regex calls, 90 body reads (query không đọc body). Ba missed templates lặp ở cả bốn contexts; ở cấp template, 12/15 phát hiện, gồm 9/10 SQLi và 3/5 XSS. Không coi 60 attack rows là 60 attack families độc lập. Nhóm XSS legacy/XML và executable JavaScript sink có giả định riêng, không trộn thành kết luận về ordinary HTML sink. Không dùng row-level IID confidence intervals như bằng chứng tổng quát hóa; mẫu được chọn có chủ đích, prevalence không đại diện production. FPR quan sát 0/60 không chứng minh FPR thực tế bằng 0.

## 4. Remediation và regression contracts

WAF-EVAL-01: sáu SQLi templates v1 bị bỏ sót trong bốn contexts. Bổ sung hai signatures context-aware cho stacked SELECT và Boolean subquery/EXISTS vào `nginx/lua/waf_sqli_xss.lua` (6 dòng bổ sung, không thay pipeline/parser/policy). Không trình bày đây là cách vá tất cả SQLi; lớp ORM/parameterization vẫn là bảo vệ chính ở backend.

| Bộ kiểm thử sau sửa | Mandatory executions | Kết quả |
|---|---:|---|
| P0.6 original corpora | 101 | 101/101 |
| Known contextual regression v1 | 144 | 144/144 |
| Controls (v2 regression) | 12 | 12/12 |
| Normalization / Unicode | 18 | 18/18 |
| Inspection safety | 21 | 21/21 |
| Resource budget | 11 | 11/11 |
| Multipart/auth coverage | 17 | 17/17 |
| **Tổng** | **324** | **324/324** |

Tổng 324 là số executions mandatory trong đợt remediation và safety regression đã được nghiệm thu theo outputs chủ dự án, không phải số payload độc lập. 14 diagnostic probes của P0.6 giữ riêng; bốn technical/literal probes WAF-050/064/065/066 vẫn match. Các parser ambiguity/JSON duplicate key và normalization limitations vẫn cần giữ policy scope. Không tính lại 12 controls của holdout v2 vào tổng này, không cộng 208 Python tests hoặc live controls vào detector accuracy.

## 5. Residual security risk review

| Finding | Evidence / risk | Disposition và hành động |
|---|---|---|
| WAF-EVAL-01 | 24 FN trên v1, v2 regression 24/24 SQLi | REMEDIATED — Regression Accepted; không tuyên bố universal coverage |
| WAF-EVAL-02 | EXT-SQLI-03, 4 FN; dialect-specific Boolean expression | OPEN — Residual Risk; giữ ORM/parameterized queries, review raw SQL khi thay đổi backend; không tune holdout v2 |
| WAF-EVAL-03 | EXT-XSS-03/04, 8 FN; direct JavaScript expression trong hypothetical executable sink | OPEN — Residual Risk; ưu tiên contextual output encoding và tránh unsafe DOM sinks; không tune holdout v2 |
| FE-01 | `docappsystem/static/assets/js/mask.js` .html() với giá trị động | REVIEW; module chưa thấy được load trong template đã review; nếu giữ, dùng text-safe API |
| FE-02 | `docappsystem/static/assets/plugins/fullcalendar/jquery.fullcalendar.js` HTML concatenation cho title/category/color | REVIEW; module chưa thấy được load; tạo DOM an toàn, validate color nếu giữ |
| FE-03 | `docappsystem/static/assets/plugins/simple-calendar/jquery.simple-calendar.js` event.summary HTML concatenation | REVIEW; module chưa thấy được load; harden hoặc loại bỏ nếu không dùng |
| FE-04 | Static demo HTML và asset dư thừa | REVIEW; kiểm tra exposure và loại bỏ file không cần ở P0.8; review CDN SRI riêng |
| LOG-03 | Native Nginx error context, residual P0.6 | REVIEW; kiểm soát retention và quyền đọc, cấm ingest native/restricted logs vào ML |

Static review tại remote `ed1533a`: application views/urls cho thấy ORM và fixed health SQL `SELECT 1`; không thấy raw dynamic SQL sink trong phạm vi review; public appointment search hạn chế query; template/JS review không tìm thấy active executable user-data sink trong phạm vi đã xem. Homepage dùng ORM và không xử lý query controls. Review 35 Django templates và 8 custom/plugin JS files không đồng nghĩa đã audit mọi vendor JS, dynamic context, demo pages, dependency vulnerabilities hoặc deployment AWS. Không kết luận các FN là backend vulnerabilities đã khai thác. Các FE findings là potential sinks/exposure cần kiểm tra, không phải confirmed active XSS.

**Disposition đề xuất:** giữ WAF-EVAL-02/03 OPEN, review FE-01–04 tại P0.8, owner xác nhận risk acceptance trước baseline tag. Nếu thay đổi source enforcement, đánh giá regression/requalification tương ứng; không lặp lại toàn bộ WAF chỉ vì hoàn tất tài liệu. ML behavioral research không mặc định bù được signature misses; SQLi/XSS cần defense in depth ở ứng dụng.

## 6. Source-to-image provenance và guard qualification

| Identity | Giá trị |
|---|---|
| Historical remote/pilot source | `ed1533a99242a0612735d98c7750984e952c7550` |
| Local detector checkpoint | `a6bee40328e5dc839e855d2e90899fbc086fdd2f` |
| Detector v1 SHA-256 | `601ba6bf1ebaf591553203a45e3ee80da5a926a8b81662abdc1a86d3a66dd603` |
| Detector v2 SHA-256 | `66608bd53fef1b98da844efc784c765f3c9a9b970398f817f35a5b150bc76478` |
| Parent/Development image | `sha256:565033e94352cd0548b806809fd0d1caa72c53369d69207241a258107fa4f8c3` |
| Candidate tag | `adaptive-security-gateway:benchmark-waf-v2` |
| Candidate image ID | `sha256:00337adb9644f51e6a39b1c747b7eedb4733b0baa59cc22ff0556acc39b89d64` |
| Build evidence manifest SHA-256 | `bc8f4a37cc3c2bd21aef7e6c3b4f96fc999bd73f39c815f8ab05e7ad34bdb39b` |

Incremental derived image: pinned local parent, `--pull=false --network none`, chỉ copy committed detector với owner 101:101/mode 0644. Development tag được giữ. 47 runtime files đối chiếu theo report (25 Lua, 17 resty vendor, 3 Prometheus, 1 nginx.conf, 1 GeoIP). Lần đầu mapping vendor path sai (BENCH-EXEC-15); recheck dùng `/usr/local/openresty/lualib/` và đạt 47/47, build evidence checksums 8/8. Đây là scoped parity, không phải full filesystem comparison, clean rebuild byte-identical hoặc signed supply-chain attestation.

Guard requalification: 169/169 Python units, read-only transition preflight, historical v1 và active v2 identities riêng, TLS/owner/seals verified. Không retag image arbitrary, không tự động cấp quyền performance. Xem [GATEWAY_IMAGE_TRANSITION.md](../tests/benchmark/docs/GATEWAY_IMAGE_TRANSITION.md).

## 7. Live Gateway Enforcement — B-only functional integration

- Batch: `20261204T134336Z-14956ace16c840b2`; Group B: `20261204T134353Z-3ca8efdd20844975`.
- Local isolated HTTPS, exact chain/IP/certificate pin; 5 sequential non-mutating GET controls tại homepage, không k6 workload. No redirect/retry. Canonical DB fixture giữ nguyên; fresh owned Redis/log/audit volumes.
- Expected attribution: `security_policy`, risk state `final`, mỗi response ID nối đúng một schema 3 terminal log. Ba blocked requests có schema 1 audit event, không event ban; benign không có audit event.

| Control | Nguồn | HTTP | Action / reason | Risk | Upstream seconds | Audit |
|---|---|---:|---|---:|---|---:|
| LIVE-01 | Benign before | 200 | pass / none | 20 | 0.058 | 0 |
| LIVE-02 | WAF-101 known SQLi | 403 | block / waf_sqli | 100 | empty string | 1 |
| LIVE-03 | WAF-1021 remediation | 403 | block / waf_sqli | 100 | empty string | 1 |
| LIVE-04 | WAF-117 known XSS | 403 | block / waf_xss | 100 | empty string | 1 |
| LIVE-05 | Benign after | 200 | pass / none | 20 | 0.030 | 0 |

5/5 status/terminal correlation; 3/3 attack audit joins. Timing rỗng cùng terminal provenance phù hợp block trước upstream; không phải independent backend request trace. Risk 100/20 là final pipeline scores, khác detector score offline (80/0); không gán thành ground truth label.

| Telemetry / state | Observed |
|---|---|
| Security counter delta | waf_sqli +2; waf_xss +1 |
| Behavioral arrivals/completions | 5/5, 2xx=2, 4xx=3 |
| Size samples/errors | 5/0 |
| Privacy schema and marker | PASS trên security/audit/metric snapshots được kiểm tra |
| Redis risk/authorized ban/legacy ban/manual blacklist | 0/0/0/0 trước và sau |
| Redis epoch | `f2d265d6c4a680b3564ae84460bc521ee6102823`, unchanged |
| Fixture | unchanged |
| Shutdown/restore | 4 containers exit 0, Development restored, marker absent |

Chỉ có một chuỗi benign–block–benign, chưa phải multi-client NAT/load test. Redis counts là before/after snapshots, không chứng minh không có transient writes. Privacy checks không bao phủ mọi error/application logs hoặc payload encodings. Behavioral counters aggregate không phải per-client features. Xem [WAF_LIVE_ENFORCEMENT.md](../tests/benchmark/docs/WAF_LIVE_ENFORCEMENT.md).

## 8. Execution findings, correction và final closure

| Finding | Root cause | Correction/evidence | Status |
|---|---|---|---|
| BENCH-EXEC-15 | Vendor library path mapping sai trong parity harness | Correct runtime path; 47/47, 8/8 checksums | RESOLVED |
| BENCH-EXEC-16 | Evaluator yêu cầu `-` cho blocked upstream timing, Nginx JSON log xuất `""` | Chấp nhận `""`/`-` cho block, benign yêu cầu numeric nonnegative timing; 19/19 targeted; replay sealed evidence accepted | RESOLVED |
| BENCH-EXEC-17 | Local corrected evaluator không khớp pinned fingerprint | Thay bằng reference đã review; 200/208 (2 failures, 6 errors) → 208/208; giữ nguyên guard | RESOLVED |

Original integration status vẫn `FAIL`, reason `live_block_reached_upstream`. Không sửa summary hoặc reseal batch cũ để biến FAIL thành PASS. Corrected evaluator đánh giá lại chính evidence gốc, không phát sinh HTTP traffic. Final receipt dành riêng cho batch và correction đã review; predecessor guard replay evaluator và kiểm tra actual runtime, không chấp nhận tùy ý failed batches.

| Binding | SHA-256 |
|---|---|
| Original evaluator (LF normalized) | `0c67382f4ec3b4d5af802053d14e4a55bea4a4af6c0bfccb187725a2c1890710` |
| Corrected evaluator (LF normalized) | `098aa757fd4405f0d74814aa4686f1c0946835f542c9ac7d913bbcd1b11defb6` |
| Original batch manifest | `5c7477353f0455d7e8872c53f8c94c26b2b2f9a52b63de5bf153355ed5996cc7` |
| Original B manifest | `c42c669db1afbc82f5cdb51ae1609d79a890e5f90ae9c035333c5af2622bf1d2` |
| TLS CA | `1490495228aa436e1d2249c8f8fd140b30edbe9b242aa60c83821693c59de027` |
| TLS server | `d3b08b0bab5b0378f29c2549504078d9bd119917c2b19d181360ca031ca17938` |

Final local Python regression: **208/208 PASS, 4.461 s**, gồm 191 previous + 17 receipt/predecessor tests; earlier 169/188/191 checkpoints không cộng thêm. Corrected acceptance `report.accepted=true`; predecessor requalification `gateway_variant=v2`, 8 distinct historical Redis epochs, Development preserved, ports closed, `experiment_validity=not_performance_experiment`, `workload_authorized=false`. Closure checksum 4/4: original failed `unit-tests.log`, `unit-tests-recheck.log`, `acceptance-receipt.log`, `predecessor-preflight.log`.

## 9. Evidence inventory và truy vết

Root LOCAL `D:/ASG-Benchmark/`; không đưa raw restricted audit, secrets, private keys, `.env` hoặc patient data vào Git. Các paths là nơi evidence được ghi theo transcript, không phải bản sao đã kiểm toán độc lập. Lưu original failures và checksums; backup độc lập còn cần xác nhận.

| Directory dưới root | Nội dung / verification |
|---|---|
| `waf-contextual-holdout-v1` | Locked corpus 144, controls 12, raw JSONL/stderr; 6 checksums theo kết quả trước đó |
| `waf-remediation-v2-regression` | Inputs v2, original/known regression, 16 checksum OK; v1 inputs preserved |
| `waf-remediation-v2-safety` | 18+21+11+17 checks, 8 checksum OK theo checkpoint trước |
| `waf-contextual-holdout-v2` | Review, lock, inputs, image-id, controls/results/stderr; pre/post lock PASS và 12 checksum OK |
| `waf-v2-image-build` | Source commit, base/candidate image, derived Dockerfile, detector, build/provenance/recheck logs; 8 checksum OK |
| `waf-v2-image-transition` | Unit 169/169, read-only transition preflight, 2 checksum OK |
| `20261204T134336Z-14956ace16c840b2/B` | Responses, terminal/audit, metrics, reputation, runtime/fixture; inner/outer original seals PASS |
| `waf-live-acceptance-20261204T134336Z-14956ace16c840b2` | Separate `acceptance.json` + seal, verified via predecessor |
| `waf-live-integration-closure` | 4 logs và SHA256SUMS, 4/4 verified |

V1 corpus SHA-256 `1c1d9bb04296b1974941db3c6c66aae3ed685e0925b57fd42bbd7d3045e79e1b`, v1 lock SHA-256 `738709990e418d5bbbfd688c6d622a820cc73102f7107325ffd5bf0443b07b4e`. V2 reviewed templates artifact SHA-256 `4d8bda406a93bf7efcd7a2f84d3d0714899210df169f544e036a09033c59b876`. V2 locked corpus fingerprint cần lấy từ chính lock/evidence local nếu đưa vào publication; không suy đoán hash từ review file.

Nguồn review: terminal transcripts v1 (`Pasted text(5).txt`), remediation (`(6)`), holdout v2 (`(7)`), build (`(8)`), transition (`(9)`), failed units (`(10)`), final units (`Pasted text(20261204-145707).txt`) và corrected receipt/preflight JSON user cung cấp trong chat ngày 04/12/2026. Tên transcript để truy vết review, không phải files cần commit. Các con số safety, full parity recheck và live outputs theo kết quả user đã gửi trước đó; không tuyên bố mọi raw artifact đã được mở lại.

## 10. Chuyển sang P0.7.3 — Performance Benchmark (chưa authorize)

P0.7.1 đã có protocol và kỹ thuật pilot v1. Historical batch `20261204T065845Z-4e29ad6fc9484a2a`, A/B mỗi nhóm 60 warm-up + 120 measured requests; intended load và accounting complete, technical pilot acceptance, experiment validity pending review. A direct HTTP, B HTTPS nên chênh lệch gồm Gateway/TLS/proxy và security, không phải pure WAF cost. Không sử dụng pilot v1 làm main baseline v2.

P0.7.3 preparation cần review scheduler boundary amendment, request-ID join/metric accounting, freeze source/config/workload/image và evidence backup; dùng qualified predecessor v2 `20261204T134336Z-14956ace16c840b2`. Giữ `WAF_V2_INTEGRATION_ACCEPTED=False` cho đến checkpoint authorization riêng. Protocol E1 A/B: 0.5/1/2 RPS, 50/30/20 request mix, idle/warm-up/measure/drain/settle, main 3 repetitions per arm per load (18 runs, 2520 measured slots dự kiến). Chỉ chạy v2 pilot khi approved để kiểm chứng scheduler/runtime/evidence; không tự động mở khóa full main matrix. Giữ nguyên guardrails tài nguyên, target local, native TLS verify và no production workload. P0.7.4–.6 tiếp tục security under load/collateral, observability overhead và consolidation; P0.8 final CI/versioning.

## 11. Acceptance checklist và formal closure

- [x] Detector v1 holdout, known remediation regression, contextual holdout v2 và residual findings được ghi nhận.
- [x] Scoped image provenance, live enforcement, corrected acceptance, predecessor và final regression theo outputs local.
- [x] Original failures và corrected evidence được bảo toàn theo seal verification đã báo cáo.
- [ ] Owner review residual WAF-EVAL-02/03, FE-01–04, LOG-03 và giới hạn của phương pháp; chấp thuận hoặc mở action riêng.
- [ ] Review exact local working tree, xác nhận chỉ các source/docs dự kiến; no secrets/raw evidence; commit và push feature checkpoint. Ghi SHA thực tế sau commit, không điền SHA dự đoán.
- [ ] Xác nhận independent evidence backup; giữ local evidence theo retention protocol.
- [ ] P0.7.3 preparation/authorization riêng, P0.8 CI tại final revision; không coi CI lịch sử là acceptance revision mới.

**Kết luận:** P0.7.2 technical acceptance WITH FINDINGS trong phạm vi LOCAL. WAF v2 là qualified candidate phục vụ nghiên cứu Rule-Based Gateway, không phải production release. Không yêu cầu chạy thêm live controls hoặc detector suites chỉ vì tạo hồ sơ. Formal closure cần owner acknowledgement và checkpoint commit/push. Giữ mục tiêu chính của đồ án: đánh giá ML trên behavioral windows có ground truth độc lập, so C0/C1 để tách đóng góp Adaptive, không gán WAF outcome hoặc current risk thành nhãn huấn luyện.
