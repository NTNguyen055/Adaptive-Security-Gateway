# P0.7 — Rule-Based Security Benchmark: Consolidated Acceptance

* **Đồ án:** Adaptive Security Gateway phòng chống tấn công lớp 7 dựa trên OpenResty và Machine Learning.
* **Ngày review:** 07/12/2026 (ICT; batch/run IDs sử dụng UTC).
* **Revision GitHub được review:** [`a9db30f7aa22fe94f527ab7b1c746b6bbced49cb`](https://github.com/NTNguyen055/Adaptive-Security-Gateway/commit/a9db30f7aa22fe94f527ab7b1c746b6bbced49cb), branch `feature/p0-security-baseline`.
* **Disposition:** SCOPED LOCAL ACCEPTANCE WITH FINDINGS AND LIMITATIONS; WP-D closed for the approved reduced scope; full experimental scope remains unverified; P0.8.1 IN PROGRESS.
* **Phạm vi:** hợp nhất báo cáo P0.7.1–P0.7.6, bổ sung E3-F P1 và static review E3 mixed-cohort; không phải production acceptance, CI acceptance tại HEAD mới hoặc cấp quyền workload.


* **Bản hợp nhất tài liệu:** 08/12/2026 (ICT), version 1.1; tên file giữ nguyên để các liên kết hiện có tiếp tục hoạt động.
* **Trạng thái hiện tại:** P0.7 SCOPED ACCEPTANCE WITH FINDINGS AND LIMITATIONS; P0.8 BASELINE READY (research); P1 COMPLETE WITH FINDINGS AND LIMITATIONS (research scope); P2.1 NEXT.

> **Cách đọc:** Mục 1–9 bảo toàn báo cáo acceptance tại mốc 07/12/2026, bao gồm các trạng thái lịch sử. Mục 10 cập nhật handoff ngày 08/12/2026; mục 11 chứa bản đồ và toàn văn nội dung chín technical contracts dưới dạng phụ lục có phân cấp lại heading. Các trạng thái `pending`, `INCOMPLETE`, `workload_authorized: false` và yêu cầu thực thi trong phụ lục là dữ kiện lịch sử, không phải trạng thái hoặc quyền chạy hiện tại. Khi có khác biệt theo thời gian, dùng acceptance ở mục 1–9 và cập nhật mục 10 để xác định disposition mới nhất. Không thay đổi số liệu, không rerun, không cấp quyền workload.

## 1. Mục tiêu và quyết định nghiệm thu

P0.7 xác lập reference Rule-Based trước khi xây dựng behavioral dataset, model và Adaptive Decision. Đánh giá detector nội dung, architecture-level performance, legitimate availability, policy behavior và incremental monitoring cost bằng các phép đo tách biệt. Không sử dụng regression PASS thay cho hiệu quả thống kê; không lấy WAF decision, risk score hoặc HTTP status làm ground truth cho ML.

|Work item|Disposition tại revision review|Giới hạn/gate còn lại|
|-|-|-|
|P0.7.1 Protocol/environment|COMPLETED (technical scope)|Pilot không phải main, giữ guardrails|
|P0.7.2 Independent WAF + App qualification|ACCEPTED WITH FINDINGS (LOCAL)|Residual WAF/FE/privacy, owner review|
|P0.7.3 E1 performance|ACCEPTED WITH LIMITATIONS|Descriptive matched pairs, không production SLA|
|P0.7.4 E2-L|ACCEPTED WITH LIMITATIONS|Planned cohorts và nominal recovery|
|P0.7.4 E3-F P1|SCOPED TECHNICAL ACCEPTANCE WITH LIMITATIONS|Một repetition, actual topology/clock/full provenance chưa xác minh|
|P0.7.4 E3-M-S/D|DEFERRED TO P5; NOT EVALUATED|Qualification riêng, D conditional; không có authorization|
|P0.7.4 E4/E5|SCOPE REVIEWED|E4 live chưa đo; E5 scoped historical faults|
|P0.7.4 WP-D|SCOPED CLOSURE|Full original experimental scope chưa hoàn thành|
|P0.7.5 Observability/monitoring|ACCEPTED WITH LIMITATIONS|External ON/OFF, không isolated observer cost|
|P0.7.6 Consolidation|COMPLETE WITH LIMITATIONS|E3-F integrated; scope decision and roadmap synchronized|
|P0.8 Baseline versioning/CI|.1 IN PROGRESS; .2–.4 OPEN|Exact SHA, CI, artifacts, owner residual review, version/tag|

**Evidence hierarchy:** source và Markdown reports được đọc tại revision GitHub trên; các kết quả lịch sử giữ identity và evidence level gốc. E1 export và monitoring console đã được recompute ở các review trước, không mở lại toàn bộ D:/E: archives trong lần hợp nhất. E2 receipts là operator-reported và các review offline trước. Riêng E3-F ZIP đã cung cấp được mở lại trong lần hợp nhất, kiểm tra CRC, hashes, canonical design, slot sets, request-ID/status joins và native totals. Không có live Docker/Windows inspection hoặc suite execution mới. Không chuyển historical `INCOMPLETE`, `pending_review`, `workload_authorized: false` thành PASS/true.

## 2. P0.7.1 — Benchmark protocol, isolation và safety

* Protocol v0.5, native Windows k6, isolated benchmark Compose, canonical synthetic fixture, pinned runtime identities, state reset, resource watchdog, exclusive ownership marker và sealed evidence/backup. Không production load, external target hoặc credential attempts.
* E1 A = direct Django HTTP; B = OpenResty Rule-Based Gateway + Django HTTPS. Django security giữ ở cả hai arms, ML off. Route mix 50/30/20, measurement tách warm-up/drain/settle. E1 main 0.5/1/2 RPS; 3 repetitions/arm/load.
* Historical pilot v1 `20261204T065845Z-4e29ad6fc9484a2a` có 360/360 successes theo report; không dùng làm main v2. Qualified WAF v2 và App static-v3 được dùng trong các subsequent measurements.
* Admission memory Windows/VM 1,536/768 MiB trong E3-F candidate; không nhầm với runtime watchdog, không nới floor để chạy. Frozen VM 4,107,378,688 bytes, 2 CPUs. Boundaries, safety deadlines và budgets phải lấy từ contract theo từng run, không chuyển authority giữa cells.
* Evidence ngoài Git: primary `D:/ASG-Benchmark/`, secondary `E:/ASG-Backup/`. Không commit `.env`, database, secrets, raw restricted audit, native error logs hoặc patient data. SHA-256 xác minh integrity theo seal đã ghi, không phải digital signature hoặc immutable backup.

Nguồn đặc tả giữ nguyên: [`BENCHMARK_PROTOCOL.md`](../tests/benchmark/docs/BENCHMARK_PROTOCOL.md), [`P0_7_4_SCENARIO_CANDIDATE_2026-12-06.md`](../tests/benchmark/docs/P0_7_4_SCENARIO_CANDIDATE_2026-12-06.md).

## 3. P0.7.2 — Independent WAF và functional enforcement

### 3.1. Detector evaluation

|Metric|v1 holdout trước sửa|v2 known regression trên corpus v1|v2 independent contextual holdout|
|-|-:|-:|-:|
|Rows|144|144|120|
|TP / TN / FP / FN|40/80/0/24|64/80/0/0|48/60/0/12|
|Accuracy|83.33%|100%|90%|
|Precision|100%|100%|100%|
|Recall|62.50%|100%|80%|
|F1|76.92%|100%|88.89%|
|Observed FPR|0/80|0/80|0/60|
|SQLi recall|0/24|24/24|36/40|
|XSS recall|40/40|40/40|12/20|

Synthetic contextual rows, four contexts query/form/JSON/multipart; 12 harness controls tách confusion matrix. v2 holdout 120/120 inspections; 360 inspected values, 720 regex calls, 90 body reads. 12/15 attack templates detected (9/10 SQLi, 3/5 XSS); ba missed templates lặp ở bốn contexts. Không coi row IID hoặc observed FPR=0 là population FPR=0. Corpus v1 sau remediation là known regression, không independent test. Không tuning holdout v2.

WAF-EVAL-01 được remediation bằng hai context-aware signatures (6 dòng thêm) trong `nginx/lua/waf_sqli_xss.lua`. 324/324 mandatory regression executions: 101 original, 144 known, 12 controls, 18 normalization, 21 inspection safety, 11 budget, 17 multipart/auth. Bốn diagnostic probes WAF-050/064/065/066 vẫn match, giữ riêng. WAF-EVAL-02 (4 SQLi FN) và WAF-EVAL-03 (8 XSS FN) OPEN; duy trì ORM/parameterization, contextual encoding và review DOM sinks. Không suy ra backend exploit hoặc universal detector coverage.

### 3.2. Source-to-image và live controls

Gateway detector checkpoint `a6bee40328e5dc839e855d2e90899fbc086fdd2f`; derived candidate `adaptive-security-gateway:benchmark-waf-v2`, pinned local parent; 47/47 runtime files parity và 8/8 build checksums sau sửa vendor path. Không phải full filesystem parity, signed build hoặc clean rebuild attestation.

Live B-only batch `20261204T134336Z-14956ace16c840b2`, run `20261204T134353Z-3ca8efdd20844975`: benign before/after HTTP 200, 2 SQLi và 1 XSS HTTP 403; 5/5 terminal joins, 3/3 attack audit joins; no ban event; unchanged fixture/Redis epoch, restored Development theo report. Không multi-client/NAT load test.

|Finding|Disposition|
|-|-|
|BENCH-EXEC-15 vendor path mapping|RESOLVED; 47/47 scoped parity|
|BENCH-EXEC-16 blocked upstream timing empty vs `-`|Corrected evaluator; 19/19 targeted; preserve original FAIL|
|BENCH-EXEC-17 evaluator fingerprint drift|Reference restored; 208/208 final Python units; historical 200/208 retained|

Original live integration `FAIL/live_block_reached_upstream` không bị viết lại; corrected acceptance receipt replay evidence gốc. Original batch seal `5c7477353f0455d7e8872c53f8c94c26b2b2f9a52b63de5bf153355ed5996cc7`; B seal `c42c669db1afbc82f5cdb51ae1609d79a890e5f90ae9c035333c5af2622bf1d2`. Các unit/regression totals thuộc từng checkpoint, không cộng trùng.

### 3.3. App Static v3 và frontend qualification

App source `82cfbbb2797110583b8affe4cbcc9016afc73153`. FE-06 loại DataTables assets, class markers và initialization lỗi, giữ native HTML table/server-side pagination. 21 files thay đổi (+16/-403). V3 build 312 static files copied, 844 post-processed; 187/187 assets, 312/312 manifest targets; 222/222 scoped source-image parity (187 static + 35 templates), 357/357 HTTP exposure checks, headed Edge Admin 17/17 + Doctor 17/17, visual review 4/4 trong phạm vi quan sát; 224/224 local Python requalification units. V2 historical Django 119 PASS, 12 skips không phải full v3 Django regression.

FE-07 uploaded-media avatar HTTP 404 với DEBUG=False/USE\_S3=False vẫn OPEN; không mở media route thiếu access policy. FE-01–04 potential DOM sinks/exposure và LOG-03 native log context cần review owner/P0.8; app acceptance không bao phủ mọi vendor JS, dependencies, glyph, business flow, parent image layers hoặc production TLS. Không có full v3 Django/WAF rerun. App candidate v3 và Gateway v2 là qualified LOCAL images, không production release.

## 4. P0.7.3 — E1 performance baseline

### 4.1. L2 pilot v2

Batch `20261205T043026Z-e90d6a3f96864184`; 360/360 success gồm warm-up, 120 measurement/arm; 1 RPS. Mean HTTP A/B 34.8291/45.4357 ms; p95 57.1011/122.9433 ms; delta +10.6067/+65.8422 ms. Targeted activation 20/20. Scoped pilot PASS WITH LIMITATIONS; không gộp vào main. Historical pilot report ghi independent backup/restore verification pending tại thời điểm review.

### 4.2. Main E1 — matched architecture comparisons

18 retained runs, 9 matched A/B pairs, 3 per load. 3,780/3,780 contract successes (1,260 warm-up; 2,520 measurement); 0 transport/nonconforming/dropped/unresolved/unaccounted. Goodput A/B bằng offered rate tại ba mức đo; excluded/aborted attempts giữ riêng.

|Load|Mean A / B median (ms)|Median paired mean B-A|Median paired p50 B-A|Median paired p95 B-A|Median paired p99 B-A|
|-|-:|-:|-:|-:|-:|
|0.5 RPS|34.484 / 46.567|+11.852|+10.768|+37.210|+57.953|
|1 RPS|35.651 / 43.111|+7.460|+2.328|+29.923|+40.439|
|2 RPS|32.162 / 39.010|+6.848|+2.602|+20.424|+52.296|

|Load|Mean relative median \[min,max]|p95 delta range (ms)|CPU B-A (pp)|RAM B-A (MiB)|
|-|-|-|-:|-:|
|0.5 RPS|+33.90% \[33.87%,35.04%]|\[33.319,55.431]|+5.516|+11.736|
|1 RPS|+20.92% \[14.24%,25.60%]|\[24.579,52.512]|+4.156|+10.151|
|2 RPS|+21.29% \[19.02%,24.26%]|\[15.200,41.371]|+7.504|+11.589|

Paired deltas là median của từng B-A, không phải chênh lệch marginal medians. Mean và p95 B cao hơn cả 9 pairs; architecture-level HTTP/HTTPS + proxy/security effect, không isolated WAF/TLS cost. HTTP duration loại connection setup; wall latency phạm vi rộng hơn. p99 L1 low resolution. Không saturation, production SLA, universal availability hoặc statistical significance claim. Nguồn E1 detailed export đã được reviewer recompute trước đây; original experimental\_validity pending\_review giữ nguyên.

### 4.3. E1 evidence registry

Design `d2c190461bfbe26c2cadf76ad0ef1f20d6485a7f95866dc9d6b14afe2957915d`; export `E1_MAIN_REVIEW_20261206.json` SHA-256 `42484aa80fc3d4841fbbc1d2ba7f0c948d5fecedbf123785bf99af9e6e6f253f`; final segment seal `9a5f463bae9600aea072df81e84be9fd24e9ac85e5d5e62f90f2307d648f0a98`.

|Retained batch|Pairs|Runs|
|-|-|-:|
|`20261205T080625Z-c1048de5b39d4ede`|L1/L2/L3-P1 (recovery + child seals)|6|
|`20261205T091453Z-02d755340b054e0a`|L2/L3-P2 (recovery + child seals)|4|
|`20261205T100839Z-9f4ca4c40d124e14`|L1-P2|2|
|`20261205T103038Z-9209110e9e1e47bc`|L3-P3|2|
|`20261206T051052Z-1b07149ddc774be3`|L1-P3|2|
|`20261206T052942Z-7448adfc492e461d`|L2-P3|2|

## 5. P0.7.4 — Security under load và collateral

### 5.1. E2-L legitimate burst

Ba repetitions benign-only, 150 attempts/run; 450/450 contract success và terminal joins, 0 policy rejection, transport failure, unaccounted hoặc observed drop. P1 sealed `INCOMPLETE/e2_phase_clock_mapping` giữ nguyên; planned-cohort acceptance tách riêng. P2/P3 `ACCOUNTING_COMPLETE`; contract v2 bảo toàn observed clock deviation và presence-aware metric semantics. P2 targeted 17/17 theo report.

|Rep|Batch|Run|Seal SHA-256|
|-|-|-|-|
|P1|`20261206T090331Z-e8addae05cc74136`|`20261206T090349Z-8b89d6b506df42c9`|`50db3e2d86f15a805df5fd490a79f04b1a190a06626306a5fbb3940f97144372`|
|P2|`20261206T111129Z-234bbd1f79154b47`|`20261206T111147Z-4fe11ad790384677`|`0f5f4af7a068cff117ab6ea11b063271dc449c9d8d4c99f6f4d2df823c1f198f`|
|P3|`20261206T112712Z-6fc553c4505a4019`|`20261206T112732Z-7e8ddeee37224647`|`00f0bb42628bcdb5106889ed9c9946be15bd192056b5d0933329cf61d5dbabf4`|

|Phase|Median run mean ms \[range]|Median run p50|Median run p95 ms \[range]|
|-|-|-:|-|
|Before|48.0530 \[47.0016,48.2804]|45.2099|158.0174 \[146.9078,159.1402]|
|Event|39.2729 \[34.0112,50.7887]|35.0685|92.1591 \[54.1963,131.1924]|
|Recovery|43.8656 \[43.3257,44.7444]|44.2625|76.7250 \[61.9809,93.1093]|

18/18 nominal recovery windows qualified, 60/60 successes mỗi recovery, first window 0–20s và confirmation 40s mỗi run. Before p95 thresholds (2x) lần lượt 293.8156/316.0348/318.2804 ms; observed recovery maxima 176.3966/217.5728/173.6756 ms. Phase origin deltas P1 0/0/1 ms, P2 0/0/0, P3 0/1/1, max jitter 2 ms. Không suy ra cross-source timing hoặc collateral khi abnormal traffic đồng thời.

### 5.2. E3 readiness, Redis và safe lifecycle

WP-B offline plan/evidence/windows/replay đã qualify synthetic scope. Redis isolated functional state 22/22 (`FUNCTIONAL_STATE_PASS`): expired/boundary removal, same timestamp unique member, TTL, distinct key/scope isolation và logical expiry. Source LF digest `9a2cf20b73b0ee9c84c1ea7d104f011ed6318917f1da71117bf73424cce64b39`. Không suy ra actual peer isolation hoặc main HTTP behavior từ isolated Redis script.

E3-ERR-01: native option boolean mismatch trước marker; explicit false options, không nới guard. E3-ERR-02: `monitor_windows_floor` sau runtime preparation, chưa collector/main generator; failed tree giữ unsealed, recovered receipt riêng. Recovery batch `20261206T180415Z-a90339c722954f67`, owner `20261206T180443Z-b271106a3e0f410b`, seal `d4fb1e4471078bdcdd7c444a5a3ac9ed785f47d9194050d39764aac5fe04a3be`; 46 distinct epochs. Native pre-measurement deferral giữ memory floors, exact owned cleanup, fresh restore gate và retain marker nếu closure thất bại. 19/19 targeted regression theo local output; live safe-deferral path sau patch chưa được exercise. Không tự động retry/reseal failed evidence. Memory optimization không đổi WSL/security controls; recommended headroom không phải admission floor.

### 5.3. E3-F P1 — scoped technical acceptance

Một bounded LOCAL read-only candidate, Group B, Monitoring OFF. Ordinary GET, abnormal-intent labels độc lập với decision, không malicious payload, không DDoS capacity test. Contract `P0_7_4_E3_F_POLICY_P1_CANDIDATE.md` không yêu cầu minimum mitigation cho accounting candidate completion. Original result `ACCOUNTING_CANDIDATE_COMPLETE`; accepted within the owner-approved reduced scope. Full E3 experimental validity remains unestablished.

|Phase|Started/HTTP|HTTP 200/pass|HTTP 429/limit|Legitimate success|Abnormal mitigation|
|-|-:|-:|-:|-:|-:|
|Before|30|30|0|100%|N/A|
|Event|180|145|35|N/A|19.44%|
|Recovery|60|54|6|90%|N/A|
|Total|270|229|41|N/A|N/A|

270 unique design slots, 270 starts + 270 ends, 270 unique Gateway terminal IDs, client/terminal ID sets và HTTP statuses khớp. Native 15 Metric/3988 Point, 270 iterations và 270 http\_reqs; không có dropped\_iterations point, slot accounting và native totals nhất quán với no dropped slots. Không có transport/unresolved/unaccounted theo review. Tất cả 41 LIMIT `redis_rate_exceeded`; 229 PASS `none`, valid app marker theo E3 report. Schema 3, GET, main, final risk 20.0, security\_policy; không suy ra score là ground truth. Behavioral after counts 270 arrivals, 229 2xx, 41 4xx, 41 limit, 0 metric errors theo report; generic HTTP delta 284 khác scope. Missing series không thành measured zero. Audit receipt EMPTY 0 bytes, raw\_exported false; không phải audit coverage của attacks.

|Phase|Successful n|Mean ms|p50 ms|p95 ms|p99 ms|
|-|-:|-:|-:|-:|-:|
|Before|30|59.06|44.93|227.73|397.62|
|Event|145|45.80|35.12|161.38|277.12|
|Recovery|54|47.59|44.53|88.91|312.79|

* Nominal schedule 240s (60/60/120); native 239.0011319s, process 239.235s. Event 20s windows: 0/60, 0/60, 35/60 limits. First mitigation delay 48.337s nominal client observation. Sustained mitigation right-censored at 60s horizon, không phải delay đúng 60s.
* Recovery window đầu 4/10 success, 6/10 limited; năm window sau 10/10. Tổng rejection 6/60 = 10%; qualified window đầu 20–40s, confirmation 60s, horizon 120s. Latency limit 455.4654ms. Nearest-rank low-resolution tails; success-only latency không thể suy ra toàn bộ latency hoặc speedup.
* Phase origin delta 0/1/1ms, jitter max 3ms; coarse clock probes 128/120ms acquisition, nằm trong contract, không per-request sync. `clock_mapping_verified`, `temporal_recovery_verified` và `topology_verified` giữ false. P1 planned peer không chứng minh actual shared peer.
* Observation: rate-limit state carryover là giả thuyết phù hợp với recovery, chưa chứng minh key/peer/expiration causal trace. Không tuning policy theo một run. E3-F không có concurrent benign event cohort, không tính mixed collateral hoặc detector FPR.

|Service|Mean CPU %|Mean RAM MiB|
|-|-:|-:|
|app|5.45|112.92|
|db|1.73|436.17|
|gateway|0.84|11.82|
|redis|2.18|4.04|

60/60 resource records, 47 measurement samples, 0 warnings; gap max 5.060s/acquisition 3.547s. Windows preflight 2,392 MiB, minimum recorded 1,627 MiB (91 MiB trên 1,536 floor); VM 2,522.87/2,477.38 MiB, floor 768. Không suy ra every instant hoặc production capacity. Sampled Redis evictions/errors/rejected connections/delayed fsync 0; OFF scrape/TSDB null hợp lệ. Development restored theo receipts, core exit 0, marker retired, owner verified theo runner; 47 unique Redis epochs, 46 historical prefix preserved theo prior review; không replay toàn bộ predecessor archive mới. Historical Prometheus owner retained, stopped trong OFF treatment.

### 5.4. E3-F evidence registry

|Item|Identity|
|-|-|
|Batch|`20261206T190416Z-4946a05308154d16`|
|Run|`20261206T190444Z-39d81773dd104b77`|
|ZIP|`E3-F_FINAL_EVIDENCE_REVIEW_20261206T193315Z.zip` (324305 bytes, 85 entries)|
|ZIP SHA-256|`3d27ada8a1daf9f74bdfa921551528cbf73621d493cf65b86d19aa2e3ba84cf9`|
|Evidence seal|`857177cf87a5ad2527ea915d3a6c597dd3bcddb006968150320daa64f15592f7`|
|Canonical design|`69395681848f52db54a6285eed7e7d3e7d218440d982b8b68f984464e00cce5d`|
|Slot schedule|`4066d53829d4d4fe521335d5562e5aeadcb5e15d9e283ada067f236f67bdf005`|
|Raw design bytes|`9301fe0eff7c87dd78949102b60ded6fa0d016568448c53a345bc9dfe279acfb`|
|P1 runner|`02708e49964e4574df3d04694ec15294c745315f31726859dad8e52c1c645492`|
|P1 k6 source|`cacafeaae0d53c2ba14585e5f48a7c0b413dd57fb961c45dfdf559544fbc5898`|

ZIP CRC PASS, 37/37 evidence checksums, 4/4 P1 delivery checksums; canonical digest recomputed, slot/start/end sets identical và all 270 status/ID joins match trong review hiện tại. Local D:/E: archives 37/37 mỗi bản, same manifest, NVMe disk0/USB disk1 theo operator. Prior full review: 27/27 supplied historical sources match, 13/40 references absent (including e1\_contract.js); full producer/transitive provenance chưa established. Các clock, runtime, resource details giữ theo archived E3 acceptance review, không live reinspection. Không sửa sealed result, replay flags hoặc historical source files.

### 5.5. WP-C.4.1 — Mixed-cohort static source review (revision a9db30f)

|Source / vị trí|Kết luận|
|-|-|
|`tests/benchmark/harness/security_load_plan.py:39–73`|Deterministic mixed designs cùng timing/route/seed; peer\_group là planned metadata; distinct conditional|
|`security_load_evidence.py:25–73, 206–285` (cùng harness)|Validate planned cohort/peer và correlate outcomes; returns topology\_verified false|
|`security_load_qualification.py:126–171, 193–200`|Native ZERO\_HTTP scheduler qualification, không actual HTTP peer evidence|
|`tests/benchmark/k6/security_load_scheduler.js`|Fixed ZERO\_HTTP, không HTTP import/target|
|`security_load_policy_p1.py:25–75, 377–439`|Source pins E3-F rep1, fixed script/CLI, no transferable approval|
|`tests/benchmark/k6/security_load_policy_p1.js`|Fixed local P1 mode, không mixed live runner|
|`nginx/lua/rate_limit_redis.lua:58–100`|Client identity từ security context/connection; Redis peer và peer/URI keys|
|`nginx/nginx.conf:152,547–548,778,881`|Không tin client X-Forwarded-For; upstream forwarded identity overwrite; actual connection context|

**Static design review COMPLETE; actual peer qualification OPEN.** Mixed designs đã có, nhưng không thể đổi cell/flag để tái sử dụng E3-F approval. Không tạo peer proof bằng forged headers hoặc thay đổi trusted proxy boundary. Need independent actual peer evidence, minimized/anonymized join to client slots, comparable topology and state reset, fixed approved source/fixture/images/native counters/clock/lifecycle. Có thể làm review qualification không tải trước; không authorize live run trong report.

Cả mixed cells có same planned cohort schedule; E3-F không có concurrent benign event group. E3-M-S requires shared_verified, E3-M-D requires distinct_verified. Legitimate rejection và abnormal mitigation phải báo cáo riêng. Design gốc có ba repetitions/cell; E3-F mới có P1. Theo quyết định scope bên dưới, qualification WP-C.4.2 và live mixed evaluation được hoãn sang P5, không được xem là PASS. Giữ bounds/guards, không escalation hoặc auto retry.

### 5.6. E4/E5 và WP-D scope decision

`BENCHMARK_PROTOCOL.md` §8.4 cho phép reuse scoped P0.5/P0.6 fault evidence cho E5. E4-B bot-like behavior chưa live; E4-L optional login abuse, V3 login accounting disabled trong candidate. P0.2 login/NAT và historical WAF/Redis/ban controls chỉ functional evidence. E5 kế thừa 17/17 HTTPS Fault Lab theo P0.5/P0.6 reports; không load-dependent recovery. ML inference fallback cần P4/P5. Không new fault injection cho historical claim. E4/E5 static scope review COMPLETE; scope disposition ở bảng sau.

|WP-D gate|Disposition|
|-|-|
|E2-L + E3-F scoped evidence|AVAILABLE, reviewed within limits|
|E3-F independent repetitions 2/3|DEFERRED TO P5 / NOT EVALUATED|
|E3-M-S live comparison|DEFERRED TO P5 / NOT EVALUATED|
|E3-M-D|DEFERRED TO P5 / CONDITIONAL ON ACTUAL PEER QUALIFICATION|
|Full clock/topology/producer provenance|OPEN|
|Optional E4 scope and historical E5 use|E4-B deferred to P5; E4-L optional/not evaluated; E5 historical functional evidence only|
|Full original P0.7.4 experimental scope|NOT ESTABLISHED|
|WP-D reduced-scope closure|ACCEPTED WITH FINDINGS AND LIMITATIONS|

**Owner scope decision (07/12/2026):** Việc áp dụng bản cập nhật này với explicit approval xác nhận đóng P0.7 theo phạm vi đã đo, để chuyển sang P0.8 và ML critical path. E3-F repetitions 2/3, E3-M-S/D, E4-B được chuyển sang P5; E4-L optional. E5 chỉ kế thừa historical functional evidence. Các gap clock/topology/native producer, audit coverage, repeatability và residual security risks vẫn được theo dõi. Không thay đổi frozen design, runner flags, policy thresholds, evidence seals hoặc cấp quyền workload. P0.8 vẫn phải xác minh CI/source/config/image và owner residual acceptance trước Baseline Ready. Khi so sánh ở P5, cần đo lại đối chứng tương đương workload/seed/topology/fixture/resources; không coi E3-F P1 là matched baseline cho mixed workloads.

## 6. P0.7.5 — Observability quality và monitoring overhead

### 6.1. Resource/telemetry quality

E2-L P1 observed 49/49 valid resource records, 40 workload/drain samples, zero warnings; mean/max gap 4.993/5.125s; mean/max acquisition 2.314/2.406s. 150/150 terminal joins; main arrivals/2xx/size positive after-counts each 150. Series absent trước hoặc cả hai snapshots không thành measured zero delta; errors/WAF counters absent không evaluable. WP2 prospective audit receipts và presence-aware comparisons cải thiện review contract; raw audit coverage/rotation không established. Aggregate counts không per-client ML windows; no raw restricted log ingestion.

### 6.2. External Prometheus ON/OFF

ASG-MONITORING-v1, Group B, benign E1 L2 1 RPS, 60s warm-up/120s measurement/25s settle. 3 matched pairs, 6 runs, 1,080/1,080 successes (360 warm-up, 720 measured), no observed errors/drops. Built-in Gateway observer/security/logging giữ ở cả OFF/ON. ON bao gồm scrape/storage/API/TSDB acquisition; không isolated Prometheus process/observer cost. All 288 records valid, 144 measurement samples; three ON runs mỗi run 8 distinct measurement scrapes, min coverage met; không continuous coverage hoặc request-level correlation. OFF scrape/TSDB null, không zero. P1 matched-context hash khác P2/P3, giữ within-pair analysis.

|Pair|Order|Batch|Seal SHA-256|
|-|-|-|-|
|MON-P1|OFF/ON|`20261206T153646Z-ff60b34f523b4c66`|`4f69d863d08eea66a4b0f492a2648cc5ae8702e0b505f1fd3dd847e4fa886ae7`|
|MON-P2|ON/OFF|`20261206T160945Z-1c6975e6f38d44dc`|`a91fc641022d89274093f737ca53e7deeeb40a40fde30058e504e0b4944d6aa4`|
|MON-P3|OFF/ON|`20261206T162829Z-b0502838dec34257`|`9d489e0d3b7d6e78647dcd97d2fc4e7d57070eef0c5844e32eab1fbb7dcfc6b0`|

|Metric (ON-OFF paired)|Median|Range|
|-|-:|-|
|Mean latency ms|+5.948|\[+4.832,+6.202]|
|Mean latency relative|+10.887%|\[+9.402%,+12.236%]|
|p50 ms|+2.019|\[-0.309,+3.107]|
|p95 ms|+17.621|\[+11.113,+25.028]|
|p99 ms|+35.551|\[+33.605,+44.779]|
|CPU sum of container means (pp)|+5.612|Direction varies|
|RAM sum of container means (MiB)|+17.342|Positive in all pairs|
|Goodput RPS|0 delta|0 delta all pairs|

Mean/p95/p99/RAM higher in all three paired ON runs, CPU varies. P1 ON Windows minimum 1,469 MiB, timing/phase unknown from summary, not evidence of an admission violation; runtime thresholds differ. Two MON-P1 pre-start failures recovered, excluded from measurement and preserved. Stale sample remediation keeps watchdog semantics; original candidate flags `PAIR_CANDIDATE_COMPLETE`, pending\_review, monitoring\_overhead\_evaluated false unchanged. Monitoring design `beba0e283f985c88899d63af925e108041d968a5a7bd06c995461dad1c439d93`; last MON-P3 owner `20261206T163454Z-322f44cd8b8f45e6` preserved through E3 handoff. Scope acceptance descriptive, no new MON runs needed.

## 7. P0.7.6 — Consolidation, reproducibility và residual register

### 7.1. Identity inventory

|Component|Fingerprint / identity|
|-|-|
|Historical reviewed source before E2/E3/MON integration|`2a4a14647ffc68e8bfb556631a295966bad60438`|
|Remote integrated checkpoint reviewed|`a9db30f7aa22fe94f527ab7b1c746b6bbced49cb`|
|App Static v3 image|`sha256:779a86cee7a090a3f42dabb4292ae1322b407efa0343262a91614706972d66ea`|
|Gateway WAF v2 image|`sha256:00337adb9644f51e6a39b1c747b7eedb4733b0baa59cc22ff0556acc39b89d64`|
|MySQL image|`sha256:a81d043930e51745522bd5c430961cf8286f0a23f0a9a2a6e0108f7ea71b0902`|
|Redis image|`sha256:7b1753b4c5ad8458906c272a8132b8c15f5557b000379eb115fb239706a384b7`|
|Prometheus image|`sha256:3b1d5be5c3eef4f027665ddaa3b1a7de8a58d96a0a6de5dd45629afd267ecaf0`|
|Canonical fixture|`6f85ed0e3c21e4b76e4c6b5a565a4e91e2f6afde11031e460a381191fea4b2f7`|
|Latest E3-F archived core owner|`20261206T190444Z-39d81773dd104b77`|
|Historical Prometheus owner|`20261206T163454Z-322f44cd8b8f45e6`|
|E3-F final seal / epochs|Section 5.4; 47 unique, not live current inventory|

E1 18, E2-L 3, MON 6, E3-F 1 = 28 retained run observations, 5,580 accounted HTTP responses, 5,539 contract successes + 41 E3-F limits. Đây chỉ là bookkeeping qua các designs (gồm warm-up khi applicable), không pooled performance/independent sample size/attack metric. Không cộng pilot, aborted runs, WAF corpus, zero-HTTP qualification hoặc isolated fault tests.

### 7.2. Findings và owner gates

|Finding|Residual / hành động|
|-|-|
|WAF-EVAL-02/03|4 SQLi + 8 XSS FN v2 holdout; no tuning locked test; defense in depth|
|FE-01–04/FE-07|Review potential sinks/static exposure; uploaded media excluded, open deployment issue|
|LOG-03|Native context privacy; restricted access/retention; no ML ingestion|
|EXP-01|Cross-source clock/verified temporal recovery open; nominal observations only|
|OBS-01|Audit completeness/rotation open; metadata receipt limited|
|OBS-02|Presence-aware review handling resolved in scope; production collector/ML still validate|
|E3-F behavior|19.44% abnormal mitigation; nominal late response; 10% recovery legitimate rejection; sustained right-censored|
|E3 mixed/repetitions|No live mixed or actual-peer proof; remaining repetitions open|
|Resource/monitoring|Single host/limited load, context differences, Windows E3-F headroom 91 MiB|
|Source/runtime provenance|E3 ZIP historical 13 references absent; no final source/config/image/CI attestation|

Không có bằng chứng mới yêu cầu thay đổi security thresholds để đạt PASS. Nghiên cứu P2–P5: completed 10s/60s behavioral windows, independent schedule/ground truth, quality/missingness, leakage-safe split, controlled ML/adaptive off/shadow/enforce và fallback. E3 risk score constant trong run chỉ gợi ý nghiên cứu behavioral features; 270 requests không phải training dataset. Compare C0/C1 và baseline appropriately, control timing/topology/fixture/hardware, report variation; không giả định ML tốt hơn trước phép đo.

## 8. Handoff — next work và P0.8 gate (lịch sử 07/12/2026)

1. WP-D closed theo reduced scope được owner xác nhận ở mục 5.6. Không rerun E1,
   E2, E3-F hoặc Monitoring chỉ để đồng bộ tài liệu. Full original E3 matrix
   chưa hoàn thành; qualification và comparative measurements chuyển sang P5.
2. P0.8.1 IN PROGRESS: exact source/config/CI wiring, regression/skip/manual
   coverage, residual source review. Benchmark offline tests phải tách khỏi
   Windows-native workload, Docker lifecycle và live qualification.
3. P0.8.2: fresh CI tại frozen SHA, verify artifacts/image identities. P0.8.3:
   P0.1–P0.7 baseline report, privacy, rollback, non-secret config và owner
   residuals. P0.8.4: approved commit/tag và feature → develop → main.
4. Không dùng CI PR-29 #10 ở `207da318` để nghiệm thu revision mới; không suy
   ra production deployment. P2 dataset protocol/collector design có thể chuẩn
   bị song song. Chưa Baseline Ready, Dataset Ready, Model Ready hoặc Research Validated.

## 9. Documentation consolidation — source archive map và maintenance

Báo cáo này là **một acceptance report chính thức đề xuất**, thay thế việc phải đọc nhiều report/addendum để biết trạng thái mới nhất. Các report nguồn dưới đây vẫn truy cập được ở [revision a9db30f](https://github.com/NTNguyen055/Adaptive-Security-Gateway/tree/a9db30f7aa22fe94f527ab7b1c746b6bbced49cb/docs). Không tự động xóa hoặc chỉnh sửa source artifacts. Historical per-run values, full fingerprints, detailed deviations và transcripts giữ trong lịch sử Git/sealed evidence; báo cáo hợp nhất giữ các kết quả trọng yếu và truy vết đến nguồn gốc.

|Report đã hợp nhất hoặc superseded|Section|
|-|-|
|`P0_7_WAF_EVALUATION_ACCEPTANCE_2026-12-04.md`|3.1–3.2|
|`P0_7_APP_CANDIDATE_ACCEPTANCE_2026-12-05.md`|3.3 (tên thực tế; không có `_REQUALIFIED` tại revision review)|
|`P0_7_E1_L2_PILOT_ACCEPTANCE_2026-12-05.md`|2, 4.1|
|`P0_7_E1_MAIN_PERFORMANCE_REVIEW_2026-12-06.md`|4 (superseded by final E1 review)|
|`P0_7_E1_MAIN_PERFORMANCE_ACCEPTANCE_2026-12-06.md`|4|
|`P0_7_4_E2_L_P1_ACCEPTANCE_2026-12-06.md`|5.1|
|`P0_7_4_E2_L_REPEATABILITY_ACCEPTANCE_2026-12-06.md`|5.1|
|`P0_7_4_E3_DEFENSIVE_EVIDENCE_REVIEW_2026-12-06.md`|3, 5.2, 5.6|
|`P0_7_4_NOMINAL_RECOVERY_AND_E3_EVIDENCE_REVIEW_2026-12-06.md`|5.1–5.2, 5.6|
|`P0_7_4_REDIS_STATE_VALIDATION_AND_E3_HANDOFF_2026-12-07.md`|5.2|
|`P0_7_4_E3_F_POLICY_P1_ACCEPTANCE_2026-12-07.md`|5.3–5.4|
|`P0_7_5_OBSERVABILITY_QUALITY_REVIEW_2026-12-06.md`|6.1|
|`P0_7_5_MONITORING_OVERHEAD_ACCEPTANCE_2026-12-06.md`|6.2|
|`P0_7_6_RULE_BASED_BASELINE_CONSOLIDATION_2026-12-06.md`|1, 7–8|
|`P0_7_6_E3_F_CONSOLIDATION_UPDATE_2026-12-07.md`|5, 7–8|

### 9.1. Technical contracts phải bảo toàn nguyên byte

Review trực tiếp 9 root manifest files tại a9db30f xác định các Markdown paths sau. Không xóa, di chuyển, format lại hoặc regenerate hashes chỉ để hợp nhất docs. Các manifest lịch sử có thể tham chiếu revision cũ; không coi mọi manifest là current-source acceptance.

|Manifest|Protected document under docs/|
|-|-|
|`SHA256SUMS`|`P0_7_4_EXPERIMENTAL_REVIEW_CONTRACT_V2.md`|
|`SHA256SUMS_E3_POLICY_P1`|`P0_7_4_E3_F_POLICY_P1_CANDIDATE.md`|
|`SHA256SUMS_WP2`|`P0_7_4_WP2_LIVE_REVIEW_INTEGRATION.md`|
|`SHA256SUMS_WP3`|`P0_7_4_WP2_FINAL_WP3_E2_REPEAT.md`|
|`SHA256SUMS_WP4`|`P0_7_5_WP4_MONITORING_CONTRACT.md`|
|`SHA256SUMS_WP4_RUNTIME`|`P0_7_5_WP4_RUNTIME_INTEGRATION.md`|
|`SHA256SUMS_MON_P1`|`P0_7_5_WP4_MON_P1_LIFECYCLE.md`|
|`SHA256SUMS_MON_P1_REMEDIATION`|`P0_7_5_WP4_STALE_SAMPLE_REMEDIATION.md`|
|`SHA256SUMS_MON_CONTINUATION`|`P0_7_5_WP4_MON_P2_P3_CONTINUATION.md`|

Giữ `tests/benchmark/docs/` protocols/runbooks, harness/tests và manifests. Cleanup commit `b556444ef5eb50ae38e55a3c2ce2100d761cb9b0` đã thay 15 báo cáo nhỏ bằng report này và sửa Pilot Runner documentation link. Báo cáo nguồn truy vết tại revision `a9db30f7aa22fe94f527ab7b1c746b6bbced49cb`. Chín technical contracts giữ nguyên vị trí/nội dung. Không rewrite history hoặc reseal archives.

**Delivery manifest organization:** Chín delivery SHA-256 manifests tại root được di chuyển nguyên byte vào `tests/benchmark/manifests/`. Các đường dẫn bên trong manifest vẫn tương đối với repository root. Các lệnh checksum lịch sử trong technical contracts giữ nguyên theo checkpoint `a9db30f`; khi kiểm tra từ working tree hiện tại, sử dụng đường dẫn manifest mới và đúng source revision tương ứng. Việc di chuyển không thay đổi sealed evidence archives, runtime source fingerprints hoặc checksum contracts.

### 9.2. Roadmap sync — v2.7 (lịch sử)

[Ke_hoach_tong_the_ASG_ML.md](Ke_hoach_tong_the_ASG_ML.md) được cập nhật cùng
báo cáo này từ cleanup checkpoint `b556444ef5eb50ae38e55a3c2ce2100d761cb9b0`.

| Step | Roadmap state |
|---|---|
| P0.7.1 | COMPLETED technical protocol/pilot |
| P0.7.2 | ACCEPTED WITH FINDINGS; residual owner review at P0.8 |
| P0.7.3 | ACCEPTED WITH LIMITATIONS; 18 runs, 9 pairs |
| P0.7.4 | SCOPED ACCEPTANCE; E2-L 3 reps + E3-F P1; deferred cells unmeasured |
| P0.7.5 | ACCEPTED WITH LIMITATIONS; 6 runs, 3 pairs |
| P0.7.6 | CONSOLIDATION COMPLETE WITH LIMITATIONS |
| P0.8 | .1 IN PROGRESS; .2–.4 OPEN |

Chỉ thay đổi hồ sơ và scope disposition; không sửa protected contracts,
source fingerprints, policy, runtime hoặc sealed evidence. Không có new CI
acceptance hoặc workload authorization từ lần đồng bộ này.


## 10. Current disposition và chuyển giao nghiên cứu — 08/12/2026

### 10.1. Trạng thái sau P0.8 và P1

| Hạng mục | Trạng thái cập nhật | Bằng chứng / giới hạn |
|---|---|---|
| P0.7 | SCOPED ACCEPTANCE WITH FINDINGS AND LIMITATIONS | Giữ nguyên toàn bộ phép đo và deferred cells ở mục 1–9. |
| P0.8 | BASELINE READY (research) | Frozen commit `ba57696354ac9f9d9f25cf680b00e4bc886c5615`; annotated tag `v0.1.0-rule-based-baseline`; Jenkins PR-29 #12 được nghiệm thu theo report P0.8. |
| Production | Main #10 qualified | Release `93342bfb6fecec50257853e948510ce1835b60d7`; image tag `ci-main-10-93342bfb6fec`; Gate E PASS WITH LIMITATIONS. Không đồng nhất image/config Production với benchmark candidate. |
| P1 | COMPLETE WITH FINDINGS AND LIMITATIONS — RESEARCH SCOPE | RDS restore, Redis AOF/RDB và rollback readiness/mock đã có evidence; F.4 full EC2 rebuild/off-host backup deferred. |
| P2.1 | NEXT | Dataset protocol, ground truth độc lập, privacy và feature coverage. Chưa có dataset đã nghiệm thu hoặc ML model đã huấn luyện. |

Nguồn cập nhật: [P0.8 Security Baseline Acceptance](P0_8_SECURITY_BASELINE_ACCEPTANCE_2026-12-07.md), [P1 Production Acceptance](P1_PRODUCTION_ACCEPTANCE_2026-12-08.md), [kế hoạch v3.0](Ke_hoach_tong_the_ASG_ML.md) trên `develop`. Đối chiếu read-only ngày 08/12/2026: `test/test-prod-P0` tại `07cf09c1f17ba2c9be818d8b98b5b75b6cb4f03f` là ancestor của `develop` tại `9534c604e996628c945bb571777a31ab7e48f5a6`; hai nhánh có cùng blob roadmap v3.0. `main` vẫn có roadmap v2.9 tại thời điểm đọc. Không có deployment mới được thực hiện bởi lần hợp nhất này.

### 10.2. Phân biệt configuration variants khi sử dụng baseline

| Setting | P0.8 Development observed / Benchmark declared | P1 qualified Production |
|---|---|---|
| Risk limit / block | 50 / 80 | 50 / 80 |
| Risk decay / factor | true / 0.1 | false / 0.1 |
| Local rate / burst | 30 / 60 | 30 / 60 |
| Redis rate / window | 150 / 60s | 150 / 60s |
| Login Accounting v3 | false | true sau E.3.4 |
| Security shadow / correlator shadow | true / false | default false nếu không cấu hình riêng |

Đây là inventory từ hai report acceptance; không phải live attestation mới và không áp giá trị P1 cho mọi historical P0.7 run. Với P5, chốt lại treatment, source/image, policy, flags, fixture, topology, workload và phần cứng tương đương trước khi đo. Không biến P1 operational smoke thành benchmark hoặc dataset. Không chỉnh frozen baseline tag.

### 10.3. Scientific handoff

- P2: protocol → bounded collector/grouping → controlled capture → completed windows 10s/60s → leakage-safe split/version. Observer hiện có chỉ là aggregate metrics; `tests/behavioral/feature_reference.py` là reference offline synthetic, không phải collector thật.
- P3: Random Forest hoặc supervised comparator tương đương, Isolation Forest nếu đủ thời gian; versioned preprocessing, calibration trên validation, locked independent test. Không dùng WAF decisions, risk score hoặc current-request outcomes làm labels.
- P4: nội bộ inference, off/shadow/enforce, bounded stateful adaptive policy với hysteresis/cooldown/TTL và Rule-Based fallback. Không tuyên bố Adaptive ML đã triển khai chỉ vì có risk reputation hoặc feature flags.
- P5: A (direct backend), B (Rule-Based), C0 (static ML fusion), C1 (stateful Adaptive), D (ML unavailable fallback). Đánh giá C0−B và C1−C0 riêng; A−B là architecture comparison với các điều kiện transport đã ghi nhận. Tái đo matched workloads khi cần. E3-F repeats 2/3, E3-M-S/D và E4-B vẫn deferred; E4-L optional; E5 historical evidence không thay cho ML fallback test.

### 10.4. Những giới hạn không được xóa khi chuyển sang ML

Giữ WAF-EVAL-02/03 (4 SQLi + 8 XSS FN), FE residuals, LOG-03, OBS-01, EXP-01, clock/topology/producer gaps và các residual P1. E3-F chỉ có 19.44% event-intent mitigation và 10% recovery rejection trên một bounded candidate, không phải capacity, FPR hay generalization estimate. MON ON/OFF đo cả acquisition overhead. Không suy ra population FPR=0 từ 0/60 benign holdout rows. Không dùng raw restricted/native logs, credentials, patient data hoặc production backups để huấn luyện.

## 11. Technical contracts — bản hợp nhất nội dung và truy vết

Bản báo cáo chính ở mục 1–10 là nơi đọc kết quả và trạng thái mới nhất. Các phụ lục A–I bên dưới tích hợp toàn bộ nội dung chín file kỹ thuật đã gửi, giữ nguyên tiếng Anh, identifiers, fingerprints, điều kiện lịch sử, command blocks và các giới hạn. Chỉ thay đổi cấp heading để phù hợp với cấu trúc một tài liệu. Không coi những nội dung `live pending` trong phụ lục là phủ định kết quả live sau đó ở phần acceptance; cũng không đổi chúng thành PASS hồi tố.

**Quy tắc bảo toàn:** chín file gốc được SHA-256 manifests dưới `tests/benchmark/manifests/` tham chiếu bằng đường dẫn `docs/...`. SHA-256 dưới đây được tính trên bytes của file gốc upload và đối chiếu với đúng manifest trên `develop`: 9/9 khớp. File báo cáo chính upload cũng có Git blob SHA `8830ef98738774c3e5199f928e775e0b5fd6c974`, trùng bản trên `develop` trước hợp nhất. Không tuyên bố các bản nhúng có cùng byte hash với file gốc vì heading đã được điều chỉnh. Giữ các bản gốc ở vị trí hiện tại để manifest tiếp tục kiểm chứng được. Nếu muốn bỏ chúng khỏi working tree sau này, phải có quyết định migration tài liệu/manifest riêng và truy vết revision lịch sử; không sửa hoặc regenerate manifest cũ chỉ để đạt checksum mới.

**Các lệnh trong phụ lục chỉ là hồ sơ lịch sử.** Không chạy lại nguyên lệnh, không sử dụng predecessor/owner hoặc approval cũ làm quyền thực thi hiện tại. Các manifest đã được chuyển vào `tests/benchmark/manifests/`; cần dùng đúng revision nếu kiểm tra source lịch sử. Lần hợp nhất này không chạy Docker, k6, suite regression, CI, hoặc xác minh lại sealed D:/E: archives.

| Phụ lục | Technical contract | Acceptance liên quan | Manifest (dưới `tests/benchmark/manifests/`) |
|---|---|---|---|
| A | `P0_7_4_EXPERIMENTAL_REVIEW_CONTRACT_V2.md` | §5.1, §6.1 | `SHA256SUMS` |
| B | `P0_7_4_WP2_LIVE_REVIEW_INTEGRATION.md` | §5.1, §6.1 | `SHA256SUMS_WP2` |
| C | `P0_7_4_WP2_FINAL_WP3_E2_REPEAT.md` | §5.1 | `SHA256SUMS_WP3` |
| D | `P0_7_5_WP4_MONITORING_CONTRACT.md` | §6.2 | `SHA256SUMS_WP4` |
| E | `P0_7_5_WP4_RUNTIME_INTEGRATION.md` | §6.1–6.2 | `SHA256SUMS_WP4_RUNTIME` |
| F | `P0_7_5_WP4_MON_P1_LIFECYCLE.md` | §6.2 | `SHA256SUMS_MON_P1` |
| G | `P0_7_5_WP4_STALE_SAMPLE_REMEDIATION.md` | §6.2 | `SHA256SUMS_MON_P1_REMEDIATION` |
| H | `P0_7_5_WP4_MON_P2_P3_CONTINUATION.md` | §6.2 | `SHA256SUMS_MON_CONTINUATION` |
| I | `P0_7_4_E3_F_POLICY_P1_CANDIDATE.md` | §5.2–5.6 | `SHA256SUMS_E3_POLICY_P1` |

### 11.1. SHA-256 inventory của 10 tài liệu đầu vào

| File gốc | SHA-256 |
|---|---|
| `P0_7_RULE_BASED_SECURITY_BENCHMARK_ACCEPTANCE_2026-12-07(1).md` | `ae5754b6a4fa5e42fd7c4bcde075659b24823b81abd77106a8bb655364fb25a5` |
| `P0_7_4_EXPERIMENTAL_REVIEW_CONTRACT_V2.md` | `878e1c622c909c99f8844d1863582c9b684aa1973b415faeb2bc1e78e5803158` |
| `P0_7_4_WP2_LIVE_REVIEW_INTEGRATION.md` | `f95efd4934f4e4b08906aac0838e793b9b1faddf584938bfb96c438de0599a64` |
| `P0_7_4_WP2_FINAL_WP3_E2_REPEAT.md` | `97ae5f1e50cb2edfa38a042431d54058d58a2a122eae6cff877ef4c0d49793af` |
| `P0_7_5_WP4_MONITORING_CONTRACT.md` | `6e5613b6ed1774b1ce3552c05996cc750019c965ce998a9e2b31f547ebd02e84` |
| `P0_7_5_WP4_RUNTIME_INTEGRATION.md` | `39002aa6346101dba5fdd363fd6935a0dfac1c3e3faed0e1219d2d1c9c5b25ff` |
| `P0_7_5_WP4_MON_P1_LIFECYCLE.md` | `8c00124ef5ba8f40139cc49fbbda16568b811413f39b3de1747bff735e248231` |
| `P0_7_5_WP4_STALE_SAMPLE_REMEDIATION.md` | `a025d7bd38d95c2a115aeee50ea6458298773e1d092926dec60b5a8cf1e36ca4` |
| `P0_7_5_WP4_MON_P2_P3_CONTINUATION.md` | `30e17b645f784ffffe9494b30ec110cbe0e205d2138fa463d81d95f17b2584f9` |
| `P0_7_4_E3_F_POLICY_P1_CANDIDATE.md` | `9177c60765b0d77ad7b636a8c739522ea138ab8396f94589fd4a13ade9de1e1c` |

## Phụ lục — Technical contract archive

### Phụ lục A — Offline review v2: clock, missingness và audit metadata

**Source:** `docs/P0_7_4_EXPERIMENTAL_REVIEW_CONTRACT_V2.md`
**Manifest:** `SHA256SUMS`
**Original title:** P0.7.4 — Prospective experimental review contract v2
**Disposition:** Historical contract; review current acceptance at §5.1, §6.1 and §10.


- Version: `ASG-OFFLINE-REVIEW-v2`.
- Date: 2026-12-06.
- Scope: offline evidence interpretation for benign benchmarking; no execution authority.
- Historical E2-L P1 disposition: `INCOMPLETE / e2_phase_clock_mapping` (unchanged).

#### 1. Baseline and rationale

The sealed E2-L P1 cohort report contains 150/150 successful requests and 150/150 terminal
joins. The recovery scenario origin differs from the nominal origin by +1 ms. The original
exact-origin guard failed. Resource samples were complete (49/49). The audit artifact is
absent; three behavioral after-counts agree with 150 requests, but their before-series are
absent. Refer to the E2-L P1 acceptance and P0.7.5 observability review reports.

No historic archive, source fingerprint, schedule, policy, resource floor or original
acceptance decision is changed by this work package.

#### 2. Offline interface

`tests/benchmark/harness/security_load_review_contract.py` provides:

- `clock_review(plan, origins, starts, capture_start_ms=..., capture_end_ms=...)`:
  validates a canonical E2-L candidate and reports observed phase origins, nominal half-open
  boundaries, deviations and cross-phase start counts. The caller must already have
  authenticated and reconciled the source records; this interface does not prove clock provenance,
  completion, generator identity, recovery timing or workload authorization. No new tolerance
  is introduced. The exact-origin result remains visible. Missing starts remain missing.
- `compare_metrics(before, after)`: parses the bounded ASG counter exposition subset and
  distinguishes `ABSENT`, `PRESENT_ZERO`, `PRESENT_NONZERO`. A numeric difference is reported
  only for two present matching series with nondecreasing values. For error-family sums, the
  label sets must match and no member may decrease. Epoch continuity is not independently
  verified. This is not a general Prometheus parser.
- `audit_inventory(folder)`: reports `ABSENT`, `EMPTY` or `PRESENT` and byte size without
  reading raw audit contents. Presence alone does not prove audit correctness, completeness
  or privacy. A missing artifact must never become an invented empty file.

The 13 unit tests exercise synthetic evidence, including boundary crossings, missing starts,
+1 ms origin deviation, missing and zero counters, duplicate series, malformed counters, counter decrease, label identity and audit presence. They are not live results.

#### 3. Integration requirements (open)

Before any future live experiment, keep the nominal schedule separate from observed generator
origins and raw request timestamps. Predeclare how clock provenance, timestamp resolution,
window membership, completion horizons and uncertainty will be verified. Do not accept recovery
based solely on nominal-window assignment or a near-equal clock. Preserve original records.

For OBS-01, capture the audit artifact from the owned Gateway after a verified flush and stop,
only into a restricted evidence location with verified access and backup controls. Record an
explicit capture receipt with status, size, source identity and digest; a missing or failed
capture is not an empty audit. Export minimized aggregates only. Never put raw source IPs or
restricted audit contents into Git, thesis appendices or ML datasets. The actual capture hook
and access controls have not been implemented or tested by this offline package.

For OBS-02, integrate presence-aware analysis into the prospective reviewer without modifying
historical `waf_live_contract.py`. Prove metric epoch continuity and initialization semantics
separately before claiming a delta from an absent baseline. Keep reset and missingness explicit.

#### 4. Remaining scientific work and monitoring comparison proposal

- E2-L: P1 planned-cohort scope accepted with limitations. P2/P3 and exact recovery remain open.
- E3: no live abnormal-load effectiveness, mitigation delay or distinct-peer result is established.
  Existing held-out WAF and fault tests are separate defensive evidence, not a substitute for E3.
- P0.7.5: observed telemetry/resource quality accepted with limitations; matched overhead open.

Proposed monitoring treatment (requires prospective approval and safe lifecycle integration):
compare Group B with the external Prometheus monitoring profile OFF versus ON under the same
benign E1 L2 reference workload. Internal Gateway telemetry, audit policy, resource watchdog,
application, security configuration, fixture, TLS, images and collection cadence remain unchanged.
Use three matched pairs with documented balanced-as-possible order, fresh comparable state,
verified monitoring state and identical paired request schedules. Record scrape configuration,
actual scrape health and Prometheus resource usage. Measure app/Gateway latency, goodput,
container CPU/RAM and Prometheus's incremental resource footprint. Report within-pair ON minus
OFF differences, median and range; do not pool E1 A/B architecture differences into this analysis.
Record all failed and interrupted runs and distinguish measurement gaps from zero values.

This is a proposed protocol, not a new frozen design, a runner, or evidence that the ON treatment
fits the current Windows/VM capacity. Keep existing safety thresholds and abort conditions.

#### 5. Disposition

Offline review contract: implemented and synthetic-tested. Live timing correction, audit capture,
future benign repetitions, E3 effectiveness and monitoring overhead: open. P0.7.6 and P0.8 remain
pending. No workload is authorized and no overall P0 PASS is implied.

---

### Phụ lục B — WP2: read-only owner handoff và audit receipt

**Source:** `docs/P0_7_4_WP2_LIVE_REVIEW_INTEGRATION.md`
**Manifest:** `SHA256SUMS_WP2`
**Original title:** P0.7.4 — WP2 Live Review Integration
**Disposition:** Historical contract; review current acceptance at §5.1, §6.1 and §10.


- Date: 2026-12-06.
- Scope: closed E2-L P1 review, read-only Docker ownership handoff, audit source metadata.
- Historical disposition: `INCOMPLETE / e2_phase_clock_mapping`; unchanged.
- Execution authority: none. No new benchmark requests are issued.

#### 1. Source baseline

The adapter adds a separate module, `tests/benchmark/harness/security_load_live_review.py`,
without modifying the P1 runner, v2 contract, historical helper modules or archives.
It pins the P1 batch `20261206T090331Z-e8addae05cc74136`, run
`20261206T090349Z-8b89d6b506df42c9`, and the existing seal:

```text
50db3e2d86f15a805df5fd490a79f04b1a190a06626306a5fbb3940f97144372
```

The historical P1 runner and review contract must match their accepted source digests.
The adapter verifies both P1 archives, historical source fingerprints, E1 predecessor
archive and private-environment fingerprint. It verifies the P1 summary and original
memory-recovery link, runtime receipt, startup journal, fixture readback, Redis epoch
and k6 inspect evidence. The accepted old recovery receipts are not adopted as the
current owner; P1's final ownership is used instead.

#### 2. Integration interfaces

- `identity(...)`: checks the pinned P1 closure, previous ownership link, images,
  fixture consistency, Redis epoch novelty and development-restoration receipt.
- `current_owner(...)`: reads Docker inventory and verifies exact stopped container IDs,
  images, startup epochs, exit status, mounts, volume metadata and exclusive attachment.
  Also checks TLS identity, Development health/identity and scheduled task readiness.
- `review_bundle(...)`: reconciles closed benign client, native and terminal evidence;
  applies v2 `clock_review`, `compare_metrics`, and `audit_inventory` independently.
  The caller must authenticate the archive and native options before use. Malformed metric
  evidence does not erase valid request accounting. Missing/ambiguous phase origins are
  retained as incomplete timing evidence; no new temporal acceptance rule is introduced.
- `audit_receipt(...)`: after Development restoration, verifies the stopped owner before
  and after a bounded, read-only source attempt. It reads the exact audit file via Docker's
  tar stream into memory, without extracting or persisting the raw file. The source is
  `/var/log/asg-audit/security.events.json.log` in the owned Gateway.

For subsequent runners, the integration point is after verified stop and Development
restoration, before writing the new seal. The prospective runner must supply its own
validated ownership, runtime and restoration receipts, and independently validate the new
native script/options/design. Store only the returned minimized review and audit receipt
in the new evidence directory. Do not retrofit the original P1 runner, archive or seal.
No new prospective launcher is supplied in this package.

#### 3. Audit privacy and limits

The read attempt is bounded to 4 MiB of file content and 4 MiB + 64 KiB of tar bytes,
with bounded subprocess waiting. Only a single regular member with the expected basename
is accepted; symlink, wrong-name and oversized evidence is rejected. The result contains
source identity, volume, size, digest and state (`EMPTY`, `PRESENT`, or `UNAVAILABLE`).
A failed copy is not proof that the file is absent or empty. Raw content is never written
to a host file, printed, or put in Git, USB or a dataset by this adapter. The code does
not provide secure memory erasure, prove Windows ACLs, verify the audit schema or prove
that earlier rotations or writes are complete. The current stopped-volume observation is
retrospective and is not the original sealed audit evidence. P1's original audit artifact
remains `ABSENT`. This metadata-only approach deliberately does not meet a requirement
for retaining a restricted raw audit artifact. That requirement remains open if needed.

#### 4. Execution on the approved Windows lab

Extract the ZIP at the repository root. Its checksum file has a unique name to avoid
replacing the WP1 `SHA256SUMS`. Keep Docker Desktop and Development running, keep USB E:
connected, and leave the Benchmark containers stopped. No RAM thresholds are changed.

```bash
sha256sum -c SHA256SUMS_WP2 && \
PYTHONPATH=tests/benchmark/harness \
PYTHONDONTWRITEBYTECODE=1 \
python -m unittest discover -s tests/benchmark/unit \
  -p 'test_security_load_live_review.py' -v && \
PYTHONPATH=tests/benchmark/harness \
PYTHONDONTWRITEBYTECODE=1 \
python tests/benchmark/harness/security_load_live_review.py
```

The command does not acquire a new marker, restart services, start k6, or alter archive
contents. Existing idle checks may probe local listening ports; they do not send benchmark
HTTP requests. The adapter validates the exact current stopped owner twice around the audit
read and rechecks archive seals. This is an observational handoff, not a lock or authorization
for a future workload; the next runner must revalidate admission and ownership.

Expected: 22 unit tests pass. The final JSON reports the current owner, archived epoch history,
clock review, accounting, native consistency, metric presence and retrospective audit receipt.
For P1 the prior reported evidence predicts 150 successful requests, recovery origin delta
+1 ms, absent before-series, and original archived audit state `ABSENT`. The actual audit
source state is unknown until the Windows command runs. If the command returns `DENIED`,
retain the current containers and archives; do not remove markers or restart anything to
force a pass.

#### 5. Validation and disposition

The new module was tested using synthetic closed evidence and mocked owner checks. The 22
unit tests cover replay with clock drift, request identity, missing completion, native count
mismatch, missing/invalid metrics, archive audit absence, tar shape/budget, metadata-only
export, failed source reads, owner-change rejection, and the pinned predecessor/closure
contract. The Docker binary tar-read path and Windows ownership checks have not been exercised
in the authoring environment. Local output is required to confirm them.

WP1's 13 tests and previous historical tests are not rerun here. WP2 integration code is
ready for read-only local validation. Future live-runner wiring and native phase-clock
provenance, prospective audit capture, E2-L repetitions 2/3, E3 security-effectiveness evaluation
and matched Monitoring ON/OFF experiments are still open. This work package does not authorize
or establish the results of those experiments, and does not close P0.7.4 or P0.7.5.

---

### Phụ lục C — WP3: E2-L repeatability P2/P3

**Source:** `docs/P0_7_4_WP2_FINAL_WP3_E2_REPEAT.md`
**Manifest:** `SHA256SUMS_WP3`
**Original title:** P0.7.4 — WP2 Final Integration and WP3 E2-L Repeatability
**Disposition:** Historical contract; review current acceptance at §5.1 and §10.


Date: 2026-12-06

Status: implementation and offline tests; live execution pending.

#### Scope

Preserve P1 (`20261206T090331Z-e8addae05cc74136`, run
`20261206T090349Z-8b89d6b506df42c9`, seal
`50db3e2d86f15a805df5fd490a79f04b1a190a06626306a5fbb3940f97144372`).
WP2's local read-only verification reported 22/22 tests, current ownership verified,
150/150 correlated responses, an empty stopped-volume audit source, and missing
baseline metric series. P1 remains historically INCOMPLETE; its planned-cohort
accounting is accepted with limitations. No old source or archive is edited.

The new runner supports only the already reviewed benign E2-L repetitions 2 and 3.
Each uses 150 read-only GET requests on the existing loopback lab, the canonical
repetition-specific route sequence, unchanged timing and VU budget, unchanged
security policy, TLS validation, resource watchdog, fixture and disposable state.
The two JS files differ from P1 in the repetition comment, design digest and route
sequence. No arbitrary target, abnormal cohort, retries or automatic progression.

#### Design and integration

- `security_load_e2_repeat.py`: selects exactly P2 or P3. P2 pins P1's archive seal;
  P3 requires an explicit P2 batch ID and seal. Both verify the historical source
  chain, current image/container ownership, startup epochs, attachments, environment
  and development identity before mutation. P3 verifies its P2 predecessor link,
  closure, archived replay, audit receipt link and distinct Redis epoch.
- `security_load_e2_benign_p2.js`, `security_load_e2_benign_p3.js`: fixed benign
  schedules for the two canonical design candidates. No parameter for a URL or rate.
- `test_security_load_e2_repeat.py`: targeted offline regression for both schedules,
  native options, closure accounting and P2 handoff.

Lifecycle reuses `LiveQualification.arm`, `QualificationCollector`, existing
DevelopmentSession and watchdog. The native inspect check is performed before
acquiring the marker and repeated before measurement. The Windows admission floor
remains 1536 MiB; the VM floor remains 768 MiB. Docker capacity is unchanged.

After closing Benchmark services, Development is restored. The WP2 metadata-only
read captures `B/audit-source-receipt.json` before the new archive is sealed. The
receipt binds the stopped container and volume, size and digest; it never exports
raw audit. This is not proof of historical rotation completeness or full audit
coverage. An unavailable source remains UNAVAILABLE, not EMPTY.

The runner calls `review_bundle` to produce `replay-v2.json`. Clock origins and
boundary deviations are retained, missing metric endpoints remain null, and no
clock/metric epoch or peer topology proof is fabricated. The original nominal-end
check is diagnostic only. Request accounting is scoped to planned slot cohorts.
`ACCOUNTING_COMPLETE` means complete offered slot accounting, native consistency,
HTTP correlation and decision coverage, no transport errors or missing success
latency and no unmatched/duplicate terminals; it does not require every response to
be successful, nor does it certify temporal recovery, attack mitigation, metric
coverage, or audit completeness. Adverse outcomes must be reported. P3 will only
adopt a closed ACCOUNTING_COMPLETE P2 with verified local and USB seals. It will not
choose an archive automatically. The runner preserves failure evidence and the
marker on unverified closure. A sealed archive is not modified on backup failure.

#### Local execution

Extract at repository root. Keep Development healthy, Benchmark stopped and E:
connected. Use the distinct checksum manifest, not the WP1 manifest. First run:

```bash
sha256sum -c SHA256SUMS_WP3 && \
PYTHONPATH=tests/benchmark/harness PYTHONDONTWRITEBYTECODE=1 \
python -m unittest discover -s tests/benchmark/unit \
  -p 'test_security_load_e2_repeat.py' -v
```

After all 17 tests pass, and with stable available RAM (prefer at least 3072 MiB
before starting; recommendation, not a changed threshold), explicitly run P2:

```bash
PYTHONPATH=tests/benchmark/harness PYTHONDONTWRITEBYTECODE=1 \
python tests/benchmark/harness/security_load_e2_repeat.py \
  --repetition 2 --approve-benign-only
```

Review the returned result, batch ID, seal, audit state, groups, clock, metrics,
restoration, USB verification and marker status. Do not run P3 if P2 is denied,
deferred or incomplete. Do not remove a retained marker or retry blindly. Only
after reviewing a closed P2, substitute its actual batch and seal for the two
shell variables and run P3 separately:

```bash
PYTHONPATH=tests/benchmark/harness PYTHONDONTWRITEBYTECODE=1 \
python tests/benchmark/harness/security_load_e2_repeat.py \
  --repetition 3 --approve-benign-only \
  --predecessor-batch "$P2_BATCH" --predecessor-seal "$P2_SEAL"
```

#### Validation and next evaluation

17 targeted tests passed in the reconstructed harness. These use synthetic
request/native evidence and mocked identity checks. Both JS files passed Node
syntax checks; actual native inspect and Windows lifecycle are not tested here.
No historical files were edited. The cumulative local count remains 151 until the
new tests pass locally. A successful P2/P3 closure is still not a full temporal
validity certificate.

For E2-L consolidation compare each repetition independently, by planned cohort.
Report success/limit/block/reject/unknown counts, native completeness, latency
statistics and median/min/max across repetitions. Do not pool per-run percentiles
as if they were request-level quantiles. Do not add repeated replay as new requests.

WP3 security effectiveness: use existing authenticated WAF held-out results,
brute-force and rate-policy regression, terminal provenance and recorded defensive
traces. Keep offline decision coverage distinct from live mitigation under load.
E3-F/E3-M-S/E3-M-D live results and topology are not established by this package;
record them as not evaluated until appropriate evidence is available. Do not
reinterpret E2 legitimate traffic or synthetic traces as attack mitigation.
Monitoring ON/OFF, final consolidation and P0.8 acceptance remain open.

---

### Phụ lục D — WP4: matched monitoring protocol

**Source:** `docs/P0_7_5_WP4_MONITORING_CONTRACT.md`
**Manifest:** `SHA256SUMS_WP4`
**Original title:** P0.7.5 — WP4: Matched Monitoring Contract
**Disposition:** Historical contract; review current acceptance at §6.2 and §10.


**Date:** 2026-12-06 (UTC+7)

**Version:** ASG-MONITORING-v1, design candidate (not runtime authorization).

#### Purpose and scope

Measure the incremental cost of external Prometheus scraping and TSDB storage,
not total instrumentation cost, security effectiveness, or capacity. Both
arms use Group B, HTTPS loopback, the qualified app/gateway images, identical
security settings, native E1 L2 benign workload, telemetry, and watchdog.
No production endpoints, raw audit export, or abnormal workload are included.

#### Preflight evidence

Owner-provided output confirms both monitoring files have no unstaged diff,
the pinned Prometheus image is present, all five Benchmark containers exited
with code 0, and Windows reports 2269 MiB available memory. This is not
proof of current memory admission, running network membership, volume
isolation, or successful scraping. Keep all historical sources and archives.

The immediate predecessor is E2-L P3:

- Batch: `20261206T112712Z-6fc553c4505a4019`
- Run: `20261206T112732Z-7e8ddeee37224647`
- Seal: `00f0bb42628bcdb5106889ed9c9946be15bd192056b5d0933329cf61d5dbabf4`
- Reported disposition: ACCOUNTING_COMPLETE; Development restored, USB verified,
  marker retired. Reauthenticate both archives and current ownership before a
  new live batch. The new contract does not yet implement this handoff.

#### Frozen candidate design

| Pair | Native E1 reference schedule | Order |
|---|---|---|
| MON-P1 | L2-P1 | OFF, ON |
| MON-P2 | L2-P2 | ON, OFF |
| MON-P3 | L2-P3 | OFF, ON |

Each run uses 60 warm-up and 120 measurement requests (1 RPS). Reuse the
existing native benign script and schedule; retain the original timeout,
connection behavior, resource sampling and stop policy. Total: 6 runs,
1080 requests, 720 measurement requests. Order is fixed before measurement;
three pairs cannot be perfectly order-balanced. Exclude no completed pair
based on its observed overhead. Do not substitute historical OFF runs.

The candidate design digest is
`beba0e283f985c88899d63af925e108041d968a5a7bd06c995461dad1c439d93`.
The script prints the design and checks reviewed source hashes with LF
normalization; the Prometheus file's observed CRLF hash is
`5a7cb26c404ca444dd210b854135f1cbc7980011420b647617fd17c6e5bb31ac`.

#### Runtime and scrape contract

`validate_inventory` checks complete observed membership, exact service IDs
and StartedAt, pinned images, network and alias membership, bind source,
loopback port, logging settings, and run-specific TSDB volume identity and
attachment. It explicitly validates the five-service topology in ON and
uses the historical four-core predicate only for the core subset. OFF has
only four running services. Its caller must obtain complete Docker inventory,
real port-boundary evidence, core volume metadata and source/config checks;
passed-in booleans are not independent acquisition evidence. Existing
fixture, TLS, Redis epoch, marker, recovery and resource checks stay required.

`validate_fresh_volume` requires a new run-specific Prometheus data volume
name absent from the complete existing and attached inventories. Verify
actual creation metadata and attachment before starting. Keep original
volumes intact; retain new TSDB volume for evidence. Never prune to force PASS.

`/api/v1/targets` observations must identify the sole expected job and
internal target, report up/no last error, and have a fresh timestamp from
the current Prometheus process epoch. API observations are not workload
requests. The proposed minimum before measuring is an observed healthy
scrape. Review requires at least seven distinct observed scrape timestamps
inside the 120-second measurement window, a preceding observation, maximum
observed gap of 20 seconds around the measurement window, and an observed
scrape within 30 seconds after drain. Duplicate polling observations do not
count as additional scrapes. These are declared evidence minima, not a claim
of continuous scrape success. Capture complete raw up sample history and
clock provenance if claiming continuous coverage. Record any failures,
query acquisition cost, timestamps and bounded error categories. Do not
replace missing observations with zeros or conceal failed scrapes.

#### Paired interpretation

`pair_summary` consumes previously validated run summaries and checks the
pair/trace, distinct run IDs, declared order, shared matched-context identity,
complete accounting, resource evidence and observed scrape coverage minimum.
The caller must derive context and flags from archived native client replay,
actual validated runtime, source hashes, resource samples and scrape records;
this helper does not authenticate arbitrary supplied summaries. Record core
and Prometheus CPU/RAM, goodput, and client mean/p50/p95/p99. Report ON minus
OFF differences; negative differences are valid observations. Preserve
adverse HTTP outcomes; when either arm has fewer than 120 successful
measurement requests, suppress latency differences rather than compare only
survivors. Compare goodput independently. Do not fabricate missing samples.
`aggregate_pairs` reports median/min/max for all three paired values, or
null if a metric lacks a complete three-pair set. Do not pool percentiles.
CPU uses Docker percentages, not host percent; RAM is MiB. No significance,
SLA, maximum throughput or causal generalization is claimed.

#### Integration boundary and remaining work

The existing `fresh_state_acceptance.validate_service`,
`safety_guards.validate_runtime`, and `resource_collector.ResourceCollector`
encode the four-core-service runtime. The old stopped-owner verifier also
pins the original Prometheus container ID. Do not run them unchanged with
Monitoring ON, omit the fifth service from actual observations, or modify
historical helper hashes. The new module is a pure design/validation and
paired-review adapter, not a Docker lifecycle or measurement runner.

A prospective runner must integrate the new contract with exact-ID lifecycle
and P3 sealed handoff, separate ON/OFF resource acquisition (same cadence and
core checks, include Prometheus CPU/RAM/storage in ON), live scrape capture,
post-drain check, original-volume preservation, exact-ID stop/restoration,
prospective audit metadata, seal and independent USB verification. It must
record and adopt each new stopped owner including Prometheus, preserve the
marker/evidence on uncertain failure and never auto-retry. The existing E1/E2
runners must remain unchanged. Use one matched pair per segment and review
closure before progressing. Keep temporal provenance limitations explicit.

#### Test and disposition

27 unit cases passed on reconstructed source. Synthetic inspect records exercise
actual core validation predicates; scrape payloads and paired summaries are
synthetic. No live Docker, Prometheus or k6 execution was performed. Local
source integrity and targeted unit regression are the immediate next checks.
Monitoring overhead remains NOT EVALUATED; no runtime permission is granted.

---

### Phụ lục E — WP4: monitoring acquisition adapter

**Source:** `docs/P0_7_5_WP4_RUNTIME_INTEGRATION.md`
**Manifest:** `SHA256SUMS_WP4_RUNTIME`
**Original title:** WP4.3 — Monitoring Runtime Integration (acquisition adapter)
**Disposition:** Historical contract; review current acceptance at §6.1–6.2 and §10.


**Date:** 2026-12-06

**Status:** implementation and offline regression only; no monitoring workload
execution or live five-service lifecycle acceptance.

#### 1. Scope

This additive adapter keeps the original E1/E2 runners and the accepted
`ASG-MONITORING-v1` design unchanged. It implements a pinned read-only P3
handoff and a `Watchdog`-compatible collector for a separately admitted B-OFF
or B-ON runtime. It does not implement container creation, startup, shutdown,
Development suspension/restoration, matched-pair dispatch or evidence sealing.
Do not use it as an execution authorization or modify old guards to run ON.

#### 2. Predecessor and integrity

- P2 batch: `20261206T111129Z-234bbd1f79154b47`.
- P3 batch: `20261206T112712Z-6fc553c4505a4019`.
- P3 run: `20261206T112732Z-7e8ddeee37224647`.
- P3 seal: `00f0bb42628bcdb5106889ed9c9946be15bd192056b5d0933329cf61d5dbabf4`.

`p3_handoff()` authenticates both copies of the E1 predecessor and pinned
P1/P2/P3 archives, verifies historical and new source identities, replays P2
and P3 evidence, validates P3 closure/fixture/audit provenance and checks
current stopped ownership using the existing WP2 predicate. The old Prometheus
ID is relevant only at this initial handoff; later ON runs need a new,
explicitly verified stopped-owner receipt for all services. P1's historical
INCOMPLETE disposition is preserved. The CLI performs no benchmark startup,
workload, archive writes or state changes. Its receipt is a read-only snapshot,
not a persistent lock or a workload gate.

#### 3. Collector interface and requirements

`MonitoringCollector(adapter, run_id, config, running, epoch, folder,
treatment, prom_volume=None)` returns the original `(ResourceSample, detail)`
interface. An orchestrator must provide independently verified exact IDs,
startup epochs, resolved configuration, images, Redis epoch, marker and
storage paths. The ON arm requires the fresh TSDB volume metadata. Both arms
use the same class and the existing resource parser, policy and watchdog;
no resource threshold is changed. `collect()` verifies the complete inventory
before and after acquisition, including network and port state, identity and
health. It uses fixed read-only Docker commands. ON additionally collects
TSDB size and the validated, minimized target observation from the fixed
loopback API. HTTP status, response size, target identity, scrape freshness
and target health are checked. OFF does not contact the Prometheus API.

`lab_tree_bytes` and `log_growth_bytes` include TSDB growth in ON; the same
existing storage-growth budget applies. `prometheus_storage_bytes` and
`scrape_observation` remain null in OFF. Polling and TSDB inspection add
measurement instrumentation cost in ON, so the paired estimate must be
reported as external monitoring plus treatment-specific acquisition overhead,
not isolated Prometheus process cost. The actual collection duration and
watchdog freshness must be observed; extra inventory checks may increase
sample latency. Prometheus image shell-tool compatibility, host mount path,
clock provenance and target readiness are not proved by mocked tests.

#### 4. Required orchestration before live MON-P1

The lifecycle coordinator must still integrate the original exact-ID guards,
fresh core and TSDB volumes, immutable source/config checks, scheduler lock,
resource admission, target readiness, fixed E1 L2 workload, post-drain scrape
coverage, independent client replay, measurement-window resource summary,
exact-ID stop, restore and archive/USB verification. It must adopt each new
closed owner and preserve evidence and marker on uncertain failure; no retry
or volume deletion by default. Validate the real five-service inventory
without impersonating a four-service run. Use the same acquisition code in
both arms. Do not treat successful unit tests or the read-only receipt as
live admission. No MON-P1 run has been performed by this package.

#### 5. Tests

13 targeted offline tests cover pinned P3 identity, wrong chain, repeated
Redis epoch, incomplete closure, changed service identity, failed restore,
fixed API, redirect rejection, response budget, OFF/ON collector integration,
foreign runtime and wrong OFF port state. Docker calls, storage and HTTP
responses in these tests are synthetic/mocked; they do not test Windows
Docker or actual Prometheus. No historical file has been modified.

Run the targeted test and the read-only P3 handoff once locally; do not repeat
previous regressions. If handoff fails, preserve the reported evidence and
leave runtime state unchanged. Monitoring overhead remains NOT EVALUATED.

---

### Phụ lục F — WP4: MON-P1 lifecycle

**Source:** `docs/P0_7_5_WP4_MON_P1_LIFECYCLE.md`
**Manifest:** `SHA256SUMS_MON_P1`
**Original title:** WP4.3b / WP4.4 — MON-P1 lifecycle and first matched pair
**Disposition:** Historical contract; review current acceptance at §6.2 and §10.


**Date:** 2026-12-06

**Status:** implementation and offline regression; first live pair pending.
This package does not establish a monitoring overhead result.

#### 1. Scope and predecessor

One fixed benign MON-P1 pair: B-OFF then B-ON, using the already qualified
E1 L2-P1 read-only schedule (60 warm-up and 120 measurement slots per arm,
1 request/s, 360 planned requests total). No other pair, destination, rate,
script, attack workload, automatic retry, policy or resource configuration
change is exposed. The only CLI approval is `--approve-mon-p1-benign-only`.

Design `ASG-MONITORING-v1` is unchanged, SHA-256:
`beba0e283f985c88899d63af925e108041d968a5a7bd06c995461dad1c439d93`.
The runner uses the existing `monitoring_contract.py`, `monitoring_runtime.py`,
E1 native script, E1 client evidence and resource watchdog. Historical files
and archives are not edited. It pins the P3 handoff (both local and USB seals),
38 prior Redis epochs, exact core IDs, fixture, TLS, private environment and
approved source/image fingerprints. The previously validated monitoring
adapter hashes are checked again before launch. No rebuild, pull or volume
removal occurs. P2/P3 of the monitoring experiment require a subsequent
handoff implementation based on the new sealed owner; do not rerun this
P1-specific entrypoint after a new Benchmark owner is established.

#### 2. Lifecycle

The coordinator acquires the existing exclusive marker, verifies predecessor
again, stops the verified Development stack with the existing session helper,
and runs the two treatments sequentially under one batch. A known post-stop
Windows admission-floor failure before Benchmark mutation restores and seals
as DEFERRED with the P3 predecessor retained. Other uncertain failures keep
the marker and evidence; owned stop is attempted using exact validated IDs.
Development restoration after such an uncertain failure is not automatic.

The core arm procedure is copied from `Acceptance.arm()` so the existing
preparation and exact-ID checks remain intact while explicitly accounting
for the additional TSDB volume. `Pilot` helpers are reused for core creation,
replacement, snapshots, TLS/health probes and metrics. Core volumes are
fresh and the canonical MySQL fixture is reused and checked. Earlier run
volumes must remain unchanged and detached after replacement. No historical
runner, helper or guard is overwritten. E1Plan is used only for the existing
core volume/workload contract; monitoring inventory is separately verified.

ON creates a fresh run-specific `prometheus_data` volume through a distinct
Compose override, only replacing the exact stopped original Prometheus
container identified at the P3 handoff. The original TSDB volume is retained.
The new service must match the pinned image, command, network, read-only
configuration bind, loopback port and volume labels. A successful scrape
must be observed before the common 30-second idle interval. A bounded
readiness wait (30 seconds) and memory checks precede workload. OFF leaves
Prometheus stopped; ON stops its exact owner before normal core shutdown.
Both use the same MonitoringCollector, Watchdog and safety floors. ON includes
additional API polling and TSDB inspection; these operations are part of the
measured incremental monitoring/acquisition cost, not isolated process cost.

After each treatment, the client evidence is replayed, terminal log counts
are compared at aggregate level and a bounded metadata-only audit receipt is
collected. This E1 client schema does not provide a request-level log join;
no claim of one is made. Raw audit data is never written to host. The core
and Prometheus epochs, volumes and Development readiness are revalidated after
restoration. The closed batch uses the existing generic integrity seal with
128 MiB total budget; it does not impersonate a complete 18-run E1 batch.
Both archive copies must verify before marker retirement. A valid adverse
HTTP outcome is retained, not discarded or counted as success.

#### 3. Predeclared review additions

- Both treatments have a common 25-second settle after observed process exit.
- Measurement windows use the recorded client measurement-scenario origin
  and its nominal 120 seconds. Host resource acquisition is approximated by
  `utc_epoch_s - duration_s` to `utc_epoch_s`; only samples fully within the
  window count. This is not verified cross-source clock provenance.
- Require at least 20 measurement samples and no gap exceeding 10 seconds
  including window edges, with no missing/rejected records. These are new
  evidence-quality gates for MON-P1, not relaxed runtime safety thresholds.
- ON requires the already defined scrape coverage: at least 7 distinct
  measurement timestamps, maximum observed surrounding gap 20 seconds, and
  a post-drain observation. The drain boundary is the later of the nominal
  measurement end and observed generator exit. Nominal admission duration
  can end slightly early; generator exit is not treated as a request clock.
- Source-specific scrape timestamps and host timestamps remain uncalibrated;
  the coverage predicate is a candidate evidence check, not proof of
  continuous scrape availability. Readiness may add time in ON before the
  common idle/warm-up, so startup/cache timing is not perfectly identical.
- OFF must meet accounting, offered-load, resource and aggregate terminal
  gates before ON is dispatched. Adverse HTTP with complete accounting is
  retained; latency differences are null if either measurement has fewer
  than 120 successes. The final pair is a descriptive candidate only.

#### 4. Local usage

Extract the ZIP at repository root (all three source/document/test paths are
new). Retain the previous monitoring contract and runtime work packages.
Ensure Docker Desktop is running, Development is healthy, Benchmark stopped,
USB E: attached and memory headroom available. Do not change VM settings.

```bash
sha256sum -c SHA256SUMS_MON_P1 && \
PYTHONPATH=tests/benchmark/harness \
PYTHONDONTWRITEBYTECODE=1 \
python -m unittest discover -s tests/benchmark/unit \
  -p 'test_monitoring_pair_runner.py' -v && \
PYTHONPATH=tests/benchmark/harness \
PYTHONDONTWRITEBYTECODE=1 \
python tests/benchmark/harness/monitoring_pair_runner.py \
  --approve-mon-p1-benign-only
```

The CLI stops/restores Development and runs the two benign treatments only
if admitted. Keep the shell open; the existing STOP-PILOT operator-stop
mechanism remains in effect. Do not run other generators, Docker Compose
commands, or alter volumes while the batch is active. In DENIED/INCOMPLETE/
DEFERRED cases preserve all evidence and marker state; no automatic retry.

Expected successful closure: `PAIR_CANDIDATE_COMPLETE`, completed treatments
`["OFF", "ON"]`, `development_restoration: PASS`, `runtime_owner_verified:
true`, `usb_copy_verified: true`, `marker_retired: true`. Actual counts,
latencies, scrape coverage and resources are determined by measurement.
The result keeps `experimental_validity: pending_review`,
`monitoring_overhead_evaluated: false`, and `workload_authorized: false`.
`OFF/` and `ON/` store separate core runtime, monitoring runtime, timeline,
resource, client, terminal, metrics, audit metadata and final owner receipts.
The root summary holds candidate paired deltas and the new ownership chain.

#### 5. Regression and limitations

23 new tests exercise mocked lifecycle dispatch/deferral/abort, Prometheus
create/start/stop identity, closed-owner checks, measurement boundaries,
resource selection, scrape coverage, terminal accounting and adverse latency
handling. The generic seal and copy are also exercised on a real temporary
local directory; this is not USB hardware validation. Tests import fixtures
from the existing `test_monitoring_contract.py` in the unit directory.
The reconstructed environment cannot execute the actual Windows Docker/k6
lifecycle. Actual container creation/config resolution, Prometheus shell-tool
compatibility, collection cadence, API readiness, TSDB growth and restoration
need the live Local result. This package is scoped to MON-P1; MON-P2/P3 and
P0.7.5 final quantitative acceptance remain open. No historical E3 gaps or
P0.8 formal acceptance are closed by the first pair.

---

### Phụ lục G — MON-ERR-02: stale sample remediation

**Source:** `docs/P0_7_5_WP4_STALE_SAMPLE_REMEDIATION.md`
**Manifest:** `SHA256SUMS_MON_P1_REMEDIATION`
**Original title:** P0.7.5 — MON-ERR-02: Stale sample remediation
**Disposition:** Historical contract; review current acceptance at §6.2 and §10.


Date: 2026-12-06. Status: OFFLINE REGRESSION PASS; LOCAL runtime qualification pending.

#### Evidence and disposition

- Failed batch: `20261206T145420Z-7f2428c7533e4045` (no main measurement; TLS probe only).
- First idle acquisition: 11.297 s; remaining freshness at collection end: 3.703 s.
- Recovered owner: `20261206T145444Z-b265fe6e420b44df`.
- Redis epoch: `4a1ebd28d2060d4b83073f6a183d4a14546a5ea7` (39 unique epochs reported).
- Recovery seal: `c69e25ba7dec908c48be571d09e93e1412190d882c3afd4171d102ad1a53e595`.
- Failed inventory: `94b43bdea527f40c76e24abc988d86ce2a390bee6a9ade43c114259c0b820b76`.
- Local operator output reports Development restoration, USB restore and marker retirement PASS.

P3 is historical, not current runtime authority. This patch does not mutate its archives, the
failed batch, the recovery receipt, E1/E2 source, Compose, k6 scripts, or safety thresholds.
Preserve the original MON-P1 ZIP, previous patch and checksum manifests for reproducibility.

#### Implementation

`monitoring_runtime.py`: split sealed P3 archive authentication from historical live P3 handoff.
For `MON-ACQUISITION-v2`, one full runtime verification runs alongside fixed-ID, read-only
resource acquisition. Its complete container inventory has before/after ID fences, and network,
port and optional TSDB metadata observations are parallelized. A final running-ID fence and
marker checks occur before returning each sample. Retain all full inventory predicates and
phase-boundary verification. This is a change in observation timing: it is not two full snapshots
surrounding every acquisition and cannot prove uninterrupted identity between observations.
Nested concurrency can itself incur contention on a two-CPU VM; live timing must decide.

`monitoring_pair_runner.py`: authenticate the pinned recovery receipt and failed inventory on both
D: and E:, link the exact historical P3 chain, verify current stopped owner, fixture, images,
volumes, development identity, environment and TLS. The recovery adds exactly one epoch.
Do not run the old standalone `monitoring_runtime.py` P3-only entry point for current admission.

Complete expensive TLS/environment checks before idle; repeat source and generator checks before
the final launch sample. The actual full runtime verification remains part of that fresh sample.
Do not reset `ResourcePolicy`, alter start timestamps or raise freshness limits.

Predeclare a 30-second idle timing gate for each treatment: at least five accepted v2 samples,
no missing/rejected rows, duration <= 5 s, consecutive start gaps <= 6 s. Require final launch
sample duration <= 5 s and unchanged memory/freshness checks. These are conservative new
qualification conditions; not a claim of measured capability. A timing-specific prelaunch
failure can close the owned treatment normally, retain gate evidence, restore Development and
seal a DEFERRED batch if all exact-ID closure and archive assertions pass. Otherwise retain
marker and evidence. Do not launch ON when OFF is deferred. Other safety errors are not converted
into successful deferrals. Main workload failures after launch retain existing abort behavior.

`idle-admission.json` records observed component timing maxima; `measurement_started: false`
refers to the gate snapshot before launch, not a successful run's final disposition.
`closed_without_measurement` distinguishes a normally closed timing deferral from a completed
measurement. The final summary includes the gate evidence. No workload or automatic retry is
introduced beyond the existing fixed benign MON-P1 pair.

#### Verification

Offline: 86 monitoring tests passed in a reconstructed harness (65 prior tests, 21 additional
tests). Tests use synthetic receipts, mocked acquisition/lifecycle, and temporary evidence files;
no Windows Docker, k6 live execution or direct verification of the operator's D:/E: archives.
The new sampling algorithm and no-measurement restoration path are not live-qualified yet.

From repository root, after applying the patch and verifying the new manifest:

```bash
PYTHONPATH=tests/benchmark/harness PYTHONDONTWRITEBYTECODE=1 \
python -m unittest discover -s tests/benchmark/unit -p 'test_monitoring*.py' -v
```

Run the existing fixed benign MON-P1 command only after tests and checksum pass. Keep USB E:
connected, Development healthy, Docker context unchanged, no concurrent Compose/k6 operations.
A DEFERRED or DENIED batch must be reviewed before any retry; a newly closed owner needs adoption.
Keep all historical evidence. Monitoring overhead remains NOT EVALUATED until matched live runs
and quantitative review are complete.

---

### Phụ lục H — MON-P2/P3: continuation

**Source:** `docs/P0_7_5_WP4_MON_P2_P3_CONTINUATION.md`
**Manifest:** `SHA256SUMS_MON_CONTINUATION`
**Original title:** WP4 — Monitoring continuation: MON-P2 and MON-P3
**Disposition:** Historical contract; review current acceptance at §6.2 and §10.


Date: 2026-12-06. Scope: LOCAL benign E1 L2 monitoring overhead only.

#### Accepted input and remaining work

MON-P1 is a completed candidate, reviewed with limitations from the operator's
console export `Pasted text(20261206-155513).txt`. Batch
`20261206T153646Z-ff60b34f523b4c66`, seal
`4f69d863d08eea66a4b0f492a2648cc5ae8702e0b505f1fd3dd847e4fa886ae7`.
The operator reported verified USB backup, restored Development, retired marker,
and 41 distinct Redis epochs. The archive files and Docker state are not available
in the authoring environment; the continuation verifies them locally before mutation.

| P1 statistic | OFF | ON | ON minus OFF |
|---|---:|---:|---:|
| Successful measurement requests | 120 | 120 | 0 |
| Mean HTTP latency (ms) | 54.6318 | 60.5794 | +5.9476 |
| p95 HTTP latency (ms) | 208.5524 | 226.1734 | +17.6210 |
| Sum of service mean CPU (%) | 11.6475 | 10.73625 | -0.91125 pp |
| Sum of service mean RAM (MiB) | 566.4405 | 581.2039 | +14.763375 |
| Maximum collection duration (s) | 2.484 | 2.360 | -0.124 |

Eight distinct ON measurement scrapes, minimum coverage passed; continuous scrape
coverage and cross-source clock provenance remain unverified. Terminal accounting
is aggregate, not request-level join. One pair is not a final overhead estimate.
The two previous pre-start failures do not count as measurement runs.

#### Frozen design and implementation

The existing ASG-MONITORING-v1 design SHA-256 remains
`beba0e283f985c88899d63af925e108041d968a5a7bd06c995461dad1c439d93`.
MON-P2 uses L2-P2, ON then OFF; MON-P3 uses L2-P3, OFF then ON.
Each treatment uses 60 warm-up and 120 measurement requests, 1 RPS.

`monitoring_continuation.py` is a new runner derived from the reviewed MON-P1
implementation. It inherits the closed-stream handling, exact-ID abort handling,
run-folder naming and Prometheus shutdown methods. Pair-specific startup,
measurement and review methods are carried forward with explicit per-instance
schedule and order. This intentionally duplicates some orchestration code to
avoid rewriting the sealed MON-P1 source. Reconcile this duplication after baseline
acceptance, not during this experiment. The P1 runner, collector v2 and all historical
source files are unchanged. The same idle gate, watchdog, resource thresholds,
workload script, security settings and sample semantics apply.

The continuation verifies both copies of the historical E2-L, recovery and P1 archives.
P1 client/resource/terminal summaries are replayed locally. P2 requires the pinned
P1 batch and seal; P3 requires an explicit completed P2 batch and seal and replays
both preceding monitoring pairs. Recomputed summaries must agree with sealed data.
Runtime admission checks current core IDs, epochs, original Prometheus volume,
retained TSDB metadata, Development readiness, TLS and source fingerprints.
The current Prometheus container is verified against its own ON run ID rather than
the most recent core-services run ID. This matters for P2, which ends with OFF.
Old TSDBs must remain detached after replacement. The previous ON TSDB stays
attached to its stopped Prometheus container during OFF; it is not used for scraping.
Every new ON creates its own run-specific volume. No volume deletion or image pull.
The 41 existing Redis epochs are retained; a fully completed P2 should append two
new epochs, and a fully completed P3 another two. Failed or deferred runs are not
silently retried or counted as complete pairs.

#### Local execution

Extract the archive at the repository root. No existing source is overwritten.
Keep USB E: connected and Development healthy, with Docker Desktop running.
The runner performs admission and replay before suspending Development. Do not run
Docker Compose or k6 concurrently. Execute P2 only after the checksum and tests pass:

```bash
sha256sum -c SHA256SUMS_MON_CONTINUATION && \
PYTHONPATH=tests/benchmark/harness PYTHONDONTWRITEBYTECODE=1 \
python -m unittest discover -s tests/benchmark/unit -p 'test_monitoring_continuation.py' -v && \
PYTHONPATH=tests/benchmark/harness PYTHONDONTWRITEBYTECODE=1 \
python tests/benchmark/harness/monitoring_continuation.py --pair 2 --approve-benign-only
```

P3 is implemented but requires the actual P2 batch ID and seal. After P2 review:

```bash
PYTHONPATH=tests/benchmark/harness PYTHONDONTWRITEBYTECODE=1 \
python tests/benchmark/harness/monitoring_continuation.py --pair 3 \
  --predecessor-batch "$P2_BATCH" --predecessor-seal "$P2_SEAL" --approve-benign-only
```

Set the two shell variables to the actual reviewed P2 result; do not invent values.
Expected complete result: `PAIR_CANDIDATE_COMPLETE`, `development_restoration=PASS`,
`runtime_owner_verified=true`, `usb_copy_verified=true`, `marker_retired=true`.
`experimental_validity=pending_review`, `monitoring_overhead_evaluated=false` and
`workload_authorized=false` remain evidence disposition fields, not a production gate.
If DENIED/DEFERRED/INCOMPLETE, retain all files and marker if present; no automatic retry.

#### Test evidence and limits

Authoring environment: reconstructed Python harness from the delivered archives and
applied patches. 104/104 monitoring tests passed, including 18 new continuation tests.
New coverage includes exact pair order, invalid CLI predecessor, historical seal/source/
owner rejection, incomplete pair, static global references, prior TSDB replacement,
wrong TSDB epoch/run and cross-run Prometheus ownership after OFF. Docker/native/API
operations are mocked in these tests. The archive replay itself still needs the actual
sealed local archives; negative archive tests use synthetic inputs. No claim of live
P2/P3 success, production readiness, continuous clock/scrape coverage or E3 mitigation.

---

### Phụ lục I — E3-F P1: bounded policy candidate và remediation

**Source:** `docs/P0_7_4_E3_F_POLICY_P1_CANDIDATE.md`
**Manifest:** `SHA256SUMS_E3_POLICY_P1`
**Original title:** P0.7.4 — E3-F P1 bounded policy candidate
**Disposition:** Historical contract; review current acceptance at §5.2–5.6 and §10.


Date: 2026-12-07. Status: implementation candidate, offline checks only.
This package does not establish live mitigation acceptance.

#### Scope

Execute one predetermined, low-rate, read-only policy-boundary observation in the
existing isolated benchmark lab, using only ordinary GETs on the three previously
qualified application routes at the fixed loopback TLS origin. No attack payloads,
external destinations, configurable target/rate, automatic retry or escalation.
The E3-F event label comes from the frozen scenario intent, not actual malicious
content or Gateway decisions. Do not describe the experiment as a DDoS capacity test.
No mutation, credential attempts, policy tuning or threshold changes are intended.

The design is the existing canonical E3-F repetition 1 candidate. Only a single
run is supported. A zero observed mitigation count is a valid outcome if accounting
is complete; there is no minimum mitigation requirement for candidate completion.
The 20% sustained-mitigation and recovery window rules remain descriptive.

#### Lifecycle and source identity

- Adopt the sealed MON-P3 owner, verify all historical archive links and 45 epochs.
- Preserve the original monitoring runner and prior archives. No historical source
  or checksum file is replaced. The wrapper reuses the MON continuation's Group B
  core lifecycle and OFF treatment; the inherited E1Plan is used only for runtime
  preparation, not for workload identity or measurement acceptance.
- Recheck source, fixed design, native options, TLS, environment, fixture and image
  identities; preserve the existing resource and disk checks, marker and USB backup.
- Suspend Development only after preflight. Use fresh disposable Benchmark volumes.
  Preserve existing Prometheus owner and volumes without starting the collector service.
- Apply idle timing admission, a fresh launch sample and the unchanged resource
  watchdog. Preserve the exact process handle. No automatic re-execution.
- Close exact owned Benchmark containers, restore Development, verify final owner,
  seal the archive and verify the USB copy. Retire the marker only after closure.

The owner must explicitly approve the fixed local policy candidate using the
runner's single CLI flag. The historical `workload_authorized: false` field remains
false; it must not be used as an approval for another workload or future repetition.
Do not execute the JavaScript file directly outside the guarded lifecycle.

#### Evidence and interpretation

The run writes a new `D:/ASG-Benchmark/<batch>` tree and its verified USB copy.
`B/` includes the canonical design, native inspect, original client records,
terminal records, resource samples, clock probes, runtime and fixture receipts,
and audit-source metadata (not raw audit payloads). The root includes preflight,
capture boundaries, review, summary and the seal. Nominal-window analysis retains
observed phase-origin deltas; it does not prove clock synchronization or actual
peer topology. Resource summary covers the whole nominal scenario, not an isolated
estimate of event-phase or per-control CPU cost. No E3 mixed-cohort collateral
claim is possible from this cell. No external Prometheus overhead comparison is
performed in this run.

`ACCOUNTING_CANDIDATE_COMPLETE` means full accounting and decision coverage,
consistent native counters, resource sample acceptance and verified closure. It
is not a mitigation efficacy PASS or final E3 acceptance. `DEFERRED` means
pre-measurement admission did not qualify. `INCOMPLETE` preserves adverse/missing
evidence. On an unexpected error, the runner retains the ownership marker if
created; do not retry or remove the marker blindly. Review the specific failure.

#### Validation boundary

Nine targeted Python tests passed in a reconstructed source tree. They check the
fixed schedule and source, native option admission, replay and clock limitations,
count mismatch and route rejection, and mocked one-arm/deferral orchestration.
JavaScript syntax and Python imports were checked. The tests use synthetic
fixtures, not actual E3 observations. No Windows Docker Desktop, live k6 execution,
real current archives, actual clock or peer topology was validated in the sandbox.
The new live integration is a candidate, not an already qualified runner.

#### E3-ERR-01 — Native option declaration correction

The first Local invocation passed nine offline tests and was denied by
`e2_native_option:noConnectionReuse` before marker acquisition. The k6 script
now explicitly declares the three false boolean options required by the existing
E2 validator. The script fingerprint and delivery manifest are updated. The
validator, schedule, target, policy and resource limits remain unchanged. A
regression checks both source declarations and strict rejection of missing or
invalid values. The native k6 inspection on Windows remains the runtime gate;
offline success is not live acceptance.

#### E3-ERR-02 — Recovery receipt and pre-measurement memory deferral

The first post-options invocation was denied by `monitor_windows_floor` after
runtime preparation, before the collector or main generator started. The failed
batch is `20261206T180415Z-a90339c722954f67`; the recovered core owner is
`20261206T180443Z-b271106a3e0f410b`. The original failed tree remains unsealed;
its inventory fingerprint is recorded separately in the sealed recovery receipt.
The recovery reported Development restored, USB verified, marker retired and
46 distinct historical Redis epochs. Prometheus remains the stopped MON-P3 owner.
The 1,737 MiB recovery sample preceded Development restoration and must not be
interpreted as current capacity or a guarantee of measurement admission.

This correction pins the recovery script, two recovery archive copies and failed
inventory. It uses the recovery script's read-only receipt validators, not its
recovery entry point. The original policy runner digest is preserved as historical
metadata inside the failed preflight. The recovery directory is now the predecessor
receipt locator, not the original failed batch's nonexistent seal. The existing
live closed-owner, volume, TLS, environment and scheduler checks remain mandatory.

Windows/VM admission records actual sampled memory, preserving the 1,536/768 MiB
floors and VM-total validation. Insufficient pre-measurement memory is a deferral;
unrelated source, runtime or command failures remain errors. A deferred arm closes
its exact owned containers through the inherited lifecycle, records ownership and
explicitly omits unneeded post-measurement terminal/audit exports and fixture
readback. No missing measurement is represented as success. A fresh Windows
memory check is required before restoration following a deferred arm; if this or
any closure/restoration/backup check fails, retain the marker for operator review.
The final launch memory floor is also a pre-measurement deferral. No change to
workload, target, policy, timing thresholds, watchdog or historical archives.

Nineteen targeted tests pass in the reconstructed harness, including nine new
regressions for memory floors, VM scope, pre-launch deferral, deferred closure,
recovery receipt integrity and mocked restoration. Actual D:/E: archive replay,
Windows memory behavior and full live lifecycle still require Local verification.
Use a read-only recovered-owner review first; no automatic retry or new E3 run
is authorized by this correction. E3 main mitigation remains unevaluated.

---
