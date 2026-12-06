# P0.7 — Rule-Based Security Benchmark: Consolidated Acceptance

* **Đồ án:** Adaptive Security Gateway phòng chống tấn công lớp 7 dựa trên OpenResty và Machine Learning.
* **Ngày review:** 07/12/2026 (ICT; batch/run IDs sử dụng UTC).
* **Revision GitHub được review:** [`a9db30f7aa22fe94f527ab7b1c746b6bbced49cb`](https://github.com/NTNguyen055/Adaptive-Security-Gateway/commit/a9db30f7aa22fe94f527ab7b1c746b6bbced49cb), branch `feature/p0-security-baseline`.
* **Disposition đề xuất:** SCOPED LOCAL TECHNICAL ACCEPTANCE WITH FINDINGS AND LIMITATIONS; P0.7.4 full scope OPEN; P0.8 OPEN.
* **Phạm vi:** hợp nhất báo cáo P0.7.1–P0.7.6, bổ sung E3-F P1 và static review E3 mixed-cohort; không phải production acceptance, CI acceptance tại HEAD mới hoặc cấp quyền workload.

## 1\. Mục tiêu và quyết định nghiệm thu

P0.7 xác lập reference Rule-Based trước khi xây dựng behavioral dataset, model và Adaptive Decision. Đánh giá detector nội dung, architecture-level performance, legitimate availability, policy behavior và incremental monitoring cost bằng các phép đo tách biệt. Không sử dụng regression PASS thay cho hiệu quả thống kê; không lấy WAF decision, risk score hoặc HTTP status làm ground truth cho ML.

|Work item|Disposition tại revision review|Giới hạn/gate còn lại|
|-|-|-|
|P0.7.1 Protocol/environment|COMPLETED (technical scope)|Pilot không phải main, giữ guardrails|
|P0.7.2 Independent WAF + App qualification|ACCEPTED WITH FINDINGS (LOCAL)|Residual WAF/FE/privacy, owner review|
|P0.7.3 E1 performance|ACCEPTED WITH LIMITATIONS|Descriptive matched pairs, không production SLA|
|P0.7.4 E2-L|ACCEPTED WITH LIMITATIONS|Planned cohorts và nominal recovery|
|P0.7.4 E3-F P1|SCOPED TECHNICAL ACCEPTANCE đề xuất|Một repetition, actual topology/clock/full provenance chưa xác minh|
|P0.7.4 E3-M-S/D|OFFLINE DESIGN REVIEWED; LIVE OPEN|Qualification riêng, D conditional; không có authorization|
|P0.7.4 E4/E5|SCOPE REVIEWED|E4 live chưa đo; E5 scoped historical faults|
|P0.7.4 WP-D|OPEN|Owner scope/residual decision và evidence còn thiếu|
|P0.7.5 Observability/monitoring|ACCEPTED WITH LIMITATIONS|External ON/OFF, không isolated observer cost|
|P0.7.6 Consolidation|COMPLETE trong phạm vi hồ sơ đã review, incremental sync E3-F|Đồng bộ lần cuối sau WP-D|
|P0.8 Baseline versioning/CI|OPEN|Exact SHA, CI, artifacts, owner acceptance, version/tag|

**Evidence hierarchy:** source và Markdown reports được đọc tại revision GitHub trên; các kết quả lịch sử giữ identity và evidence level gốc. E1 export và monitoring console đã được recompute ở các review trước, không mở lại toàn bộ D:/E: archives trong lần hợp nhất. E2 receipts là operator-reported và các review offline trước. Riêng E3-F ZIP đã cung cấp được mở lại trong lần hợp nhất, kiểm tra CRC, hashes, canonical design, slot sets, request-ID/status joins và native totals. Không có live Docker/Windows inspection hoặc suite execution mới. Không chuyển historical `INCOMPLETE`, `pending\_review`, `workload\_authorized: false` thành PASS/true.

## 2\. P0.7.1 — Benchmark protocol, isolation và safety

* Protocol v0.5, native Windows k6, isolated benchmark Compose, canonical synthetic fixture, pinned runtime identities, state reset, resource watchdog, exclusive ownership marker và sealed evidence/backup. Không production load, external target hoặc credential attempts.
* E1 A = direct Django HTTP; B = OpenResty Rule-Based Gateway + Django HTTPS. Django security giữ ở cả hai arms, ML off. Route mix 50/30/20, measurement tách warm-up/drain/settle. E1 main 0.5/1/2 RPS; 3 repetitions/arm/load.
* Historical pilot v1 `20261204T065845Z-4e29ad6fc9484a2a` có 360/360 successes theo report; không dùng làm main v2. Qualified WAF v2 và App static-v3 được dùng trong các subsequent measurements.
* Admission memory Windows/VM 1,536/768 MiB trong E3-F candidate; không nhầm với runtime watchdog, không nới floor để chạy. Frozen VM 4,107,378,688 bytes, 2 CPUs. Boundaries, safety deadlines và budgets phải lấy từ contract theo từng run, không chuyển authority giữa cells.
* Evidence ngoài Git: primary `D:/ASG-Benchmark/`, secondary `E:/ASG-Backup/`. Không commit `.env`, database, secrets, raw restricted audit, native error logs hoặc patient data. SHA-256 xác minh integrity theo seal đã ghi, không phải digital signature hoặc immutable backup.

Nguồn đặc tả giữ nguyên: [`BENCHMARK\_PROTOCOL.md`](../tests/benchmark/docs/BENCHMARK_PROTOCOL.md), [`P0\_7\_4\_SCENARIO\_CANDIDATE\_2026-12-06.md`](../tests/benchmark/docs/P0_7_4_SCENARIO_CANDIDATE_2026-12-06.md).

## 3\. P0.7.2 — Independent WAF và functional enforcement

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

WAF-EVAL-01 được remediation bằng hai context-aware signatures (6 dòng thêm) trong `nginx/lua/waf\_sqli\_xss.lua`. 324/324 mandatory regression executions: 101 original, 144 known, 12 controls, 18 normalization, 21 inspection safety, 11 budget, 17 multipart/auth. Bốn diagnostic probes WAF-050/064/065/066 vẫn match, giữ riêng. WAF-EVAL-02 (4 SQLi FN) và WAF-EVAL-03 (8 XSS FN) OPEN; duy trì ORM/parameterization, contextual encoding và review DOM sinks. Không suy ra backend exploit hoặc universal detector coverage.

### 3.2. Source-to-image và live controls

Gateway detector checkpoint `a6bee40328e5dc839e855d2e90899fbc086fdd2f`; derived candidate `adaptive-security-gateway:benchmark-waf-v2`, pinned local parent; 47/47 runtime files parity và 8/8 build checksums sau sửa vendor path. Không phải full filesystem parity, signed build hoặc clean rebuild attestation.

Live B-only batch `20261204T134336Z-14956ace16c840b2`, run `20261204T134353Z-3ca8efdd20844975`: benign before/after HTTP 200, 2 SQLi và 1 XSS HTTP 403; 5/5 terminal joins, 3/3 attack audit joins; no ban event; unchanged fixture/Redis epoch, restored Development theo report. Không multi-client/NAT load test.

|Finding|Disposition|
|-|-|
|BENCH-EXEC-15 vendor path mapping|RESOLVED; 47/47 scoped parity|
|BENCH-EXEC-16 blocked upstream timing empty vs `-`|Corrected evaluator; 19/19 targeted; preserve original FAIL|
|BENCH-EXEC-17 evaluator fingerprint drift|Reference restored; 208/208 final Python units; historical 200/208 retained|

Original live integration `FAIL/live\_block\_reached\_upstream` không bị viết lại; corrected acceptance receipt replay evidence gốc. Original batch seal `5c7477353f0455d7e8872c53f8c94c26b2b2f9a52b63de5bf153355ed5996cc7`; B seal `c42c669db1afbc82f5cdb51ae1609d79a890e5f90ae9c035333c5af2622bf1d2`. Các unit/regression totals thuộc từng checkpoint, không cộng trùng.

### 3.3. App Static v3 và frontend qualification

App source `82cfbbb2797110583b8affe4cbcc9016afc73153`. FE-06 loại DataTables assets, class markers và initialization lỗi, giữ native HTML table/server-side pagination. 21 files thay đổi (+16/-403). V3 build 312 static files copied, 844 post-processed; 187/187 assets, 312/312 manifest targets; 222/222 scoped source-image parity (187 static + 35 templates), 357/357 HTTP exposure checks, headed Edge Admin 17/17 + Doctor 17/17, visual review 4/4 trong phạm vi quan sát; 224/224 local Python requalification units. V2 historical Django 119 PASS, 12 skips không phải full v3 Django regression.

FE-07 uploaded-media avatar HTTP 404 với DEBUG=False/USE\_S3=False vẫn OPEN; không mở media route thiếu access policy. FE-01–04 potential DOM sinks/exposure và LOG-03 native log context cần review owner/P0.8; app acceptance không bao phủ mọi vendor JS, dependencies, glyph, business flow, parent image layers hoặc production TLS. Không có full v3 Django/WAF rerun. App candidate v3 và Gateway v2 là qualified LOCAL images, không production release.

## 4\. P0.7.3 — E1 performance baseline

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

Design `d2c190461bfbe26c2cadf76ad0ef1f20d6485a7f95866dc9d6b14afe2957915d`; export `E1\_MAIN\_REVIEW\_20261206.json` SHA-256 `42484aa80fc3d4841fbbc1d2ba7f0c948d5fecedbf123785bf99af9e6e6f253f`; final segment seal `9a5f463bae9600aea072df81e84be9fd24e9ac85e5d5e62f90f2307d648f0a98`.

|Retained batch|Pairs|Runs|
|-|-|-:|
|`20261205T080625Z-c1048de5b39d4ede`|L1/L2/L3-P1 (recovery + child seals)|6|
|`20261205T091453Z-02d755340b054e0a`|L2/L3-P2 (recovery + child seals)|4|
|`20261205T100839Z-9f4ca4c40d124e14`|L1-P2|2|
|`20261205T103038Z-9209110e9e1e47bc`|L3-P3|2|
|`20261206T051052Z-1b07149ddc774be3`|L1-P3|2|
|`20261206T052942Z-7448adfc492e461d`|L2-P3|2|

## 5\. P0.7.4 — Security under load và collateral

### 5.1. E2-L legitimate burst

Ba repetitions benign-only, 150 attempts/run; 450/450 contract success và terminal joins, 0 policy rejection, transport failure, unaccounted hoặc observed drop. P1 sealed `INCOMPLETE/e2\_phase\_clock\_mapping` giữ nguyên; planned-cohort acceptance tách riêng. P2/P3 `ACCOUNTING\_COMPLETE`; contract v2 bảo toàn observed clock deviation và presence-aware metric semantics. P2 targeted 17/17 theo report.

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

WP-B offline plan/evidence/windows/replay đã qualify synthetic scope. Redis isolated functional state 22/22 (`FUNCTIONAL\_STATE\_PASS`): expired/boundary removal, same timestamp unique member, TTL, distinct key/scope isolation và logical expiry. Source LF digest `9a2cf20b73b0ee9c84c1ea7d104f011ed6318917f1da71117bf73424cce64b39`. Không suy ra actual peer isolation hoặc main HTTP behavior từ isolated Redis script.

E3-ERR-01: native option boolean mismatch trước marker; explicit false options, không nới guard. E3-ERR-02: `monitor\_windows\_floor` sau runtime preparation, chưa collector/main generator; failed tree giữ unsealed, recovered receipt riêng. Recovery batch `20261206T180415Z-a90339c722954f67`, owner `20261206T180443Z-b271106a3e0f410b`, seal `d4fb1e4471078bdcdd7c444a5a3ac9ed785f47d9194050d39764aac5fe04a3be`; 46 distinct epochs. Native pre-measurement deferral giữ memory floors, exact owned cleanup, fresh restore gate và retain marker nếu closure thất bại. 19/19 targeted regression theo local output; live safe-deferral path sau patch chưa được exercise. Không tự động retry/reseal failed evidence. Memory optimization không đổi WSL/security controls; recommended headroom không phải admission floor.

### 5.3. E3-F P1 — scoped technical acceptance

Một bounded LOCAL read-only candidate, Group B, Monitoring OFF. Ordinary GET, abnormal-intent labels độc lập với decision, không malicious payload, không DDoS capacity test. Contract `P0\_7\_4\_E3\_F\_POLICY\_P1\_CANDIDATE.md` không yêu cầu minimum mitigation cho accounting candidate completion. Original result `ACCOUNTING\_CANDIDATE\_COMPLETE`; owner acceptance vẫn cần xác nhận. Full E3/P0.7.4 OPEN.

|Phase|Started/HTTP|HTTP 200/pass|HTTP 429/limit|Legitimate success|Abnormal mitigation|
|-|-:|-:|-:|-:|-:|
|Before|30|30|0|100%|N/A|
|Event|180|145|35|N/A|19.44%|
|Recovery|60|54|6|90%|N/A|
|Total|270|229|41|N/A|N/A|

270 unique design slots, 270 starts + 270 ends, 270 unique Gateway terminal IDs, client/terminal ID sets và HTTP statuses khớp. Native 15 Metric/3988 Point, 270 iterations và 270 http\_reqs; không có dropped\_iterations point, slot accounting và native totals nhất quán với no dropped slots. Không có transport/unresolved/unaccounted theo review. Tất cả 41 LIMIT `redis\_rate\_exceeded`; 229 PASS `none`, valid app marker theo E3 report. Schema 3, GET, main, final risk 20.0, security\_policy; không suy ra score là ground truth. Behavioral after counts 270 arrivals, 229 2xx, 41 4xx, 41 limit, 0 metric errors theo report; generic HTTP delta 284 khác scope. Missing series không thành measured zero. Audit receipt EMPTY 0 bytes, raw\_exported false; không phải audit coverage của attacks.

|Phase|Successful n|Mean ms|p50 ms|p95 ms|p99 ms|
|-|-:|-:|-:|-:|-:|
|Before|30|59.06|44.93|227.73|397.62|
|Event|145|45.80|35.12|161.38|277.12|
|Recovery|54|47.59|44.53|88.91|312.79|

* Nominal schedule 240s (60/60/120); native 239.0011319s, process 239.235s. Event 20s windows: 0/60, 0/60, 35/60 limits. First mitigation delay 48.337s nominal client observation. Sustained mitigation right-censored at 60s horizon, không phải delay đúng 60s.
* Recovery window đầu 4/10 success, 6/10 limited; năm window sau 10/10. Tổng rejection 6/60 = 10%; qualified window đầu 20–40s, confirmation 60s, horizon 120s. Latency limit 455.4654ms. Nearest-rank low-resolution tails; success-only latency không thể suy ra toàn bộ latency hoặc speedup.
* Phase origin delta 0/1/1ms, jitter max 3ms; coarse clock probes 128/120ms acquisition, nằm trong contract, không per-request sync. `clock\_mapping\_verified`, `temporal\_recovery\_verified` và `topology\_verified` giữ false. P1 planned peer không chứng minh actual shared peer.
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
|ZIP|`E3-F\_FINAL\_EVIDENCE\_REVIEW\_20261206T193315Z.zip` (324305 bytes, 85 entries)|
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
|`tests/benchmark/harness/security\_load\_plan.py:39–73`|Deterministic mixed designs cùng timing/route/seed; peer\_group là planned metadata; distinct conditional|
|`security\_load\_evidence.py:25–73, 206–285` (cùng harness)|Validate planned cohort/peer và correlate outcomes; returns topology\_verified false|
|`security\_load\_qualification.py:126–171, 193–200`|Native ZERO\_HTTP scheduler qualification, không actual HTTP peer evidence|
|`tests/benchmark/k6/security\_load\_scheduler.js`|Fixed ZERO\_HTTP, không HTTP import/target|
|`security\_load\_policy\_p1.py:25–75, 377–439`|Source pins E3-F rep1, fixed script/CLI, no transferable approval|
|`tests/benchmark/k6/security\_load\_policy\_p1.js`|Fixed local P1 mode, không mixed live runner|
|`nginx/lua/rate\_limit\_redis.lua:58–100`|Client identity từ security context/connection; Redis peer và peer/URI keys|
|`nginx/nginx.conf:152,547–548,778,881`|Không tin client X-Forwarded-For; upstream forwarded identity overwrite; actual connection context|

**Static design review COMPLETE; actual peer qualification OPEN.** Mixed designs đã có, nhưng không thể đổi cell/flag để tái sử dụng E3-F approval. Không tạo peer proof bằng forged headers hoặc thay đổi trusted proxy boundary. Need independent actual peer evidence, minimized/anonymized join to client slots, comparable topology and state reset, fixed approved source/fixture/images/native counters/clock/lifecycle. Có thể làm review qualification không tải trước; không authorize live run trong report.

Cả mixed cells có same planned cohort schedule; E3-F không có concurrent benign event group. E3-M-S requires shared\_verified, E3-M-D requires distinct\_verified. Report legitimate rejection riêng với abnormal mitigation; không dùng status-only labels. Ba repetitions/cell theo design gốc; E3-F mới có P1. Nếu không đủ tài nguyên/topology evidence, owner phải chấp thuận giảm scope hoặc hoãn sang P5; không giả định approved. Giữ bounds/guards, no escalation hoặc auto retry. WP-C.4.2 qualification là next nếu giữ full scope; mixed evaluation và comparative review chỉ khi đủ điều kiện.

### 5.6. E4/E5 và WP-D scope decision

`BENCHMARK\_PROTOCOL.md` §8.4 cho phép reuse scoped P0.5/P0.6 fault evidence cho E5. E4-B bot-like behavior chưa live; E4-L optional login abuse, V3 login accounting disabled trong candidate. P0.2 login/NAT và historical WAF/Redis/ban controls chỉ functional evidence. E5 kế thừa 17/17 HTTPS Fault Lab theo P0.5/P0.6 reports; không load-dependent recovery. ML inference fallback cần P4/P5. Không new fault injection cho historical claim. E4/E5 static scope review COMPLETE; owner optional scope disposition và WP-D OPEN.

|WP-D gate|Disposition|
|-|-|
|E2-L + E3-F scoped evidence|AVAILABLE, reviewed within limits|
|E3-F independent repetitions 2/3|NOT EVALUATED|
|E3-M-S live comparison|OPEN|
|E3-M-D|CONDITIONAL/OPEN|
|Full clock/topology/producer provenance|OPEN|
|Optional E4 scope and historical E5 use|REVIEWED, owner decision pending|
|Full P0.7.4 acceptance|OPEN; no implied reduction of scope|

## 6\. P0.7.5 — Observability quality và monitoring overhead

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

Mean/p95/p99/RAM higher in all three paired ON runs, CPU varies. P1 ON Windows minimum 1,469 MiB, timing/phase unknown from summary, not evidence of an admission violation; runtime thresholds differ. Two MON-P1 pre-start failures recovered, excluded from measurement and preserved. Stale sample remediation keeps watchdog semantics; original candidate flags `PAIR\_CANDIDATE\_COMPLETE`, pending\_review, monitoring\_overhead\_evaluated false unchanged. Monitoring design `beba0e283f985c88899d63af925e108041d968a5a7bd06c995461dad1c439d93`; last MON-P3 owner `20261206T163454Z-322f44cd8b8f45e6` preserved through E3 handoff. Scope acceptance descriptive, no new MON runs needed.

## 7\. P0.7.6 — Consolidation, reproducibility và residual register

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

## 8\. Handoff — next work và P0.8 gate

1. Owner review báo cáo scoped, giữ E3-F original evidence và contracts. WP-C.4.1 static review đã hoàn thành; next WP-C.4.2 actual peer feasibility/qualification nếu giữ full scope. Không chạy E3-F lại chỉ để cập nhật tài liệu.
2. Nếu owner chấp thuận phạm vi thu hẹp vì tiến độ/tài nguyên, ghi rõ E3-M-S/D và E3-F repetitions chưa thực hiện, E4 optional exclusions, temporal/provenance limits; có thể chuyển phần nghiên cứu còn thiếu sang P5 với authorization mới. Nếu không, tiếp tục qualification và chỉ evaluate sau safety approval. Không tuyên bố đã thực hiện mixed workload.
3. WP-D đóng theo scope được owner chấp thuận và evidence thực tế; đồng bộ bổ sung report này/roadmap một lần, không rerun E1/E2/MON vì docs.
4. P0.8.1 exact source/config/CI wiring and skip/manual coverage review; .2 fresh CI tại frozen SHA, verify artifacts/image identities; .3 consolidate P0.1–P0.7, privacy/rollback/non-secret config, owner residuals; .4 approved commit/tag và feature → develop → main. No production release inference. CI historical PR-29 #10 chỉ áp dụng `207da318`, không nghiệm thu a9db30f hoặc revision sau docs.
5. P2 dataset protocol/collector design có thể chuẩn bị song song; chưa Baseline Ready, Dataset Ready, Model Ready hoặc Research Validated.

## 9\. Documentation consolidation — source archive map và maintenance

Báo cáo này là **một acceptance report chính thức đề xuất**, thay thế việc phải đọc nhiều report/addendum để biết trạng thái mới nhất. Các report nguồn dưới đây vẫn truy cập được ở [revision a9db30f](https://github.com/NTNguyen055/Adaptive-Security-Gateway/tree/a9db30f7aa22fe94f527ab7b1c746b6bbced49cb/docs). Không tự động xóa hoặc chỉnh sửa source artifacts. Historical per-run values, full fingerprints, detailed deviations và transcripts giữ trong lịch sử Git/sealed evidence; báo cáo hợp nhất giữ các kết quả trọng yếu và truy vết đến nguồn gốc.

|Report đã hợp nhất hoặc superseded|Section|
|-|-|
|`P0\_7\_WAF\_EVALUATION\_ACCEPTANCE\_2026-12-04.md`|3.1–3.2|
|`P0\_7\_APP\_CANDIDATE\_ACCEPTANCE\_2026-12-05.md`|3.3 (tên thực tế; không có `\_REQUALIFIED` tại revision review)|
|`P0\_7\_E1\_L2\_PILOT\_ACCEPTANCE\_2026-12-05.md`|2, 4.1|
|`P0\_7\_E1\_MAIN\_PERFORMANCE\_REVIEW\_2026-12-06.md`|4 (superseded by final E1 review)|
|`P0\_7\_E1\_MAIN\_PERFORMANCE\_ACCEPTANCE\_2026-12-06.md`|4|
|`P0\_7\_4\_E2\_L\_P1\_ACCEPTANCE\_2026-12-06.md`|5.1|
|`P0\_7\_4\_E2\_L\_REPEATABILITY\_ACCEPTANCE\_2026-12-06.md`|5.1|
|`P0\_7\_4\_E3\_DEFENSIVE\_EVIDENCE\_REVIEW\_2026-12-06.md`|3, 5.2, 5.6|
|`P0\_7\_4\_NOMINAL\_RECOVERY\_AND\_E3\_EVIDENCE\_REVIEW\_2026-12-06.md`|5.1–5.2, 5.6|
|`P0\_7\_4\_REDIS\_STATE\_VALIDATION\_AND\_E3\_HANDOFF\_2026-12-07.md`|5.2|
|`P0\_7\_4\_E3\_F\_POLICY\_P1\_ACCEPTANCE\_2026-12-07.md`|5.3–5.4|
|`P0\_7\_5\_OBSERVABILITY\_QUALITY\_REVIEW\_2026-12-06.md`|6.1|
|`P0\_7\_5\_MONITORING\_OVERHEAD\_ACCEPTANCE\_2026-12-06.md`|6.2|
|`P0\_7\_6\_RULE\_BASED\_BASELINE\_CONSOLIDATION\_2026-12-06.md`|1, 7–8|
|`P0\_7\_6\_E3\_F\_CONSOLIDATION\_UPDATE\_2026-12-07.md`|5, 7–8|

### 9.1. Technical contracts phải bảo toàn nguyên byte

Review trực tiếp 9 root manifest files tại a9db30f xác định các Markdown paths sau. Không xóa, di chuyển, format lại hoặc regenerate hashes chỉ để hợp nhất docs. Các manifest lịch sử có thể tham chiếu revision cũ; không coi mọi manifest là current-source acceptance.

|Manifest|Protected document under docs/|
|-|-|
|`SHA256SUMS`|`P0\_7\_4\_EXPERIMENTAL\_REVIEW\_CONTRACT\_V2.md`|
|`SHA256SUMS\_E3\_POLICY\_P1`|`P0\_7\_4\_E3\_F\_POLICY\_P1\_CANDIDATE.md`|
|`SHA256SUMS\_WP2`|`P0\_7\_4\_WP2\_LIVE\_REVIEW\_INTEGRATION.md`|
|`SHA256SUMS\_WP3`|`P0\_7\_4\_WP2\_FINAL\_WP3\_E2\_REPEAT.md`|
|`SHA256SUMS\_WP4`|`P0\_7\_5\_WP4\_MONITORING\_CONTRACT.md`|
|`SHA256SUMS\_WP4\_RUNTIME`|`P0\_7\_5\_WP4\_RUNTIME\_INTEGRATION.md`|
|`SHA256SUMS\_MON\_P1`|`P0\_7\_5\_WP4\_MON\_P1\_LIFECYCLE.md`|
|`SHA256SUMS\_MON\_P1\_REMEDIATION`|`P0\_7\_5\_WP4\_STALE\_SAMPLE\_REMEDIATION.md`|
|`SHA256SUMS\_MON\_CONTINUATION`|`P0\_7\_5\_WP4\_MON\_P2\_P3\_CONTINUATION.md`|

Giữ `tests/benchmark/docs/` protocols/runbooks, harness/tests và manifests. Không kết luận 15 report nguồn chắc chắn xóa an toàn: cần review toàn bộ tracked references và source pins trước cleanup. Bước hiện tại thêm report, cập nhật references chính; có thể giữ historical report trong Git và chỉ bỏ duplicate working-tree reports sau owner review. Không rewrite history hoặc reseal archives.

\*\*Delivery manifest organization:\*\* Chín delivery SHA-256 manifests tại root được di chuyển nguyên byte vào `tests/benchmark/manifests/`. Các đường dẫn bên trong manifest vẫn tương đối với repository root. Các lệnh checksum lịch sử trong technical contracts giữ nguyên theo checkpoint `a9db30f`; khi kiểm tra từ working tree hiện tại, sử dụng đường dẫn manifest mới và đúng source revision tương ứng. Việc di chuyển không thay đổi sealed evidence archives, runtime source fingerprints hoặc checksum contracts.

### 9.2. Roadmap sync — nội dung thay thế đề xuất

File `docs/Ke\_hoach\_tong\_the\_ASG\_ML.md` tại a9db30f vẫn có stale status P0.7.3 PREPARATION NEXT và P0.7.4–.6 chưa phản ánh measurements. Cập nhật header/status summary, III.4 table, historical activation paragraph, next actions/schedule/version history và thay link WAF/App/E1 riêng bằng report này khi thích hợp. Giữ historical dates/revisions, không chỉnh P0.1–P0.6 hoặc P2–P5 theo suy đoán.

|Step|Current roadmap state to record|
|-|-|
|P0.7.1|COMPLETED technical protocol/pilot|
|P0.7.2|LOCAL ACCEPTED WITH FINDINGS; checkpoint pushed; residual owner review|
|P0.7.3|ACCEPTED WITH LIMITATIONS; E1 18 runs, 9 pairs|
|P0.7.4|PARTIAL SCOPED ACCEPTANCE; E2-L 3 reps + E3-F P1; E3 mixed/repeats, topology, temporal/full scope OPEN|
|P0.7.5|ACCEPTED WITH LIMITATIONS; MON 3 pairs, 6 runs|
|P0.7.6|CONSOLIDATED WITH LIMITATIONS, E3-F increment integrated; final WP-D sync pending|
|P0.8|OPEN; source/CI/owner acceptance and versioning|

Next: WP-C.4.2 qualification hoặc explicit owner scope decision → WP-D → final docs sync → P0.8. Không coi source push là CI PASS. Có thể review P0.8.1 song song nhưng không mở release gate. P2 protocol design song song nếu phù hợp. Không có repository edits hoặc new workload từ lần review này.

