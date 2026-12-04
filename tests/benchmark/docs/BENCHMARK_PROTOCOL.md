# Benchmark Protocol — Adaptive Security Gateway

- Version: 0.5 (DESIGN CANDIDATE — workload, measurement, execution, safety and evidence)
- Date: 2026-12-03
- Scope: P0.7.1.3a–e; design complete, implementation and pilot/freeze pending.
- Status: design candidate, not frozen; no new performance or detection measurements.

## 1. Traceability and scope

| Item | Identity / status |
| --- | --- |
| Reviewed security source | `9a0479fa02410eb159851bc3b783261709e22259` |
| Benchmark architecture commit | `d5a90471c39efac63e21d729a77803dbac53345a` (push and GitHub compare verified) |
| Historical CI acceptance | PR-29 #10 at `207da31863ec32f7344479b2f08429fd310b67ea` |
| Gateway candidate image | `sha256:565033e94352cd0548b806809fd0d1caa72c53369d69207241a258107fa4f8c3` |
| App candidate image | `sha256:55f75aadd97eaf6cf3d24f0bebfd02dc3c6b81d73666f5f5f98e853091327901` |
| Generator | k6 v2.4.0, commit `dd9395906d`, Go 1.26.11, windows/amd64 |
| Generator executable SHA-256 | `6b68dbae8de12ae761da8722f1a182ee3ff47fe68e829b89e74a2796ded83fcb` |
| Docker VM | 2 logical CPUs, 4,107,382,784 bytes RAM (inventory; recheck at freeze) |
| Architecture | A/B functional readiness accepted; isolated lab, synthetic data only |

Các checkpoint và fingerprints trên dựa trên source review và output LOCAL do owner cung cấp.
GitHub compare 9a0479f..d5a9047 xác nhận ahead 1, 5 file mới, +319/-0; không đổi security source.
CI acceptance lịch sử không áp dụng tự động cho commit mới. Image identity không thay thế kiểm tra source-to-image tại protocol freeze.
Không sử dụng production, development data hoặc credentials thật làm đối tượng thực nghiệm.

## 2. Research questions and hypotheses

Kế thừa RQ1–RQ3 từ `docs/Ke_hoach_tong_the_ASG_ML.md`; không tạo thêm mục tiêu nghiên cứu độc lập.

| RQ | So sánh chính | Hypothesis cần kiểm chứng | Bằng chứng |
| --- | --- | --- | --- |
| RQ1 — Detection | B vs C0 | ML tăng Recall/F1 của HTTP Flood/bot-like behavior; FPR có thể tăng hoặc giảm | Nhãn độc lập, window-level ML và request-level decision đánh giá riêng |
| RQ2 — Adaptive | C0 vs C1 | Adaptive giảm collateral impact trên legitimate burst và cải thiện recovery, không làm suy giảm mitigation đáng kể | Cùng model/threshold tham chiếu, chuỗi window và trạng thái, mitigation/recovery |
| RQ3 — Feasibility | A vs B; B vs C0/C1; C1 vs D | Chi phí và độ tin cậy đáp ứng mục tiêu demo trong giới hạn đã đăng ký trước | Throughput, p50/p95/p99, CPU/RAM/Redis, lỗi và fallback |

P0.7 ưu tiên RQ3 (A/B) và số liệu security baseline của B để tái sử dụng trong RQ1/RQ2 ở P5.
Không tuyên bố ML/adaptive cải thiện trước khi có kết quả. Kết quả không cải thiện cũng phải báo cáo.
Ngưỡng chấp nhận định lượng và non-inferiority margins (nếu dùng) chưa được xác định.

## 3. Experimental treatments

| Group | Treatment | Status |
| --- | --- | --- |
| A | Direct Django HTTP, loopback port 18000, không có Gateway | Functional readiness PASS |
| B | OpenResty Rule-Based + Django HTTPS, loopback port 18443, ML off | Functional readiness PASS |
| C0 | Như B + ML fusion tĩnh | Planned |
| C1 | Như C0 + Adaptive Decision theo lịch sử/window | Planned |
| D | Như C1 nhưng ML unavailable, fallback | Planned |

A vẫn có Django authorization/CSRF/session security; không gọi là hệ thống không có bảo mật.
A/B chính dùng các read-only routes tương đương; không gửi credentials qua direct HTTP.
A/B đo chênh lệch end-to-end stack gồm TLS, proxy và security processing, không phải WAF-only cost.
C0/C1 giữ cùng model artifact, preprocessing, feature contract và workload; khác adaptive policy.
D là fault condition, không phải cấu hình ML thứ tư đã triển khai.

## 4. Experimental matrix

| Experiment | P0.7 scope | Later scope |
| --- | --- | --- |
| E1 — Normal HTTP | A/B end-to-end performance; B legitimate acceptance | A/B/C0/C1 |
| E2 — Legitimate bursts | B policy and collateral reference; A nếu phù hợp | B/C0/C1 |
| E3 — HTTP Flood | B mitigation và legitimate availability trong lab | B/C0/C1 |
| E4 — Bot-like/login abuse | B, chỉ scope có fixture và ground truth rõ | B/C0/C1 nếu đủ coverage |
| E5 — Dependency failures | Kế thừa scoped Redis fault evidence; bổ sung nếu cần | C1/D và Redis/ML fallback |

P0.7.2 independent WAF evaluation là nhánh detector evaluation riêng với benign/SQLi/XSS corpus
held-out. Không dùng regression corpus đã tuning làm independent test. Không coi WAF corpus là
behavioral ML dataset. P0.7.5 quan sát telemetry và chi phí observability theo treatment riêng.

## 5. Variables and units of analysis

| Category | Variables |
| --- | --- |
| Independent | Treatment, workload class, offered load, peer topology, observation profile |
| Dependent | Successful throughput, completed RPS, latency, errors, enforcement outcomes, resource usage |
| Controlled | Source/image, policy profile, dataset, trace/seed, endpoint mix, request sizes, UA, resource settings |
| Controlled | TLS/connection reuse trong mỗi treatment, warm-up, measurement window, reset, repetitions |
| Recorded confounders | HTTP vs HTTPS, private peer signals, host contention, periodic health checks, scrape/log I/O |

HTTP request là đơn vị cho enforcement/latency; detector sample là đơn vị cho WAF confusion matrix.
Completed 10s/60s traffic window là đơn vị cho behavioral ML theo P0.6 telemetry contract.
Run là đơn vị lặp thực nghiệm; không coi từng request cùng run là một replicate độc lập.
Ground truth đến từ workload/fixture/control plane, không từ HTTP status, WAF action hoặc risk score.
403/429/503 phải phân loại theo reason/contract; block rate không phải FPR. Missing không bằng zero.
Không dùng aggregate Prometheus scrape làm per-client feature vectors hoặc current response làm predictor.

## 6. Policy-limited vs capacity measurements

Candidate config: local rate 30 req/s, burst 60; Redis limit 150 requests/60s; risk limit/block 50/80;
decay enabled, factor 0.1; login accounting disabled; security shadow enabled, log-all disabled;
correlator shadow disabled. Đây là cấu hình Compose đã review tại d5a9047, chưa phải runtime policy freeze.

`nginx/lua/rate_limit_redis.lua` có giới hạn IP+URI bằng floor(0.7 * global limit).
Với candidate 150/60s, budget là 150/IP và 105/IP+URI trong mỗi sliding window 60s.
Tốc độ trung bình tương ứng là 2.5 và 1.75 req/s; không phải throughput capacity hay bảo đảm ALLOW.
Một peer với một route có thể bị policy limiting trước khi backend hết tài nguyên.
Nhiều VUs không đồng nghĩa nhiều peer IP. Không giả XFF để thay đổi identity.

- Profile POLICY: giữ nguyên baseline, đánh giá E2/E3/E4 và legitimate success/mitigation.
- Profile CAPACITY: trước hết đo E1 dưới policy budget; nếu không quan sát được capacity, báo
  policy-limited. Chỉ cân nhắc profile lab riêng có bounds, config diff, safety gate và owner review
  tại bước sau; không sửa core detector hoặc coi kết quả profile khác là baseline mặc định.

Đề xuất dùng k6 arrival-rate model cho workload có offered rate cố định; một iteration tương ứng
một measured request trong read-only workload chính, không tự follow redirects hoặc retry.
Ghi scheduled/started/completed/successful counts, transport errors và dropped iterations riêng.
VU saturation hoặc dropped iterations không mặc định chứng minh target saturation.

## 7. Repeatability and safety principles

- Chạy A/B tuần tự; dừng Development Stack trong phép đo chính, không xóa volume của Development.
- Cùng synthetic fixture/seed; định nghĩa initial state cho MySQL, Redis và Gateway shared memory.
- Cùng resource sampler cadence; A/B chính không chạy benchmark Prometheus ở cả hai nhóm nếu
  protocol cuối chọn external sampler, tách B monitoring-on/off thành experiment riêng.
- Đề xuất tối thiểu 3 repetitions độc lập cho mỗi cell, cân bằng thứ tự A/B theo block khi khả thi.
- Warm-up, measurement window, cooldown và stop criteria sẽ được xác định trước pilot/freeze.
- Dùng local loopback targets đã allowlist, no external endpoints, bounded workload và disk budget.
- Không bật V3 login accounting, ML hoặc adaptive flags chỉ để làm đẹp kết quả baseline.
- Không công bố raw restricted audit logs, credentials, raw identity hoặc thông tin bệnh nhân.

## 8. Workload and dataset design (P0.7.1.3b)

### 8.1. Source-backed endpoint inventory

Source review: `d5a90471c39efac63e21d729a77803dbac53345a`. Các status dưới đây là
expected contracts; chưa phải live verification trên dữ liệu synthetic. Không tự follow redirect.

| ID | Route / method | Pipeline B | Expected | Scope |
| --- | --- | --- | --- | --- |
| R01 | GET `/` | main | 200 | E1, E2/E3 |
| R02 | GET `/userappointment/` | main | 200 | E1, E2/E3 |
| R03 | GET `/User_SearchAppointment/` (no query) | main | 200 | E1, E2/E3 |
| R04 | GET `/login/` | login | 200 | Separate login-page workload |
| R05 | GET `/profile/` (anonymous) | main | 302 to login | Authorization smoke |
| R06 | POST `/userappointment/` | main | 302 + verified row on success | B-only form checks |
| R07 | POST `/doLogin/` | dologin | Auth-dependent | E4 optional, B only |
| R08 | POST `/profile/update/` | main | Auth/form-dependent | Multipart integration |
| R09 | `/admin/*` | admin | Role/method-dependent | Separate validation |
| R10 | `/sys-admin-panel/*` | main | Auth/method-dependent | Separate validation |
| R11 | GET `/static/*` | static | 200 for known asset | Optional asset workload |
| R12 | GET `/media/*` | media | Serving not yet verified | Excluded from E1 |
| R13 | GET `/health/` | health proxy | 200, db/cache ok | Readiness only |

Main/admin module order: XFF, blacklist, GeoIP, bot, local rate limit, Redis rate limit,
WAF, JWT, then Risk Engine through fault guard. Admin uses `admin_path=true`. JWT module
exempts public/web paths; do not claim cryptographic verification on those paths.
Login: prelogin accounting health, blacklist, bot, WAF, Risk Engine; no dual rate limiter.
Dologin: prelogin health, XFF, blacklist, GeoIP, bot, dual rate limiter, WAF, Risk Engine.
Static/media: blacklist, bot, Risk Engine. Exact `/health/` bypasses access pipeline.
These are configured chains, not evidence every module executed on every request.

`User_Search_Appointments` returns Django 403 for any nonempty stripped query;
`View_Appointment_Details` always returns 403. These are business security denials,
not proof of WAF detection. `PROFILE` requires login. Unknown routes may be denied
by JWT before application routing; do not treat generic 403 as WAF true positive.
`/sys-admin-panel/` uses main, not the custom admin location. No source changes proposed.

### 8.2. Synthetic application fixture candidate

Use a versioned deterministic fixture, generated only in `asg-benchmark` (DB `asg_benchmark`,
service `db`, local settings). Do not import LOCAL/AWS records, real patient information,
real emails, secrets or media. Proposed seed `20261203`, fixture ID `asg-synthetic-v1`.

| Model | Candidate count | Contract |
| --- | ---: | --- |
| Specialization | 4 | Synthetic unique names |
| CustomUser | 12 | Unique synthetic username/email, type 2, unusable passwords for E1 |
| DoctorReg | 12 | One linked user each, 3 per specialization |
| Page | 1 | Synthetic contact/about text |
| Appointment | 0 | Read-only reference state; separate mutation fixture if needed |

Homepage template accesses `i.admin.profile_pic.url`; each DoctorReg must have linked
CustomUser with nonempty synthetic image field. The field URL alone does not prove media
serving. E1 fetches HTML only, not embedded assets; verify rendering before use. Optional
asset fixture must use generated non-sensitive media and be validated separately; app
container recreation loses unmounted media. Use reserved `example.invalid` emails,
non-contactable dummy phone strings within model length, and obviously fictional names.
No real patient records are required. A fixture of 12 doctors is a small demonstration
workload, not a production-scale hospital dataset. This count is a design choice.

For optional B-only login/mutation tests, add dedicated synthetic accounts with unique
emails and lab-generated passwords supplied at runtime (never in versioned fixture).
`EmailBackEnd` distinguishes missing/duplicate email from existing active user password
verification; these have different processing costs. Do not mix them silently.
Appointment POST requires `fullname`, `email`, `mobilenumber`, `doctor_id`,
`date_of_appointment`, `time_of_appointment`, `additional_msg` and valid CSRF handling.
Use a valid fixture doctor and a date later than the app's current date; record the date
anchor and canonicalize dynamic timestamps/IDs for fixture comparison. A 302 alone does
not prove appointment creation; verify the expected database delta, then restore state.
Group A stays GET-only; no disabling Secure cookies or CSRF.

Seed harness pending P0.7.1.4: fail closed on project/service/database identity, use a
transaction, reject unexpected data, avoid broad deletion, verify counts, foreign keys,
unique emails and rendering. Record generator version, seed, logical fixture digest and
actual counts. Stable logical IDs map to real primary keys; timestamps, random password
hash salts and auto-increment IDs need not be byte-identical. Do not reset Development.

### 8.3. Benign workload candidate (E1)

Main comparable mix `E1-MAIN-v1`: R01/R02/R03 weights 50/30/20 percent. This is a designed
synthetic mix, not measured production traffic. Generate one versioned schedule using a
seeded permutation of each 10-request block (5/3/2), shared by A/B. Assign by schedule
index rather than independent VU randomness; record planned and realized counts/mix.
One iteration = one HTTP request, no auto-follow redirects, retries or embedded assets.
Use exact routes and fixed representative benign UA, same in A/B; no spoofed forwarding
headers or detector exemptions. No cookies/credentials needed in this main workload.
Require expected status and a stable route-specific HTML marker after fixture validation;
exclude volatile CSRF token/timestamps from body comparison. No full bodies in evidence.

Base URLs: A `http://127.0.0.1:18000`, B `https://127.0.0.1:18443`. TLS/HTTP version,
connection reuse and proxy settings follow sections 10–11; verify at .5. Use lab-only certificate
handling, never send credentials or requests to external services. Health probes are not
measured E1 requests; their background cost must be recorded. E1 excludes login-page,
static/media, admin, auth redirects and all write operations from the primary mix.
Login-page R04 and static asset R11 may be separately reported, never pooled with main.

Candidate low-load offered rates: 0.5, 1, 2 requests/s total, start pilot at 1. At steady
2 req/s the mix implies 120 requests/60s globally and 60/36/24 by URI, below 150/105
policy budgets in a balanced schedule. Rolling boundaries, warm-up, background traffic,
state and timing can change counts; check actual decision reasons, not just arithmetic.
These rates are not a capacity target or final frozen rates. Above-policy throughput
requires separate approved lab profile or real distinct peers; otherwise report policy-limited.

### 8.4. Scenario taxonomy (E2–E5)

| ID | Scenario | Label origin | Required interpretation |
| --- | --- | --- | --- |
| E2-L | Legitimate transient burst | Legitimate scripted task | Rate limiting may be intentional, measure collateral |
| E3-F | Controlled HTTP flood | Explicit synthetic abnormal scenario | Mitigation, not exploit success |
| E3-M | Legitimate + abnormal cohorts | Generator-assigned cohorts | Shared vs distinct peers separately |
| E4-B | Bot-like scripted behavior | Scenario schedule | UA signature and behavioral effects separated |
| E4-L | Login abuse (optional) | Synthetic account/attempt plan | Auth, CSRF and gateway outcome separately |
| E5 | Dependency fault | Controlled fault manifest | Infrastructure failure, not attack label |

E2/E3 use the same R01–R03 endpoints and comparable UA/request shapes where appropriate,
so the behavioral distinction is not a trivial path or UA shortcut. Scenario labels refer
to workload intent, not an inference from a threshold or status. Legitimate bursts must
remain benign labels even when limited. Shared-peer cohorts use one actual TCP peer;
distinct-peer scenario requires real isolated network peers and verified identity, not XFF.
Native k6 VUs are not independent IPs. Verify topology before reporting NAT effects;
if distinct peers are not implemented, explicitly report that cell as not evaluated.
No attack rate, burst duration or mixed ratio is frozen in this version. Bounds, schedule,
stop conditions, cooldown and pilot review are required before sending abnormal traffic.

E4 optional login uses B HTTPS only and synthetic accounts. Distinguish login page GET,
actual authenticated/failed attempt, CSRF rejection, admission rejection and transport
failure. V3 accounting currently disabled: legacy response/403/302 cannot establish
`sync_v3_failure` feature coverage. Keep `login_failure_count` missing when coverage is
unknown; enabling V3 would be a separate approved/versioned treatment. E5 reuses scoped
P0.5/P0.6 fault evidence; recovery after real AOF corruption is operational evidence,
not a controlled benchmark run. No fault injection in Development or production.

### 8.5. Independent WAF corpus contract (P0.7.2)

Three existing fixtures were checked at d5a9047 under `nginx/tests/fixtures/`:

| Excluded regression source | Cases | Git blob SHA |
| --- | ---: | --- |
| `waf_benign_corpus.json` | 74 | `27de63f692f4a632c64b376c4d7f628e9358d27f` |
| `waf_attack_corpus.json` | 32 | `275acfd5fe25e209de0e887a4d11ca9413a6051d` |
| `waf_context_controls.json` | 9 | `227f5b5ae2306a45f601313caf85266f57ac8202` |

Exclude these and other tuning/diagnostic fixtures, including near duplicates and
trivial re-encodings of the same semantic template. 115 existing rows are not 115
independent evaluation samples. Preserve four previously reported policy probes as
separate policy questions. Review other existing WAF suites for overlap before locking.

Proposed held-out quota (not created): 80 benign + 40 SQLi + 40 XSS = 160 labeled
mandatory detector samples. Use 20 benign, 10 SQLi, 10 XSS per input context:
query arguments, URL-encoded form, JSON text, multipart text. Balance benign clinical-like
and ordinary technical text, Vietnamese/Unicode/punctuation, and encoding variants across
classes where relevant. This is a stratified diagnostic sample, not a prevalence estimate.
If contexts cannot support meaningful independent samples, revise quota before evaluation.
Do not count mere malformed syntax, parser overflow, unsupported media or ambiguous
technical literals as automatically malicious/benign; version a separate policy-probe set.

Each case requires case ID, semantic family, context, route/method, content type,
synthetic input reference, expected label, independent rationale, provenance, review
status and split. Use documented synthetic intent/semantics rather than detector output.
Credential exclusions are a separate route-field policy test, not a hidden FN in generic
content detection. Lock reviewed corpus and digest before first evaluation; no tuning
on locked results. If rules must change, record new revision and obtain new independent set.
No destructive actions, real targets or actual execution of injected statements/scripts.

Primary detector evaluation uses isolated resty fixture harness with exact source/image
identity and no network. It measures match semantics, not application exploitability.
A small separate live B-only non-mutating integration subset verifies routing and actual
terminal reason; do not merge its repeated observations into the detector confusion matrix.
Blocked/unsupported/infrastructure outcomes and incomplete inspection must be explicit;
metric rules finalized in .3c. No direct A attack execution required.

### 8.6. Ground truth, provenance and ML separation

Keep separate namespaces for application fixtures, content detector cases and traffic
scenarios. Minimum generator record (schema later): protocol/fixture/trace versions,
run ID, treatment, scenario/cohort ID, scheduled index/time, route ID, method, expected
contract, independent label, peer-group ID and seed. Record actual start/completion,
status, decision/reason and coverage separately; no raw credentials, IP, arbitrary URI,
raw header/body or patient details in exported observations. Use opaque bounded IDs.
Do not correlate events by raw identifiers in published data. Actual peer grouping
needs the P2 privacy-preserving collector contract. Use a scoped pseudonym only where
needed; do not use plain hashes of IP addresses. Keep secrets and restricted logs local.

P2 uses completed epoch-aligned 10s/60s windows and the 10-feature contract from P0.6
section 8. Ground truth is generator/control-plane provenance. Mixed-label windows need
explicit later policy (exclude/label separately unless defensible); do not automatically
assign a majority label. Train/validation/test split by source/time/group and semantic
family, preventing overlap and leakage. Do not use the same held-out WAF corpus as ML
training data. No real per-client vectors are produced by aggregate Prometheus counts.
Do not use current response/risk/WAF decision as predictors or labels. Missing != zero.

### 8.7. Readiness and residual findings

- BENCH-WORKLOAD-01: login-only/health-only workload not representative — addressed by E1 main mix.
- BENCH-WORKLOAD-02: business 403 differs from WAF match — separate reason/label contract.
- BENCH-WORKLOAD-03: synthetic doctor relations/image field required — fixture runtime gate pending.
- BENCH-WORKLOAD-04: A/B HTTP/TLS and authenticated-flow differences — GET-only main comparison.
- BENCH-WORKLOAD-05: prior WAF corpus tuning contamination — exclude and lock new corpus.
- BENCH-WORKLOAD-06: V3 login feature coverage unavailable in candidate — optional E4 scope recorded.

Design reviewed; fixture generation, content checks, independent corpus creation and review,
trace implementation, peer verification and all measurements remain pending. No workload
or attack script has been executed. README at d5a9047 still says runtime pending and
suggests down without -v; synchronize status and validated switching/reset procedure at
protocol/harness completion rather than changing it here. Pilot/freeze must verify source
and image identity, actual policy, fixture render and expected outcomes, trace counts,
resource limits, state reset and safety bounds. No main run before these gates.

## 9. Performance and security measurement (P0.7.1.3c)

### 9.1. Measurement sources and boundaries

Source reviewed at `d5a90471c39efac63e21d729a77803dbac53345a`.
Client observations are primary for A/B; Gateway observations explain B enforcement.
Do not merge measurements of different scopes into one denominator.
Use UTC timestamps, monotonic elapsed durations and explicit phase/run IDs. Record clock
alignment uncertainty, sampler overhead and measurement windows in the manifest.

| Source | Primary use | Limitation |
| --- | --- | --- |
| k6 schedule and request records | Offered load, client outcomes, route checks, latency | Dropped iterations never sent; HTTP status is not ground truth |
| Security JSON v3 | Actual action/reason, request time, risk validity | Buffered; not all requests have access records |
| Gateway counters and histograms | Aggregate decisions, status, coverage | Background traffic, reset, bounded labels and bucket approximation |
| Docker resource samples | Container CPU and memory | Not whole VM or host usage |
| Redis INFO | Memory, command deltas, persistence and errors | Includes health checks and sampler operations |
| Windows host samples | Host and generator pressure | Generator shares the physical machine with Docker |

A/B primary performance uses the same external sampling procedure. Prometheus is off in
both arms for the primary profile; B observer/logging remain enabled as part of the stack.
B monitoring-on/off in P0.7.5 measures incremental scraping/storage cost, not the total
cost of built-in instrumentation. Snapshot collection itself has overhead; record it.

### 9.2. Request accounting and throughput

Let T be the planned measurement interval in seconds, excluding warm-up/cooldown. Define
cohort by scheduled measurement iteration, not by completion timestamp alone. Drain that
cohort within a bounded grace period; log late completions and unresolved outcomes. Keep
wall-clock completion throughput separately if needed. Do not silently extend T to hide
slow requests. Count only one scheduled request per E1 iteration; retries/redirects off.

| Symbol | Definition |
| --- | --- |
| N_sched | Scheduled request slots from frozen trace |
| N_start | Slots whose measured HTTP attempt started |
| N_drop | Slots not started, confirmed by scheduler/drop accounting |
| N_http | Started attempts with complete HTTP response |
| N_transport | Started attempts ending in transport/protocol error or timeout |
| N_unresolved | Started attempts without a known terminal outcome |
| N_ok | Complete responses satisfying the route-specific success contract |

For complete scheduler accounting: N_sched = N_start + N_drop.
For started-attempt accounting: N_start = N_http + N_transport + N_unresolved.
Any missing/unreconciled slots are explicit, not inferred as successful or dropped.
N_ok <= N_http; nonconforming HTTP responses = N_http - N_ok.

| Metric | Formula | Unit |
| --- | --- | --- |
| Offered RPS | N_sched / T | req/s |
| Started RPS | N_start / T | req/s |
| HTTP completed RPS (cohort) | N_http / T | req/s |
| Successful RPS (goodput) | N_ok / T | req/s |
| Offered success ratio | N_ok / N_sched | proportion |
| Started success ratio | N_ok / N_start | proportion |
| Drop ratio | N_drop / N_sched | proportion |
| Transport error ratio | N_transport / N_start | proportion |
| Unresolved ratio | N_unresolved / N_start | proportion |
| HTTP status distribution | N_status / N_http | proportion |

For zero denominators report null/NA, not 0%. E1 success requires HTTP 200 and the
expected stable HTML marker for each route; smoke redirects have their own contract.
Do not treat all 2xx/3xx as business success. `http_req_failed` depends on k6 response
classification; record it separately from the explicit contract-success metric.
`http_reqs`, `iterations`, `dropped_iterations` and checks are cross-checks; a k6 check
is not necessarily a request and a finished iteration is not necessarily HTTP success.
For multi-step flows use separate workflow and HTTP-attempt denominators.

Illustrative only: T=120s, N_sched=240, N_start=238, N_drop=2, N_http=230,
N_transport=7, N_unresolved=1, N_ok=220. Offered=2 req/s; HTTP completed=1.9167
req/s; goodput=1.8333 req/s; offered success=91.6667%; started success=92.4370%.
These counts reconcile but the target offered rate was not fully delivered; do not
label this an achieved-load comparison. No actual benchmark values in this example.

### 9.3. Latency and connection cost

Report client `http_req_duration` in ms (sending + waiting + receiving). It excludes
blocked/connection/TLS setup time; do not label it full user-perceived latency. Also
measure elapsed wall time around the HTTP call with a validated timer, and report
`http_req_blocked`, `http_req_connecting`, `http_req_tls_handshaking`, `http_req_waiting`
and connection reuse separately. Do not sum independently computed percentiles.
Timeout/transport durations are a separate distribution; never replace missing latency
with zero or silently include aborted requests as successful.

Primary E1 percentiles use successful responses, with sample count; also report all
complete HTTP responses and outcome-specific distributions (policy rejection, business
failure, infrastructure failure) separately. Keep route-level and whole-mix distributions.
Fast blocked responses must not make the successful latency appear improved.

For reproducible offline summaries use nearest-rank: sort finite samples ascending;
p(q) = x[ceil(q*n)] using one-based indexing (q=0.50, 0.95, 0.99). Report n, mean,
median convention, p50/p95/p99, max and errors. Do not mix this estimator with k6's
native summary quantile algorithm; preserve native summary as secondary evidence.
No samples -> null. Flag p95 for n<20 and p99 for n<100 as low-resolution; even at
n=100, p99 is fragile. These are reporting flags, not statistical guarantees. Report
actual tail sample count and avoid strong tail conclusions from small runs.

Within a run, calculate quantiles from samples, not averages of per-VU quantiles.
Across repetitions, report median of run metrics and min/max (and sample count per run).
Never call the median of run p95s the pooled request p95. Primary paired comparisons use
matched workload/seed cells. Report absolute difference B-A and relative change
100*(B-A)/A only if A is nonzero; lower latency and higher goodput have different meaning.

Gateway `$request_time` in seconds is server-side and not the same as client latency.
`upstream_time_seconds` may be absent or contain multiple upstream timings; preserve
semantics, do not coerce absent values to 0 or subtract unrelated percentiles.
The existing HTTP latency histogram uses 0.005, 0.01, 0.05, 0.1, 0.5, 1, 5s buckets;
Prometheus quantiles are bucket estimates, not raw client percentiles.

### 9.4. Detection quality: content and behavioral evaluation

WAF unit is a reviewed mandatory detector sample with complete in-scope inspection.
Predicted positive means detector match (SQLi or XSS); negative means complete no-match.
Actual positive means independently labeled SQLi/XSS; actual negative means benign.
Report binary detection confusion matrix and separate SQLi/XSS class attribution if
available. A wrong attack-class match can be binary TP but class-attribution error.

| Actual / predicted | Positive | Negative |
| --- | --- | --- |
| Attack | TP | FN |
| Benign | FP | TN |

| Metric | Formula |
| --- | --- |
| Recall / TPR | TP/(TP+FN) |
| FNR | FN/(TP+FN) |
| FPR | FP/(FP+TN) |
| Specificity / TNR | TN/(TN+FP) |
| Precision | TP/(TP+FP) |
| F1 | 2*TP/(2*TP+FP+FN) |
| Accuracy (secondary) | (TP+TN)/(TP+TN+FP+FN) |

Undefined denominators -> null. Errors, unsupported inspection, incomplete evidence,
ambiguous labels and policy probes are separate counts. For mandatory cases report
N_expected, N_evaluable, N_unknown by actual class and coverage=N_evaluable/N_expected.
Never silently discard failed cases or classify missing inspection as TN. Conditional
metrics on evaluable cases are not full-corpus acceptance if coverage is incomplete.
Report counts by context and class; confidence intervals (e.g. Wilson for FPR/recall)
are descriptive only under their sampling assumptions. Synthetic stratification and
semantic-family dependence limit population inference; precision depends on prevalence.
No zero-FPR claim for production from a finite corpus. No tuning on held-out results.

Illustrative only: TP=72, FN=8, FP=4, TN=76 -> recall=90%, FPR=5%, precision=94.74%,
F1=92.31% (160 evaluable). Not a measured result. Live B integration is a separate
request-level decision analysis, not additional rows in the detector matrix.

Behavioral ML classification later uses completed windows with independent labels,
not request rows; preserve the same held-out split and model/threshold identity.
Do not compare window-level ML recall directly with request-level WAF recall.
For RQ1 compare B/C0 on the same eligible unit and ground truth; define a comparable
request-level enforcement view or aligned window-level baseline before evaluation.

### 9.5. Enforcement and collateral impact

Source: `nginx/lua/security_terminal.lua`, `nginx/lua/metrics_labels.lua`, `nginx/nginx.conf`.
Use actual terminal action and reason, not risk recommendation or HTTP status alone.
Security JSON schema v3 is written to `security.v2.json.log` (filename is not schema).

| Actual Gateway action | Interpretation |
| --- | --- |
| pass | Passed access policy; upstream success not guaranteed |
| block | Confirmed policy/fault-guard block with provenance |
| limit | Confirmed limiting with provenance |
| reject | Inspection invalid/limit/unsupported, not automatically malicious |
| unavailable | Infrastructure/inspection/accounting unavailability |
| not_evaluated | No confirmed decision or mismatch; not pass |

Track `decision_source`, `reason`, HTTP status, risk_state (final/partial/not_evaluated/
unavailable) and business outcome independently. Example: Django 403 with Gateway pass
is not WAF block. A 429 on a benign burst is collateral limiting, not an attack label.
A 503 must not count as successful attack mitigation. Partial/final risk scores are
not interchangeable; only final eligible scores enter the existing risk histogram.

For a labeled cohort, use N_sched for offered availability and N_start for attempted
request outcome ratios; state which denominator is used. Report known action counts and
unknowns. Policy mitigation ratio = confirmed policy block or limit of abnormal cohort /
started abnormal attempts; report reason breakdown, unknowns and transport errors.
This ratio measures policy enforcement, not exploit prevention or detector recall.
Legitimate success ratio = contract-correct benign responses / scheduled benign slots.
Legitimate policy rejection ratio = confirmed policy block/limit of benign attempts /
started benign attempts; report inspection reject, infrastructure and business denial
separately. Also show counts of allowed abnormal requests and verified upstream reach
where evidence exists. Do not infer upstream reach solely from Gateway pass.

For E2/E3, record pre-event, event and recovery phases with generator truth and cohort
IDs. Mitigation delay: time from actual labeled abnormal-phase onset to first confirmed
intended mitigation, with separate sustained-effect criterion to be frozen before that scenario.
Recovery delay: from actual abnormal-phase end until legitimate service meets predeclared
success/latency criteria for consecutive observation windows. Define windows/thresholds
before main tests. If event or recovery is not observed before the observation ends,
report right-censored/not observed with observation duration, not 0 or fabricated value.
Do not equate the first blocked request with full recovery or complete mitigation.

Correlation: Nginx HTTPS server defines `X-Request-ID`; verify actual availability and
uniqueness on relevant response paths (including early exits) in pilot. Keep opaque
request IDs in local evidence, not dynamic metric labels. Join with schema-v3 records
by validated ID and run/phase boundaries; flush/drain buffered logs (5s flush configured).
Do not join by status/time alone. Missing IDs, duplicates and missing log coverage are
reported; no inferred decision. A has no Gateway decision, so use NA rather than pass.

### 9.6. Resource measurements

Collect identical host-side samples in A/B; candidate cadence 5s, finalized in pilot.
Record timestamp, sampling duration, service/container identity and units. Sample idle,
measurement and recovery separately. Report per-service and total-at-same-timestamp
usage (mean/time-weighted where intervals vary, sampled peak), not sum of separate peaks.

| Resource | Required observations |
| --- | --- |
| Docker CPU | CPU %, core-equivalent CPU%/100; normalized VM share if NCPU known |
| Docker memory | Usage bytes/MiB and limit, sampled peak, OOM/restart evidence |
| Redis memory | used_memory, used_memory_rss, peak, maxmemory, evictions |
| Redis operations | total_commands_processed delta/time, instantaneous ops secondary |
| Redis health | rejected_connections, errors, loading, AOF write status, fsync/rewrite |
| Host/generator | Windows CPU/memory pressure, k6 CPU/RAM, VUs, drops |
| Storage | Gateway file logs/audit, Redis persistence and free space growth |

Docker CPU can exceed 100% on multiple CPUs; divide aggregate CPU% by known VM CPU
count only for a labeled VM-normalized estimate. Docker CLI memory on Linux subtracts
cache; do not equate with total process RSS or VM consumption. Preserve collector method.
Redis `used_memory` is allocator/accounted memory, not Docker memory; maxmemory is not
container RSS cap. Small Redis datasets can show high fragmentation ratio. Counters and
INFO sampling add background activity; record healthcheck and polling effects.
Reject cross-restart delta calculations unless explicitly segmented. Identity and restart
checks are required even if a counter happens to remain monotonic.

### 9.7. Observability contract

| Existing metric | Labels | Scope |
| --- | --- | --- |
| nginx_http_requests_total | status | HTTP log-phase counts, may include background |
| nginx_http_request_duration_seconds | histogram le | Server request-time buckets |
| nginx_security_decisions_total | action, reason | block/limit/reject/unavailable only |
| nginx_security_risk_score | action, histogram le | Final eligible score samples only |
| nginx_behavior_arrivals_total | route | Access pipeline entries |
| nginx_behavior_completions_total | route, status_class | Observed log-phase completions |
| nginx_behavior_request_bytes_total | route | Valid observed request length sum |
| nginx_behavior_size_samples_total | route | Valid size sample count |
| nginx_behavior_login_outcomes_total | outcome | POST login accounting observations |
| nginx_behavior_observation_errors_total | stage | Detected observer failures, best effort |

Six behavioral families, not seven; status_class is a label, not a separate family.
Prometheus scrape interval 15s, timeout 5s. Save raw before/after snapshots within the
same process epoch, with observed background/healthcheck accounting and drain boundary.
Prometheus `increase()` extrapolates and histogram quantiles interpolate; use validated
raw counter deltas for exact bounded checks, not rounded extrapolations. If a series
appears/disappears, confirm initialization/coverage; missing is not automatically zero.
Report resets, scrape gaps, duplicate records and observer failures. Zero error counter
is not proof of complete observation. Request bytes / size samples gives average of
valid observed lengths, not Content-Length or full wire bytes.

Coverage examples: matched schema-v3 records / eligible started attempts with proven
log scope; observer arrival/completion coverage against independently confirmed in-scope
requests after drain. Report numerator, denominator, exclusions and missing counts. Never
assume all `nginx_http_requests_total` increments are E1. Health and metrics traffic,
conditional asset logs and failed transport paths have different scope. Aggregate counters
cannot produce per-client features or supply the ground-truth labels. V3 disabled means
login_failure_count coverage is not established in this candidate. Preserve P0.6 contract.

### 9.8. Validity, acceptance and statistical reporting

Separate run validity (measurement evidence) from system quality (outcomes).

| Status | Criteria |
| --- | --- |
| VALID | Correct identity/arm/fixture/state; frozen schedule; reconciled records and required coverage |
| VALID with adverse result | Evidence valid, but actual errors/poor performance/security outcomes observed |
| INVALID | Wrong target/arm/config, uncontrolled contamination, corrupted or irreconcilable required evidence |
| INCONCLUSIVE | Required evidence missing for a claim, low sample coverage, or target load not delivered |
| ABORTED | Safety stop, operator interruption or harness failure; preserve partial evidence |

Validity can be metric-specific. A fully accounted drop is a real generator/SUT symptom,
not automatically invalid; the achieved-load comparison is inconclusive for the intended
rate. Preserve drops, policy limiting, target outages and failed assertions as findings.
Never rerun solely to remove unfavorable outcomes. Document rerun reason and retain
original run. Security denial under policy is not a harness failure. A successful k6
exit code is not sufficient validity proof; nonzero exits can contain valid findings.

Readiness requires route marker/status checks, correct identity, no unsafe traffic and
verified telemetry parsing. Main-run numeric SLA/non-inferiority targets, abort limits,
measurement durations and required coverage tolerances remain candidates (sections 10–11);
freeze before main evaluation, not after seeing main outcomes. E1 low-load cells should
report any unexpected limiting, not quietly adjust policy or call it capacity saturation.
At least 3 independent repetitions/cell proposed; report all run metrics and paired
variation. Small repetitions support descriptive comparisons, not strong significance
or production generalization. Final RQ1/RQ2 acceptance thresholds belong to ML phase.

### 9.9. Evidence preservation (principles; operational contract in section 11)

Store immutable-by-procedure raw outputs outside repository, e.g. `D:/ASG-Benchmark/`.
Use protocol version / phase / unique run ID, never overwrite a prior run. Candidate
layout per run: manifest.json, schedule reference/hash, k6 raw metrics and summary,
minimized request outcomes, resource samples, metrics snapshots, validation report,
checksums and deviations. Store corpus/fixture/trace versions and actual executed
configuration fingerprint; keep credentials out of exported config. Include aborted,
invalid and adverse runs. Separate pilot evidence from main evidence.

After run close, create SHA-256 manifest for files and verify copies. Preserve raw,
processed and report layers separately; record transformation script/revision. Hashes
help detect modifications, not establish authenticity on their own. Back up to a second
controlled location; owner verifies permissions, retention and recovery. Do not treat
GitHub as storage for unrestricted raw logs. Restrict raw logs, native context (LOG-03),
audit identifiers, session data and any sensitive metadata; keep them separate from
minimized exports. Export only allowlisted fields/tags, no raw body, credentials, cookie,
IP, arbitrary URL or headers. k6 JSON output can contain URL/error tags; validate before
export. Keep local access restricted; no secrets in manifests or screenshots.

Version protocol, fixture definitions, schemas and reproducible scripts in Git, plus
reviewed sanitized summaries/report. Do not publish raw AOF, audit logs or real patient
data. Section 11 defines candidate retention, storage budgets and abort handling; exact schema
and executable checks belong to .4. No new evidence archive has yet been generated.

## 10. Execution and state reset protocol (P0.7.1.3d)

Status: candidate design only; no reset implementation or workload execution at this checkpoint.
Use section 9 for denominators, scope, validity and evidence semantics. Numeric candidates below
are pilot inputs, not measured capacity, acceptance SLA or a frozen experiment plan.

### 10.1. State inventory and source constraints

Reviewed at `d5a90471c39efac63e21d729a77803dbac53345a`: benchmark Compose,
`nginx/nginx.conf`, `risk_engine.lua`, `brute_force_login.lua`, and scheduler source.

| State | Reset boundary | Evidence |
| --- | --- | --- |
| Redis DB0 | Fresh lab-only Redis instance and data volume | Volume ownership, run_id, empty DB0 before readiness |
| Redis DB1 | Same fresh Redis instance | Empty before app start; readiness cache allowed afterward |
| Gateway shared memory | Fresh container/master process, not configuration reload | Container/start epoch, image ID, counters |
| Gateway TLS/cache | Fresh process and client connection state | TLS/connection settings and process identity |
| Django | Fresh app process/container, same config | Image, worker settings, health |
| MySQL | Canonical fixture, restart process before each arm | Logical digest, counts, schema, startup identity |
| Logs/audit | Run-specific lab volumes or verified isolated log boundaries | Archive identity, flush/drain, checksum |
| Prometheus | Off in primary A/B; separate epoch for B monitoring trials | Profile, scrape settings, data identity |
| k6 | New native process per run | Version/hash, schedule, effective options |

Redis AOF replays persisted state after restart. Compose stop/down without volume removal or
container recreation alone does not reset named volumes. Do not rely on TTL waiting alone:
Redis limiter has a 60s sliding window; risk_engine declares normal/elevated reputation TTLs
3600/7200s and automatic block TTL 900s. These are source constants, not proof of issuance.
Gateway shared dictionaries include limiter, IP, UA, JWT, geo, accounting, correlator,
notification and Prometheus state. A reload is not accepted as a clean process boundary.
MySQL restart resets process-local caches but does not guarantee cold OS/page cache or
identical InnoDB buffer pool contents. Record this limitation; do not drop host caches.

### 10.2. Guarded lab-only preparation and reset

Candidate strategy: keep the accepted `asg-benchmark` project and create a run-specific
Compose override for fresh disposable Redis data, gateway log and audit volumes, and
Prometheus data only when used. Keep the original benchmark volumes intact during pilot.
Use a validated unique run token and generated names under the benchmark namespace,
explicit project/service/volume labels, no external volumes or unreviewed paths. The exact
naming/ownership schema and bounded cleanup follow section 11.4; implementation gates at .4.

Before every destructive or state-changing operation, verify local `desktop-linux` context,
project label `asg-benchmark`, service, image, mount destination and volume ownership.
Verify no shared mount with any Development container, including stopped containers.
Reject an existing run ID, conflicting labels, unknown mounts, unexpected env overrides,
wrong target, other active generator or unresolved previous evidence. Never infer ownership
from a prefix alone. No production/development credentials, connections or volumes.

Preparation sequence (not executable commands):

1. Acquire exclusive lab run lock; record source/config/fixture/trace and current service state.
2. Close/archive previous run; confirm workload stopped and no evidence write in progress.
3. Stop/remove only the benchmark containers as needed, retaining named volumes by default.
4. Attach fresh run-specific Redis volume, verify blank state before starting Redis; start Redis
   and check PING, persistence settings, new run_id and DB0/DB1 key counts before app starts.
5. Verify MySQL mount and logical fixture (section 8.2), then restart its process for each run.
   Wait for database readiness. Use the same fixture and startup procedure in both arms.
6. Start new app, and new Gateway only in B; verify identities, health, DNS and port boundary.
   Start Prometheus only in the designated observation treatment. No build/pull drift.
7. Readiness probes may populate DB1 or change other background metrics. Record resulting
   state; no unexplained DB0 keys are allowed before E1 warm-up. Validate route contracts in
   pilot/preflight, not via unaccounted main-pipeline requests immediately before a main run.
8. Record initial state and baseline snapshots. Begin workload only after all gates pass.

For E1 verify canonical logical digest of the fixture before/after each run, including expected
counts 4/12/12/1/0 and relations. Exclude volatile timestamps/PK mapping/hash salts only by
explicit canonicalization rules; do not exclude actual business changes. No broad table deletion.
If fixture is unexpected, stop and investigate. For write/auth scenarios use an approved separate
synthetic fixture restore in a transaction, or fresh benchmark-only DB volume plus migrations
and seeding. Record pre/post logical state. Do not reuse a mutated E1 reference.

No FLUSHALL, FLUSHDB, global prune, broad volume removal or development down -v as default reset.
No reset while a run is measuring or observing recovery. Preserve adverse/aborted evidence first.
Unused run-specific volumes can be retired only after archive verification and explicit scoped
ownership/attachment checks under section 11.4; avoid unbounded volumes or duplicate raw AOF.
Original recovery volume and archive are outside this workflow. Fresh Redis does not imply
complete absence of subsequent healthcheck/cache activity. Do not export raw keys/values.

### 10.3. Host and treatment isolation

Before the benchmark batch record Development service running states and scheduler configuration.
Stop only the previously running Development services in a controlled order, without volume
removal. If `ASG-Local-LogLifecycle` is enabled, coordinate with owner to temporarily disable
its trigger only after the current cycle is idle and lock/transaction state is safe. Never kill
an active rotation, delete lock files or enable a previously disabled task by assumption.
Restore only the recorded pre-batch service/task state after closing the batch; verify readiness
and record restoration outcome. If restoration fails, report separately; do not silently retry.

Use local k6 outside Docker VM; host still shares physical CPU/RAM. Record VM 2 CPU and RAM
allocation, Windows host memory/CPU, power state, other workloads, disk headroom and clock.
Keep power/thermal/background conditions comparable; do not change VM settings mid-batch.
Use same host-side sampling method, cadence and probes in A/B. Primary A/B has benchmark
Prometheus stopped in both arms; built-in Gateway instrumentation remains enabled in B.
Keep Compose healthchecks enabled (Redis/MySQL 10s, app 15s, gateway 20s in current source).
Their costs differ by treatment; record them rather than disabling security or readiness.
No simultaneous A/B workload or Development workload. No external targets. Clear inherited
proxy overrides or enforce direct loopback for both treatments; verify effective runtime.
Use the exact A HTTP and B HTTPS allowlist from section 8.3; disable redirects and retries.
For E1 enforce HTTP/1.1 as candidate common transport (validate negotiated protocol), normal
connection reuse in each arm, fixed UA and request timeout. No cookies/credentials on A.
For B use only reviewed lab certificate verification policy: prefer dedicated trusted lab
certificate; current self-signed candidate may need an explicit loopback-only verification
exception if approved. Record TLS version, certificate fingerprint, verification status,
connection reuse and negotiated protocol. Never set insecure TLS globally for other targets.
Do not modify certificate/config or security thresholds within a frozen comparison.

### 10.4. E1 candidate timeline and workload schedule

| Phase | Candidate duration | Contract |
| --- | ---: | --- |
| Prepare/reset/readiness | Variable | Excluded from measurement; bounded startup gate |
| Idle observation | 30s | Verify stable resources and record baseline |
| Warm-up | 60s | Same offered rate and mix as measured phase |
| Measurement | 120s | Fixed scheduled cohort; section 9 metrics |
| Drain | Up to 15s | No new workload; finish pending attempts |
| Evidence settle | At least 10s | Verify log buffer flush and metric delivery, bounded by safety |
| Inter-run preparation | Variable | Archive, reset, readiness and stability gate for next run |

Warm-up covers one Redis 60s window. Keep normal state continuity between warm-up and
measurement: do not reset Redis, Gateway, database, or restart services at this boundary.
Do not add independent probes that consume rate budget on measured routes. Use two tagged
k6 constant-arrival-rate scenarios in one process: warm-up at t=0 and measurement at t=60s,
with identical pace and route mix. Rate is integer per timeUnit; 0.5 RPS = 1 per 2s,
1 RPS = 1 per 1s, 2 RPS = 2 per 1s. Candidate timeout 10s; gracefulStop 15s for both.
Warm-up tail may overlap measurement start; account by scenario/attempt cohort, not solely
completion time. Record pending tail and actual arrival pattern; no new warm-up arrivals
at or after its scheduled end. Warm-up prepares server state, not guaranteed reuse of
connections or VUs across scenarios. Keep exact scenario setup identical across arms.

Do not extend scheduled measurement T to include drain or late responses. Preserve completed
late responses under their original cohort; interrupted or unknown outcomes remain explicit.
The nominal 10s settle exceeds current 5s log flush, but verify actual logs and metric
availability rather than assuming fixed wait guarantees completeness. For Prometheus trials
wait for an observed post-drain scrape in same epoch (15s cadence/5s timeout), not arbitrary sleep.

| Cell | RPS | Warm-up slots | Measured slots/run | Measured R01/R02/R03 |
| --- | ---: | ---: | ---: | --- |
| L1 | 0.5 | 30 | 60 | 30/18/12 |
| L2 | 1 | 60 | 120 | 60/36/24 |
| L3 | 2 | 120 | 240 | 120/72/48 |

Use the same frozen seeded block schedule and per-scenario offsets for each matched A/B pair.
A k6 iteration counter is a started-iteration index, not proof of scheduled-slot identity
when drops occur. Validate mapping in pilot; if drops/ambiguous boundaries occur, record
realized schedule/mix and unknown slots, not fabricated route identities. Intended-rate
comparisons require complete delivery and verified schedule; drops remain evidence.
At 2 RPS the nominal 60s mixed budget is 120 global and 60/36/24 by URI, below 150/105.
Warm-up does not reset the sliding window and must not run faster than measurement.
Verify actual peer, arrival timing and rate decisions. Unexpected policy limiting is a finding,
not justification to silently increase limits. L1 p99 and route-level tails may have low n.

### 10.5. Repetition and ordering

Pilot starts with E1 at 1 RPS, one run per arm, separate from main results. Validate fixture,
route markers, target/profile, state reset, schedule accounting, no unsafe traffic, data capture
and resource overhead. Freeze parameter choices only after .3e/.4/.5 acceptance.
Main candidate: 3 repetitions per treatment per level, 2 treatments x 3 levels x 3 = 18 runs.
Use matched seed/trace within each pair and frozen distinct seeds between pairs. Alternate
order across pairs and levels (example below), keep execution sequential. Do not run all A
then all B. Odd repetition count cannot balance order exactly within each cell; report it.

| Level | Pair 1 | Pair 2 | Pair 3 |
| --- | --- | --- | --- |
| L1 | A then B | B then A | A then B |
| L2 | B then A | A then B | B then A |
| L3 | A then B | B then A | A then B |

Freeze overall level/pair order before main results; rotate level order across blocks if
practical, preserving pair identity. This illustrative schedule is 5 AB and 4 BA pairs.
18 runs give 2520 scheduled measured requests total (both arms), 1260 per arm, plus 1260
warm-up requests across both arms; 54 minutes scheduled warm-up+measurement alone.
These are planned counts, not delivered traffic or an ETA. Startup/reset/drain/settle add time.
Report per-run metrics, paired differences and median/min/max across valid repetitions.
Do not combine pilot with main statistics. No best-run selection; retain adverse/invalid runs.

### 10.6. Stateful E2/E3/E4 recovery experiments

Reset once before the entire scenario, not between its before/event/recovery phases.
Keep state, policy and observation process continuous to measure real mitigation and recovery.
Maintain independent legitimate cohort labels and actual peer verification. Event onset/end
and recovery observation use the same timestamp reference; log actual rather than assumed
boundaries. Warm-up/baseline, event schedule and recovery horizon require approved bounds in
section 11.2 and scenario-specific approval/pilot. Do not send abnormal traffic yet. E2/E3 rates,
ratios and event duration remain
unfrozen; E4 is optional, B HTTPS synthetic accounts only. Candidate recovery observation
horizon 120s may be insufficient for reputation/ban TTLs; report right-censored recovery and
observed duration, not recovery=0 or forced manual reset as a successful recovery.
Do not wait indefinitely for TTLs; finish/archive then reset for next independent run.
No dependency failure injection in development or production. Historical fault evidence
remains distinct from new protocol measurements. P0.7.5 B monitoring-on/off uses matched
workloads and reset boundaries; do not claim observer-only cost unless observer itself is varied.

### 10.7. Execution gates and traceability

| Gate | Required result before progression |
| --- | --- |
| PREP | Unique run ID, approved config/identity, safe storage, exclusive lock |
| STATE | Fresh lab Redis/process epochs, verified fixture and ownership |
| READY | Correct port boundary, health, actual peer, route contract validated |
| START | Collector ready, phase/schedule, time reference and safety limits known |
| END | No new arrivals, bounded drain, reconcile counts, post-run fixture check |
| CLOSE | Archive all evidence, validation/deviations, SHA-256 and verified copy |
| RESTORE | Restore original Development/task state at batch end and verify |

Record reset mode, actual volume/container/process identities, Redis run_id, fixture hashes,
readiness state, UTC phase times and elapsed durations, k6 scenario configuration and actual
schedule counts; no credentials, raw keys, or sensitive identifiers in exported manifests.
Fail closed on ownership or target mismatch. Abort on safety triggers; preserve partial data.
State-reset failure is not a security-performance result. No automatic destructive retry.
Candidate safety thresholds, retention/cleanup, backup/restore and abort handling are in section 11.
All runtime assertions and collectors are pending .4;
no claim that this reset procedure has been implemented or executed.

## 11. Safety and evidence contract (P0.7.1.3e)

Status: design candidate complete; implementation, negative tests, pilot and owner approval pending.
This contract controls the benchmark harness outside application/security code. It does not change
baseline enforcement, authorize external traffic or certify production safety. Safety limits below
are conservative proposals for the inventoried laptop (2 Docker CPUs, 3.825 GiB VM RAM), not SLA,
measured capacity or proof that the host has enough available memory. Recheck actual resources.
Freeze approved limits before pilot load; record any pilot revision before main measurements.

### 11.1. Target, identity and exclusive execution guard

| Treatment | Exact origin | Allowed purpose |
| --- | --- | --- |
| A | `http://127.0.0.1:18000` | E1 read-only GET to R01–R03 |
| B | `https://127.0.0.1:18443` | E1 GET; separate reviewed lab scenarios only |
| Monitoring | `http://127.0.0.1:19090` | Read-only metrics collection, never workload target |
| Internal metrics | Gateway lab container, port 9145 | Scoped read-only evidence collection |
| Other origins | None | Deny; no Development, AWS, production or Internet workload |

Allowlist exact scheme, literal IPv4 host, explicit port, method and route from a reviewed
scenario manifest. Build URLs from fixed origin + exact route IDs, not free-form operator URL.
Reject userinfo, alternate host/IP encodings, unexpected query, fragment, path traversal,
absolute URLs and scheme-relative paths. Query/body fields for WAF or mutation checks require
an explicit separate scenario allowlist; E1 has no query/body, cookies or credentials.
Disable redirects, automatic retries, proxy use and external asset retrieval; clear/reject
inherited proxy and k6 option overrides (including cloud/remote output) before execution.
Do not spoof XFF or introduce detector bypasses. Record actual peer and verify protocol.
TLS uses the approved loopback policy in section 10.3; no global insecure verification setting.
For live tests verify target identity before use and after each restart, not just port reachability.

- Require actual local Docker endpoint and context `desktop-linux`; reject remote or overriding
  DOCKER_HOST/DOCKER_CONTEXT and unexpected Compose profiles or BENCH_* env overrides.
- Resolve only the reviewed benchmark Compose files/override and env file; use explicit project
  `asg-benchmark`, service set, configuration fingerprint and full runtime image IDs. Do not print
  resolved secrets. Verify actual mounts, network, host port ownership and opposing port closure.
- Group A has only app/db/redis running and direct binding; B has app/db/redis/gateway, no direct
  app port; monitoring is explicit, off in main E1. No Dev workload/services during main batch.
- Require exclusive host-local lab/batch lock and unique run ID; reject concurrent generators or
  unresolved previous run. Lock must cover setup, reset, workload, archive and restoration.
  A stale lock is not permission to delete it; verify no active owner, record manual resolution.
- Keep the owner-approved source/config/fixture, effective options, executable SHA-256, actual
  protocol and target identities in the manifest. Refuse unknown identities and mismatches.
- The existing bridge has `internal: false`; project isolation is not an egress firewall.
  For E1 use only fixed local origins and verify disabled external integrations; no claim of
  air-gap. Before distinct-peer/live abnormal tests require independently verified containment
  and a separate approval, including blocked unintended egress. Otherwise defer those tests.

### 11.2. Load budgets and approval boundaries

| Bound | E1 pilot/main candidate maximum |
| --- | --- |
| Pilot start | 1 RPS, one run per arm, separately archived |
| Scheduled offered rate | 2 requests/s total; only L1/L2/L3 in section 10.4 |
| Warm-up / measurement | 60s / 120s; no automatic extension |
| Scheduled attempts/run | 360 total (120 warm-up + 240 measured at L3) |
| Generator concurrency | One process; at most 32 allocated VUs total across overlapping scenarios |
| Request timeout / drain | 10s / 15s, no retries or replacement iterations |
| Workload watchdog | 240s elapsed from first scheduled warm-up; then stop owned generator |
| Readiness probes | Separate budget: at most 10 explicit host requests per run before warm-up |
| Batch | 18 main E1 runs as in section 10.5; pilot and justified reruns separate approvals |

VU bound is a safety ceiling, not a recommended allocation. Choose lower fixed preallocation
in pilot and account for both scenario pools and overlap; never auto-raise ceilings on drops.
Count all scheduled slots including warm-up, count attempted HTTP operations (not just successes)
and record interrupted/transport attempts; no auto-follow/retry/embedded traffic. A hard attempt
counter and independent elapsed-time watchdog must fail closed if the declared budget is exceeded.
If the harness cannot enforce the total cap, do not launch the workload. Docker healthchecks
are separate fixed background probes; preserve them and record their costs. Avoid unaccounted
main-pipeline readiness traffic; section 10.2 requires clean DB0 before warm-up.
Do not equate these low-rate limits with throughput capacity. If B limits requests below them,
retain the result and report policy-limited; no silent profile or threshold changes.

E2/E3/E4 live workloads, elevated-capacity profiles, authenticated/mutation tests and new fault
injection are NOT enabled by this contract. They need an explicit scenario-specific target,
rate/concurrency/attempt/time budget, cohort identities, fixture restore, containment and
owner-reviewed abort criteria before any execution; no automatic escalation from E1. E5
historical evidence can be referenced within its original scope. No live exploit execution.
P0.7.2 primary WAF evaluation is isolated offline resty, network none, reviewed finite corpus,
per-case deadline and bounded total runtime; 160 candidate mandatory cases, policy probes separate.
Confirm actual sample counts and limits before evaluation. Live integration subset needs separate
approval and non-mutating paths. No attack workload required against Group A.

### 11.3. Resource and abort policy

Safety bounds below apply to the E1 candidate and pilot, subject to owner review and verified
measurement capability. They are stop conditions, not acceptance thresholds for throughput.
Use the same host sampler for A/B; nominal 5s cadence from section 9.6. Use OS-reported available
memory for Windows and Linux VM, not summed container memory or nominal VM allocation. Verify
source, units and timestamp at pilot. If an essential safety signal cannot be measured reliably,
block the run rather than substitute an unrelated metric. Record actual limits at preflight.

| Signal | Preflight / warning | Abort candidate |
| --- | --- | --- |
| Windows available RAM | Start only at >= 1.5 GiB | < 1 GiB for 3 samples; < 512 MiB immediately |
| Docker VM available RAM | Start only at >= 768 MiB | < 512 MiB for 3 samples; < 256 MiB immediately |
| Physical disk free | >= 5 GiB on Docker backing and evidence filesystems | < 5 GiB or write failure |
| Redis used_memory/maxmemory | Warn >= 80% (of configured 128 MiB) | >= 90% (not process RSS limit) |
| Run evidence bytes | Reserve space; warn at 75% | >= 128 MiB captured per run |
| Run lab file/log growth | Baseline sizes before workload | >= 64 MiB incremental logs/audit/AOF |
| Batch retained evidence | Inventory before starting | >= 4 GiB for the active batch; no new run |
| Safety collector | All required streams live | 2 consecutive missed 5s samples or > 15s stale |
| Runtime integrity | Correct services healthy | OOM, unexpected exit/restart, unhealthy core service |
| Target/identity | All guards match | Any wrong target, unexpected port/identity/config or egress |

GiB/MiB use powers of 1024; durations use monotonic elapsed time. Three consecutive samples
refer to consecutive valid samples at nominal cadence, not three arbitrary historical readings.
Record actual cadence and gaps. Check critical failures on discovery, do not wait for a third
sample. Threshold checks at sampling intervals are not hard instantaneous resource limits; include
storage margin for growth between samples and archive copies. Safety ceilings may be lowered by
owner before execution; raising them needs explicit review and a new candidate revision.

Additional hard-stop conditions: Redis persistence/write failure, inability to write required
evidence, unexpected data mutation, lost ownership lock, external request, user emergency stop,
or budget/watchdog violation. Record Redis eviction/rejected-command deltas, actual service
health and error outcomes; do not interpret a planned security denial as infrastructure failure.
High CPU alone is a measured saturation signal, not automatic proof of unsafe operation; record
sustained utilization, thermal/power warnings and host responsiveness. Abort immediately on OS
thermal/resource warning or operator concern. Do not change power/VM limits mid-batch.

Stop ordering on abort: stop new arrivals; bounded drain only if safe; terminate only the owned
run process if necessary; record trigger, time, signal, last valid sample, unfinished attempts and
exit status. In severe resource/identity failure stop the owned lab services as required, without
waiting for graceful drain. Never automatically reset, restart Redis, repair AOF, delete data,
or retry workload to hide a failure. Preserve partial evidence even if capture fails; quarantine
unverifiable artifacts. Restore pre-batch Dev/task state only when safe, with owner notification
and explicit restoration verification. If restore cannot be completed, report blocker; retain lock
or recovery marker to prevent a new batch until the operator resolves it.

### 11.4. Volume ownership and bounded cleanup

Use existing project `asg-benchmark` and generated run-specific named volumes only for disposable
Redis data, Gateway logs/audit and optional Prometheus data. Keep canonical benchmark MySQL volume
and original benchmark volumes intact. No state changes to Development or Redis recovery artifacts.

| Identity | Required contract |
| --- | --- |
| Run ID | UTC timestamp + unique random suffix; ASCII token, no path separators |
| Volume name | Project-scoped generated name, e.g. `asg-benchmark_run_<token>_redis` |
| Ownership | Compose project/volume labels plus harness-owned run ID and purpose labels |
| Mount | Exact approved service, destination and type; no external or arbitrary bind source |
| Reference | Manifest contains created volume name, labels, creation/run identity and mount evidence |

Create new volumes only after checking absence/conflicts. Bind names to a manifest under the
exclusive lock, and verify effective resolved Compose plus inspected volume labels. Prefix alone
is not ownership. Inspect attachments to ALL containers, including stopped containers, before any
retirement; reject unknown ownership/attachment, shared mounts, protected volumes, changed labels
or a manifest mismatch. Recheck immediately before action; no wildcard deletion, global prune,
FLUSHALL/FLUSHDB, Development down -v or force-removal. Do not reuse a previous run's volume.

For retirement, require run stopped, archive closed, required evidence captured, SHA-256 and
separate backup verified, explicit owner authorization and exact volume allowlist. Remove only
owned disposable volumes proven unattached; keep canonical/reference/recovery volumes. Raw AOF
is not needed as routine research evidence; archive sanitized state summary and configuration
instead. If an incident requires raw persistence data, quarantine separately under owner control.
Do not delete failed-run evidence. If backup or ownership verification fails, leave volumes intact,
block further runs if budget is exceeded, and report the reason. Cleanup is not a measurement reset
inside an active scenario. Record each retirement action and its result outside sealed raw evidence.

### 11.5. Evidence layout, manifest and completeness

Store outside Git, default `D:/ASG-Benchmark/`. The actual output and backup roots must be resolved
and verified before use; no arbitrary user-controlled path escapes, symlinks/junctions/reparse points
or overwrites. Exclusive creation of each run directory; do not reuse an existing ID.

```text
D:/ASG-Benchmark/
  p0.7/
    pilot/<run-id>/
    main/<run-id>/
      manifest.json
      schedule.json
      k6-raw.jsonl
      k6-summary.json
      request-outcomes.jsonl
      resources.csv
      metrics-before.prom
      metrics-after.prom
      validation.json
      deviations.md
      SHA256SUMS
      restricted/          # only if required, owner access only
    reports/               # derived, versioned outputs
  p5/                     # future A/B/C0/C1/D comparisons
```

Each manifest must be versioned and include the following fields/groups (schema and validators in .4).
Use null with an explicit reason for unavailable data, and not_applicable for arm-specific streams.
Never substitute zero or empty arrays for unobserved evidence.

| Field group | Required content |
| --- | --- |
| Identity | Schema/protocol version and digest, run ID, experiment/cell/arm/pair/repetition, pilot/main |
| Source | Git SHA, dirty state, image IDs, sanitized effective configuration fingerprint |
| Workload | Fixture ID/digest, trace hash/seed, routes, offered rate, options, expected counts |
| Environment | k6 binary hash/version, host/VM resources, Compose context, transport/TLS policy |
| Runtime | Container/process/Redis epochs, ownership/mount verification, initial/final fixture |
| Timeline | UTC timestamps plus elapsed phase bounds, start/end/drain/settle, sampler cadence |
| Safety | Approved bounds, observed resource signals, abort trigger, watchdog/exit state |
| Results | Scheduled/started/dropped/completed/success/unknown counts; required coverage |
| Provenance | Collector/parser versions, file inventory, units, scope, deviations and run validity |
| Lifecycle | Archive/backup/restore status via separate receipt linked to sealed archive hash |

Source-to-image identity is distinct from a Git SHA. Record the actual image bytes/identity
available to the run, and document provenance gaps before freeze. Use sanitized configuration
allowlist and deterministic serialization; no secrets or secret-derived hashes in exports.
Record only bounded route IDs, minimized request outcomes and opaque run-scoped correlation IDs.
Do not export raw HTTP bodies, cookies, credentials, IPs, raw URLs/error strings or arbitrary
headers. Raw tool output may still contain such fields: restrict first, inspect/minimize before
export. Gateway X-Request-ID correlation must be verified, with missing/duplicate IDs explicit.

Expected file inventory depends on treatment and purpose. A has no Gateway metrics; B main may
collect direct internal snapshots without Prometheus; P0.7.5 requires the designated scrape
streams. Record absent optional streams explicitly. Do not fabricate empty files to satisfy a gate.
For E1 intended-rate comparison require full slot accounting, no unexplained drops/unresolved
attempts, realized schedule and expected fixture, correct arm and required client/resource evidence.
Any observed failure with complete evidence remains an adverse result, not an invalid run by
itself. Missing required correlation limits enforcement claims; client performance may still be
valid. Use section 9.8 claim-specific classification and preserve all runs. No rerun solely to
remove unfavorable results. Report counts and limitations with every derived metric.

### 11.6. Archive integrity, backup, privacy and retention

1. Stop writers and drain; verify log flush/metric delivery as required, record missing streams.
2. Finalize manifest, validation and deviations, including aborted/invalid runs. Seal the original
   files by procedure; no in-place editing, no silent deletion or substitution.
3. Hash each regular file using SHA-256 with normalized relative paths in sorted order; exclude
   the checksum file itself. Reject path escape, duplicate names, links and unexpected entries.
   Verify actual inventory, hashes and sizes. If archiving, verify archive entries and archive hash.
4. Copy to a second owner-controlled storage location, ideally separate physical media. Verify
   copied inventory/hashes and test read/extract/restore to a new isolated path (not over originals).
   A second folder/partition on the same disk is not protection against disk failure.
5. Record backup/verification receipt separately, linked to archive SHA-256, without modifying
   sealed files. Hashes establish integrity relative to the recorded digest, not authenticity.
   Restrict write access to sealed evidence; OS ACL and access review remain owner responsibilities.
6. Derived summaries and corrections live in a new versioned analysis directory with input
   archive digest, parser version and parameter record. Preserve previous reports and run IDs.

Retention proposal: preserve minimized raw measurement evidence, manifests, schedules, corpus
versions, validation, checksums and derived summaries at least through defense and 90 days after
final acceptance; extend per institutional policy or owner decision. Keep invalid/adverse run
records equally. Keep restricted native/audit artifacts only as needed for review, proposed
maximum 30 days unless documented incident/evidence hold; minimize before expiry and record
controlled deletion separately. No automatic deletion of sealed evidence in harness v1.
Review quota before every batch; if retention/storage conflicts arise, stop new runs and obtain
owner decision. Use encrypted/ACL-restricted storage where available; no automatic cloud upload.
No credentials, real clinical data, session data or restricted native logs (LOG-03) in Git or ML.
Export only reviewed sanitized results; Git retains protocol/scripts/schemas/synthetic definitions
and reviewed reports. Historical CI/recovery artifacts have separate retention, never retired here.
Actual second backup path and owner access/retention approval are pending; do not claim backup
verified until a real copy and restore check pass. Pilot may be captured locally if storage is safe,
but no main batch or volume retirement until required backup verification is available.

### 11.7. Implementation and acceptance gates

All checks below are required harness tests, not tests executed by this document. Prefer unit tests
with mocked Docker/clock/filesystem and synthetic evidence for negative cases, then isolated local
pilot for runtime checks. Negative tests must never send traffic to unsafe targets or delete real data.

| Gate | Required test / evidence |
| --- | --- |
| SAF-01 | Reject wrong scheme/host/port/path/method, redirects, proxy and external options |
| SAF-02 | Reject remote Docker, wrong project/arm/image, unexpected binding/profile/mount |
| SAF-03 | Reject concurrent run, reused ID, stale/unresolved lock, evidence path escape |
| SAF-04 | Reject foreign/protected/attached volume; no destructive call on failed guard |
| SAF-05 | Enforce planned rate/time/attempt/VU bounds, refuse unapproved scenario |
| SAF-06 | Simulated resource violation/stale sampler stops owned generator, retains partial data |
| SAF-07 | Fresh Redis/app/Gateway epochs, fixture integrity and no Dev state changes in pilot |
| EVD-01 | Required streams, counts, scope, units and timestamps validated; missing stays explicit |
| EVD-02 | Invalid/adverse/aborted evidence retained; no overwrite or best-run selection |
| EVD-03 | Detect hash mismatch, missing/extra files, invalid paths; verified backup/restore |
| EVD-04 | Minimized export excludes secrets/raw identifiers; restricted streams stay restricted |
| EVD-05 | Cleanup refused until ownership, archive, backup and owner approval verified |
| EVD-06 | Restore pre-batch service/task state and record outcome; fail closed on unresolved restore |

Design review: sections 8–10 define workload, measurement and reset; section 11 supplies safety
limits, evidence contract and negative acceptance tests. Numeric performance targets, accepted
coverage for secondary claims, E2–E5 live scenario profiles and distinct-peer implementation remain
unfrozen. A/B E1 remains low-rate policy-budget measurement, not maximum capacity. Independent WAF
corpus is not generated or locked yet. README remains stale until .4 synchronizes commands/status.
No harness, reset, collector, backup, workload or safety guard has been executed at this checkpoint.
P0.7.1.3 design complete (candidate), implementation READY subject to owner review; main measurement
NOT READY until P0.7.1.4 tests and P0.7.1.5 pilot/protocol freeze pass.

## 12. Implementation and freeze checkpoints

| Checkpoint | Status / required output |
| --- | --- |
| P0.7.1.3a | Candidate research design complete, sections 1–7 |
| P0.7.1.3b | Candidate workload/data contract complete, section 8; executable fixture/corpus pending |
| P0.7.1.3c | Candidate measurement contract complete, section 9; collectors/validation pending |
| P0.7.1.3d | Candidate execution/reset complete, section 10; runtime implementation pending |
| P0.7.1.3e | Candidate safety/evidence contract complete, section 11; owner review and tests pending |
| P0.7.1.4 | Implement guarded harness, synthetic fixtures, schedule, k6, collectors, manifest and tests |
| P0.7.1.5 | Pilot verification, owner-approved limits, final source/image/config/trace and protocol freeze |

No main experiments before freeze. Approve E1 safety limits and verified measurement sources
before pilot; later scenarios need their own approval and freeze. Do not tune on held-out results
and still call that set independent. Changes after freeze require revision, rationale and impact
review; retain prior evidence. No production source or GitHub modification is required here.

## 13. References

- `docs/Ke_hoach_tong_the_ASG_ML.md`, sections III.4, V, VI.1–2.
- `docs/P0_6_SECURITY_ACCEPTANCE_2026-12-02.md`, section 8: Behavioral Telemetry and Feature Contract.
- `nginx/lua/rate_limit.lua`, `nginx/lua/rate_limit_redis.lua` at reviewed source revision.
- `docker-compose.benchmark.yml`, `docker-compose.benchmark.direct.yml`, benchmark README.
- Grafana k6: https://grafana.com/docs/k6/latest/using-k6/scenarios/concepts/open-vs-closed/
- Grafana k6: https://grafana.com/docs/k6/latest/using-k6/scenarios/concepts/dropped-iterations/
- `docappsystem/docappsystem/urls.py`, `userviews.py`, `views.py` and `dasapp/models.py`.
- `docappsystem/dasapp/EmailBackEnd.py`; `docappsystem/templates/index.html`,
  `appointment.html`, `search-appointment.html`, `login.html`.
- `nginx/nginx.conf` (locations at 543, 556, 623, 685, 773, 876, 1080),
  `nginx/lua/jwt_auth.lua`, `nginx/lua/waf_sqli_xss.lua`, `tests/run-waf-regression.sh`.
- Source and fixture paths in section 8 reviewed at benchmark checkpoint d5a9047.
- `nginx/lua/security_terminal.lua`, `metrics_labels.lua`, `behavior_observer.lua`; `nginx/nginx.conf` (280–443, 532–534).
- Grafana k6: https://grafana.com/docs/k6/latest/using-k6/metrics/reference/
- Grafana k6: https://grafana.com/docs/k6/latest/results-output/real-time/json/
- Prometheus: https://prometheus.io/docs/prometheus/latest/querying/functions/
- Docker: https://docs.docker.com/reference/cli/docker/container/stats/
- Grafana k6: https://grafana.com/docs/k6/latest/using-k6/scenarios/executors/constant-arrival-rate/
- Grafana k6: https://grafana.com/docs/k6/latest/using-k6/scenarios/concepts/graceful-stop/
- Docker: https://docs.docker.com/reference/cli/docker/compose/down/
- Docker: https://docs.docker.com/reference/cli/docker/compose/up/
- `nginx/lua/risk_engine.lua`, `brute_force_login.lua`, `scripts/log_rotation/run_scheduled_rotation.py`.
