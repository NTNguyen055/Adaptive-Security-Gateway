# P0.3 — CSRF & Authentication Request Security
## Báo cáo nghiệm thu kỹ thuật (Local Security Lab)

**Dự án:** AdaptiveSecurityGW + Machine Learning for Layer 7
**Nhánh phát triển:** `feature/p0-security-baseline`
**Mã báo cáo:** ASG/P0.3/ACC-01 | **Phiên bản:** 1.1
**Ngày kiểm thử:** 2026-11-22 (Asia/Ho_Chi_Minh)
**Cập nhật hồ sơ:** 2026-11-25 — hợp nhất `HTTP_METHOD_INVENTORY_P03.md`; không chạy thêm test.
**Phiên bản/commit được nghiệm thu:** `b510488`
**Trạng thái:** **P0.3 LOCAL TECHNICAL ACCEPTANCE — PASS**
**Môi trường:** Docker Compose local; HTTPS `https://localhost` qua OpenResty; Django; MySQL; Redis. Không sử dụng staging/production.

> Báo cáo tổng hợp những kết quả người thực hiện đã cung cấp qua terminal. Không có tuyên bố rằng bên review trực tiếp chạy Docker trên máy người thực hiện. Số lượng Django regression đã bao gồm các bộ unit test thành phần; không cộng lặp để quảng bá thành số test độc lập.

## 1. Mục tiêu và phạm vi

1. **CSRF protection:** bắt buộc token hợp lệ cho unsafe methods; kiểm tra Origin/Referer với HTTPS, từ chối cross-origin.
2. **Authentication request methods:** chỉ chấp nhận methods phù hợp từng endpoint; `/logout/` POST-only, bảo toàn session khi logout bị từ chối.
3. **Role & authorization:** custom Admin (`user_type="1"`) và Doctor (`user_type="2"`) không vượt quyền; không đồng nhất custom role với Django Admin `is_staff`.
4. **Proxy trust boundary:** không chấp nhận các forwarded/identity headers giả từ client làm suy yếu xử lý CSRF hoặc web-session authorization trong các tình huống kiểm thử.
5. **HTTP method inventory:** quy định GET/HEAD, GET-only, GET/POST, POST-only cho các endpoint do ứng dụng quản lý; không tự ý áp đặt chính sách của ứng dụng lên Django Admin tích hợp.

## 2. Các thay đổi đã quan sát qua local `git diff`

| Tệp | Nội dung thay đổi được review |
|---|---|
| `docappsystem/docappsystem/settings.py` | `CSRF_TRUSTED_ORIGINS` lấy từ env explicit, mặc định `[]`; `USE_X_FORWARDED_HOST=False`, `USE_X_FORWARDED_PORT=False`; vẫn duy trì `SECURE_PROXY_SSL_HEADER` |
| `docappsystem/docappsystem/urls.py` | Bọc Django `LogoutView` bằng `require_POST` |
| `docappsystem/docappsystem/views.py` | Method restrictions với BASE, LOGIN, PROFILE, CHANGE_PASSWORD; doLogin POST-only đã có |
| `docappsystem/docappsystem/userviews.py` | GET/HEAD cho read-only; GET/POST cho appointment form |
| `docappsystem/docappsystem/adminviews.py` | Role guard giữ nguyên; thêm `require_safe` và GET-only cho Search_Doctor |
| `docappsystem/docappsystem/docviews.py` | Role/ownership guard giữ nguyên; thêm `require_safe` và GET-only cho Search_Appointments |
| `docappsystem/templates/includes/header.html` | Có thay đổi local, **diff chính xác chưa được cung cấp cho bước audit cuối**; bản E2E chứng minh form logout hoạt động trong những trường hợp đã thử |
| `.env.example` | Có thay đổi local, **diff chưa được cung cấp cho bước audit cuối** |

**Ranh giới chứng cứ:** Từ các diff đã dán có thể đánh giá sáu tệp Python ở trên; không thể xác nhận chữ-by-chữ nội dung các tệp còn lại chưa được cung cấp. Local files untracked không hiển thị trong `git diff` thông thường.

## 3. Bằng chứng kiểm thử

| Mã | Nhóm | Kết quả đã nhận | Phương pháp/giới hạn |
|---|---|---|---|
| P03-UT-01 | Django CSRF & Auth | 20/20 PASS | Django test client; đã nằm trong regression tổng |
| P03-UT-02 | HTTP Method & Role Matrix | 14/14 PASS | Django test client; đã nằm trong regression tổng |
| P03-UT-03 | HTTP Method Inventory | 16/16 PASS | Django test client, SQLite in-memory; đã nằm trong regression tổng |
| P03-REG-01 | Django full offline regression | **114 discovered / 102 executed PASS / 12 skipped / 0 FAIL** | Redis live tests bị skip có chủ đích, không được tính PASS |
| P03-GW-01 | Gateway LuaJIT offline regression | **145/145 PASS** | Kết quả trước đó; mocked/offline, không phải full HTTPS E2E |
| P03-E2E-01 | Authenticated HTTPS security flow | **37 checkpoints PASS / 0 FAIL** | HTTPS → OpenResty → Django → session và DB local; kết quả trước lần hardening inventory cuối |
| P03-E2E-02 | Proxy Trust HTTPS Matrix | **19 checkpoints PASS / 0 FAIL** | HTTPS local; kiểm tra Origin, forwarded headers, forged identity; kết quả trước lần hardening inventory cuối |
| P03-E2E-03 | Admin/Doctor HTTPS Sessions | **36 checkpoints PASS / 0 FAIL** | Hai role, login/dashboard/cross-role/logout, fixture tạo và dọn đúng tại local sau hardening inventory |

**Dấu hiệu cuối trong log ngày 2026-11-22:**

```text
HTTP METHOD INVENTORY: Ran 16 tests ... OK
DJANGO REGRESSION: Found 114 test(s); Ran 114 tests ... OK (skipped=12)
LOCAL ADMIN/DOCTOR HTTPS E2E: 36 passed, 0 failed
LOCAL ADMIN/DOCTOR FIXTURES: REMOVED
```

*Các dòng trên là bản rút gọn trình bày để tổng hợp; giữ log gốc đầy đủ làm chứng cứ và đối chiếu khi nộp báo cáo.*

## 4. RED → GREEN: tính truy vết lỗi

| Giai đoạn | RED baseline | Chính sách khắc phục | GREEN |
|---|---|---|---|
| Read-only sample (4 routes) | 4 subtests FAIL; PUT được render 200 thay vì 405 | `@require_safe` | 2 test methods và 4 subtests GREEN trong regression |
| Extended inventory (22 views) | 11 test methods; 100 assertion FAIL, 12 ERROR. Nhiều method trên một view tạo nhiều subtest results | 20 read-only views: `@require_safe`; 2 GET-only search views: `@require_http_methods(["GET"])` | 16/16 test methods PASS; 0 FAIL/ERROR |

Các 12 ERROR trước patch là `ValueError: ... didn't return an HttpResponse object. It returned None instead` khi search view nhận method không hỗ trợ. Số lượng FAIL/ERROR không tương đương số lỗ hổng độc lập.

## 5. Đánh giá phòng thủ nhiều tầng

- **Method boundary:** request sai method bị 405 tại Django view trong các endpoint đã đo.
- **CSRF boundary:** POST thiếu/sai CSRF, cross-origin, HTTPS không có Origin/Referer được Django CSRF layer từ chối trong các tình huống đã kiểm tra.
- **Session boundary:** GET logout và POST logout không hợp lệ không hủy session; POST logout hợp lệ hủy session.
- **Role boundary:** Admin/Doctor dùng session riêng; truy cập dashboard sai role bị 403; forged identity headers không thay thế role của session đang dùng.
- **Django Admin separation:** `user_type="1"` không tự cấp `is_staff`; custom Admin/Doctor non-staff không truy cập được Django Admin trong kịch bản thử.
- **Proxy trust boundary:** `X-Forwarded-Proto` giả không bỏ qua HTTPS CSRF; giả Host được từ chối trong tình huống thử. Chưa khẳng định mọi header bị xóa trên mọi proxy location nếu chưa có log quan sát trực tiếp.

## 6. HTTP Method Inventory — hợp đồng endpoint và phạm vi kiểm thử

Nguồn hợp nhất: `HTTP_METHOD_INVENTORY_P03.md`, checkpoint `b510488`. Inventory 16/16 PASS; Django regression 114 discovered, 102 PASS, 12 skipped. Bằng chứng nền trước hardening inventory: 98 Django discovered (86 PASS, 12 intentional live-Redis skips), authenticated HTTPS 37 checkpoints và proxy trust HTTPS 19 checkpoints. Không cộng lặp hoặc coi kết quả lịch sử là chạy lại cùng image.

### 6.1. Phân loại và thứ tự kiểm soát

| Policy | Hợp đồng |
|---|---|
| SAFE | GET, HEAD (`@require_safe`); method không hỗ trợ trả 405 khi request đã vượt qua permission và CSRF cần thiết |
| GET | Chỉ GET (`@require_http_methods(["GET"])`); HEAD trả 405 cho đến khi view có HEAD implementation |
| FORM | GET và POST (`@require_http_methods(["GET", "POST"])`) |
| MUTATION | POST-only (`@require_POST`), session/role phù hợp nếu cần, kèm CSRF |
| DENY | Stub xác minh danh tính chủ đích 403; giữ nguyên denial semantics cho đến khi chức năng được triển khai |
| FRAMEWORK | Django Admin / RedirectView; kiểm thử theo contract framework, không áp bulk decorators |

Decorator role `@admin_required` / `@doctor_required` ngoài cùng, method decorator ngay bên dưới: bảo toàn 302 cho anonymous, 403 cho sai role, 405 cho đúng role nhưng sai method. CSRF middleware có thể từ chối unsafe request bằng 403 trước khi vào view. Đây là contract theo tình huống, không phải mọi request sai method đều luôn nhận 405.

**Cách đọc các bảng:** Cột policy là chính sách inventory mục tiêu tại checkpoint, cột Notes giữ thông tin lịch sử trước patch (gồm `Candidate` và `Previously hardened`). `Candidate` không phải backlog hiện tại; xem RED → GREEN (mục 4) và kết quả suite 16/16 (mục 3). Không diễn giải mỗi dòng là một HTTPS test độc lập hoặc xác nhận source mới nhất đã được audit lại.

### 6.2. Public, authentication, session và profile routes

| URL | Handler | Method policy | Notes |
|---|---|---|---|
| `/` | `userviews.Index` | SAFE | Candidate for `@require_safe` |
| `/login/` | `views.LOGIN` | SAFE | Already hardened |
| `/doLogin/` | `views.doLogin` | MUTATION | Already hardened |
| `/logout/` | Django `LogoutView` wrapped with `require_POST` | MUTATION | Already hardened; HTML POST form with CSRF |
| `/health/`, `/health` | `health_check` | GET | Explicit health exemption from CSRF; do not change casually |
| `/favicon.ico` | Django `RedirectView` | FRAMEWORK | Not an authentication mutation |
| `/doctor/signup/` | `docviews.DOCSIGNUP` | FORM | Already limited GET/POST |
| `/base/` | `views.BASE` | SAFE | Candidate for `@require_safe` |
| `/userbase/` | `userviews.USERBASE` | SAFE | Candidate for `@require_safe` |
| `/userappointment/` | `userviews.create_appointment` | FORM | Already hardened GET/POST |
| `/User_SearchAppointment/` | `userviews.User_Search_Appointments` | SAFE | With `query`, intentionally denies unverifiable lookups 403 |
| `/ViewAppointmentDetails/<int:id>/` | `userviews.View_Appointment_Details` | DENY | Intentionally always 403; do not silently replace with a 405 policy |
| `/profile/` | `views.PROFILE` | SAFE | Candidate for `@require_safe` (authenticated) |
| `/profile/update/` | `views.PROFILE_UPDATE` | MUTATION | Already hardened |
| `/password/` | `views.CHANGE_PASSWORD` | FORM | Already hardened GET/POST |
| `/sys-admin-panel/…` | Django Admin site | FRAMEWORK | Access controlled by Django `is_staff` and relevant permissions |

### 6.3. Custom Admin routes — role `user_type="1"`

| URL | Handler | Policy | Notes |
|---|---|---|---|
| `/admin/` | `ADMINHOME` | SAFE | Previously hardened |
| `/admin/specialization/` | `SPECIALIZATION` | FORM | Previously hardened |
| `/admin/manage-specialization/` | `MANAGESPECIALIZATION` | SAFE | Previously hardened |
| `/admin/doctor/<int:id>/approve/` | `APPROVE_DOCTOR` | MUTATION | Previously hardened |
| `/admin/delete-specialization/<int:id>/` | `DELETE_SPECIALIZATION` | MUTATION | Previously hardened |
| `/admin/update-specialization/<int:id>/` | `UPDATE_SPECIALIZATION` | SAFE | Candidate `@require_safe` |
| `/admin/update-specialization-details/` | `UPDATE_SPECIALIZATION_DETAILS` | MUTATION | Previously hardened |
| `/admin/doctor-list/` | `DoctorList` | SAFE | Candidate `@require_safe` |
| `/admin/view-doctor-details/<int:id>/` | `ViewDoctorDetails` | SAFE | Candidate `@require_safe` |
| `/admin/view-doctor-appointments/<int:id>/` | `ViewDoctorAppointmentList` | SAFE | Candidate `@require_safe` |
| `/admin/view-patient-details/<int:id>/` | `ViewPatientDetails` | SAFE | Candidate `@require_safe` |
| `/admin/search-doctor/` | `Search_Doctor` | GET | **Use `@require_http_methods(["GET"])`**; current HEAD has no response path |
| `/admin/doctor-report/` | `Doctor_Between_Date_Report` | SAFE | Candidate `@require_safe` |
| `/admin/website/update/` | `WEBSITE_UPDATE` | SAFE | Candidate `@require_safe`; despite URL name, displays form only |
| `/admin/website/update-details/` | `UPDATE_WEBSITE_DETAILS` | MUTATION | Previously hardened |

### 6.4. Doctor routes — role `user_type="2"`

| URL | Handler | Policy | Notes |
|---|---|---|---|
| `/doctor/home/` | `DOCTORHOME` | SAFE | Previously hardened |
| `/doctor/view-appointment/` | `View_Appointment` | SAFE | Previously hardened |
| `/doctor/appointment-details/<int:id>/` | `Patient_Appointment_Details` | SAFE | Candidate `@require_safe`, ownership check required |
| `/doctor/appointment-remark/update/` | `Patient_Appointment_Details_Remark` | MUTATION | Previously hardened, ownership check required |
| `/doctor/appointments/approved/` | `Patient_Approved_Appointment` | SAFE | Candidate `@require_safe` |
| `/doctor/appointments/cancelled/` | `Patient_Cancelled_Appointment` | SAFE | Candidate `@require_safe` |
| `/doctor/appointments/new/` | `Patient_New_Appointment` | SAFE | Candidate `@require_safe` |
| `/doctor/appointments/list-approved/` | `Patient_List_Approved_Appointment` | SAFE | Candidate `@require_safe` |
| `/doctor/appointment-list/<int:id>/` | `DoctorAppointmentList` | SAFE | Candidate `@require_safe`, ownership check required |
| `/doctor/prescription/` | `Patient_Appointment_Prescription` | MUTATION | Previously hardened, ownership check required |
| `/doctor/completed/` | `Patient_Appointment_Completed` | SAFE | Candidate `@require_safe` |
| `/doctor/search-appointment/` | `Search_Appointments` | GET | **Use `@require_http_methods(["GET"])`**; current HEAD has no response path |
| `/doctor/report/` | `Between_Date_Report` | SAFE | Candidate `@require_safe` |

### 6.5. Quy trình RED → GREEN và tái hiện

Quy trình dưới đây là kế hoạch kiểm thử lịch sử từ inventory, không phải các bước nghiệm thu mới chưa hoàn thành:

1. RED: chạy `RemainingReadOnlyMethodPolicyTests.test_admin_read_only_reject_put`, `test_doctor_read_only_reject_put`, `test_public_read_only_reject_put`, `test_search_views_accept_get_only_and_reject_head`; lưu mismatch/exception, không đổi expected status thành 200/500 để làm test PASS.
2. Patch nhỏ: chỉ bổ sung method decorators cho view đã xác định, giữ business logic và authorization; owner tự thay đổi source.
3. GREEN: chạy `test_http_method_inventory.py`, sau đó `test_http_method_role_matrix.py` và `test_csrf_authentication_security.py`.
4. Regression: `bash tests/run-unit.sh django` với SQLite in-memory; 12 Redis live tests intentionally skipped.
5. Runtime sync: rebuild Django image và recreate chỉ local app/gateway, xác nhận healthy trước HTTPS E2E.
6. Admin/Doctor HTTPS E2E: `bash nginx/tests/test_admin_doctor_session_https_e2e.sh`, hai account disposable/cookie jar độc lập, kiểm tra dashboard, wrong-role denial, form POST logout và session invalidation; giữ fixture cleanup.
7. Evidence: ghi SHA, ngày chạy, môi trường, lệnh, totals, skips, rủi ro còn mở. Kết quả lịch sử đã ghi ở mục 3–4; không chạy các lệnh có side effects trên production.

Các loại trừ riêng của inventory: production, full HTTP fuzzing, Redis AOF/recovery fault injection, Django Admin framework internals. Các nhóm này có điều kiện nghiệm thu riêng.

## 7. Giới hạn nghiệm thu

1. **Local, không phải production:** HTTPS qua localhost, curl `-k` bỏ qua xác minh CA. Không suy rộng trực tiếp sang DNS/TLS certificate hoặc deployment production.
2. **Django isolated regression:** dùng SQLite in-memory; 12 Redis live test vẫn skipped, không phải lỗi và cũng không được tính đã kiểm thử.
3. **Unit/LuaJIT vs E2E:** 145 Gateway cases dùng kiểm thử offline; ba nhóm E2E kiểm tra request thực qua HTTPS nhưng không đại diện cho mọi attack path.
4. **Không phải browser automation:** kiểm tra form HTML và cookie jar qua curl, chưa có Selenium/Playwright; phù hợp mục tiêu security HTTP E2E đã định nghĩa.
5. **Quản lý chứng cứ:** chưa nhận được `git diff` đúng đường dẫn của `header.html`, `.env.example`, `git diff --cached` đối với rename P0.2 hoặc các thay đổi local docs để audit cuối.
6. **Ranh giới P0.2:** HTTP method/status lịch sử đã được đối chiếu riêng và Redis AOF recovery cô lập 13/13 PASS ngày 22/11 theo [báo cáo P0.2](P0_2_SECURITY_ACCEPTANCE_2026-11-21.md). Không coi PASS P0.3 là bằng chứng Redis recovery hoặc tự đóng P0.2; không suy ra production recovery.

## 8. Tiêu chí nghiệm thu kỹ thuật P0.3 và theo dõi hồ sơ

- [x] CSRF/Auth unit tests PASS.
- [x] Role & HTTP Method Matrix PASS.
- [x] Extended HTTP Method Inventory chuyển RED → GREEN.
- [x] Django offline regression PASS; skips được giải thích.
- [x] Authenticated HTTPS E2E, Proxy Trust HTTPS E2E và Admin/Doctor HTTPS E2E PASS theo log đã cung cấp.
- [x] Không có lỗi runtime/fixture cleanup được ghi nhận trong Admin/Doctor HTTPS E2E.
- [ ] Audit diff local chính xác cho `.env.example` và `docappsystem/templates/includes/header.html`.
- [ ] Audit git staging để không lẫn rename và tài liệu P0.2 vào commit P0.3.
- [x] Ghi source/test checkpoint `b51048889b681ae78e8dca55904245ce0ad3eb3e` và remote verification PASS theo báo cáo lịch sử; tài liệu P0.3 được ghi nhận tại `7c51a35`. Không xác nhận lại working tree hiện tại hay full staged diff trong lần hợp nhất này.
- [ ] Nếu muốn một mốc E2E cùng image sau hardening inventory, chạy lại smoke 37 và proxy 19 trước khi ghi dấu nghiệm thu cuối (khuyến nghị, không thay thế những kết quả đã PASS).

## 9. Git checkpoint và quản lý hồ sơ

**Ghi chú lịch sử:** Tại thời điểm lập báo cáo, không dùng `git add .` vì workspace có P0.2 docs và rename. Lần chuẩn hóa tài liệu này vẫn yêu cầu stage có chọn lọc, không suy ra working tree hiện tại từ trạng thái lịch sử.

Gợi ý cấu trúc checkpoint tại thời điểm nghiệm thu (lịch sử):

1. Commit P0.3 riêng: sáu source Python, đúng `header.html`, `.env.example`, ba Django tests, ba HTTPS E2E scripts, inventory Markdown độc lập và báo cáo nghiệm thu (nay đã hợp nhất ở mục 6).
2. Commit P0.2 docs/maintenance riêng (sau review): `SECURITY_CORRELATOR.md`, `Ke_hoach_tong_the_ASG_ML.md`, `P0_2_SECURITY_ACCEPTANCE_2026-11-21.md`, script rename.
3. Push nhánh `feature/p0-security-baseline` sau khi xác minh chỉ có các commit mong muốn.

**Source/Test Checkpoint:** `b51048889b681ae78e8dca55904245ce0ad3eb3e`

**Git Remote:** `origin/feature/p0-security-baseline`

**Git Remote Verification:** PASS — branch HEAD đã được xác minh qua GitHub.

**Người nghiệm thu:** Người thực hiện đồ án, căn cứ kết quả kiểm thử local và Git checkpoint.

## 10. Kết luận và lịch sử phiên bản

| Ngày | Mốc | Ý nghĩa |
|---|---|---|
| 22/11/2026 | `b510488` | Source/test checkpoint, P0.3 LOCAL TECHNICAL ACCEPTANCE PASS |
| 22/11/2026 | `7c51a35` | Mốc tài liệu được ghi nhận trong hồ sơ P0.2/Correlator |
| 25/11/2026 | Báo cáo v1.1 | Hợp nhất HTTP Method Inventory, giữ đầy đủ chính sách route và bằng chứng lịch sử |

**Kết luận:** P0.3 LOCAL TECHNICAL ACCEPTANCE — PASS. Các mục audit hồ sơ chưa có diff đầy đủ và khuyến nghị chạy lại E2E cùng image vẫn được giữ ở mục 8; không tự đánh dấu đã thực hiện. Không bao gồm nghiệm thu cấu hình production, chứng chỉ TLS công khai hoặc Redis recovery/AOF.

**Giá trị khoa học:** P0.3 xác lập baseline về method, CSRF, session, role và proxy trust để đánh giá security regression khi bổ sung adaptive policy và ML; không phải kết quả benchmark, browser coverage toàn diện hoặc chứng minh ML efficacy.

**Quản lý tài liệu:** Bản này thay thế nội dung báo cáo `docs/P0_3_SECURITY_ACCEPTANCE_2026-11-22.md` và tích hợp inventory cũ ở mục 6. Chỉ loại bỏ `HTTP_METHOD_INVENTORY_P03.md` sau khi chủ dự án xác nhận nội dung và cập nhật tham chiếu còn tồn tại. Không có thay đổi GitHub hoặc source/test trong lần hợp nhất.
