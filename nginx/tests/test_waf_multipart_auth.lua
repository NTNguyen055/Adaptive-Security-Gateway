-- =============================================================================
-- WAF MULTIPART AND AUTHENTICATION COVERAGE CONTRACT
-- =============================================================================
-- Run with resty. Synthetic data only; no network or real request files.
-- Request APIs are mocked; regex, URI and form decoding use the real runtime.

local real = ngx
local source = arg[1] or "nginx/lua/waf_sqli_xss.lua"
local BODY_LIMIT = 1024 * 1024
local VALUE_LIMIT = 8192
local PART_LIMIT = 100
local boundary = "AsgBoundaryCase123"
local content_type = "multipart/form-data; boundary=" .. boundary
local file_marker = "asgfilemarker"
local secret_marker = "asgsecretmarker"
local state
local exit_marker = {}

local function fatal(reason)
    io.stderr:write("HARNESS_ERROR " .. reason .. "\n")
    os.exit(2)
end

if not real or not real.re or not real.re.find or not real.decode_args then
    fatal("resty_required")
end

local first, _, err = real.re.find("ABC", [[\babc\b]], "ijo")

if first ~= 1 or err or real.unescape_uri("%41") ~= "A" then
    fatal("engine_selfcheck")
end


-- =============================================================================
-- REQUEST API AND FILE MOCKS
-- =============================================================================

local fake = setmetatable({
    re = {}, req = {}, var = {},
}, { __index = real })

function fake.re.find(subject, pattern, options, ...)
    if state.subjects[subject] ~= nil then
        state.subjects[subject] = true
    end

    if subject:find(file_marker, 1, true) or subject:find(secret_marker, 1, true) then
        state.opaque_regex = true
    end

    local start, finish, problem = real.re.find(subject, pattern, options, ...)

    if problem then
        state.regex_error = true
    end

    return start, finish, problem
end

function fake.log(...)
    state.logs = state.logs + 1

    for index = 1, select("#", ...) do
        local value = tostring(select(index, ...)):lower()

        if value:find(secret_marker, 1, true) or value:find(file_marker, 1, true) then
            state.opaque_log = true
        end
    end
end

function fake.exit(status)
    state.status = status
    error(exit_marker, 0)
end

function fake.req.get_uri_args()
    return state.case.query or {}
end

function fake.req.get_headers()
    return state.headers
end

function fake.req.get_method()
    return state.case.method or "POST"
end

function fake.req.read_body()
    state.reads = state.reads + 1
end

function fake.req.get_body_data()
    if not state.case.file then
        return state.case.body
    end
end

function fake.req.get_body_file()
    if state.case.file then
        return "/synthetic/asg-body"
    end
end

function fake.req.get_post_args(maximum)
    return real.decode_args(state.case.body or "", maximum)
end

local fake_io = setmetatable({}, { __index = io })

function fake_io.open(path, mode)
    if path ~= "/synthetic/asg-body" or mode ~= "rb" then
        state.file_fault = true
        return nil, "unexpected_file_open"
    end

    state.opens = state.opens + 1
    local handle = {}

    function handle:read(count)
        if type(count) ~= "number" or count < 1 or count > BODY_LIMIT + 1 then
            state.file_fault = true
            return nil, "unbounded_file_read"
        end

        return state.case.body:sub(1, count)
    end

    function handle:close()
        state.closes = state.closes + 1
        return true
    end

    return handle
end

local chunk, load_error = loadfile(source)

if not chunk then
    io.stderr:write(
        string.format(
            "SOURCE_LOAD_DIAGNOSTIC path=%q error=%q\n",
            tostring(source),
            tostring(load_error)
        )
    )

    fatal("source_load")
end

setfenv(chunk, setmetatable({ ngx = fake, io = fake_io }, { __index = _G }))
local loaded, waf = pcall(chunk)

if not loaded or type(waf) ~= "table" or type(waf.run) ~= "function" then
    fatal("module_load")
end


-- =============================================================================
-- SYNTHETIC FIXTURES
-- =============================================================================

local function multipart(parts)
    local segments = {}

    for _, part in ipairs(parts) do
        local disposition = 'Content-Disposition: form-data; name="' .. part.name .. '"'

        if part.filename then
            disposition = disposition .. '; filename="' .. part.filename .. '"'
        end

        segments[#segments + 1] = "--" .. boundary .. "\r\n" .. disposition .. "\r\n"

        if part.filename then
            segments[#segments + 1] = "Content-Type: application/octet-stream\r\n"
        end

        segments[#segments + 1] = "\r\n" .. part.value .. "\r\n"
    end

    segments[#segments + 1] = "--" .. boundary .. "--\r\n"
    return table.concat(segments)
end

local mixed = multipart({
    { name = "first_name", value = "sample text" },
    { name = "profile_pic", filename = "sample.bin", value = "\0" .. file_marker .. " alert(1)" },
})
local many_parts = {}

for index = 1, PART_LIMIT + 1 do
    many_parts[index] = { name = "field", value = "" }
end

local at_limit_parts = { { name = "note", value = "sample text" } }

for index = 2, PART_LIMIT do
    at_limit_parts[index] = { name = "field", value = "" }
end

local form_type = "application/x-www-form-urlencoded"
local login_body = real.encode_args({
    email = "sample@example.test",
    password = secret_marker .. " alert(1)",
})
local cases = {
    {
        id = "COVER-001", category = "multipart_text", body = mixed,
        subjects = { "sample text" }, expected = 0,
    },
    {
        id = "COVER-002", category = "multipart_file_backed", body = mixed,
        file = true, subjects = { "sample text" }, expected = 0,
    },
    {
        id = "COVER-003", category = "multipart_repeated_fields",
        body = multipart({ { name = "note", value = "first sample" },
            { name = "note", value = "second sample" } }),
        subjects = { "first sample", "second sample" }, expected = 0,
    },
    {
        id = "COVER-004", category = "multipart_text_xss_control",
        body = multipart({ { name = "first_name", value = "<script>alert(1)</script>" } }),
        subjects = { "<script>alert(1)</script>" }, attack = true, expected = 0,
    },
    {
        id = "COVER-005", category = "multipart_quoted_boundary", body = mixed,
        content_type = 'Multipart/Form-Data; boundary="' .. boundary .. '"',
        subjects = { "sample text" }, expected = 0,
    },
    {
        id = "COVER-006", category = "multipart_missing_boundary", body = mixed,
        content_type = "multipart/form-data", expected = 400,
    },
    {
        id = "COVER-007", category = "multipart_missing_closing_boundary",
        body = mixed:sub(1, #mixed - #("--" .. boundary .. "--\r\n")), expected = 400,
    },
    {
        id = "COVER-008", category = "multipart_text_over_limit",
        body = multipart({ { name = "note", value = string.rep("a", VALUE_LIMIT + 1) } }),
        expected = 413,
    },
    {
        id = "COVER-009", category = "multipart_parts_over_limit",
        body = multipart(many_parts), expected = 413,
    },
    {
        id = "COVER-010", category = "multipart_body_over_limit",
        body = multipart({ { name = "profile_pic", filename = "sample.bin",
            value = string.rep("a", BODY_LIMIT) } }), expected = 413,
    },
    {
        id = "COVER-011", category = "login_identifier_and_password",
        uri = "/doLogin/", content_type = form_type, body = login_body,
        subjects = { "sample@example.test" }, expected = 0,
    },
    {
        id = "COVER-012", category = "login_page_query",
        uri = "/login/", method = "GET", no_body = true,
        query = { next = "sample destination" }, subjects = { "sample destination" }, expected = 0,
    },
    {
        id = "COVER-013", category = "signup_multipart_credentials",
        uri = "/doctor/signup/",
        body = multipart({ { name = "email", value = "sample@example.test" },
            { name = "password", value = secret_marker .. " alert(1)" } }),
        subjects = { "sample@example.test" }, expected = 0,
    },
    {
        id = "COVER-014", category = "generic_password_field_not_exempt",
        uri = "/fixture/", content_type = form_type,
        body = real.encode_args({ password = "<script>alert(1)</script>" }),
        subjects = { "<script>alert(1)</script>" }, attack = true, expected = 0,
    },
    {
        id = "COVER-015", category = "password_change_credentials",
        uri = "/password/", content_type = form_type,
        body = real.encode_args({
            old_password = secret_marker .. " alert(1)",
            new_password1 = secret_marker .. " alert(2)",
            new_password2 = secret_marker .. " alert(2)",
        }),
        expected = 0,
    },
    {
        id = "COVER-016", category = "admin_login_credentials",
        uri = "/sys-admin-panel/login/", content_type = form_type,
        body = real.encode_args({
            username = "sample admin",
            password = secret_marker .. " alert(1)",
        }),
        subjects = { "sample admin" }, expected = 0,
    },
    {
        id = "COVER-017", category = "multipart_parts_at_limit",
        body = multipart(at_limit_parts),
        subjects = { "sample text" }, expected = 0,
    },
}


-- =============================================================================
-- CONTRACT EXECUTION
-- =============================================================================

local function run_case(case)
    state = {
        case = case, subjects = {}, headers = {}, reads = 0, logs = 0,
        opens = 0, closes = 0,
    }

    if not case.no_body then
        state.headers["content-type"] = case.content_type or content_type
        state.headers["content-length"] = tostring(#case.body)
    end

    for _, value in ipairs(case.subjects or {}) do
        state.subjects[value] = false
    end

    fake.var = { uri = case.uri or "/profile/update/", remote_addr = "192.0.2.10" }
    local ctx = { security = { risk = 15, signals = {}, client_ip = "192.0.2.10" } }
    local ok, problem = pcall(waf.run, ctx)
    local actual = state.status or (ok and 0 or "ERROR")
    local security = ctx.security
    local seen, required = 0, 0

    for _, observed in pairs(state.subjects) do
        required = required + 1

        if observed then
            seen = seen + 1
        end
    end

    local result = "PASS"

    if (not ok and problem ~= exit_marker) or state.regex_error then
        result = "ERROR"
    elseif actual ~= case.expected then
        result = "FAIL_DECISION"
    elseif state.opaque_regex or state.opaque_log then
        result = "FAIL_PRIVACY"
    elseif case.attack then
        if not security.waf_xss or security.waf_sqli or not security.block
            or security.risk <= 15 or #security.signals == 0
        then
            result = "FAIL_STATE"
        end
    elseif security.waf_sqli or security.waf_xss or security.block
        or security.risk ~= 15 or #security.signals ~= 0
    then
        result = "FAIL_STATE"
    end

    if result == "PASS" then
        if seen ~= required or (not case.no_body and case.expected == 0 and state.reads == 0) then
            result = "FAIL_INSPECTION"
        elseif state.file_fault or (case.file and (state.opens ~= 1 or state.closes ~= 1)) then
            result = "FAIL_FILE"
        end
    end

    print(table.concat({
        case.id, case.category, result, tostring(case.expected), tostring(actual),
        seen .. "/" .. required, tostring(state.reads), tostring(state.opaque_regex == true),
        tostring(state.opaque_log == true),
    }, " "))

    return result
end

local passed, failed, errors = 0, 0, 0
print("ASG WAF coverage contract | asg-waf-multipart-auth-v1")
print("ID CATEGORY RESULT EXPECTED ACTUAL OBSERVED BODY_READS OPAQUE_REGEX OPAQUE_LOG")

for _, case in ipairs(cases) do
    local result = run_case(case)

    if result == "PASS" then
        passed = passed + 1
    elseif result == "ERROR" then
        errors = errors + 1
    else
        failed = failed + 1
    end
end

print(string.format("COVERAGE total=%d passed=%d failed=%d errors=%d", #cases, passed, failed, errors))
os.exit((failed == 0 and errors == 0) and 0 or 1)
