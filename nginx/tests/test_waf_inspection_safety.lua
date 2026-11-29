-- =============================================================================
-- WAF INSPECTION SAFETY CONTRACT
-- =============================================================================
-- Run with the OpenResty resty CLI. All request values are synthetic benign text.
-- The request API is mocked; regex, URI decoding and JSON decoding are real.
-- No network, backend, Redis, real request files or raw payload output.

local real = ngx
local source = arg[1] or "nginx/lua/waf_sqli_xss.lua"
local VALUE_LIMIT = 8192
local BODY_LIMIT = 1024 * 1024
local ARG_LIMIT = 100
local DEPTH_LIMIT = 16


-- =============================================================================
-- 1. RUNTIME SETUP
-- =============================================================================

local function fatal(reason)
    io.stderr:write("HARNESS_ERROR " .. reason .. "\n")
    os.exit(2)
end

if not real or not real.re or not real.re.find then
    fatal("resty_required")
end

local cjson = require "cjson.safe"
local engine_ok = pcall(function()
    local first, _, err = real.re.find("ABC", [[\babc\b]], "ijo")
    assert(first == 1 and not err)
    assert(real.unescape_uri("%41") == "A")
    assert(cjson.decode([[{"note":"sample"}]]).note == "sample")
end)

if not engine_ok then
    fatal("engine_selfcheck")
end

local state
local exit_marker = {}
local fake = {
    WARN = real.WARN,
    INFO = real.INFO,
    ERR = real.ERR,
    HTTP_BAD_REQUEST = 400,
    HTTP_REQUEST_ENTITY_TOO_LARGE = 413,
    HTTP_SERVICE_UNAVAILABLE = 503,
    HTTP_INTERNAL_SERVER_ERROR = 500,
    unescape_uri = real.unescape_uri,
    re = {},
    req = {},
    var = {},
}

function fake.re.find(subject, pattern, options, ...)
    if state.expected_subjects[subject] ~= nil then
        state.expected_subjects[subject] = true
    end

    if state.regex_fault then
        state.regex_fault_calls = state.regex_fault_calls + 1
        return nil, nil, "synthetic_regex_error"
    end

    local first, last, err = real.re.find(subject, pattern, options, ...)

    if err then
        state.unexpected_regex_errors = state.unexpected_regex_errors + 1
        error("unexpected_regex_error", 0)
    end

    return first, last, err
end

function fake.log(...)
    state.log_calls = state.log_calls + 1
end

function fake.exit(status)
    state.exit_status = status
    error(exit_marker, 0)
end

function fake.req.get_uri_args(max)
    return state.query, state.query_error
end

function fake.req.get_post_args(max)
    return state.form, state.form_error
end

function fake.req.get_headers(max)
    return state.headers, state.header_error
end

function fake.req.get_method()
    return state.method
end

function fake.req.read_body()
    state.body_reads = state.body_reads + 1
end

function fake.req.get_body_data()
    return state.body
end

function fake.req.get_body_file()
    return state.body_file
end

-- Prevent access to the real filesystem through the WAF body-file reader.
local fake_io = setmetatable({}, { __index = io })

function fake_io.open(path, mode)
    state.file_open_calls = state.file_open_calls + 1
    if path ~= state.body_file or state.file_mode == "open_failure" then
        return nil, "synthetic_file_open_failure"
    end

    local handle = {}

    function handle:read(count)
        state.file_read_calls = state.file_read_calls + 1

        if type(count) ~= "number" or count < 1 or count > BODY_LIMIT + 1 then
            state.unbounded_file_read = true
            return nil, "synthetic_unbounded_read"
        end

        if state.file_mode == "read_failure" then
            return nil, "synthetic_file_read_failure"
        end

        return state.file_content:sub(1, count)
    end

    function handle:close()
        state.file_close_calls = state.file_close_calls + 1
        return true
    end

    return handle
end

local chunk = loadfile(source)

if not chunk then
    fatal("source_load")
end

setfenv(chunk, setmetatable({ ngx = fake, io = fake_io }, { __index = _G }))
local loaded, waf = pcall(chunk)

if not loaded or type(waf) ~= "table" or type(waf.run) ~= "function" then
    fatal("module_load")
end


-- =============================================================================
-- 2. SYNTHETIC FIXTURES
-- =============================================================================

local function arguments(count)
    local fields = {}
    local subjects = {}

    for index = 1, count do
        local value = string.format("sample value %03d", index)
        fields["field_" .. index] = value
        subjects[#subjects + 1] = value
    end

    return fields, subjects
end

local function nested_json(depth)
    local value = { note = "sample nested text" }

    for index = 2, depth do
        value = { child = value }
    end

    return assert(cjson.encode(value))
end

local query, query_subjects = arguments(ARG_LIMIT)
local form, form_subjects = arguments(ARG_LIMIT)
local form_body = real.encode_args(form)
local json_body = [[{"note":"sample text"}]]
local padded_json = json_body .. string.rep(" ", BODY_LIMIT - #json_body)

local cases = {
    {
        id = "SAFE-001", category = "value_below_limit", expected = 0,
        query = { note = string.rep("a", VALUE_LIMIT - 1) },
        subjects = { string.rep("a", VALUE_LIMIT - 1) },
    },
    {
        id = "SAFE-002", category = "value_at_limit", expected = 0,
        query = { note = string.rep("a", VALUE_LIMIT) },
        subjects = { string.rep("a", VALUE_LIMIT) },
    },
    {
        id = "SAFE-003", category = "value_over_limit", expected = 413,
        query = { note = string.rep("a", VALUE_LIMIT + 1) },
    },
    {
        id = "SAFE-004", category = "query_at_limit", expected = 0,
        query = query, subjects = query_subjects,
    },
    {
        id = "SAFE-005", category = "query_truncated", expected = 413,
        query = query, query_error = "truncated",
    },
    {
        id = "SAFE-006", category = "form_at_limit", expected = 0,
        content_type = "application/x-www-form-urlencoded",
        body = form_body, form = form, subjects = form_subjects,
    },
    {
        id = "SAFE-007", category = "form_truncated", expected = 413,
        content_type = "application/x-www-form-urlencoded",
        body = form_body .. "&extra=sample", form = form, form_error = "truncated",
    },
    {
        id = "SAFE-008", category = "repeated_header", expected = 0,
        headers = { cookie = { "sample=one", "other=two" } },
        subjects = { "sample=one", "other=two" },
    },
    {
        id = "SAFE-009", category = "headers_truncated", expected = 431,
        header_error = "truncated",
    },
    {
        id = "SAFE-010", category = "valid_json", expected = 0,
        content_type = "application/json", body = json_body,
        subjects = { "sample text" },
    },
    {
        id = "SAFE-011", category = "malformed_json", expected = 400,
        content_type = "application/json", body = [[{"note":]],
    },
    {
        id = "SAFE-012", category = "body_at_limit", expected = 0,
        content_type = "application/json", body = padded_json,
        subjects = { "sample text" },
    },
    {
        id = "SAFE-013", category = "body_over_limit", expected = 413,
        content_type = "application/json", body = padded_json .. " ",
    },
    {
        id = "SAFE-014", category = "json_depth_at_limit", expected = 0,
        content_type = "application/json", body = nested_json(DEPTH_LIMIT),
        subjects = { "sample nested text" },
    },
    {
        id = "SAFE-015", category = "json_depth_over_limit", expected = 413,
        content_type = "application/json", body = nested_json(DEPTH_LIMIT + 1),
    },
    {
        id = "SAFE-016", category = "body_file_open_failure", expected = 503,
        content_type = "text/plain", body_file = "/synthetic/body-file",
        file_mode = "open_failure",
    },
    {
        id = "SAFE-017", category = "regex_engine_failure", expected = 503,
        regex_fault = true,
    },
    {
        id = "SAFE-018", category = "form_parser_failure", expected = 400,
        content_type = "application/x-www-form-urlencoded",
        body = "note=sample", form_error = "synthetic_parser_error",
    },
    {
        id = "SAFE-019", category = "body_file_valid", expected = 0,
        content_type = "text/plain", body_file = "/synthetic/body-file",
        file_mode = "success", file_content = "sample file text",
        subjects = { "sample file text" },
    },
    {
        id = "SAFE-020", category = "body_file_read_failure", expected = 503,
        content_type = "text/plain", body_file = "/synthetic/body-file",
        file_mode = "read_failure",
    },
    {
        id = "SAFE-021", category = "body_file_over_limit", expected = 413,
        content_type = "application/json", body_file = "/synthetic/body-file",
        file_mode = "success", file_content = padded_json .. " ",
        omit_content_length = true,
    },
}


-- =============================================================================
-- 3. REQUEST FIXTURE AND ASSERTIONS
-- =============================================================================

local function prepare(case)
    state = {
        method = case.content_type and "POST" or "GET",
        query = case.query or {},
        query_error = case.query_error,
        form = case.form,
        form_error = case.form_error,
        headers = { ["user-agent"] = "sample client" },
        header_error = case.header_error,
        body = case.body,
        body_file = case.body_file,
        file_mode = case.file_mode,
        file_content = case.file_content,
        regex_fault = case.regex_fault,
        expected_subjects = {},
        body_reads = 0,
        log_calls = 0,
        file_open_calls = 0,
        file_read_calls = 0,
        file_close_calls = 0,
        unbounded_file_read = false,
        regex_fault_calls = 0,
        unexpected_regex_errors = 0,
    }

    for name, value in pairs(case.headers or {}) do
        state.headers[name] = value
    end

    if case.content_type then
        state.headers["content-type"] = case.content_type
        local length = case.body and #case.body or (case.file_content and #case.file_content or 11)
        if not case.omit_content_length then
            state.headers["content-length"] = tostring(length)
        end
    end

    for _, subject in ipairs(case.subjects or {}) do
        state.expected_subjects[subject] = false
    end

    fake.var = { uri = "/fixture", remote_addr = "192.0.2.10" }

    return { security = { risk = 15, signals = {}, client_ip = "192.0.2.10" } }
end

local function inspect_case(case)
    local ctx = prepare(case)
    local ran, err = pcall(waf.run, ctx)
    local security = ctx.security
    local observed = 0
    local required = 0

    for _, seen in pairs(state.expected_subjects) do
        required = required + 1

        if seen then
            observed = observed + 1
        end
    end

    local actual = state.exit_status or (ran and 0 or "ERROR")
    local result = "PASS"

    if state.unexpected_regex_errors > 0 or (not ran and err ~= exit_marker) then
        result = "ERROR"
    elseif type(security) ~= "table" or type(security.signals) ~= "table" then
        result = "ERROR"
    elseif security.waf_sqli or security.waf_xss or security.risk ~= 15 then
        result = "FAIL_STATE"
    else
        for _, signal in pairs(security.signals) do
            if signal == "waf_sqli" or signal == "waf_xss" then
                result = "FAIL_STATE"
            end
        end

        if result == "PASS" then
            if actual ~= case.expected then
                result = "FAIL_DECISION"
            elseif case.expected == 0 and (security.block or #security.signals ~= 0) then
                result = "FAIL_STATE"
            elseif observed ~= required then
                result = "FAIL_INSPECTION"
            elseif case.expected == 0 and case.content_type and state.body_reads == 0 then
                result = "FAIL_INSPECTION"
            elseif case.file_mode and state.file_open_calls == 0 then
                result = "FAIL_FIXTURE"
            elseif case.file_mode and case.file_mode ~= "open_failure"
                and (state.file_read_calls == 0 or state.file_close_calls ~= 1 or state.unbounded_file_read)
            then
                result = "FAIL_INSPECTION"
            elseif case.regex_fault and state.regex_fault_calls == 0 then
                result = "FAIL_FIXTURE"
            end
        end
    end

    print(table.concat({
        case.id, case.category, result, tostring(case.expected), tostring(actual),
        observed .. "/" .. required, tostring(state.body_reads), tostring(state.log_calls),
    }, " "))

    return result
end


-- =============================================================================
-- 4. CONTRACT EXECUTION
-- =============================================================================

local passed = 0
local failed = 0
local errors = 0

print("ASG WAF inspection safety contract | asg-p0.6-inspection-v1")
print("ID CATEGORY RESULT EXPECTED ACTUAL OBSERVED BODY_READS LOG_CALLS")

for _, case in ipairs(cases) do
    local result = inspect_case(case)

    if result == "PASS" then
        passed = passed + 1
    elseif result == "ERROR" then
        errors = errors + 1
    else
        failed = failed + 1
    end
end

print(string.format(
    "INSPECTION total=%d passed=%d failed=%d errors=%d",
    #cases, passed, failed, errors
))

os.exit((failed == 0 and errors == 0) and 0 or 1)
