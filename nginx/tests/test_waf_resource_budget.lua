-- =============================================================================
-- ASG - WAF RESOURCE BUDGET CONTRACT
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
local NODE_LIMIT = 1024
local INSPECTED_VALUES = 512
local INSPECTED_BYTES = 256 * 1024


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
    assert(type(real.decode_args) == "function")
    assert(type(cjson.decode_max_depth) == "function")
    assert(type(cjson.new) == "function")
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
    decode_args = function(...)
        state.decode_args_calls = state.decode_args_calls + 1
        return real.decode_args(...)
    end,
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
    state.regex_calls = state.regex_calls + 1
    state.regex_bytes = state.regex_bytes + #subject

    if state.expected_subjects[subject] ~= nil then
        state.expected_subjects[subject] = true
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
    if state.body_file then
        return nil, "synthetic_file_backed_form"
    end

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

-- Observe the real decoder used by the module, including independent instances.
local shared_depth = cjson.decode_max_depth()

local function observe_decoder(decoder)
    local proxy = {}

    function proxy.decode(body)
        state.decode_calls = state.decode_calls + 1
        state.decoder_depth = decoder.decode_max_depth()

        local data, err = decoder.decode(body)
        state.decoder_rejected = data == nil and err ~= nil

        return data, err
    end

    function proxy.new()
        return observe_decoder(decoder.new())
    end

    return setmetatable(proxy, { __index = decoder })
end

local observed_cjson = observe_decoder(cjson)

local function fake_require(name)
    if name == "cjson.safe" then
        return observed_cjson
    end

    return require(name)
end

local chunk = loadfile(source)

if not chunk then
    fatal("source_load")
end

setfenv(chunk, setmetatable({
    ngx = fake,
    io = fake_io,
    require = fake_require,
}, { __index = _G }))

local loaded, waf = pcall(chunk)

if not loaded or type(waf) ~= "table" or type(waf.run) ~= "function" then
    fatal("module_load")
end


-- =============================================================================
-- 2. SYNTHETIC FIXTURES
-- =============================================================================

local function nested_json(depth)
    local value = { note = "sample nested text" }

    for index = 2, depth do
        value = { child = value }
    end

    return assert(cjson.encode(value))
end

local function json_array(count, value)
    local items = {}

    for index = 1, count do
        items[index] = value
    end

    return assert(cjson.encode(items))
end

-- Count root, nested array, null and boolean leaves as distinct JSON nodes.
local function node_body(extra)
    local items = { { cjson.null } }

    for index = 2, NODE_LIMIT - 2 + extra do
        items[index] = true
    end

    return assert(cjson.encode(items))
end

-- The URI and User-Agent contribute two inspected values and 21 raw bytes.
local BASE_BYTES = #"/fixture" + #"sample client"
local query = {}

for index = 1, 16 do
    query["field_" .. index] = string.rep("a", VALUE_LIMIT)
end

local function budget_body(extra)
    local remaining = INSPECTED_BYTES - BASE_BYTES - 16 * VALUE_LIMIT + extra
    local values = {}

    while remaining > 0 do
        local size = math.min(remaining, VALUE_LIMIT)
        values[#values + 1] = string.rep("b", size)
        remaining = remaining - size
    end

    return assert(cjson.encode(values))
end

local form_parts = {}
local form_subjects = {}

for index = 1, ARG_LIMIT do
    local value = string.format("sample%03d", index)
    form_parts[index] = "note=" .. value
    form_subjects[index] = value
end

local file_form = table.concat(form_parts, "&")
local file_form_over = file_form .. "&note=extra"

local cases = {
    {
        id = "BUDGET-001", category = "json_nodes_at_limit", expected = 0,
        content_type = "application/json", body = node_body(0),
    },
    {
        id = "BUDGET-002", category = "json_nodes_over_limit", expected = 413,
        content_type = "application/json", body = node_body(1),
        reason = "json_nodes_exceeded",
    },
    {
        id = "BUDGET-003", category = "values_at_limit", expected = 0,
        content_type = "application/json", body = json_array(INSPECTED_VALUES - 2, "sample"),
        regex_calls = 2 * INSPECTED_VALUES,
    },
    {
        id = "BUDGET-004", category = "values_over_limit", expected = 413,
        content_type = "application/json", body = json_array(INSPECTED_VALUES - 1, "sample"),
        reason = "inspection_values_exceeded",
    },
    {
        id = "BUDGET-005", category = "aggregate_bytes_at_limit", expected = 0,
        query = query, content_type = "application/json", body = budget_body(0),
        regex_bytes = 2 * INSPECTED_BYTES,
    },
    {
        id = "BUDGET-006", category = "aggregate_bytes_over_limit", expected = 413,
        query = query, content_type = "application/json", body = budget_body(1),
        reason = "inspection_bytes_exceeded",
    },
    {
        id = "BUDGET-007", category = "decoder_depth_at_limit", expected = 0,
        content_type = "application/json", body = nested_json(DEPTH_LIMIT),
        decoder_depth = DEPTH_LIMIT, subjects = { "sample nested text" },
    },
    {
        id = "BUDGET-008", category = "decoder_depth_over_limit", expected = 413,
        content_type = "application/json", body = nested_json(DEPTH_LIMIT + 1),
        decoder_depth = DEPTH_LIMIT, decoder_rejected = true,
        reason = "json_depth_exceeded",
    },
    {
        id = "BUDGET-009", category = "file_form_at_limit", expected = 0,
        content_type = "application/x-www-form-urlencoded", body_file = "/synthetic/form",
        file_mode = "success", file_content = file_form, subjects = form_subjects,
        decode_args_calls = 1,
    },
    {
        id = "BUDGET-010", category = "file_form_over_limit", expected = 413,
        content_type = "application/x-www-form-urlencoded", body_file = "/synthetic/form",
        file_mode = "success", file_content = file_form_over,
        decode_args_calls = 1, reason = "form_arguments_truncated",
    },
    {
        id = "BUDGET-011", category = "budget_reset_next_request", expected = 0,
        query = { note = "sample next request" }, subjects = { "sample next request" },
        regex_calls = 6,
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
        expected_subjects = {},
        body_reads = 0,
        log_calls = 0,
        file_open_calls = 0,
        file_read_calls = 0,
        file_close_calls = 0,
        unbounded_file_read = false,
        regex_calls = 0,
        regex_bytes = 0,
        decode_calls = 0,
        decoder_depth = nil,
        decoder_rejected = false,
        decode_args_calls = 0,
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
    elseif security.waf_sqli or security.waf_xss or security.risk ~= 15
        or security.block or #security.signals ~= 0
    then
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
            elseif case.content_type == "application/json" and state.decode_calls ~= 1 then
                result = "FAIL_DECODER"
            elseif case.decoder_depth and (state.decode_calls ~= 1
                or state.decoder_depth ~= case.decoder_depth
                or state.decoder_rejected ~= (case.decoder_rejected == true))
            then
                result = "FAIL_DECODER"
            elseif cjson.decode_max_depth() ~= shared_depth then
                result = "FAIL_SHARED_DECODER"
            elseif case.reason and (security.waf_inspection_reason ~= case.reason
                or security.waf_inspection_status ~= case.expected)
            then
                result = "FAIL_REASON"
            elseif case.decode_args_calls and state.decode_args_calls ~= case.decode_args_calls then
                result = "FAIL_INSPECTION"
            elseif state.regex_calls > 2 * INSPECTED_VALUES
                or state.regex_bytes > 2 * INSPECTED_BYTES
                or (case.regex_calls and state.regex_calls ~= case.regex_calls)
                or (case.regex_bytes and state.regex_bytes ~= case.regex_bytes)
            then
                result = "FAIL_BUDGET"
            end
        end
    end

    print(table.concat({
        case.id, case.category, result, tostring(case.expected), tostring(actual),
        observed .. "/" .. required, tostring(state.regex_calls), tostring(state.regex_bytes),
        tostring(state.decoder_depth or "-"), tostring(state.decoder_rejected),
        tostring(state.decode_args_calls), tostring(state.body_reads),
    }, " "))

    return result
end


-- =============================================================================
-- 4. CONTRACT EXECUTION
-- =============================================================================

local passed = 0
local failed = 0
local errors = 0

print("ASG WAF resource budget contract | asg-waf-resource-budget-v1")

-- Report actual runtime API semantics without logging any request data.
local form_ok, _, form_err = pcall(real.decode_args, file_form_over, ARG_LIMIT)

if not form_ok then
    fatal("decode_args_unavailable")
end

print("DECODE_ARGS_TRUNCATION " .. (form_err == "truncated" and "REPORTED" or "NOT_REPORTED"))

local duplicate = cjson.decode([[{"note":"first","note":"last"}]])
local duplicate_policy = "REJECTED"

if type(duplicate) == "table" then
    duplicate_policy = duplicate.note == "last" and "LAST_WINS"
        or (duplicate.note == "first" and "FIRST_WINS" or "OTHER")
end

print("JSON_DUPLICATE_KEYS " .. duplicate_policy .. " (diagnostic only)")
print("ID CATEGORY RESULT EXPECTED ACTUAL OBSERVED REGEX_CALLS REGEX_BYTES "
    .. "DECODER_DEPTH DECODER_REJECTED FORM_DECODES BODY_READS")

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
    "RESOURCE_BUDGET total=%d passed=%d failed=%d errors=%d",
    #cases, passed, failed, errors
))

os.exit((failed == 0 and errors == 0) and 0 or 1)
