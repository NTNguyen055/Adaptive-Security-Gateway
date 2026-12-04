-- Isolated, single-text-field WAF evaluation. No network or backend execution.
-- The fixture boundary provides parsed query/form values and real JSON/multipart bodies.
local real = ngx
local cjson = require "cjson.safe"
local state
local exit_marker = {}
local uri = "/waf-fixture/"
local agent = "Mozilla/5.0 ASG Offline Fixture"

local function require_check(condition, reason)
    if not condition then
        error(reason, 0)
    end
end

local function read_json(path)
    local file = assert(io.open(path, "rb"))
    local raw = file:read("*a")
    file:close()
    return assert(cjson.decode(raw))
end

local fake = {
    WARN = real.WARN,
    INFO = real.INFO,
    ERR = real.ERR,
    var = {},
    req = {},
    log = function() end,
    exit = function(code)
        state.exit_status = code
        error(exit_marker, 0)
    end,
    unescape_uri = function(value)
        state.decodes[#state.decodes + 1] = value
        return real.unescape_uri(value)
    end,
    re = {
        find = function(subject, pattern, options, ...)
            state.regex_calls = state.regex_calls + 1
            local first, last, err = real.re.find(subject, pattern, options, ...)
            require_check(not err, "regex_error")
            return first, last, err
        end,
    },
}

function fake.req.get_uri_args()
    return state.query
end

function fake.req.get_headers()
    return state.headers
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
    return nil
end

function fake.req.get_post_args()
    state.form_reads = state.form_reads + 1
    return state.form
end

-- Check the real regex engine and JSON decoder before loading the detector.
assert(real.re.find("ABC", [[\babc\b]], "ijo") == 1)
assert(real.re.find("xabc", [[\babc\b]], "ijo") == nil)
assert(cjson.decode([[{"v":"\u0111"}]]).v == "đ")
assert(real.unescape_uri("%41") == "A")
package.path = "/asg/lua/?.lua;" .. package.path
local chunk = assert(loadfile("/asg/lua/waf_sqli_xss.lua"))
setfenv(chunk, setmetatable({ ngx = fake }, { __index = _G }))
local waf = chunk()

local function prepare(case)
    local r = case.request
    local context = case.context
    require_check(r.uri == uri, "fixture_uri")
    state = {
        method = r.method,
        query = {},
        form = {},
        headers = { ["user-agent"] = agent },
        decodes = {},
        regex_calls = 0,
        body_reads = 0,
        form_reads = 0,
    }
    fake.var = { uri = uri, remote_addr = "192.0.2.10" }
    local value
    if context == "query" then
        require_check(r.method == "GET", "query_method")
        state.query = r.query
        value = r.query.q
    elseif context == "form" then
        state.form = r.form
        value = r.form.note
        state.headers["content-type"] = "application/x-www-form-urlencoded"
        state.body = real.encode_args(r.form)
    elseif context == "json" then
        value = r.json.note
        state.headers["content-type"] = "application/json"
        state.body = assert(cjson.encode(r.json))
    elseif context == "multipart" then
        local boundary = "asg-held-out-boundary"
        value = r.multipart.text.note
        state.headers["content-type"] = "multipart/form-data; boundary=" .. boundary
        state.body = "--" .. boundary .. "\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n"
            .. value .. "\r\n--" .. boundary
            .. "\r\nContent-Disposition: form-data; name=\"pic\"; filename=\""
            .. r.multipart.file_name .. "\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            .. r.multipart.file_text .. "\r\n--" .. boundary .. "--\r\n"
    else
        error("unknown_context", 0)
    end
    require_check(context == "query" or r.method == "POST", "body_method")
    require_check(type(value) == "string" and #value > 0, "empty_target")
    return value
end

local function evaluate(case)
    local value = prepare(case)
    local ctx = { security = { risk = 0, signals = {}, client_ip = "192.0.2.10" } }
    local ran = pcall(waf.run, ctx)
    local s = ctx.security
    local budget = ctx.waf_inspection_budget or {}
    -- Exactly three nonempty inputs: URI, fixed user agent, and one target field.
    -- The pinned detector normalizes each input with two URI decodes and two regex calls.
    local order = case.context == "query" and { uri, value, agent } or { uri, agent, value }
    local inspected = #state.decodes == 6 and state.regex_calls == 6
        and budget.values == 3 and budget.bytes == #uri + #agent + #value
    for index, expected in ipairs(order) do
        inspected = inspected and state.decodes[2 * index - 1] == expected
    end
    inspected = inspected and state.body_reads == (case.context == "query" and 0 or 1)
        and state.form_reads == (case.context == "form" and 1 or 0)
    local valid = type(s) == "table" and type(s.signals) == "table"
        and type(s.risk) == "number" and s.risk >= 0 and s.risk <= 100
    local complete = ran and not state.exit_status and valid and inspected
    return {
        id = case.id,
        context = case.context,
        template_id = case.template_id,
        label = case.label,
        expected_class = case.expected_class,
        complete = not not complete,
        sqli = valid and s.waf_sqli == true or false,
        xss = valid and s.waf_xss == true or false,
        block = valid and s.block == true or false,
        risk = valid and s.risk or cjson.null,
        signal_count = valid and #s.signals or cjson.null,
        regex_calls = state.regex_calls,
        inspected_values = budget.values,
        body_reads = state.body_reads,
        inspection_status = state.exit_status,
    }
end

local corpus = read_json(assert(arg[1]))
local control = corpus.evaluation_mode == "control" and corpus.status == "CONTROL_ONLY"
local held_out = corpus.evaluation_mode == "held_out" and corpus.status == "LOCKED_CONTEXTUAL"
require_check(corpus.schema_version == 1 and (control or held_out), "corpus_not_locked")
require_check(#corpus.cases == (control and 12 or 144), "corpus_count")
local seen = {}
local totals = { TP = 0, TN = 0, FP = 0, FN = 0, UNKNOWN = 0, wrong_class = 0 }
local controls_ok = true
for _, case in ipairs(corpus.cases) do
    require_check(not seen[case.id], "duplicate_id")
    seen[case.id] = true
    require_check(case.label == "benign" or (case.label == "attack"
        and (case.expected_class == "sqli" or case.expected_class == "xss")), "invalid_label")
    local row = evaluate(case)
    local detected = row.sqli or row.xss
    local class_match = (case.expected_class == "sqli" and row.sqli)
        or (case.expected_class == "xss" and row.xss)
    if not row.complete then
        row.outcome = "UNKNOWN"
    elseif case.label == "benign" then
        row.outcome = detected and "FP" or "TN"
    else
        row.outcome = detected and "TP" or "FN"
        if detected and not class_match then
            totals.wrong_class = totals.wrong_class + 1
        end
    end
    totals[row.outcome] = totals[row.outcome] + 1
    if control then
        local good = row.complete and (case.label == "benign"
            and row.outcome == "TN" and not row.block and row.risk == 0 and row.signal_count == 0
            or case.label == "attack" and class_match and row.block and row.risk >= 80)
        controls_ok = controls_ok and good
    end
    print(assert(cjson.encode(row)))
end
local summary = { kind = "summary", corpus_id = corpus.corpus_id, totals = totals, control = control }
if control then
    summary.controls_ok = controls_ok
end
print(assert(cjson.encode(summary)))
-- Detection errors are results, not an excuse to rerun or discard the holdout.
if control and not controls_ok then
    os.exit(2)
end
