-- =============================================================================
-- ASG WAF DETECTOR REGRESSION TEST
-- =============================================================================
-- Isolated WAF detector baseline; requires OpenResty resty CLI.
-- Usage: resty test_waf_sqli_xss.lua SOURCE.lua CORPUS.json
-- Corpus evaluation_mode: mixed (default) or attack_only.
-- Real PCRE, URI normalization and cjson; request API is a fixture boundary.
-- No network calls, backend, Redis, credentials, raw payload output or production hooks.

-- =============================================================================
-- 1. DEPENDENCIES & CONFIGURATION
-- =============================================================================

local real = ngx
local cjson = require "cjson.safe"

local source = arg[1] or "nginx/lua/waf_sqli_xss.lua"
local corpus_path = arg[2] or "nginx/tests/fixtures/waf_benign_corpus.json"

-- =============================================================================
-- 2. ERROR HANDLING
-- =============================================================================

local function fatal(code)
    io.stderr:write("HARNESS_ERROR " .. code .. "\n")
    os.exit(2)
end

-- =============================================================================
-- 3. CORPUS LOADING
-- =============================================================================

local f = io.open(corpus_path, "rb")

if not f then
    fatal("corpus_open")
end

local corpus = cjson.decode(f:read("*a"))
f:close()

if type(corpus) ~= "table"
    or corpus.schema_version ~= 1
    or type(corpus.cases) ~= "table"
    or #corpus.cases == 0
then
    fatal("corpus_schema")
end

local mode = corpus.evaluation_mode or "mixed"

if mode ~= "mixed" and mode ~= "attack_only" then
    fatal("evaluation_mode")
end

local attack_only = mode == "attack_only"

-- =============================================================================
-- 4. OPENRESTY ENGINE SELF-CHECK
-- =============================================================================

if not real or not real.re or not real.re.find then
    fatal("resty_required")
end

local function regex_find(subject, pattern, opts, ...)
    local first, last, err = real.re.find(subject, pattern, opts, ...)

    if err then
        error("regex_engine_error", 0)
    end

    return first, last, err
end

-- Sanity check real regex semantics and actual JSON decoding before loading WAF.
local ok = pcall(function()
    assert(regex_find("ABC", [[\babc\b]], "ijo") == 1)
    assert(regex_find("xabc", [[\babc\b]], "ijo") == nil)
    assert(real.unescape_uri("%41") == "A")
    assert(cjson.decode([[{"v":"\u0111"}]]).v == "đ")
end)

if not ok then
    fatal("engine_selfcheck")
end

-- =============================================================================
-- 5. REQUEST FIXTURE ENVIRONMENT
-- =============================================================================

local state = {}
local exit_marker = {}

local fake = {
    WARN = real.WARN,
    INFO = real.INFO,
    ERR = real.ERR,
    HTTP_REQUEST_ENTITY_TOO_LARGE = 413,
    re = { find = regex_find },
    unescape_uri = real.unescape_uri,
    var = {},
    req = {},

    -- Suppress all payload logs deliberately; privacy assertions belong to P0.6.4.
    log = function(...)
        state.log_calls = state.log_calls + 1
    end,
    exit = function(code)
        state.exit_status = code
        error(exit_marker, 0)
    end,
}

function fake.req.get_uri_args(max)
    return state.query
end

function fake.req.get_headers(max)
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

function fake.req.get_post_args(max)
    return state.form
end

-- =============================================================================
-- 6. WAF MODULE LOADING
-- =============================================================================

-- Inject the request fixture only into the WAF chunk. Keep global ngx untouched
-- so resty internals (regex/cjson) use the real OpenResty runtime.
local chunk = loadfile(source)

if not chunk then
    fatal("source_load")
end

setfenv(chunk, setmetatable({ ngx = fake }, { __index = _G }))

local loaded, waf = pcall(chunk)

if not loaded or type(waf) ~= "table" or type(waf.run) ~= "function" then
    fatal("module_load")
end

-- =============================================================================
-- 7. CORPUS CASE VALIDATION
-- =============================================================================

local groups = {
    benign_gate      = true,
    policy_probe     = true,
    coverage_only    = true,
    positive_control = true,
}

local counts = {
    benign_gate      = 0,
    policy_probe     = 0,
    coverage_only    = 0,
    positive_control = 0,
}

local seen = {}

local attack_stats = {
    sqli = { total = 0, matched = 0, wrong_class = 0, no_match = 0, errors = 0 },
    xss = { total = 0, matched = 0, wrong_class = 0, no_match = 0, errors = 0 },
}

for _, case in ipairs(corpus.cases) do
    if type(case) ~= "table"
        or type(case.id) ~= "string"
        or not case.id:match("^WAF%-%d+$")
        or seen[case.id]
        or not groups[case.group]
        or type(case.category) ~= "string"
        or not case.category:match("^[a-z_]+$")
        or type(case.request) ~= "table"
        or (case.group == "positive_control" and (
            case.label ~= "attack"
            or (case.expected_class ~= "sqli" and case.expected_class ~= "xss")
        ))
        or (case.group ~= "positive_control" and case.label ~= "benign")
    then
        fatal("case_schema")
    end

    if attack_only then
        if case.group ~= "positive_control" then
            fatal("attack_only_group")
        end

        local stats = attack_stats[case.expected_class]
        stats.total = stats.total + 1
    end

    seen[case.id] = true
    counts[case.group] = counts[case.group] + 1
end

if attack_only then
    if attack_stats.sqli.total == 0 or attack_stats.xss.total == 0 then
        fatal("missing_attack_class")
    end
else
    for _, n in pairs(counts) do
        if n == 0 then
            fatal("missing_group")
        end
    end
end

-- =============================================================================
-- 8. TEST CASE PREPARATION
-- =============================================================================

local function prepare(case)
    local r = case.request

    assert(type(r.uri) == "string" and type(r.method) == "string")

    state = {
        method = r.method,
        query = r.query or {},
        headers = {},
        form = r.form or {},
        body_reads = 0,
        log_calls = 0,
    }

    fake.var = {
        uri = r.uri,
        remote_addr = "192.0.2.10",
    }

    state.headers["user-agent"] = "Mozilla/5.0 SyntheticWAFTest"

    for k, v in pairs(r.headers or {}) do
        state.headers[k] = v
    end

    if r.form then
        state.headers["content-type"] = "application/x-www-form-urlencoded"
        state.body = real.encode_args(r.form)
    elseif r.json then
        state.headers["content-type"] = "application/json"
        state.body = assert(cjson.encode(r.json))
    elseif r.raw then
        state.headers["content-type"] = "text/plain"
        state.body = r.raw
    elseif r.multipart then
        local boundary = "asg-fixture-boundary"
        state.headers["content-type"] = "multipart/form-data; boundary=" .. boundary

        local parts = {}

        for k, v in pairs(r.multipart.text) do
            parts[#parts + 1] = "--" .. boundary
                .. "\r\nContent-Disposition: form-data; name=\"" .. k
                .. "\"\r\n\r\n" .. v .. "\r\n"
        end

        parts[#parts + 1] = "--" .. boundary
            .. "\r\nContent-Disposition: form-data; name=\"pic\"; filename=\""
            .. r.multipart.file_name
            .. "\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            .. r.multipart.file_text .. "\r\n--" .. boundary .. "--\r\n"

        state.body = table.concat(parts)
    end

    return {
        security = {
            risk = case.initial_risk or 0,
            signals = {},
            client_ip = "192.0.2.10",
        },
    }
end

-- =============================================================================
-- 9. TEST EXECUTION & SECURITY ASSERTIONS
-- =============================================================================

local passed, failed, probes, coverage = 0, 0, 0, 0
local tn, fp, tp, fn, errors, contract_fail = 0, 0, 0, 0, 0, 0

print("ASG WAF detector baseline | " .. corpus.corpus_id)
print("ID GROUP CATEGORY RESULT SQLI XSS BLOCK RISK SIGNALS BODY_READS LOG_CALLS")

for _, case in ipairs(corpus.cases) do
    local prepared, ctx = pcall(prepare, case)

    if not prepared then
        fatal("fixture_prepare_" .. case.id)
    end

    local ran, err = pcall(waf.run, ctx)
    local s = ctx.security

    local valid = type(s) == "table"
        and type(s.signals) == "table"
        and type(s.risk) == "number"
        and s.risk == s.risk
        and s.risk >= 0
        and s.risk <= 100

    local result
    local detected = false
    local sqli, xss, block = false, false, false
    local risk, signal_count = "NA", "NA"

    if valid then
        sqli = s.waf_sqli == true
        xss = s.waf_xss == true
        block = s.block == true
        detected = sqli or xss
        risk = string.format("%.1f", s.risk)
        signal_count = tostring(#s.signals)
    end

    local r = case.request
    local body_missing = attack_only
        and (r.form or r.json or r.raw)
        and state.body_reads == 0

    if not ran or state.exit_status or not valid or body_missing then
        if attack_only then
            local stats = attack_stats[case.expected_class]
            stats.errors = stats.errors + 1
        end

        errors = errors + 1
        failed = failed + 1
        result = state.exit_status and "UNEXPECTED_EXIT" or "ERROR"
    elseif case.group == "benign_gate" then
        if detected then
            fp = fp + 1
        else
            tn = tn + 1
        end

        local r = case.request
        local body_observed = not (r.form or r.json or r.raw) or state.body_reads > 0

        local clean = not detected
            and not block
            and s.risk == (case.initial_risk or 0)
            and #s.signals == 0
            and body_observed

        if clean then
            passed = passed + 1
            result = "PASS_TN"
        else
            failed = failed + 1
            result = detected and "FAIL_FP" or "FAIL_STATE"

            if not detected then
                contract_fail = contract_fail + 1
            end
        end
    elseif case.group == "positive_control" then
        local expected = case.expected_class == "sqli" and sqli
            or case.expected_class == "xss" and xss

        if detected then
            tp = tp + 1
        else
            fn = fn + 1
        end

        if attack_only then
            local stats = attack_stats[case.expected_class]

            if expected then
                stats.matched = stats.matched + 1
            elseif detected then
                stats.wrong_class = stats.wrong_class + 1
            else
                stats.no_match = stats.no_match + 1
            end
        end

        local expected_signal = "waf_" .. case.expected_class
        local found_signal = false

        for _, signal in ipairs(s.signals) do
            if signal == expected_signal then
                found_signal = true
            end
        end

        if expected and block and s.risk >= 80 and found_signal then
            passed = passed + 1
            result = "PASS_CONTROL"
        else
            failed = failed + 1
            result = "FAIL_CONTROL"
            contract_fail = contract_fail + 1
        end
    elseif case.group == "policy_probe" then
        probes = probes + 1
        result = detected and "PROBE_MATCH" or "PROBE_NO_MATCH"
    else
        coverage = coverage + 1
        result = detected and "COVERAGE_MATCH" or "COVERAGE_NO_MATCH"
    end

    print(table.concat({
        case.id,
        case.group,
        case.category,
        result,
        tostring(sqli),
        tostring(xss),
        tostring(block),
        risk,
        signal_count,
        tostring(state.body_reads),
        tostring(state.log_calls),
    }, " "))
end

-- =============================================================================
-- 10. REGRESSION SUMMARY
-- =============================================================================

local function ratio(n, d)
    return d > 0 and string.format("%.2f%%", 100 * n / d) or "NA"
end

print(string.format(
    "CORPUS total=%d benign_gate=%d positive_control=%d policy_probe=%d coverage_only=%d",
    #corpus.cases,
    counts.benign_gate,
    counts.positive_control,
    counts.policy_probe,
    counts.coverage_only
))

if attack_only then
    print(string.format(
        "ATTACK TP=%d FN=%d classified=%d/%d recall_classified=%s",
        tp, fn, tp + fn, counts.positive_control, ratio(tp, tp + fn)
    ))

    for _, family in ipairs({ "sqli", "xss" }) do
        local stats = attack_stats[family]
        local classified = stats.matched + stats.wrong_class + stats.no_match

        print(string.format(
            "CLASS %s total=%d matched=%d wrong_class=%d no_match=%d errors=%d recall_classified=%s",
            family,
            stats.total,
            stats.matched,
            stats.wrong_class,
            stats.no_match,
            stats.errors,
            ratio(stats.matched, classified)
        ))
    end
else
    print(string.format(
        "BENIGN TN=%d FP=%d FPR_classified=%s classified=%d/%d",
        tn, fp, ratio(fp, tn + fp), tn + fp, counts.benign_gate
    ))

    print(string.format(
        "SMOKE TP=%d FN=%d classified=%d/%d (not attack corpus recall)",
        tp, fn, tp + fn, counts.positive_control
    ))
end

print(string.format(
    "DIAGNOSTICS policy=%d coverage=%d errors=%d state_or_control_fail=%d",
    probes, coverage, errors, contract_fail
))

print(string.format("%d passed, %d failed", passed, failed))

if failed > 0 then
    os.exit(1)
end
