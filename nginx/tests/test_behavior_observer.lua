-- =============================================================================
-- Behavioral observation contract, pure Lua with mocked request and metrics.
-- =============================================================================

local source = arg[1] or "nginx/lua/behavior_observer.lua"
local observer = assert(loadfile(source))()
local passed, failed = 0, 0
local values, messages, fail_metric, method
local registry = {}

function registry:counter(name, _, labels)
    return {
        inc = function(_, amount, values_for_labels)
            assert(#labels == #values_for_labels)
            if fail_metric == name then
                error("synthetic_private_exception")
            end
            local key = name .. ":" .. table.concat(values_for_labels, ":")
            values[key] = (values[key] or 0) + amount
        end,
    }
end

local function reset()
    values, messages, fail_metric, method = {}, {}, nil, "GET"
    _G.ngx = {
        ERR = 3,
        ctx = {},
        status = 200,
        var = { status = "200", request_length = "256", upstream_status = "200" },
        req = { start_time = function() return 100 end, get_method = function() return method end },
        log = function(_, ...) messages[#messages + 1] = table.concat({ ... }) end,
    }
    assert(observer.init(registry))
end

local function count(suffix, labels)
    return values["nginx_behavior_" .. suffix .. "_total:" .. labels] or 0
end

local function case(name, callback)
    reset()
    local ok, err = pcall(callback)
    if ok then
        passed = passed + 1
        print("PASS " .. name)
    else
        failed = failed + 1
        print("FAIL " .. name .. ": " .. tostring(err))
    end
end

case("all six pipelines observed without log dependency", function()
    for _, route in ipairs({ "main", "admin", "login", "dologin", "static", "media" }) do
        ngx.ctx = {}
        observer.start(route)
        observer.finish()
        assert(count("arrivals", route) == 1)
        assert(count("completions", route .. ":2xx") == 1)
        assert(count("request_bytes", route) == 256)
        assert(count("size_samples", route) == 1)
    end
end)

case("native request with no pipeline entry ignored", function()
    observer.finish()
    assert(next(values) == nil)
end)

case("subrequests ignored", function()
    ngx.is_subrequest = true
    observer.start("main")
    observer.finish()
    assert(next(values) == nil)
end)

case("one arrival and completion per request context", function()
    observer.start("static")
    observer.start("media")
    observer.finish()
    observer.finish()
    assert(count("arrivals", "static") == 1)
    assert(count("arrivals", "media") == 0)
    assert(count("completions", "static:2xx") == 1)
end)

case("raw route rejected without reflecting it", function()
    observer.start("synthetic_private_path")
    assert(count("observation_errors", "arrival") == 1)
    assert(not table.concat(messages):find("synthetic_private_path", 1, true))
end)

case("early inspection rejection contributes a completion", function()
    observer.start("main")
    ngx.var.status = "413"
    observer.finish()
    assert(count("completions", "main:4xx") == 1)
end)

case("5xx and 499 use outcome classes, not attack labels", function()
    observer.start("admin")
    ngx.var.status = "503"
    observer.finish()
    ngx.ctx = {}
    observer.start("admin")
    ngx.var.status = "499"
    observer.finish()
    assert(count("completions", "admin:5xx") == 1)
    assert(count("completions", "admin:4xx") == 1)
end)

case("invalid status is explicit unknown", function()
    observer.start("main")
    ngx.var.status = "synthetic_private_status"
    observer.finish()
    assert(count("completions", "main:unknown") == 1)
    assert(count("observation_errors", "status") == 1)
end)

case("invalid request size does not fabricate a zero sample", function()
    for _, value in ipairs({ "-1", "0", "1.5", "nan", "1e100", "unknown" }) do
        ngx.ctx = {}
        observer.start("main")
        ngx.var.request_length = value
        observer.finish()
    end
    assert(count("size_samples", "main") == 0)
    assert(count("request_bytes", "main") == 0)
    assert(count("observation_errors", "size_invalid") == 6)
end)

local function login_setup(admitted)
    method = "POST"
    observer.start("dologin")
    ngx.ctx.security = { gateway_access_passed = admitted }
    ngx.status = 302
    ngx.var.status = "302"
    ngx.var.upstream_status = "302"
end

case("confirmed sync-v3 failed login counted", function()
    login_setup(true)
    observer.record_login("failed", "sync-v3")
    observer.finish()
    assert(count("login_outcomes", "sync_v3_failure") == 1)
end)

case("confirmed sync-v3 success distinct", function()
    login_setup(true)
    observer.record_login("success", "sync-v3")
    observer.finish()
    assert(count("login_outcomes", "sync_v3_success") == 1)
end)

case("CSRF or absent accounting header not a failed login", function()
    login_setup(true)
    ngx.var.status = "403"
    observer.record_login(nil, nil)
    observer.finish()
    assert(count("login_outcomes", "unknown") == 1)
    assert(count("login_outcomes", "sync_v3_failure") == 0)
end)

case("gateway rejection not an authentication attempt", function()
    login_setup(false)
    observer.record_login("failed", "sync-v3")
    observer.finish()
    assert(count("login_outcomes", "not_admitted") == 1)
    assert(count("login_outcomes", "sync_v3_failure") == 0)
end)

case("legacy and ambiguous upstream outcomes remain unknown", function()
    for _, mode in ipairs({ "sync-v2", "legacy" }) do
        ngx.ctx = {}
        login_setup(true)
        observer.record_login("failed", mode)
        observer.finish()
    end
    ngx.ctx = {}
    login_setup(true)
    ngx.var.upstream_status = "502, 302"
    observer.record_login("failed", "sync-v3")
    observer.finish()
    assert(count("login_outcomes", "unknown") == 3)
    assert(count("login_outcomes", "sync_v3_failure") == 0)
end)

case("GET login outcome is never counted", function()
    observer.start("dologin")
    ngx.ctx.security = { gateway_access_passed = true }
    observer.record_login("failed", "sync-v3")
    observer.finish()
    assert(count("login_outcomes", "sync_v3_failure") == 0)
    assert(count("login_outcomes", "unknown") == 0)
end)

case("metric failure does not alter enforcement or export exceptions", function()
    fail_metric = "nginx_behavior_arrivals_total"
    observer.start("main")
    assert(count("observation_errors", "arrival") == 1)
    assert(ngx.ctx.security == nil)
    assert(not table.concat(messages):find("synthetic_private_exception", 1, true))
    observer.finish()
    assert(count("completions", "main:2xx") == 1)
end)

case("partial size publication cannot count a failed byte sample", function()
    observer.start("main")
    fail_metric = "nginx_behavior_request_bytes_total"
    observer.finish()
    assert(count("size_samples", "main") == 0)
    assert(count("observation_errors", "size_bytes") == 1)
end)

case("init failure leaves observer safely disabled", function()
    assert(not observer.init({ counter = function() error("synthetic_private_exception") end }))
    observer.start("main")
    observer.finish()
    assert(next(values) == nil)
    assert(not table.concat(messages):find("synthetic_private_exception", 1, true))
end)

case("missing security context is unknown, not verified denial", function()
    method = "POST"
    observer.start("dologin")
    observer.finish()
    assert(count("login_outcomes", "unknown") == 1)
    assert(count("login_outcomes", "not_admitted") == 0)
end)

case("missing metric object disables observation", function()
    assert(not observer.init({ counter = function() return nil end }))
    observer.start("main")
    observer.finish()
    assert(next(values) == nil)
end)

case("invalid arrival time marks coverage failure", function()
    ngx.req.start_time = function() return 0 / 0 end
    observer.start("main")
    observer.finish()
    assert(count("arrivals", "main") == 0)
    assert(count("observation_errors", "arrival") == 1)
end)

print(string.format("Behavior observer tests: %d passed, %d failed, %d total", passed, failed, passed + failed))
os.exit(failed == 0 and 0 or 1)
