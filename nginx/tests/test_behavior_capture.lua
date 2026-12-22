-- Deterministic fixtures only. The fake token provider is NOT a runtime cryptographic provider.
local capture_source = arg[1] or "nginx/lua/behavior_capture.lua"
local observer_source = arg[2] or "nginx/lua/behavior_observer.lua"
local capture_module = assert(loadfile(capture_source))()
local A, B, P, U = string.rep("a", 32), string.rep("b", 32), string.rep("c", 32), string.rep("d", 32)
local generation = string.rep("e", 32)
local passed, failed = 0, 0
local now, counts, messages, method, calls

local function tokenize(domain, value)
    calls[#calls + 1] = { domain, value }
    if domain == "group" then
        return value == "192.0.2.1" and A or B
    end
    return domain == "path" and P or U
end

local function setup(overrides, attach)
    now, counts, messages, method, calls = 100, {}, {}, "GET", {}
    local options = {
        generation = generation,
        tokenize = tokenize,
        groups = { A, B },
        start_ms = 100000,
        duration_ms = 300000,
        max_events = 16,
        max_per_group = 8,
    }
    for key, value in pairs(overrides or {}) do
        options[key] = value
    end
    local capture = capture_module.new(options)
    local observer = assert(loadfile(observer_source))()
    _G.ngx = {
        ERR = 3,
        ctx = {},
        status = 200,
        var = {
            remote_addr = "192.0.2.1",
            uri = "/synthetic/path",
            request_uri = "/synthetic/path?private_fixture=1",
            http_x_forwarded_for = "192.0.2.2",
            http_user_agent = "synthetic-agent",
            status = "200",
            upstream_status = "200",
            request_length = "256",
        },
        req = {
            start_time = function() return now - 1 end,
            get_method = function() return method end,
        },
        now = function() return now end,
        log = function(_, ...) messages[#messages + 1] = table.concat({ ... }) end,
    }
    local registry = {}
    function registry:counter(name)
        return {
            inc = function(_, amount, labels)
                local key = name .. ":" .. table.concat(labels, ":")
                counts[key] = (counts[key] or 0) + amount
            end,
        }
    end
    assert(observer.init(registry))
    if attach ~= false then
        assert(observer.attach_capture(capture))
    end
    return capture, observer
end

local function request(observer, route)
    observer.start(route or "main")
    now = now + 1
    observer.finish()
end

local function case(name, callback)
    local ok, err = pcall(callback)
    if ok then
        passed = passed + 1
        print("PASS " .. name)
    else
        failed = failed + 1
        print("FAIL " .. name .. ": " .. tostring(err))
    end
end

case("disabled capture preserves aggregate observation", function()
    local c, o = setup(nil, false)
    request(o)
    assert(#c.events == 0 and #calls == 0)
    assert(counts["nginx_behavior_arrivals_total:main"] == 1)
    assert(counts["nginx_behavior_completions_total:main:2xx"] == 1)
end)

case("arrival and completion have separate time and correlation", function()
    local c, o = setup()
    request(o)
    local a, b = c.events[1], c.events[2]
    assert(a.kind == "arrival" and a.at_ms == 100000 and a.sequence == 1)
    assert(b.kind == "completion" and b.at_ms == 101000 and b.sequence == 2)
    assert(b.arrival_sequence == 1 and a.group == A and b.group == A)
    assert(b.status == 200 and b.request_bytes == 256 and b.login_outcome == "not_applicable")
    assert(c:close())
end)

case("trusted peer and normalized path only", function()
    local c, o = setup()
    request(o)
    assert(#calls == 3)
    assert(calls[1][1] == "group" and calls[1][2] == ngx.var.remote_addr)
    assert(calls[2][1] == "path" and calls[2][2] == ngx.var.uri)
    assert(calls[3][1] == "ua" and calls[3][2] == ngx.var.http_user_agent)
    local a = c.events[1]
    assert(a.group == A and a.uri_token == P and a.ua_token == U)
    local allowed = { kind = true, at_ms = true, sequence = true, group = true,
        uri_token = true, ua_token = true }
    for key in pairs(a) do
        assert(allowed[key])
    end
end)

case("separate peer groups", function()
    local c, o = setup()
    request(o)
    ngx.ctx = {}
    ngx.var.remote_addr = "192.0.2.2"
    request(o)
    assert(c.events[1].group == A and c.events[3].group == B)
end)

case("no duplicate context or subrequest observation", function()
    local c, o = setup()
    o.start("main")
    o.start("static")
    o.finish()
    o.finish()
    ngx.ctx = {}
    ngx.is_subrequest = true
    request(o)
    assert(#c.events == 2 and c.pending_count == 0)
end)

case("missing or overlong tokens remain missing", function()
    local c, o = setup()
    ngx.var.uri = string.rep("x", 4097)
    ngx.var.http_user_agent = nil
    request(o)
    assert(#calls == 1 and c.events[1].uri_token == nil and c.events[1].ua_token == nil)
    assert(c:close())
end)

case("unknown status and size remain missing", function()
    local c, o = setup()
    ngx.var.status, ngx.var.request_length = "unknown", "0"
    request(o)
    assert(c.events[2].status == nil and c.events[2].request_bytes == nil)
    assert(c:close())
end)

case("trusted login outcome reused from observer", function()
    local c, o = setup()
    method = "POST"
    o.start("dologin")
    ngx.ctx.security = { gateway_access_passed = true }
    o.record_login("failed", "sync-v3")
    o.finish()
    assert(c.events[2].login_outcome == "sync_v3_failure")
end)

case("denied request is not authentication failure", function()
    local c, o = setup()
    method = "POST"
    o.start("dologin")
    ngx.ctx.security = { gateway_access_passed = false }
    ngx.var.status = "403"
    o.record_login("failed", "sync-v3")
    o.finish()
    assert(c.events[2].login_outcome == "not_admitted")
end)

case("unverified peer quarantines without affecting metrics", function()
    local c, o = setup({ groups = { B } })
    request(o)
    assert(c.failure == "unverified_group" and #c.events == 0)
    assert(counts["nginx_behavior_arrivals_total:main"] == 1)
    assert(counts["nginx_behavior_completions_total:main:2xx"] == 1)
end)

case("token exception is contained and private", function()
    local c, o = setup({ tokenize = function() error("private-fixture") end })
    request(o)
    assert(c.failure == "token_provider" and #c.events == 0)
    assert(counts["nginx_behavior_completions_total:main:2xx"] == 1)
    assert(not table.concat(messages):find("private-fixture", 1, true))
end)

case("capacity is bounded and failure sticky", function()
    local c, o = setup({ max_events = 2, max_per_group = 2 })
    request(o)
    ngx.ctx = {}
    request(o)
    assert(#c.events == 2 and c.failure == "capacity" and not c:close())
end)

case("capture expiry and clock regression quarantine", function()
    local c, o = setup({ duration_ms = 500 })
    request(o)
    assert(c.failure == "capture_time")
    c, o = setup()
    o.start("main")
    now = now - 1
    o.finish()
    assert(c.failure == "capture_time")
end)

case("unreconciled and duplicate completion cannot close cleanly", function()
    local c, o = setup()
    o.start("main")
    assert(not c:close() and c.failure == "unreconciled_arrivals")
    c, o = setup()
    request(o)
    assert(not c:completion(101000, A, 1, 200, 1, "not_applicable"))
    assert(c.failure == "invalid_correlation")
end)

case("unexpected sink exception is contained", function()
    local c, o = setup(nil, false)
    c.arrival = function() error("private-fixture") end
    assert(o.attach_capture(c))
    request(o)
    assert(c.failure == "observation_loss")
    assert(counts["nginx_behavior_completions_total:main:2xx"] == 1)
    assert(not table.concat(messages):find("private-fixture", 1, true))
end)

print(string.format("Behavior capture: %d passed, %d failed", passed, failed))
if failed > 0 then
    os.exit(1)
end
