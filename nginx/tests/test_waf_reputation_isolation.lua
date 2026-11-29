-- Request-scoped WAF reputation contract. No network, Redis, or live enforcement.
-- Run with LuaJIT and pass the actual risk_engine.lua source path.
local source = assert(arg[1], "risk_engine.lua path required")
local passed, failed = 0, 0
local redis_calls, alerts = 0, 0
local peer = "192.0.2.25"

local config = {
    RISK_LIMIT_THRESHOLD = "50",
    RISK_BLOCK_THRESHOLD = "80",
    RISK_DECAY_ENABLED = "true",
    RISK_DECAY_FACTOR = "0.1",
}

local original_getenv = os.getenv
os.getenv = function(name)
    return config[name] or original_getenv(name)
end

_G.ngx = {
    INFO = 1,
    WARN = 2,
    ERR = 3,
    null = {},
    var = { remote_addr = peer },
    log = function() end,
    now = function() return 1000 end,
}

-- Return unavailable deliberately. A WAF-scoped request must not attempt
-- reputation access at all, even if Redis is unavailable.
package.loaded.redis_helper = {
    get_redis = function(db)
        assert(db == 0, "unexpected Redis database")
        redis_calls = redis_calls + 1
        return nil, "synthetic unavailable"
    end,
}

package.loaded.telegram_alert = {
    send = function()
        alerts = alerts + 1
    end,
}

local engine = assert(loadfile(source))()

local function case(id, description, fn)
    redis_calls, alerts = 0, 0
    ngx.var = { remote_addr = peer }

    local ok, err = pcall(fn)

    if ok then
        passed = passed + 1
        print("PASS " .. id .. " " .. description)
    else
        failed = failed + 1
        print("FAIL " .. id .. " " .. description .. ": " .. tostring(err))
    end
end

local function request(flags, signals, risk)
    local security = {
        client_ip = peer,
        risk = risk,
        signals = signals,
    }

    for key, value in pairs(flags) do
        security[key] = value
    end

    local ctx = { security = security }
    engine.run(ctx)
    return security
end

local function assert_request_block(security, expected_score)
    assert(security.block == true, "request block lost")
    assert(security.risk_action == "block", "unexpected request action")
    assert(security.risk_final == expected_score, "unexpected final risk")
    assert(ngx.var.log_security_block == "block", "incorrect log action")
    assert(tonumber(ngx.var.log_risk_score) == expected_score, "incorrect logged score")
    assert(redis_calls == 0, "WAF request attempted reputation access")
    assert(not security.redis_risk_fail, "WAF request incorrectly marked Redis failure")
    assert(alerts == 0, "persistent-reputation alert path executed")
end


-- =============================================================================
-- WAF REQUEST ISOLATION
-- =============================================================================

case("REP-01", "SQLi blocks without reputation access", function()
    local s = request({ waf_sqli = true, block = true }, { "waf_sqli" }, 80)
    assert_request_block(s, 100)
end)

case("REP-02", "XSS blocks without reputation access", function()
    local s = request({ waf_xss = true, block = true }, { "waf_xss" }, 80)
    assert_request_block(s, 100)
end)

case("REP-03", "mixed WAF and scanner request remains request-scoped", function()
    local s = request(
        { waf_sqli = true, bad_bot_scanner = true, block = true },
        { "waf_sqli", "bad_bot_scanner" },
        80
    )
    assert_request_block(s, 100)
end)

case("REP-04", "WAF denial cannot become rate-only mitigation", function()
    local s = request(
        { waf_xss = true, rate_limit_hard = true, block = true },
        { "waf_xss", "rate_limit_hard" },
        80
    )
    assert_request_block(s, 100)
    assert(not s.rate_only_limited, "WAF incorrectly treated as rate-only")
end)

case("REP-05", "WAF flag preserves hard denial even below thresholds", function()
    local s = request({ waf_sqli = true }, { "waf_sqli" }, 0)
    assert_request_block(s, 25)
end)

case("REP-06", "WAF match wins over stale rate-only decision", function()
    local s = request(
        { waf_xss = true, block = true, rate_only_limited = true, risk_action = "limit" },
        { "waf_xss" },
        80
    )
    assert_request_block(s, 100)
    assert(not s.rate_only_limited, "stale rate-only state not cleared")
end)

case("REP-07", "repeated WAF matches and subsequent clean request stay isolated", function()
    for _ = 1, 8 do
        local s = request({ waf_xss = true, block = true }, { "waf_xss" }, 80)
        assert_request_block(s, 100)
    end

    local clean = request({}, {}, 0)
    assert(clean.risk_action == "pass", "clean request was denied")
    assert(redis_calls == 0, "unexpected reputation access")
end)

case("REP-08", "scanner-only retains reputation access and Redis fallback", function()
    local s = request({ bad_bot_scanner = true }, { "bad_bot_scanner" }, 20)
    assert(redis_calls == 1, "scanner reputation path changed")
    assert(s.redis_risk_fail == true, "scanner Redis fallback missing")
    assert(s.risk_final == 30, "scanner risk score changed")
    assert(s.risk_action == "pass", "unexpected scanner fallback action")
end)

os.getenv = original_getenv
print(string.format("WAF reputation isolation: %d passed, %d failed", passed, failed))
if failed > 0 then
    os.exit(1)
end
