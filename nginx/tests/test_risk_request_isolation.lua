-- P0.9.1.4 focused unit suite. Synthetic contexts only; no network or Redis.
-- Usage: luajit test_risk_request_isolation.lua /path/to/risk_engine.lua

local source = assert(arg[1], "risk_engine.lua path required")
local attempted_imports = 0
local old_require = require
local old_getenv = os.getenv
local env = {}

-- Trap even attempted use, including a caught import failure.
_G.require = function(name)
    attempted_imports = attempted_imports + 1
    error("unexpected external dependency: " .. tostring(name))
end

_G.ngx = {
    WARN = 4,
    var = {},
    log = function() end,
}

os.getenv = function(name)
    return env[name]
end

local engine = assert(loadfile(source))()
assert(type(engine.run) == "function", "missing Risk Engine run()")
local passed, failed = 0, 0

local function fresh(fields)
    local security = { risk = 0, signals = {}, block = false }
    for key, value in pairs(fields or {}) do security[key] = value end
    ngx.var = {}
    return { security = security }
end

local function run(fields, action)
    local ctx = fresh(fields)
    engine.run(ctx)
    local s = ctx.security
    assert(s.risk_action == action, "unexpected action: " .. tostring(s.risk_action))
    assert(type(s.risk_final) == "number" and s.risk_final >= 0 and s.risk_final <= 100,
        "score outside bounds")
    assert(ngx.var.log_security_block == action, "log action mismatch")
    assert(math.abs(tonumber(ngx.var.log_risk_score) - s.risk_final) < 0.051,
        "log score mismatch")
    assert(attempted_imports == 0, "external dependency accessed")
    return s
end

local function case(id, name, fn)
    env = {}
    local ok, err = pcall(fn)
    if ok then
        passed = passed + 1
        print("PASS " .. id .. " " .. name)
    else
        failed = failed + 1
        print("FAIL " .. id .. " " .. name .. ": " .. tostring(err))
    end
end

case("ISO-01", "clean request passes without external dependency", function()
    assert(run({}, "pass").risk_final == 0)
end)

case("ISO-02", "existing denial is preserved", function()
    local s = run({ block = true }, "block")
    assert(s.block == true)
end)

case("ISO-03", "WAF denial survives low score", function()
    local s = run({ waf_sqli = true }, "block")
    assert(s.block == true and s.rate_only_limited == false)
end)

case("ISO-04", "WAF denial survives mixed mitigation state", function()
    local s = run({ waf_xss = true, block = true, rate_only_limited = true,
        risk_action = "limit" }, "block")
    assert(s.block == true and s.rate_only_limited == false)
end)

case("ISO-05", "JWT denial remains enforced", function()
    assert(run({ jwt_missing = true }, "block").block == true)
    assert(run({ jwt_invalid = true, block = true }, "block").block == true)
end)

case("ISO-06", "active blacklist denial remains enforced", function()
    assert(run({ ip_blacklisted = true, block = true }, "block").block == true)
end)

case("ISO-07", "rate controls retain request mitigation", function()
    for _, flag in ipairs({ "rate_limit_hard", "rate_limit_burst", "redis_rate_exceeded" }) do
        local s = run({ [flag] = true, block = true }, "limit")
        assert(s.rate_only_limited == true and s.block == true)
    end
end)

case("ISO-08", "headless policy retains request-scoped mitigation", function()
    run({ bad_bot_headless = true }, "limit")
    run({ bad_bot_headless = true, block = true }, "block")
end)

case("ISO-09", "scanner denial independent of time or previous requests", function()
    local fields = { bad_bot_scanner = true, block = true, risk = 100 }
    local first = run(fields, "block").risk_final
    for _ = 1, 4 do
        assert(run(fields, "block").risk_final == first)
    end
end)

case("ISO-10", "separate clean contexts inherit no penalty", function()
    run({ client_ip = "192.0.2.10", bad_bot_scanner = true,
        block = true, risk = 100 }, "block")
    assert(run({ client_ip = "192.0.2.10" }, "pass").risk_final == 0)
end)

case("ISO-11", "detector points survive repeated or suffixed signals unchanged", function()
    for signal, points in pairs({
        xff_spoof = 20, xff_malformed = 30, xff_private_chain = 15,
        xff_private_client = 15, bad_bot_headless = 60, dev_tool = 10,
        empty_ua = 5, ua_unknown = 5, geo_block = 30, jwt_replay = 15,
        jwt_alg_attack = 80, waf_sqli = 80, waf_xss = 80,
    }) do
        local s = run({ risk = points, signals = { signal, signal .. ":test" } }, "pass")
        assert(s.risk_final == points, signal)
    end
    for _, points in ipairs({49, 79}) do
        local s = run({ risk = points, bad_bot_scanner = true,
            signals = { "bad_bot_scanner:test" } }, points == 49 and "pass" or "limit")
        assert(s.risk_final == points)
    end
end)

case("ISO-12", "rate points count once and Geo owns its rate interaction", function()
    local a = run({ risk = 50, signals = { "geo_block:test", "rate_limit_hard" } }, "pass")
    local b = run({ risk = 50, signals = { "rate_limit_hard", "rate_limit_hard", "geo_block:test" } }, "pass")
    assert(a.risk_final == 65 and b.risk_final == 65)
end)

case("ISO-13", "invalid numeric inputs do not produce valid scores", function()
    for _, value in ipairs({ 0 / 0, math.huge, -math.huge, -1, "bad" }) do
        local ctx = fresh({ risk = value })
        assert(not pcall(engine.run, ctx), "invalid score accepted")
        assert(ctx.security.risk_final == nil, "invalid input published score")
    end
end)

case("ISO-14", "malformed signal fails rather than inventing evidence", function()
    local ctx = fresh({ signals = { false } })
    assert(not pcall(engine.run, ctx))
    assert(ctx.security.risk_final == nil)
end)

case("ISO-15", "invalid thresholds do not weaken existing denial", function()
    env.RISK_LIMIT_THRESHOLD = "invalid"
    env.RISK_BLOCK_THRESHOLD = "invalid"
    assert(run({ bad_bot_scanner = true, block = true, risk = 100 }, "block").block)
end)

case("ISO-16", "legacy decay config cannot affect request risk", function()
    local fields = { bad_bot_scanner = true, block = true, risk = 100 }
    env.RISK_DECAY_ENABLED = "true"
    local a = run(fields, "block").risk_final
    env.RISK_DECAY_ENABLED = "false"
    local b = run(fields, "block").risk_final
    assert(a == b)
end)

case("ISO-17", "explicit denial cannot be downgraded", function()
    local s = run({ risk_action = "block", rate_limit_hard = true,
        rate_only_limited = true }, "block")
    assert(s.block == true and s.rate_only_limited == false)
end)

case("ISO-18", "legacy contextual and login observations are not persistent penalties", function()
    for _ = 1, 5 do
        run({ signals = { "empty_ua", "brute_force_attack" } }, "pass")
    end
end)

case("ISO-19", "module imports no external dependency", function()
    assert(attempted_imports == 0)
end)

case("ISO-20", "raw additive points saturate without discarding prior decisions", function()
    assert(run({ risk = 150, block = true }, "block").risk_final == 100)
    assert(run({ risk = 150, block = true, rate_limit_hard = true }, "limit").risk_final == 100)
end)

_G.require = old_require
os.getenv = old_getenv
print(string.format("P0914_ISOLATION %d passed, %d failed", passed, failed))
if failed ~= 0 then os.exit(1) end
