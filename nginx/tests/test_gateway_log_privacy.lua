-- Verify explicit XFF and User-Agent module logs contain no raw identifiers.
-- Usage: luajit test_gateway_log_privacy.lua /asg/lua
-- All request operations, cache and cryptography are mocked. No network.
-- Nginx-generated error context and other logging sinks are out of scope.

local source_dir = (arg and arg[1]) or "nginx/lua"
package.path = source_dir .. "/?.lua;" .. package.path

local peer = "192.0.2.41"
local tcp_peer = "198.51.100.42"
local claimed = "203.0.113.43"
local private_peer = "172.20.0.44"
local marker = "ASG_PRIVACY_CANARY_7F31"
local logs, headers, cache = {}, {}, {}

ngx = {
    WARN = 4,
    INFO = 6,
    ERR = 3,
    var = {},
    req = {
        set_header = function(name, value)
            headers[name] = value
        end,
        clear_header = function(name)
            headers[name] = nil
        end,
    },
    shared = {
        ua_cache = {
            get = function(_, key)
                return cache[key]
            end,
            set = function(_, key, value)
                cache[key] = value
                return true
            end,
        },
    },
    log = function(_, ...)
        local parts = {}
        for index = 1, select("#", ...) do
            parts[index] = tostring(select(index, ...))
        end
        logs[#logs + 1] = table.concat(parts)
    end,
}

-- Deterministic test double: distinct UA inputs remain distinct cache keys.
-- This is deliberately NOT a cryptographic implementation.
package.loaded["resty.sha256"] = {
    new = function()
        return {
            update = function(self, value)
                self.value = value
            end,
            final = function(self)
                return self.value
            end,
        }
    end,
}
package.loaded["resty.string"] = {
    to_hex = function(value)
        return value
    end,
}

local xff = assert(loadfile(source_dir .. "/xff_guard.lua"))()
local bot = assert(loadfile(source_dir .. "/bad_bot.lua"))()
local passed, failed = 0, 0

local function check(condition, message)
    assert(condition, message)
end

local function reset(ip, header, ua, preserve_cache)
    logs, headers = {}, {}
    if not preserve_cache then
        cache = {}
    end
    ngx.var = {
        remote_addr = ip,
        realip_remote_addr = tcp_peer,
        http_x_forwarded_for = header,
        http_user_agent = ua,
    }
    headers["X-Forwarded-For"] = header
    headers["X-Real-IP"] = claimed
    return { security = { risk = 0, signals = {} } }
end

local function verify_logs(prefix, expected_count)
    check(#logs == expected_count, "unexpected explicit log count")
    for _, message in ipairs(logs) do
        check(message:find(prefix, 1, true) == 1, "unexpected log category")
        for _, forbidden in ipairs({ peer, tcp_peer, claimed, private_peer, marker }) do
            -- Do not print the offending log or canary on failure.
            check(not message:find(forbidden, 1, true), "raw metadata present in explicit log")
        end
    end
end

local function verify_state(ctx, risk, blocked, signals)
    check(ctx.security.risk == risk, "risk changed")
    check((ctx.security.block == true) == blocked, "block decision changed")
    check(#ctx.security.signals == #signals, "signal count changed")
    for index, value in ipairs(signals) do
        check(ctx.security.signals[index] == value, "signal changed")
    end
end

local function case(name, fn)
    local ok, err = pcall(fn)
    if ok then
        passed = passed + 1
        print("PASS " .. name)
    else
        failed = failed + 1
        print("FAIL " .. name .. ": " .. tostring(err))
    end
end

-- =============================================================================
-- XFF LOGGING AND ENFORCEMENT
-- =============================================================================

case("PRIV-01 malformed XFF removed without raw logging", function()
    local ctx = reset(peer, marker)
    xff.run(ctx)
    verify_state(ctx, 30, false, { "xff_malformed" })
    check(headers["X-Forwarded-For"] == nil, "malformed XFF was not removed")
    check(headers["X-Real-IP"] == peer, "trusted X-Real-IP changed")
    verify_logs("[XFF]", 2)
end)

case("PRIV-02 mixed XFF sanitized without raw logging", function()
    local ctx = reset(peer, claimed .. ", " .. private_peer .. ", " .. marker)
    xff.run(ctx)
    verify_state(ctx, 65, false, { "xff_spoof", "xff_malformed", "xff_private_chain" })
    check(headers["X-Forwarded-For"] == claimed .. ", " .. private_peer, "sanitized XFF changed")
    check(ctx.security.client_ip == peer, "trusted client IP changed")
    verify_logs("[XFF]", 4)
end)

case("PRIV-03 overlong XFF chain still blocks", function()
    local parts = {}
    for index = 1, 11 do
        parts[index] = claimed
    end
    local ctx = reset(peer, table.concat(parts, ", "))
    xff.run(ctx)
    verify_state(ctx, 100, true, { "xff_chain_abuse" })
    verify_logs("[XFF]", 1)
end)

case("PRIV-04 private peer remains contextual", function()
    local ctx = reset(private_peer)
    xff.run(ctx)
    verify_state(ctx, 15, false, { "xff_private_client" })
    verify_logs("[XFF]", 1)
end)

-- =============================================================================
-- USER-AGENT LOGGING AND CLASSIFICATION
-- =============================================================================

case("PRIV-05 empty UA remains contextual", function()
    local ctx = reset(peer)
    bot.run(ctx)
    verify_state(ctx, 20, false, { "empty_ua" })
    verify_logs("[BAD_BOT]", 1)
end)

case("PRIV-06 scanner UA still blocks", function()
    local ctx = reset(peer, nil, "sqlmap/1.0 " .. marker)
    bot.run(ctx)
    verify_state(ctx, 100, true, { "bad_bot_scanner:sqlmap" })
    verify_logs("[BAD_BOT]", 1)
end)

case("PRIV-07 cached scanner still blocks", function()
    local ua = "sqlmap/1.0 " .. marker
    local first = reset(peer, nil, ua)
    bot.run(first)
    verify_state(first, 100, true, { "bad_bot_scanner:sqlmap" })
    check(cache["ua:" .. ua:lower()] == "scanner:sqlmap", "scanner cache not populated")
    local second = reset(peer, nil, ua, true)
    bot.run(second)
    verify_state(second, 100, true, { "bad_bot_scanner:sqlmap" })
    verify_logs("[BAD_BOT]", 1)
end)

case("PRIV-08 headless UA still classified", function()
    local ctx = reset(peer, nil, "HeadlessChrome " .. marker)
    bot.run(ctx)
    verify_state(ctx, 60, false, { "bad_bot_headless:headlesschrome" })
    verify_logs("[BAD_BOT]", 1)
end)

case("PRIV-09 dev tool remains contextual", function()
    local ctx = reset(peer, nil, "curl/8.0 " .. marker)
    bot.run(ctx)
    verify_state(ctx, 10, false, { "dev_tool:curl/" })
    verify_logs("[BAD_BOT]", 1)
end)

case("PRIV-10 unknown UA remains contextual", function()
    local ctx = reset(peer, nil, "ExampleClient " .. marker)
    bot.run(ctx)
    verify_state(ctx, 5, false, { "ua_unknown" })
    verify_logs("[BAD_BOT]", 1)
end)

case("PRIV-11 ordinary browser remains allowed", function()
    local ctx = reset(peer, nil, "Mozilla/5.0 " .. marker)
    bot.run(ctx)
    verify_state(ctx, 0, false, {})
    check(ctx.security.ua_normal == true, "browser classification changed")
    verify_logs("[BAD_BOT]", 0)
end)

print(string.format("Gateway explicit log privacy: %d passed, %d failed, %d total", passed, failed, passed + failed))
if failed > 0 then
    os.exit(1)
end
