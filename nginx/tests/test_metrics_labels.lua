-- Standalone LuaJIT regression tests; no running Redis/Prometheus required.
-- Usage: luajit test_metrics_labels.lua /tmp/metrics_labels.lua
local src = arg[1] or "nginx/lua/metrics_labels.lua"
local labels = assert(loadfile(src))()
local passed, failed = 0, 0

local function run(name, fn)
    local ok, err = pcall(fn)
    if ok then
        passed = passed + 1
        print("PASS  " .. name)
    else
        failed = failed + 1
        print("FAIL  " .. name .. ": " .. tostring(err))
    end
end

run("seed only bounded action pairs and preserve counts on reload", function()
    local totals = {["block/geo_block"] = 4}
    local counter = {inc = function(_, value, pair)
        assert(value == 0 and #pair == 2)
        local key = table.concat(pair, "/")
        totals[key] = (totals[key] or 0) + value
    end}
    labels.seed_decisions(counter)
    labels.seed_decisions(counter)
    assert(totals["block/geo_block"] == 4)
    assert(totals["block/bad_bot_scanner"] == 0)
    assert(totals["limit/brute_force_attack"] == 0)
    assert(totals["reject/inspection_limit"] == 0)
    assert(totals["unavailable/gateway_unavailable"] == 0)
    assert(totals["block/inspection_limit"] == nil)
end)

run("block action preserved", function()
    assert(labels.action("block") == "block")
end)

run("limit action preserved", function()
    assert(labels.action("limit") == "limit")
end)

run("unknown action normalized to not_evaluated", function()
    assert(labels.action("block:1.2.3.4") == "not_evaluated")
    assert(labels.action(nil) == "not_evaluated")
    assert(labels.action("pass") == "pass")
    assert(labels.action("reject") == "reject")
    assert(labels.action("unavailable") == "unavailable")
end)

run("manual ban outranks contextual signals", function()
    assert(labels.reason({ "xff_private_client", "ip_blacklist_manual" }, "block") == "ip_blacklist_manual")
end)
run("WAF attack is preferred over rate limit", function()
    assert(labels.reason({ "rate_limit_hard", "waf_sqli:union" }, "block") == "waf_sqli")
end)

run("dynamic signal suffix is removed", function()
    assert(labels.reason({ "bad_bot_scanner:sqlmap:unique-ip" }, "block") == "bad_bot_scanner")
end)

run("unknown reason is bounded", function()
    assert(labels.reason({ "custom_signal_203.0.113.1" }, "block") == "risk_block")
end)

run("unknown limit is bounded", function()
    assert(labels.reason({ "client-specific-opaque" }, "limit") == "risk_limit")
end)

run("missing or malformed signals cannot add label values", function()
    assert(labels.reason(nil, "block") == "risk_block")
    assert(labels.reason({ 123, {}, "" }, "limit") == "risk_limit")
end)

run("all JWT rejection reasons remain bounded", function()
    local reasons = {
        "jwt_alg_attack", "jwt_replay", "jwt_missing", "jwt_invalid",
        "jwt_malformed", "jwt_blocked_cache", "jwt_payload_invalid",
        "jwt_no_exp", "jwt_expired", "jwt_nbf", "jwt_iat_future",
    }

    for _, reason in ipairs(reasons) do
        assert(labels.reason({ reason }, "block") == reason)
        assert(labels.reason({ reason .. ":synthetic" }, "block") == reason)
    end
end)

run("JWT mapping preserves established reason priority", function()
    assert(labels.reason({ "jwt_expired", "waf_sqli" }, "block") == "waf_sqli")
    assert(labels.reason({ "jwt_malformed", "jwt_invalid" }, "block") == "jwt_invalid")
end)

run("unknown JWT reasons remain bounded", function()
    assert(labels.reason({ "jwt_unknown:synthetic" }, "block") == "risk_block")
end)

print(
    string.format(
        "Metrics labels mock tests: %d passed, %d failed, %d total",
        passed,
        failed,
        passed + failed
    )
)

if failed > 0 then
    os.exit(1)
end
