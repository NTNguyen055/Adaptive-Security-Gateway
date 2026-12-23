-- =============================================================================
-- Terminal telemetry regression. Pure Lua; no Docker services or network.
-- Run with LuaJIT and LUA_PATH pointing at the source module directory.
-- =============================================================================

local source = arg[1] or "nginx/lua/security_terminal.lua"
local directory = source:match("^(.*[/\\])") or "./"
package.path = directory .. "?.lua;" .. package.path
local terminal = assert(loadfile(source))()
local guard = require("gateway_fault_guard")
local passed, failed = 0, 0

_G.ngx = { ERR = 3, log = function() end }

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

local function check(s, status, action, reason, source_name, state, score, histogram)
    local actual = terminal.resolve(s, status)
    assert(actual.action == action, "action mismatch")
    assert(actual.reason == reason, "reason mismatch")
    assert(actual.source == source_name, "source mismatch")
    assert(actual.risk_state == state, "risk state mismatch")
    assert(actual.score == score, "score mismatch")
    assert(terminal.histogram_eligible(actual) == histogram, "histogram eligibility mismatch")
    local vars = { log_risk_score = "100.0", log_security_block = "block" }
    terminal.publish(actual, vars)
    assert(vars.log_risk_score == (score == nil and "null" or string.format("%.1f", score)))
    assert(vars.log_security_block == action and vars.log_security_reason == reason)
    assert(vars.log_risk_state == state and vars.log_decision_source == source_name)
end

local function evaluated(fields)
    local s = { risk_evaluation_started = true, risk_evaluation_completed = true, risk_final = 0 }
    for k, v in pairs(fields or {}) do
        s[k] = v
    end
    return s
end

case("native response has no fabricated decision or score", function()
    for _, status in ipairs({ 301, 400, 403, 413, 429, 499, 503 }) do
        check(nil, status, "not_evaluated", "no_gateway_decision", "none", "not_evaluated", nil, false)
    end
end)

case("evaluated zero is a valid score", function()
    check(evaluated({ gateway_access_passed = true }), 200,
        "pass", "none", "security_policy", "final", 0, true)
end)

case("completed heuristic score remains independent of terminal action", function()
    check(evaluated({ gateway_access_passed = true, risk_final = 100, }), 200,
        "pass", "none", "security_policy", "final", 100, true)
end)

case("upstream rejection and failure do not become Gateway blocks", function()
    for _, status in ipairs({ 403, 429, 502, 503, 504 }) do
        check(evaluated({ gateway_access_passed = true, risk_final = 5 }), status,
            "pass", "none", "security_policy", "final", 5, true)
    end
end)

case("asset route ignores a non-enforced limit recommendation", function()
    check(evaluated({ gateway_access_passed = true, risk_action = "limit", risk_final = 50 }), 200,
        "pass", "none", "security_policy", "final", 50, true)
end)

case("risk action alone is not enforcement provenance", function()
    check({ risk = 99, risk_action = "block" }, 403,
        "not_evaluated", "no_gateway_decision", "none", "not_evaluated", nil, false)
end)

case("WAF match with completed request policy", function()
    check(evaluated({ gateway_event_action = "block", signals = { "waf_sqli:synthetic" }, risk_final = 100 }),
        403, "block", "waf_sqli", "security_policy", "final", 100, true)
end)

case("ordinary JWT rejection remains a block without attack labeling", function()
    check(evaluated({ gateway_event_action = "block", signals = { "jwt_missing" }, risk_final = 50 }),
        403, "block", "jwt_missing", "security_policy", "final", 50, true)
end)

case("JWT rejection reasons propagate to terminal telemetry", function()
    local reasons = {
        "jwt_malformed",
        "jwt_blocked_cache",
        "jwt_payload_invalid",
        "jwt_no_exp",
        "jwt_expired",
        "jwt_nbf",
        "jwt_iat_future",
    }

    for _, reason in ipairs(reasons) do
        local security = evaluated({
            gateway_event_action = "block",
            signals = { reason },
            risk_final = 50,
        })

        check(
            security,
            403,
            "block",
            reason,
            "security_policy",
            "final",
            50,
            true
        )
    end
end)

case("rate-only terminal decision", function()
    check(evaluated({ gateway_event_action = "limit", signals = { "rate_limit_hard" }, risk_final = 60 }),
        429, "limit", "rate_limit_hard", "security_policy", "final", 60, true)
end)

case("inspection rejections have bounded reason and no risk score", function()
    for status, reason in pairs({ [400] = "inspection_invalid", [413] = "inspection_limit",
        [415] = "inspection_unsupported", [431] = "inspection_limit" }) do
        check({ waf_inspection_status = status, waf_inspection_reason = "untrusted", risk = 25 }, status,
            "reject", reason, "waf_inspection", "not_evaluated", nil, false)
    end
end)

case("inspection infrastructure failure is unavailable, not attack evidence", function()
    check({ waf_inspection_status = 503, risk = 80 }, 503,
        "unavailable", "inspection_unavailable", "waf_inspection", "not_evaluated", nil, false)
end)

case("prelogin unavailable never invents zero", function()
    check({ gateway_terminal_status = 503, gateway_terminal_action = "unavailable",
        gateway_terminal_source = "login_accounting", risk = 0 }, 503,
        "unavailable", "login_accounting_unavailable", "login_accounting", "not_evaluated", nil, false)
end)

case("early required control fault", function()
    check({ gateway_terminal_status = 503, gateway_terminal_action = "unavailable", gateway_degraded = true },
        503, "unavailable", "gateway_unavailable", "fault_guard", "not_evaluated", nil, false)
end)

case("risk fault after assigning score does not publish stale numeric value", function()
    local s = evaluated({ gateway_terminal_status = 403, gateway_terminal_action = "block",
        gateway_faults = { risk_engine = true }, signals = { "waf_xss" }, risk_final = 100 })
    check(s, 403, "block", "waf_xss", "fault_guard", "unavailable", nil, false)
end)

case("preserved rate denial after risk fault", function()
    local s = evaluated({ gateway_terminal_status = 429, gateway_terminal_action = "limit",
        gateway_faults = { risk_engine = true }, signals = { "rate_limit_hard" }, risk_final = 90 })
    check(s, 429, "limit", "rate_limit_hard", "fault_guard", "unavailable", nil, false)
end)

case("Redis fallback score is partial and excluded from final histogram", function()
    for _, flag in ipairs({ "redis_risk_fail", "redis_risk_error", "redis_risk_contention" }) do
        local s = evaluated({ gateway_event_action = "block", risk_final = 80, [flag] = true })
        check(s, 403, "block", "risk_block", "security_policy", "partial", 80, false)
    end
end)

case("other detector degradation is not a fully valid evaluation", function()
    for _, flag in ipairs({ "gateway_degraded", "local_rl_error", "redis_rl_fail", "redis_bl_fail",
        "geo_lookup_fail", "jwt_config_error" }) do
        check(evaluated({ gateway_access_passed = true, [flag] = true }), 200,
            "pass", "none", "security_policy", "partial", 0, false)
    end
end)

case("completed engine without a valid score reports unavailable", function()
    for _, value in ipairs({ -1, 101, 0 / 0, math.huge, "0", true }) do
        check(evaluated({ gateway_access_passed = true, risk_final = value }), 200,
            "pass", "none", "security_policy", "unavailable", nil, false)
    end
    local s = evaluated({ gateway_access_passed = true })
    s.risk_final = nil
    check(s, 200, "pass", "none", "security_policy", "unavailable", nil, false)
end)

case("started but incomplete engine", function()
    check({ risk_evaluation_started = true, risk_final = 0, gateway_event_action = "block" }, 403,
        "block", "risk_block", "security_policy", "unavailable", nil, false)
end)

case("mismatched status never fabricates a different decision", function()
    check({ gateway_event_action = "block" }, 429,
        "not_evaluated", "decision_mismatch", "none", "not_evaluated", nil, false)
    check({ waf_inspection_status = 400 }, 503,
        "not_evaluated", "decision_mismatch", "none", "not_evaluated", nil, false)
end)

case("real fault guard marks successful engine completion", function()
    local ctx = { security = {} }
    assert(guard.run_risk(ctx, { run = function(c) c.security.risk_final = 0 end }) == nil)
    ctx.security.gateway_access_passed = true
    assert(ctx.security.risk_evaluation_started and ctx.security.risk_evaluation_completed)
    check(ctx.security, 200, "pass", "none", "security_policy", "final", 0, true)
end)

case("real fault guard invalidates engine exception after score write", function()
    local ctx = { security = { block = true, signals = { "waf_xss" } } }
    local status = guard.run_risk(ctx, { run = function(c)
        c.security.risk_final = 100
        error("synthetic fault")
    end })
    assert(status == 403 and ctx.security.risk_evaluation_completed == false)
    ctx.security.gateway_terminal_status = status
    ctx.security.gateway_terminal_action = "block"
    check(ctx.security, status, "block", "waf_xss", "fault_guard", "unavailable", nil, false)
end)

local telemetry = require("gateway_telemetry")
local function registry()
    local values = {}
    local function metric(_, name)
        local function emit(_, value, labels)
            local key = name .. "/" .. table.concat(labels, "/")
            values[key] = (values[key] or 0) + value
        end
        return {inc=emit, observe=emit}
    end
    return telemetry.init({counter=metric, histogram=metric}), values
end

case("one bounded source per resolved action including fault precedence", function()
    local metrics, values = registry()
    local function record(s, status, origin)
        metrics:record_decision(terminal.resolve(s, status), s, origin)
    end
    record({gateway_event_action="block"}, 403, "rule")
    record({gateway_event_action="limit"}, 429, "rule")
    record({waf_inspection_status=413}, 413)
    record({waf_inspection_status=503}, 503)
    record({gateway_terminal_source="login_accounting", gateway_terminal_status=503,
            gateway_terminal_action="unavailable"}, 503)
    record({gateway_terminal_source="fault_guard", gateway_terminal_status=403,
            gateway_terminal_action="block", gateway_event_action="block"}, 403, "rule")
    record({gateway_terminal_source="fault_guard", gateway_terminal_status=429,
            gateway_terminal_action="limit"}, 429)
    record({gateway_event_action="block"}, 403, "unexpected-value")
    record({gateway_event_action="limit", ml_mode="shadow"}, 429, "adaptive")
    record({gateway_event_action="block", ml_mode="enforce", ml_fallback=true}, 403, "adaptive")
    record({gateway_access_passed=true}, 403)
    record({gateway_access_passed=true}, 429)
    record({}, 503)
    record({gateway_event_action="block"}, 429, "rule")
    local expected = {["rule/block"]=1, ["rule/limit"]=1, ["inspection/reject"]=1,
        ["inspection/unavailable"]=1, ["fault/unavailable"]=1, ["fault/block"]=1,
        ["fault/limit"]=1, ["unknown/block"]=2, ["unknown/limit"]=1}
    for key, count in pairs(expected) do assert(values["asg_final_decisions_total/"..key] == count, key) end
    local total = 0
    for _, v in pairs(values) do total = total + v end
    assert(total == 10)
end)

case("single upstream timings paired including zero and backend errors", function()
    local metrics, values = registry()
    for _, v in ipairs({"0.000","0.025"}) do
        metrics:record_timing({upstream_cache_status="MISS", upstream_response_time=v,
            upstream_header_time="0.000", status="503"}, 0.04)
    end
    assert(values["asg_proxied_request_duration_seconds/total"] == 0.08)
    assert(values["asg_proxied_request_duration_seconds/upstream"] == 0.025)
end)

case("no synthetic zero timing for missing, malformed, cached or retried requests", function()
    local metrics, values = registry()
    for _, v in ipairs({"HIT", "STALE", "UPDATING", "REVALIDATED"}) do
        metrics:record_timing({upstream_cache_status=v}, 0.02)
    end
    for _, v in ipairs({"0.1, 0.2", "0.1 : 0.2", "-, 0.2"}) do
        metrics:record_timing({upstream_response_time=v}, 0.3)
    end
    metrics:record_timing({}, 0.01)
    metrics:record_timing({upstream_addr="backend", upstream_response_time="-"}, 0.01)
    metrics:record_timing({upstream_response_time="0.01", upstream_header_time="-"}, 0.01)
    for _, v in ipairs({"bad", "-1", "nan", "1e99"}) do
        metrics:record_timing({upstream_response_time=v}, 0.1)
    end
    metrics:record_timing({upstream_response_time="0.01", upstream_header_time="0.01"}, nil)
    for reason, n in pairs({cache=4, retry=3, no_upstream=1, missing=1, no_header=1, invalid=5}) do
        assert(values["asg_proxy_timing_exclusions_total/"..reason] == n, reason)
    end
    assert(not values["asg_proxied_request_duration_seconds/total"])
    assert(not values["asg_proxied_request_duration_seconds/upstream"])
end)

print(string.format("Terminal decision tests: %d passed, %d failed, %d total", passed, failed, passed + failed))
if failed > 0 then
    os.exit(1)
end
