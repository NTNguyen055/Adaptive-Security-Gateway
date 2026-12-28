-- =============================================================================
-- Unit tests for adaptive_policy.lua and security_policy.evaluate_with_adaptive
-- =============================================================================

package.path = "nginx/lua/?.lua;" .. package.path
local security_policy = require "security_policy"
local adaptive_policy = require "adaptive_policy"

local passed, failed = 0, 0

local function make_dict()
    local store = {}
    return {
        get = function(_, k) return store[k] end,
        safe_set = function(_, k, v) store[k] = v; return true end,
        safe_add = function(_, k, v)
            if store[k] then return nil, "exists" end
            store[k] = v
            return true
        end,
        set = function(_, k, v) store[k] = v; return true, nil end,
        delete = function(_, k) store[k] = nil end,
    }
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

local sequence = 0
local function next_seq()
    sequence = sequence + 1
    return sequence
end

local function anomaly_verdict()
    return {
        prediction_seq = next_seq(),
        cached_at_ms = 0,
        status = "ok",
        anomaly = true,
        if_score = 0.81,
        rate_score = 2.4,
        model_version = "p3-benign-run-v3",
        latency_ms = 1.5,
    }
end

local function benign_verdict()
    return {
        prediction_seq = next_seq(),
        cached_at_ms = 0,
        status = "ok",
        anomaly = false,
        if_score = 0.48,
        rate_score = 0.2,
        model_version = "p3-benign-run-v3",
        latency_ms = 1.1,
    }
end

case("one cached anomaly cannot trigger escalation or extend state", function()
    local d, v = make_dict(), anomaly_verdict()
    local s = adaptive_policy.update_state(d, "same", v, 1000)
    for i=1,100 do s = adaptive_policy.update_state(d, "same", v, 1000+i) end
    assert(s.streak == 1 and s.level == 0 and s.updated_at_ms == 1000)
end)

case("repeated clean verdict cannot recover twice and older verdict is ignored", function()
    local d, old = make_dict(), anomaly_verdict()
    for i=1,4 do adaptive_policy.update_state(d, "clean", anomaly_verdict(), i) end
    local clean = benign_verdict()
    for i=5,10 do adaptive_policy.update_state(d, "clean", clean, i) end
    local s = adaptive_policy.update_state(d, "clean", old, 11)
    assert(s.level == 2 and s.clean_streak == 1 and s.updated_at_ms == 5)
end)

case("busy worker holds the last decision without processing a new verdict", function()
    local d = make_dict()
    for i=1,2 do adaptive_policy.update_state(d, "busy", anomaly_verdict(), i) end
    local before = d:get("mla:busy")
    d:safe_add("ml:lock:busy", true)
    local s, ok, reason = adaptive_policy.update_state(d, "busy", anomaly_verdict(), 3)
    assert(ok and reason == "state_busy" and s.level == 1 and d:get("mla:busy") == before)
    assert(d:get("ml:lock:busy"))
end)

case("expired and unversioned predictions cannot update state", function()
    local d, v = make_dict(), anomaly_verdict()
    local _, ok = adaptive_policy.update_state(d, "expired", v, 120000)
    assert(not ok)
    v.prediction_seq = nil
    _, ok = adaptive_policy.update_state(d, "expired", v, 1)
    assert(not ok and not d:get("mla:expired"))
end)

case("model change starts a separate streak", function()
    local d = make_dict()
    adaptive_policy.update_state(d, "version", anomaly_verdict(), 1)
    local v = anomaly_verdict()
    v.model_version = "other"
    local s = adaptive_policy.update_state(d, "version", v, 2)
    assert(s.level == 0 and s.streak == 1)
end)

case("off and invalid modes preserve rule-based decision", function()
    local dict = make_dict()
    local rule = { action = "ALLOW", http_status = nil, scope = "request", reason = "no_security_signal", create_ip_ban = false }
    local d1, m1 = adaptive_policy.decide(rule, anomaly_verdict(), { mode = "off", dict = dict, group_key = "g1", now_ms = 1000 })
    assert(d1.action == "ALLOW" and m1.mode == "off")
    local d2, m2 = adaptive_policy.decide(rule, anomaly_verdict(), { mode = "invalid_mode", dict = dict, group_key = "g1", now_ms = 1000 })
    assert(d2.action == "ALLOW" and m2.mode == "off")
end)

case("shadow mode keeps parity with rule-based while logging ML metadata", function()
    local dict = make_dict()
    local rule = { action = "ALLOW", http_status = nil, scope = "request", reason = "no_security_signal", create_ip_ban = false }
    local d, m = adaptive_policy.decide(rule, anomaly_verdict(), { mode = "shadow", dict = dict, group_key = "g2", now_ms = 1000 })
    assert(d.action == "ALLOW")
    assert(m.mode == "shadow" and m.ml_anomaly == true and m.model_version == "p3-benign-run-v3")
    assert(m.simulated_action == nil and not dict:get("mla:g2") and not dict:get("mla:shadow:v2:g2"))
    assert(m.policy_version == "adaptive-v2" and m.if_score == 0.81 and m.fallback == false)
end)

case("simulation follows enforce levels, including recovery, without changing the rule", function()
    local dict, rule = make_dict(), {action="ALLOW"}
    local opts = {mode="shadow",shadow_simulation=true,dict=dict,group_key="s",now_ms=1000}
    for i, action in ipairs({"allow","throttle","throttle","block","block","throttle","throttle","allow"}) do
        local v = i<=4 and anomaly_verdict() or benign_verdict()
        local d,m = adaptive_policy.decide(rule,v,opts)
        assert(d==rule and d.action=="ALLOW" and d.http_status==nil and m.adaptive_level==0)
        assert(m.simulated_action==action and not dict:get("mla:s"))
        local _,repeat_meta = adaptive_policy.decide(rule,v,opts)
        assert(repeat_meta.simulated_action==action and repeat_meta.state_result=="already_processed")
    end
end)

case("simulation never overrides mandatory decisions or processes OFF", function()
    local dict = make_dict()
    for _,mode in ipairs({"off","shadow"}) do
        local rule = {action="BLOCK_REQUEST",http_status=403}
        local d,m = adaptive_policy.decide(rule,anomaly_verdict(),
            {mode=mode,shadow_simulation=true,dict=dict,group_key="s",now_ms=1})
        assert(d==rule and not m.simulated_action and not dict:get("mla:shadow:v2:s"))
    end
end)

case("mandatory controls take precedence over ML in enforce mode", function()
    local dict = make_dict()
    local waf_block = { action = "BLOCK_REQUEST", http_status = 403, scope = "request", reason = "waf_sqli", create_ip_ban = false }
    local d, _ = adaptive_policy.decide(waf_block, benign_verdict(), { mode = "enforce", dict = dict, group_key = "g3", now_ms = 1000 })
    assert(d.action == "BLOCK_REQUEST" and d.reason == "waf_sqli")
end)

case("enforce hysteresis escalates allow -> throttle -> temp_block and never bans IP", function()
    local dict = make_dict()
    local rule = { action = "ALLOW", http_status = nil, scope = "request", reason = "no_security_signal", create_ip_ban = false }
    local opts = { mode = "enforce", dict = dict, group_key = "g4", now_ms = 1000 }

    -- 1st anomaly (e.g. brief burst): still ALLOW
    local d1, m1 = adaptive_policy.decide(rule, anomaly_verdict(), opts)
    assert(d1.action == "ALLOW" and m1.adaptive_level == 0)

    -- 2nd anomaly: escalate to THROTTLE (429)
    opts.now_ms = 2000
    local d2, m2 = adaptive_policy.decide(rule, anomaly_verdict(), opts)
    assert(d2.action == "THROTTLE" and d2.http_status == 429 and d2.create_ip_ban == false and m2.adaptive_level == 1)

    -- 3rd anomaly: stays THROTTLE
    opts.now_ms = 3000
    local d3, _ = adaptive_policy.decide(rule, anomaly_verdict(), opts)
    assert(d3.action == "THROTTLE")

    -- 4th anomaly: escalate to temp BLOCK_REQUEST (403), create_ip_ban remains false
    opts.now_ms = 4000
    local d4, m4 = adaptive_policy.decide(rule, anomaly_verdict(), opts)
    assert(d4.action == "BLOCK_REQUEST" and d4.http_status == 403 and d4.create_ip_ban == false and m4.adaptive_level == 2)
end)

case("enforce cooldown decays mitigation after clean windows or idle TTL", function()
    local dict = make_dict()
    local rule = { action = "ALLOW", http_status = nil, scope = "request", reason = "no_security_signal", create_ip_ban = false }
    local opts = { mode = "enforce", dict = dict, group_key = "g5", now_ms = 1000 }

    for i = 1, 4 do
        opts.now_ms = i * 1000
        adaptive_policy.decide(rule, anomaly_verdict(), opts)
    end

    -- 2 clean windows decay level 2 -> 1 (THROTTLE)
    opts.now_ms = 5000
    local d5, _ = adaptive_policy.decide(rule, benign_verdict(), opts)
    assert(d5.action == "BLOCK_REQUEST")
    opts.now_ms = 6000
    local d6, m6 = adaptive_policy.decide(rule, benign_verdict(), opts)
    assert(d6.action == "THROTTLE" and m6.adaptive_level == 1)

    -- Time-based decay after idle cooldown_ms (60000 ms) decays level 1 -> 0 (ALLOW)
    opts.now_ms = 70000
    local d7, m7 = adaptive_policy.decide(rule, benign_verdict(), opts)
    assert(d7.action == "ALLOW" and m7.adaptive_level == 0)
end)

case("outage fallback returns rule-based decision safely", function()
    local dict = make_dict()
    local rule = { action = "ALLOW", http_status = nil, scope = "request", reason = "no_security_signal", create_ip_ban = false }
    dict:set("mlerr:g6", "timeout")

    local d1, m1 = adaptive_policy.decide(rule, nil, { mode = "enforce", dict = dict, group_key = "g6", now_ms = 1000 })
    assert(d1.action == "ALLOW" and m1.fallback == true and m1.fallback_reason == "timeout")

    local abst = { status = "abstention", reason = "invalid_feature_value", anomaly = false }
    local d2, m2 = adaptive_policy.decide(rule, abst, { mode = "enforce", dict = dict, group_key = "g7", now_ms = 1000 })
    assert(d2.action == "ALLOW" and m2.fallback == true)
end)

case("security_policy.evaluate_with_adaptive integrates cleanly", function()
    local dict = make_dict()
    local input = {
        required_control_failed = false,
        jwt_required = false,
        signals = {},
    }
    local d1, m1 = security_policy.evaluate_with_adaptive(input, anomaly_verdict(), { mode = "shadow", dict = dict, group_key = "g8", now_ms = 1000 })
    assert(d1.action == "ALLOW" and m1.mode == "shadow")

    -- Escalate twice in enforce
    security_policy.evaluate_with_adaptive(input, anomaly_verdict(), { mode = "enforce", dict = dict, group_key = "g8", now_ms = 1000 })
    local d2, m2 = security_policy.evaluate_with_adaptive(input, anomaly_verdict(), { mode = "enforce", dict = dict, group_key = "g8", now_ms = 2000 })
    assert(d2.action == "THROTTLE" and d2.http_status == 429 and m2.adaptive_level == 1)
end)

print(string.format("Adaptive policy tests: %d passed, %d failed, %d total", passed, failed, passed + failed))
if failed > 0 then os.exit(1) end
