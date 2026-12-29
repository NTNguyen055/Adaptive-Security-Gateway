-- =============================================================================
-- Unit tests for ml_window_tracker.lua and ml_inference_client.lua (Step 2 P4)
-- =============================================================================

local tracker_path = arg[1] or "nginx/lua/ml_window_tracker.lua"
local client_path = arg[2] or "nginx/lua/ml_inference_client.lua"

package.path = client_path:gsub("ml_inference_client%.lua$", "?.lua;") .. package.path
local tracker = assert(loadfile(tracker_path))()
local client = assert(loadfile(client_path))()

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

local function approx(a, b, eps)
    return math.abs(a - b) <= (eps or 1e-6)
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

case("single arrival produces zero interarrival stats", function()
    local dict = make_dict()
    local f, err = tracker.record_and_features(dict, "grp-1", 100000)
    assert(err == nil)
    assert(f.requests_per_10s == 1)
    assert(f.requests_per_60s == 1)
    assert(f.avg_interarrival_ms == 0.0)
    assert(f.interarrival_std_ms == 0.0)
end)

case("sliding 10s/60s counts and exact interarrival mean/std", function()
    local dict = make_dict()
    local times = { 100000, 101000, 102000, 145000, 146000 }
    local f
    for _, ts in ipairs(times) do
        f = assert(tracker.record_and_features(dict, "grp-2", ts))
    end
    -- At now=146000: 10s cutoff is 136000 -> 2 requests (145000, 146000); 60s -> all 5
    assert(f.requests_per_10s == 2, "expected 2 in 10s, got " .. tostring(f.requests_per_10s))
    assert(f.requests_per_60s == 5, "expected 5 in 60s, got " .. tostring(f.requests_per_60s))
    -- Intervals: 1000, 1000, 43000, 1000 -> mean = 46000/4 = 11500
    assert(approx(f.avg_interarrival_ms, 11500.0))
    -- pstdev([1000, 1000, 43000, 1000]) = sqrt((3*10500^2 + 31500^2)/4) = 18186.533479...
    assert(approx(f.interarrival_std_ms, 18186.53347947, 1e-4))
end)

case("expired timestamps older than 60s are evicted", function()
    local dict = make_dict()
    assert(tracker.record_and_features(dict, "grp-3", 100000))
    local f = assert(tracker.record_and_features(dict, "grp-3", 170000))
    assert(f.requests_per_60s == 1)
    assert(f.requests_per_10s == 1)
end)

case("bounded history caps stored samples at max_samples", function()
    local dict = make_dict()
    local f
    for i = 1, 300 do
        f = assert(tracker.record_and_features(dict, "grp-4", 100000 + i * 10, { max_samples = 256 }))
    end
    assert(f.requests_per_60s == 256, "expected cap 256, got " .. tostring(f.requests_per_60s))
end)

case("refresh debounce respects min_interval_ms", function()
    local dict = make_dict()
    assert(tracker.should_refresh(dict, "grp-5", 100000, 1000) == true)
    assert(tracker.should_refresh(dict, "grp-5", 100500, 1000) == false)
    assert(tracker.should_refresh(dict, "grp-5", 101000, 1000) == true)
end)

case("cached verdict miss returns nil and refresh stores valid JSON", function()
    local dict = make_dict()
    assert(client.get_cached_verdict(dict, "grp-6") == nil)

    local mock_http = function()
        return {
            set_timeout = function() end,
            request_uri = function(_, url, params)
                assert(url:match("/predict$"))
                assert(params.method == "POST")
                return {
                    status = 200,
                    body = '{"status":"ok","anomaly":true,"if_score":0.78,"rate_score":1.5,"model_version":"p3-benign-run-v3","latency_ms":1.2}',
                }, nil
            end,
        }
    end

    local f = { requests_per_10s = 20, requests_per_60s = 100, avg_interarrival_ms = 500, interarrival_std_ms = 10 }
    local verdict, err = client.refresh_and_cache(dict, "grp-6", f, { http_factory = mock_http, now_ms = 200000 })
    assert(err == nil)
    assert(verdict.anomaly == true)

    local cached = client.get_cached_verdict(dict, "grp-6")
    assert(cached ~= nil and cached.anomaly == true and cached.model_version == "p3-benign-run-v3")
end)

case("outage or HTTP 500 records error safely without crashing", function()
    local dict = make_dict()
    local failing_http = function()
        return {
            set_timeout = function() end,
            request_uri = function() return nil, "timeout" end,
        }
    end
    local f = { requests_per_10s = 1, requests_per_60s = 1, avg_interarrival_ms = 0, interarrival_std_ms = 0 }
    local verdict, err = client.refresh_and_cache(dict, "grp-7", f, { http_factory = failing_http, now_ms = 200000 })
    assert(verdict == nil and err == "timeout")
    assert(dict:get("mlerr:grp-7") == "timeout")
end)

case("schedule_async_predict dispatches via ngx.timer.at", function()
    local dict = make_dict()
    local scheduled = {}
    _G.ngx = {
        now = function() return 300 end,
        timer = {
            at = function(delay, fn)
                assert(delay == 0)
                scheduled[#scheduled + 1] = fn
                return true
            end,
        },
    }
    local mock_http = function()
        return {
            set_timeout = function() end,
            request_uri = function()
                return { status = 200, body = '{"status":"ok","anomaly":false,"if_score":0.45,"rate_score":0.1,"model_version":"p3-benign-run-v3"}' }, nil
            end,
        }
    end
    local f = { requests_per_10s = 1, requests_per_60s = 2, avg_interarrival_ms = 1000, interarrival_std_ms = 0 }
    local ok, err = client.schedule_async_predict(dict, "grp-8", f, { http_factory = mock_http })
    assert(ok == true and err == nil and #scheduled == 1)
    scheduled[1](false)
    local cached = client.get_cached_verdict(dict, "grp-8")
    assert(cached ~= nil and cached.anomaly == false)
end)

-- Run the real hook, cache and policy with deterministic timers and HTTP.
local hook = require "ml_adaptive_hook"
local values, mode, clock, pending, response, request_error, alerts, broken
local function metric(_, name)
    local function record(_, amount, labels)
        if broken then error("exporter unavailable") end
        local key = name .. ":" .. table.concat(labels or {}, "/")
        values[key] = (values[key] or 0) + amount
    end
    return {inc = record, observe = record, set = record}
end
local function expect(key, n)
    local actual = values["asg_ml_" .. key] or 0
    assert(approx(actual, n), key .. " expected " .. n .. " got " .. actual)
end
local function setup(simulation, cold)
    values, mode, clock, pending, alerts, broken = {}, "shadow", 300, {}, {}, false
    response, request_error = {status=200, body='{"status":"ok","anomaly":true,"latency_ms":2}'}, nil
    os.getenv = function(key)
        if key == "ML_MODE" then return mode end
        if key == "ASG_ML_SHADOW_SIMULATION_ENABLED" then return simulation end
        return nil
    end
    _G.security_alert = function(ctx, action, source)
        ctx.security.gateway_event_action = action
        ctx.event_source = source
        alerts[#alerts+1] = action
    end
    _G.ngx = {
        now = function() return clock end,
        md5 = function() return "group" end,
        shared = {ml_window_cache=make_dict(), ml_verdict_cache=make_dict()},
        log = function() end,
        timer = {at = function(_, fn) pending[#pending+1] = fn; return true end},
    }
    package.loaded["resty.http"] = {new = function()
        return {request_uri = function()
            clock = clock + 0.012
            return response, request_error
        end}
    end}
    assert(hook.init({counter=metric, histogram=metric, gauge=metric}))
    assert(values["asg_ml_mode:"] == 1 and values["asg_ml_predict_total:timeout"] == 0)
    values = {}
    if not cold then
        for _,key in ipairs({"group","shadow:v2:group"}) do
            ngx.shared.ml_window_cache:safe_set("mlw:"..key,"297000,298000,299000")
        end
    end
    return ngx.shared.ml_verdict_cache
end
local function evaluate()
    local ctx = {security={}}
    local status = hook.evaluate_main(ctx)
    return status, ctx.security.ml_fallback, ctx
end

case("cold history skips inference and ignores a cached anomaly after idle", function()
    setup("true", true)
    for i=1,3 do
        local status,fallback = evaluate()
        assert(not status and fallback and #pending==0)
        clock=clock+1
    end
    evaluate()
    assert(#pending==1)
    pending[1](false)
    clock=clock+61
    local status,fallback = evaluate()
    assert(not status and fallback and #pending==1)
    for i=1,3 do
        clock=clock+1
        local result, skipped = evaluate()
        assert(not result and skipped)
    end
    assert(#pending==2)
    expect("cache_lookups_total:invalid",1)
    expect("fallback_total:shadow/insufficient_history",6)
    expect("shadow_state_total:processed",0)
end)

case("window write failure bypasses cached enforcement and does not schedule", function()
    local d = setup()
    mode = "enforce"
    ngx.shared.ml_window_cache.safe_set = function() return nil, "no memory" end
    d:set("mlv:group",'{"status":"ok","anomaly":true,"cached_at_ms":300000,"prediction_seq":300000}')
    local status, fallback = evaluate()
    assert(not status and fallback and #pending==0 and not d:get("mla:group"))
    expect("fallback_total:enforce/window_error",1)
end)

case("prior samples exclude right edge and include both left edges", function()
    local d = make_dict()
    for _,ts in ipairs({60000,110000,115000,120000}) do
        tracker.record_and_features(d,"edges",ts,{prior_only=true})
    end
    local f = assert(tracker.record_and_features(d,"edges",120000,{prior_only=true}))
    assert(f.requests_per_10s==2 and f.requests_per_60s==3)
    assert(f.avg_interarrival_ms==27500 and f.interarrival_std_ms==22500)
end)

case("simulation isolates cache, counters, alerts and HTTP across mode changes", function()
    local d = setup("true")
    local key = "shadow:v2:group"
    local status,fallback,ctx = evaluate()
    assert(not status and fallback and ctx.security.ml_simulated_action=="fallback")
    for i,expected in ipairs({"allow","throttle","throttle","block"}) do
        pending[i](false)
        clock=clock+2
        status,fallback,ctx=evaluate()
        assert(not status and not fallback and ctx.security.ml_simulated_action==expected)
        assert(ctx.security.ml_adaptive_level==0 and not ctx.event_source)
    end
    assert(evaluate()==nil)
    expect("shadow_decisions_total:block",2)
    expect("shadow_decisions_total:throttle",2)
    expect("shadow_decisions_total:fallback",1)
    expect("shadow_state_total:processed",4)
    expect("shadow_state_total:duplicate_or_older",1)
    expect("shadow_transitions_total:0/1",1)
    expect("shadow_transitions_total:1/2",1)
    assert(values["asg_ml_shadow_verdict_age_seconds:"] > 0)
    assert(not values["nginx_ml_decisions_total:shadow/block/false"] and #alerts==0)
    local before = assert(d:get("mla:"..key))
    mode="enforce"
    status,fallback,ctx=evaluate()
    assert(not status and fallback and not ctx.security.ml_simulated_action)
    assert(not d:get("mla:group") and not d:get("mlv:group"))
    pending[5](false) -- callback scheduled before switching to ENFORCE
    assert(not d:get("mlv:group"))
    pending[6](false)
    assert(evaluate()==nil and d:get("mla:group") and d:get("mla:"..key)==before)
end)

case("invalid opt-in and missing flag leave simulation disabled", function()
    for _,flag in ipairs({"false","1","TRUE","invalid"}) do
        local d=setup(flag)
        evaluate()
        pending[1](false)
        local status,_,ctx=evaluate()
        assert(not status and not ctx.security.ml_simulated_action and not d:get("mla:shadow:v2:group"))
    end
end)

case("simulation survives metric failure without intervention", function()
    setup("true")
    broken=true
    for i=1,4 do
        assert(evaluate()==nil)
        pending[i](false)
        clock=clock+2
    end
    local status,_,ctx=evaluate()
    assert(not status and ctx.security.ml_simulated_action=="block" and #alerts==0)
end)

case("mode gauge distinguishes off, shadow and enforce baselines", function()
    setup()
    for i, configured in ipairs({"off", "shadow", "enforce"}) do
        mode, values = configured, {}
        assert(hook.init({counter=metric, histogram=metric, gauge=metric}))
        assert(values["asg_ml_mode:"] == i-1)
        assert((values["asg_ml_predict_total:success"] == 0) == (mode ~= "off"))
        assert((values["nginx_ml_decisions_total:enforce/block/false"] == 0) == (mode == "enforce"))
    end
end)

case("cold miss then two shadow hits use one HTTP attempt", function()
    setup()
    local status, fallback = evaluate()
    assert(status == nil and fallback and #pending == 1)
    expect("predict_total:success", 0)
    pending[1](false)
    assert(evaluate() == nil and evaluate() == nil and #alerts == 0)
    expect("cache_lookups_total:miss", 1)
    expect("cache_lookups_total:hit", 2)
    expect("refresh_total:scheduled", 1)
    expect("refresh_total:skipped", 2)
    expect("predict_total:success", 1)
    expect("predict_duration_seconds:", 0.012)
    expect("fallback_total:shadow/no_verdict", 1)
    assert(values["nginx_ml_decisions_total:shadow/anomaly/false"] == 2)
    assert(values["nginx_ml_inference_latency_seconds:"] == 0.004)
end)

case("timeout without cache is distinct from subsequent fallback", function()
    setup()
    response, request_error = nil, "read timeout"
    evaluate()
    pending[1](false)
    evaluate()
    expect("predict_total:timeout", 1)
    expect("fallback_total:shadow/no_verdict", 1)
    expect("fallback_total:shadow/previous_timeout", 1)
    expect("predict_duration_seconds:", 0.012)
end)

case("timeout preserves usable verdict and does not create fallback", function()
    local dict = setup()
    dict:set("mlv:group", '{"status":"ok","anomaly":true,"cached_at_ms":300000,"prediction_seq":300000}')
    response, request_error = nil, "timeout"
    evaluate()
    pending[1](false)
    local status, fallback = evaluate()
    assert(status == nil and not fallback)
    expect("predict_total:timeout", 1)
    expect("cache_lookups_total:hit", 2)
    expect("fallback_total:shadow/previous_timeout", 0)
end)

case("bounded predict failures, abstention and no raw errors in labels", function()
    for _, spec in ipairs({
        {503, "unavailable", "http_error", "previous_http_error"},
        {200, "bad json", "invalid_response", "previous_invalid_response"},
        {200, '{"status":"abstention"}', "abstention", "abstention"},
        {200, '{"status":"unknown"}', "invalid_response", "previous_invalid_response"},
        {200, '{"status":"ok","anomaly":"false"}', "invalid_response", "previous_invalid_response"},
        {false, "private-detail", "transport_error", "previous_transport_error"},
    }) do
        setup()
        response = spec[1] and {status=spec[1], body=spec[2]} or nil
        request_error = spec[2]
        evaluate()
        pending[1](false)
        evaluate()
        expect("predict_total:" .. spec[3], 1)
        expect("fallback_total:shadow/" .. spec[4], 1)
        for key in pairs(values) do assert(not key:find("private-detail", 1, true)) end
    end
end)

case("malformed success preserves a valid verdict and cannot poison telemetry", function()
    for _,body in ipairs({
        '{"status":"ok"}', '{"status":"ok","anomaly":null}',
        '{"status":"ok","anomaly":true,"model_version":"bad\\nvalue"}',
        '{"status":"ok","anomaly":false,"rate_score":"bad"}',
        '{"status":"unknown"}',
    }) do
        local d = setup()
        local prior = '{"status":"ok","anomaly":false,"cached_at_ms":299900,"prediction_seq":299900}'
        d:set("mlv:group", prior)
        response.body = body
        evaluate()
        pending[1](false)
        assert(d:get("mlv:group") == prior)
        expect("predict_total:invalid_response", 1)
    end
end)

case("shadow rejects incomplete or mismatched cache metadata", function()
    for _,raw in ipairs({
        '{"status":"ok","anomaly":true}',
        '{"status":"ok","anomaly":true,"cached_at_ms":299990,"prediction_seq":299991}',
        '{"status":"ok","anomaly":"true","cached_at_ms":299990,"prediction_seq":299990}',
    }) do
        local d = setup()
        d:set("mlv:group",raw)
        local status,fallback = evaluate()
        assert(not status and fallback)
        expect("fallback_total:shadow/invalid_cache",1)
    end
end)

case("raw upstream errors stay out of the adaptive log", function()
    setup()
    local line
    ngx.log = function(_,msg) line=msg end
    response,request_error = nil,"private-detail"
    evaluate()
    pending[1](false)
    evaluate()
    assert(line and line:find("reason=other",1,true) and not line:find("private-detail",1,true))
end)

case("invalid cache and unavailable timer do not count as inference", function()
    local dict = setup()
    dict:set("mlv:group", "{")
    ngx.timer = nil
    evaluate()
    expect("cache_lookups_total:invalid", 1)
    expect("fallback_total:shadow/invalid_cache", 1)
    expect("refresh_total:schedule_error", 1)
    expect("predict_duration_seconds:", 0)
    assert(#pending == 0)
end)

case("cache write error is separate from HTTP success", function()
    local dict = setup()
    evaluate()
    dict.safe_set = function() return nil, "no memory" end
    pending[1](false)
    expect("predict_total:success", 1)
    expect("refresh_errors_total:verdict_write", 1)
end)

case("lost state cannot replay a consumed verdict", function()
    local d = setup()
    mode = "enforce"
    evaluate()
    pending[1](false)
    evaluate()
    assert(d:get("mla:group"))
    d:delete("mla:group")
    local status, fallback = evaluate()
    assert(not status and fallback and not d:get("mla:group"))
end)

case("eviction invalidates pending callback", function()
    local d = setup()
    evaluate()
    d:delete("ml:ticket:group")
    pending[1](false)
    assert(not d:get("mlv:group"))
end)

case("busy callback retries without another HTTP call", function()
    local d = setup()
    evaluate()
    d:safe_add("ml:lock:group", true)
    ngx.sleep = function() d:delete("ml:lock:group") end
    pending[1](false)
    assert(d:get("mlv:group"))
    expect("predict_total:success", 1)
end)

case("late callback cannot replace the newer cached prediction", function()
    local dict = setup()
    evaluate()
    clock = clock + 2
    evaluate()
    pending[2](false)
    local latest = assert(dict:get("mlv:group"))
    pending[1](false)
    assert(dict:get("mlv:group") == latest)
end)

case("same timestamp and clock rollback cannot schedule another prediction", function()
    local d = setup()
    evaluate()
    for _, ms in ipairs({300000,299999}) do
        assert(not client.schedule_async_predict(d,"group",{},{now_ms=ms}))
    end
    assert(#pending == 1)
end)

case("persistent contention leaves cache untouched and releases no foreign lock", function()
    local d = setup()
    evaluate()
    d:safe_add("ml:lock:group", true)
    local retries = 0
    ngx.sleep = function() retries = retries + 1 end
    pending[1](false)
    assert(retries == 2 and d:get("ml:lock:group") and not d:get("mlv:group"))
    expect("refresh_errors_total:verdict_write",1)
end)

case("warm outage retains one decision until expiry without new streaks", function()
    local d = setup()
    mode = "enforce"
    evaluate()
    pending[1](false)
    evaluate()
    local before = assert(d:get("mla:group"))
    clock = clock + 2
    response, request_error = nil, "timeout"
    evaluate()
    pending[2](false)
    local _,fallback = evaluate()
    assert(not fallback and before == d:get("mla:group"))
    clock = clock + 120
    local status,expired = evaluate()
    assert(not status and expired and before == d:get("mla:group"))
end)

case("only confirmed enforce exits produce adaptive final decisions", function()
    local dict = setup()
    local terminal = require "security_terminal"
    local observer = require("gateway_telemetry").init({counter=metric, histogram=metric})
    dict:set("mlv:group", response.body)
    local status, _, ctx = evaluate()
    assert(status == nil and not ctx.event_source)
    mode = "enforce"
    for i, code in ipairs({200, 429, 429, 403}) do
        local seq = 299990 + i
        dict:set("mlv:group", '{"status":"ok","anomaly":true,"cached_at_ms":' .. seq .. ',"prediction_seq":' .. seq .. '}')
        status, _, ctx = evaluate()
        assert((status or 200) == code)
        local resolved = terminal.resolve(ctx.security, code)
        observer:record_decision(resolved, ctx.security, ctx.event_source)
        if status then assert(resolved.source == "security_policy") end
    end
    assert(values["asg_final_decisions_total:adaptive/limit"] == 2)
    assert(values["asg_final_decisions_total:adaptive/block"] == 1)
    assert(values["asg_final_decisions_total:rule/block"] == 0)
end)

case("off emits nothing and exporter failure preserves enforce hysteresis", function()
    setup()
    mode = "off"
    assert(evaluate() == nil and next(values) == nil and #pending == 0)
    mode, broken = "enforce", true
    evaluate()
    pending[1](false)
    for _=1,4 do assert(evaluate() == nil) end
    for i, expected in ipairs({429,429,403}) do
        clock = clock + 2
        evaluate()
        pending[i+1](false)
        assert(evaluate() == expected)
    end
    assert(table.concat(alerts, ",") == "limit,limit,limit,limit,block")
end)

print(string.format("ML window & cache tests: %d passed, %d failed, %d total", passed, failed, passed + failed))
if failed > 0 then os.exit(1) end
