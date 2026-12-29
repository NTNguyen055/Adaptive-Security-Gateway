-- Observations only. Never export cache keys, client errors or model text.
local M = {}
local metrics

function M.init(prometheus, decisions, mode)
    metrics = {
        lookup = prometheus:counter("asg_ml_cache_lookups_total",
            "Verdict cache reads by result", {"result"}),
        refresh = prometheus:counter("asg_ml_refresh_total",
            "Refresh scheduling decisions per ML evaluation", {"result"}),
        predict = prometheus:counter("asg_ml_predict_total",
            "Completed predict HTTP attempts by client result", {"result"}),
        duration = prometheus:histogram("asg_ml_predict_duration_seconds",
            "Gateway time per predict HTTP attempt including failures", {},
            {0.001, 0.002, 0.005, 0.01, 0.025, 0.05, 0.08, 0.1, 0.25, 0.5, 1}),
        fallback = prometheus:counter("asg_ml_fallback_total",
            "Fallback evaluations by mode and available evidence", {"mode", "reason"}),
        errors = prometheus:counter("asg_ml_refresh_errors_total",
            "Background refresh errors outside the predict HTTP result", {"stage"}),
    }
    local current = prometheus:gauge("asg_ml_mode", "Configured ML mode: off=0, shadow=1, enforce=2", {})
    current:set(({off=0, shadow=1, enforce=2})[mode])
    if mode == "off" then return M end
    if mode == "shadow" and os.getenv("ASG_ML_SHADOW_SIMULATION_ENABLED") == "true" then
        metrics.simulation = prometheus:counter("asg_ml_shadow_decisions_total",
            "Simulated actions per eligible shadow request, never HTTP exits", {"action"})
        metrics.simulation_state = prometheus:counter("asg_ml_shadow_state_total",
            "Shadow state evaluation results per eligible request", {"result"})
        metrics.transitions = prometheus:counter("asg_ml_shadow_transitions_total",
            "Level changes on newly processed shadow verdicts", {"from_level","to_level"})
        metrics.age = prometheus:histogram("asg_ml_shadow_verdict_age_seconds",
            "Age of the prediction snapshot at shadow evaluation", {}, {0.1,0.5,1,2,5,10,30,60,120})
        for _, action in ipairs({"allow","throttle","block","fallback"}) do
            metrics.simulation:inc(0, {action})
        end
        for _, result in ipairs({"processed","duplicate_or_older","busy","stale","fallback"}) do
            metrics.simulation_state:inc(0, {result})
        end
    end

    -- Only seed the configured mode. inc(0) preserves existing counters on reload.
    local results = {
        lookup = {"hit", "miss", "invalid", "insufficient_history", "window_error"},
        refresh = {"scheduled", "schedule_error", "skipped", "insufficient_history", "window_error"},
        predict = {"success", "timeout", "transport_error", "http_error", "invalid_response", "abstention"},
        errors = {"client", "encode", "error_write", "verdict_write", "verdict_encode", "callback"},
    }
    for name, labels in pairs(results) do
        for _, label in ipairs(labels) do metrics[name]:inc(0, {label}) end
    end
    for _, reason in ipairs({"no_verdict", "invalid_cache", "invalid_verdict", "abstention",
            "previous_timeout", "previous_transport_error", "previous_http_error",
            "previous_invalid_response", "previous_client_error", "other", "insufficient_history", "window_error"}) do
        metrics.fallback:inc(0, {mode, reason})
    end
    for _, outcome in ipairs({"benign", "anomaly", "fallback", "throttle", "block"}) do
        if mode == "enforce" or (outcome ~= "throttle" and outcome ~= "block") then
            decisions:inc(0, {mode, outcome, outcome == "fallback" and "true" or "false"})
        end
    end
    return M
end

function M.simulation(meta, verdict, now_ms)
    local result = meta.state_result
    local event = result == "ok" and "processed"
        or result == "already_processed" and "duplicate_or_older"
        or result == "state_busy" and "busy"
        or result == "stale_verdict" and "stale" or "fallback"
    M.count("simulation", meta.simulated_action)
    M.count("simulation_state", event)
    if meta.transition_from ~= nil then
        metrics.transitions:inc(1, {tostring(meta.transition_from), tostring(meta.simulated_level)})
    end
    if verdict and type(verdict.cached_at_ms) == "number" and verdict.cached_at_ms <= now_ms then
        metrics.age:observe((now_ms - verdict.cached_at_ms) / 1000, {})
    end
end

function M.count(name, result)
    local metric = metrics[name]
    if metric then
        pcall(metric.inc, metric, 1, {result})
    end
end

local function failure(err)
    if type(err) ~= "string" then return "transport_error" end
    if err:lower():find("timeout", 1, true) then return "timeout" end
    if err:match("^http_status_%d+$") then return "http_error" end
    if err == "invalid_response_json" then return "invalid_response" end
    if err == "http_client_unavailable" or err == "encode_failed" then return "client_error" end
    return "transport_error"
end

function M.predict(started, verdict, err)
    local elapsed = math.max(0, ngx.now() - started)
    local result
    if not verdict then
        result = failure(err)
    elseif verdict.status == "ok" then
        result = "success"
    elseif verdict.status == "abstention" then
        result = "abstention"
    else
        result = "invalid_response"
    end
    M.count("predict", result)
    metrics.duration:observe(elapsed, {})
end

function M.fallback(meta, lookup, verdict)
    local reason
    if lookup == "insufficient_history" or lookup == "window_error" then
        reason = lookup
    elseif verdict and verdict.status == "abstention" then
        reason = "abstention"
    elseif verdict and verdict.status ~= "ok" then
        reason = "invalid_verdict"
    elseif lookup == "invalid" then
        reason = "invalid_cache"
    elseif lookup == "miss" then
        -- The current async refresh has not produced a result for this request.
        -- mlerr is evidence from an earlier refresh, not a new failed call.
        if not meta.fallback_reason or meta.fallback_reason == "ml_cache_miss_or_outage" then
            reason = "no_verdict"
        else
            reason = "previous_" .. failure(meta.fallback_reason)
        end
    else
        reason = "other"
    end
    metrics.fallback:inc(1, {meta.mode, reason})
end

return M
