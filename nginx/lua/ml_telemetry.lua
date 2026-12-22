-- Observations only. Never export cache keys, client errors or model text.
local M = {}
local metrics

function M.init(prometheus)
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
    return M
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
    if verdict and verdict.status == "abstention" then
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
