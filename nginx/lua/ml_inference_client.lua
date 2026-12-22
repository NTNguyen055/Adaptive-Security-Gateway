-- =============================================================================
-- Non-blocking cached ML inference client for OpenResty.
-- Reads cached verdict from shared dict on request path; dispatches async
-- POST /predict via ngx.timer.at with short timeout and safe fallback.
-- =============================================================================

local cjson = require "cjson.safe"

local M = {}

local DEFAULT_TIMEOUT_MS = 80
local DEFAULT_TTL_SEC = 120

local function default_http_factory()
    local ok, http = pcall(require, "resty.http")
    if not ok or not http then
        return nil
    end
    return http.new()
end

function M.lookup_cached_verdict(dict, group_key)
    if not dict or type(group_key) ~= "string" or group_key == "" then
        return nil, "invalid"
    end
    local raw = dict:get("mlv:" .. group_key)
    if type(raw) ~= "string" or raw == "" then
        return nil, raw == nil and "miss" or "invalid"
    end
    local decoded = cjson.decode(raw)
    if type(decoded) ~= "table" then
        return nil, "invalid"
    end
    local recognized = decoded.status == "ok" or decoded.status == "abstention"
    return decoded, recognized and "hit" or "invalid"
end

-- Retain the single-result API for existing callers.
function M.get_cached_verdict(dict, group_key)
    return (M.lookup_cached_verdict(dict, group_key))
end

function M.call_predict_sync(features, opts)
    opts = opts or {}
    local url = opts.url or os.getenv("ASG_ML_URL") or "http://ml-inference:8090/predict"
    local timeout_ms = opts.timeout_ms or tonumber(os.getenv("ASG_ML_TIMEOUT_MS")) or DEFAULT_TIMEOUT_MS
    local factory = opts.http_factory or default_http_factory

    local httpc = factory()
    if not httpc then
        if opts.telemetry then opts.telemetry.count("errors", "client") end
        return nil, "http_client_unavailable"
    end

    if httpc.set_timeout then
        httpc:set_timeout(timeout_ms)
    end

    local body = cjson.encode({
        requests_per_10s = features.requests_per_10s,
        requests_per_60s = features.requests_per_60s,
        avg_interarrival_ms = features.avg_interarrival_ms,
        interarrival_std_ms = features.interarrival_std_ms,
    })
    if not body then
        if opts.telemetry then opts.telemetry.count("errors", "encode") end
        return nil, "encode_failed"
    end

    local observer = opts.telemetry
    local started = observer and ngx.now()
    local res, err = httpc:request_uri(url, {
        method = "POST",
        body = body,
        headers = {
            ["Content-Type"] = "application/json",
        },
        keepalive_timeout = 5000,
        keepalive_pool = 16,
    })

    local parsed
    if not res then
        err = err or "request_failed"
    elseif res.status ~= 200 then
        err = "http_status_" .. tostring(res.status)
    else
        parsed = cjson.decode(res.body)
        if type(parsed) ~= "table" or type(parsed.status) ~= "string" then
            parsed, err = nil, "invalid_response_json"
        else
            err = nil
        end
    end
    if observer then
        pcall(observer.predict, started, parsed, err)
    end
    return parsed, err
end

function M.refresh_and_cache(dict, group_key, features, opts)
    if not dict or type(group_key) ~= "string" or group_key == "" then
        return nil, "invalid_args"
    end
    opts = opts or {}
    local ttl_sec = opts.ttl_sec or DEFAULT_TTL_SEC
    local now_ms = opts.now_ms or math.floor(ngx.now() * 1000)

    local verdict, err = M.call_predict_sync(features, opts)
    if not verdict then
        -- Preserve last valid verdict if present, only mark health/fallback state separately
        local saved = dict:set("mlerr:" .. group_key, tostring(err), ttl_sec)
        if not saved and opts.telemetry then opts.telemetry.count("errors", "error_write") end
        return nil, err
    end

    verdict.cached_at_ms = now_ms
    local encoded = cjson.encode(verdict)
    if encoded then
        local saved = dict:set("mlv:" .. group_key, encoded, ttl_sec)
        dict:delete("mlerr:" .. group_key)
        if not saved and opts.telemetry then opts.telemetry.count("errors", "verdict_write") end
    elseif opts.telemetry then
        opts.telemetry.count("errors", "verdict_encode")
    end
    return verdict, nil
end

function M.schedule_async_predict(dict, group_key, features, opts)
    if not ngx or not ngx.timer or not ngx.timer.at then
        return false, "timer_unavailable"
    end
    local ok, err = ngx.timer.at(0, function(premature)
        if premature then
            return
        end
        local completed = pcall(M.refresh_and_cache, dict, group_key, features, opts)
        if not completed and opts and opts.telemetry then
            opts.telemetry.count("errors", "callback")
        end
    end)
    if not ok then
        return false, err or "timer_schedule_failed"
    end
    return true, nil
end

return M
