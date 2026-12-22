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

function M.get_cached_verdict(dict, group_key)
    if not dict or type(group_key) ~= "string" or group_key == "" then
        return nil
    end
    local raw = dict:get("mlv:" .. group_key)
    if type(raw) ~= "string" or raw == "" then
        return nil
    end
    local decoded = cjson.decode(raw)
    if type(decoded) ~= "table" then
        return nil
    end
    return decoded
end

function M.call_predict_sync(features, opts)
    opts = opts or {}
    local url = opts.url or os.getenv("ASG_ML_URL") or "http://ml-inference:8090/predict"
    local timeout_ms = opts.timeout_ms or tonumber(os.getenv("ASG_ML_TIMEOUT_MS")) or DEFAULT_TIMEOUT_MS
    local factory = opts.http_factory or default_http_factory

    local httpc = factory()
    if not httpc then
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
        return nil, "encode_failed"
    end

    local res, err = httpc:request_uri(url, {
        method = "POST",
        body = body,
        headers = {
            ["Content-Type"] = "application/json",
        },
        keepalive_timeout = 5000,
        keepalive_pool = 16,
    })

    if not res then
        return nil, err or "request_failed"
    end
    if res.status ~= 200 then
        return nil, "http_status_" .. tostring(res.status)
    end

    local parsed = cjson.decode(res.body)
    if type(parsed) ~= "table" or type(parsed.status) ~= "string" then
        return nil, "invalid_response_json"
    end

    return parsed, nil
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
        dict:set("mlerr:" .. group_key, tostring(err), ttl_sec)
        return nil, err
    end

    verdict.cached_at_ms = now_ms
    local encoded = cjson.encode(verdict)
    if encoded then
        dict:set("mlv:" .. group_key, encoded, ttl_sec)
        dict:delete("mlerr:" .. group_key)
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
        pcall(M.refresh_and_cache, dict, group_key, features, opts)
    end)
    if not ok then
        return false, err or "timer_schedule_failed"
    end
    return true, nil
end

return M
