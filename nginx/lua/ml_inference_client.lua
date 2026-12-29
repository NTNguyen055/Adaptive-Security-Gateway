-- =============================================================================
-- Non-blocking cached ML inference client for OpenResty.
-- Reads cached verdict from shared dict on request path; dispatches async
-- POST /predict via ngx.timer.at with short timeout and safe fallback.
-- =============================================================================

local cjson = require "cjson.safe"
local order = require "ml_verdict_order"

local M = {}

local DEFAULT_TIMEOUT_MS = 80
local DEFAULT_TTL_SEC = order.TTL_SEC

-- A malformed 200 response must never replace a usable cached prediction.
local function valid_response(v)
    if type(v) ~= "table" then return false end
    if v.status ~= "abstention" and not (v.status == "ok" and type(v.anomaly) == "boolean") then
        return false
    end
    if v.status == "ok" then
        for _, key in ipairs({"if_score", "rate_score", "latency_ms"}) do
            local n = v[key]
            if n ~= nil and (type(n) ~= "number" or n ~= n or n < 0 or n == math.huge) then
                return false
            end
        end
    end
    return v.model_version == nil or (type(v.model_version) == "string"
        and #v.model_version <= 80 and v.model_version:match("^[%w._%-]+$") ~= nil)
end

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
    if not valid_response(decoded) or not order.valid(decoded.cached_at_ms)
        or decoded.prediction_seq ~= decoded.cached_at_ms then
        return nil, "invalid"
    end
    return decoded, "hit"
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
        parsed = type(res.body) == "string" and cjson.decode(res.body)
        if not valid_response(parsed) then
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

-- One snapshot per group per millisecond. Persist the latest admitted time
-- across worker reloads. Missing tickets invalidate pending callbacks.
local function reserve(dict, group, now_ms)
    local key = "ml:ticket:" .. group
    local last = dict:get(key)
    if not order.valid(now_ms) or (last and last >= now_ms) then return nil end
    if dict:safe_set(key, now_ms, order.TTL_SEC) then return now_ms end
end

local function publish(dict, group_key, verdict, err, seq, now_ms, ttl_sec, opts)
    if dict:get("ml:ticket:" .. group_key) ~= seq then return nil, "superseded" end
    local current = M.get_cached_verdict(dict, group_key)
    if current and order.valid(current.prediction_seq) and current.prediction_seq >= seq then
        return nil, "out_of_order"
    end
    if not verdict then
        local saved = dict:safe_set("mlerr:" .. group_key, tostring(err), ttl_sec)
        if not saved and opts.telemetry then opts.telemetry.count("errors", "error_write") end
        return nil, err
    end
    verdict.prediction_seq = seq
    verdict.cached_at_ms = now_ms
    local encoded = cjson.encode(verdict)
    if not encoded or not dict:safe_set("mlv:" .. group_key, encoded, ttl_sec) then
        if opts.telemetry then opts.telemetry.count("errors", encoded and "verdict_write" or "verdict_encode") end
        return nil, "cache_write"
    end
    dict:delete("mlerr:" .. group_key)
    return verdict
end

function M.refresh_and_cache(dict, group_key, features, opts, seq)
    if not dict or type(group_key) ~= "string" or group_key == "" then
        return nil, "invalid_args"
    end
    opts = opts or {}
    local ttl_sec = opts.ttl_sec or DEFAULT_TTL_SEC
    local now_ms = seq or opts.now_ms or math.floor(ngx.now() * 1000)
    if not seq then
        local admitted, ticket = order.locked(dict, group_key, reserve, now_ms)
        if admitted then seq = ticket end
    end
    if not order.valid(seq) then return nil, "sequence_unavailable" end

    local verdict, err = M.call_predict_sync(features, opts)
    for attempt=1,3 do
        local ok, result, reason = order.locked(dict, group_key, publish, verdict, err, seq, now_ms, ttl_sec, opts)
        if ok then return result, reason end
        if result ~= "state_busy" or attempt == 3 or not ngx or not ngx.sleep then
            if opts.telemetry then opts.telemetry.count("errors", "verdict_write") end
            return nil, result
        end
        ngx.sleep(0.001) -- timer only, never hold the lock during a retry
    end
end

function M.schedule_async_predict(dict, group_key, features, opts)
    if not ngx or not ngx.timer or not ngx.timer.at then
        return false, "timer_unavailable"
    end
    -- Allocate before scheduling, never in completion order.
    local ok, seq = order.locked(dict, group_key, reserve, (opts and opts.now_ms) or math.floor(ngx.now()*1000))
    if not ok or not seq then return false, "sequence_unavailable" end
    local ok, err = ngx.timer.at(0, function(premature)
        if premature then
            return
        end
        local completed = pcall(M.refresh_and_cache, dict, group_key, features, opts, seq)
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
