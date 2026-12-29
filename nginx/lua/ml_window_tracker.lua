-- =============================================================================
-- Bounded sliding-window tracker (10s/60s) for behavioral-v1 arrival features.
-- Stores only bounded epoch-ms timestamps per opaque group key with short TTL.
-- =============================================================================

local order = require "ml_verdict_order"
local M = {}

local WINDOW_60S_MS = 60000
local WINDOW_10S_MS = 10000
local DEFAULT_MAX_SAMPLES = 256
local DEFAULT_TTL_SEC = 120

local function parse_timestamps(raw, cutoff_60s)
    local list = {}
    if type(raw) ~= "string" or raw == "" then
        return list
    end
    for token in raw:gmatch("[^,]+") do
        local ts = tonumber(token)
        if ts and ts >= cutoff_60s then
            list[#list + 1] = ts
        end
    end
    return list
end

local function serialize_timestamps(list, max_samples)
    local count = #list
    local start_idx = 1
    if count > max_samples then
        start_idx = count - max_samples + 1
    end
    local parts = {}
    for i = start_idx, count do
        parts[#parts + 1] = tostring(list[i])
    end
    return table.concat(parts, ",")
end

function M.compute_arrival_features(timestamps, now_ms)
    local count_60s = #timestamps
    local count_10s = 0
    local cutoff_10s = now_ms - WINDOW_10S_MS

    for i = 1, count_60s do
        if timestamps[i] >= cutoff_10s then
            count_10s = count_10s + 1
        end
    end

    if count_60s < 2 then
        return {
            requests_per_10s = count_10s,
            requests_per_60s = count_60s,
            avg_interarrival_ms = 0.0,
            interarrival_std_ms = 0.0,
        }
    end

    local intervals = {}
    local sum_iv = 0.0
    for i = 2, count_60s do
        local iv = timestamps[i] - timestamps[i - 1]
        if iv < 0 then iv = 0 end
        intervals[#intervals + 1] = iv
        sum_iv = sum_iv + iv
    end

    local n_iv = #intervals
    local mean_iv = sum_iv / n_iv
    local var_sum = 0.0
    for i = 1, n_iv do
        local d = intervals[i] - mean_iv
        var_sum = var_sum + d * d
    end
    local std_iv = math.sqrt(var_sum / n_iv)

    return {
        requests_per_10s = count_10s,
        requests_per_60s = count_60s,
        avg_interarrival_ms = mean_iv,
        interarrival_std_ms = std_iv,
    }
end

local function record(dict, group_key, now_ms, opts)
    if not dict or type(group_key) ~= "string" or group_key == "" then
        return nil, "invalid_args"
    end
    if type(now_ms) ~= "number" or now_ms <= 0 then
        return nil, "invalid_now_ms"
    end

    opts = opts or {}
    local max_samples = opts.max_samples or DEFAULT_MAX_SAMPLES
    local ttl_sec = opts.ttl_sec or DEFAULT_TTL_SEC

    local key = "mlw:" .. group_key
    local cutoff_60s = now_ms - WINDOW_60S_MS
    local raw = dict:get(key)
    local list = parse_timestamps(raw, cutoff_60s)

    -- Serving contract: snapshot the half-open history before inserting this
    -- arrival. Equal timestamps are all excluded, including across workers.
    local history
    if opts.prior_only then
        history = {}
        for _, ts in ipairs(list) do
            if ts < now_ms then history[#history+1] = ts end
        end
    end
    list[#list + 1] = math.floor(now_ms)
    if #list >= 2 and list[#list] < list[#list - 1] then
        table.sort(list)
    end

    local bounded_start = 1
    if #list > max_samples then
        bounded_start = #list - max_samples + 1
    end
    local bounded = {}
    for i = bounded_start, #list do
        bounded[#bounded + 1] = list[i]
    end

    local encoded = serialize_timestamps(bounded, max_samples)
    local ok, err = dict:safe_set(key, encoded, ttl_sec)
    if not ok then
        return nil, err or "dict_set_failed"
    end

    if history and #history < 3 then return nil, "insufficient_history" end
    return history or bounded
end

function M.record_and_features(dict, group_key, now_ms, opts)
    if not dict or type(group_key) ~= "string" or group_key == "" then return nil, "invalid_args" end
    for attempt=1,4 do
        local ok, list, err = order.locked(dict, group_key, record, now_ms, opts)
        if ok then
            if not list then return nil, err end
            return M.compute_arrival_features(list, math.floor(now_ms)), nil
        end
        if list ~= "state_busy" or attempt == 4 or not ngx or not ngx.sleep then
            return nil, list
        end
        ngx.sleep(0.001)
    end
end

local function claim_refresh(dict, group_key, now_ms, min_interval_ms)
    if not dict or type(group_key) ~= "string" or group_key == "" then
        return false
    end
    min_interval_ms = min_interval_ms or 1000
    local key = "mlr:" .. group_key
    local last = dict:get(key)
    if type(last) == "number" and (now_ms - last) < min_interval_ms then
        return false
    end
    return dict:safe_set(key, now_ms, DEFAULT_TTL_SEC) == true
end

function M.should_refresh(dict, group_key, now_ms, min_interval_ms)
    if not dict or type(group_key) ~= "string" or group_key == "" then return false end
    local ok, claimed = order.locked(dict, group_key, claim_refresh, now_ms, min_interval_ms)
    return ok and claimed
end

return M
