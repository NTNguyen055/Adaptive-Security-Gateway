-- =============================================================================
-- P4 Adaptive Decision Engine (off / shadow / enforce) with hysteresis,
-- cooldown/TTL, mandatory control precedence, and safe outage fallback.
-- Never creates persistent IP bans from ML score alone and never logs PII.
-- =============================================================================

local cjson = require "cjson.safe"
local order = require "ml_verdict_order"

local M = {}

M.POLICY_VERSION = "adaptive-v2"
M.DEFAULT_HYSTERESIS_THROTTLE = 2
M.DEFAULT_HYSTERESIS_BLOCK = 4
M.DEFAULT_COOLDOWN_CLEAN = 2
M.DEFAULT_STATE_TTL_SEC = 180
M.DEFAULT_COOLDOWN_MS = 60000

local PASSTHROUGH_ACTIONS = {
    ALLOW = true,
    OBSERVE = true,
}

function M.normalize_mode(raw)
    if type(raw) ~= "string" then
        return "off"
    end
    local m = raw:lower()
    if m == "off" or m == "shadow" or m == "enforce" then
        return m
    end
    return "off"
end

local function load_state(dict, group_key, now_ms, cooldown_ms)
    if not dict or type(group_key) ~= "string" or group_key == "" then
        return { streak = 0, clean_streak = 0, level = 0, updated_at_ms = now_ms }
    end
    local raw = dict:get("mla:" .. group_key)
    if type(raw) ~= "string" or raw == "" then
        return { streak = 0, clean_streak = 0, level = 0, updated_at_ms = now_ms }
    end
    local st = cjson.decode(raw)
    if type(st) ~= "table" or not order.valid(st.last_prediction_seq)
        or type(st.updated_at_ms) ~= "number" or type(st.streak) ~= "number"
        or type(st.clean_streak) ~= "number" or (st.level ~= 0 and st.level ~= 1 and st.level ~= 2) then
        return { streak = 0, clean_streak = 0, level = 0, updated_at_ms = now_ms }
    end
    -- Time-based decay if idle past cooldown_ms
    if type(st.updated_at_ms) == "number" and (now_ms - st.updated_at_ms) >= cooldown_ms then
        st.level = math.max(0, (st.level or 0) - 1)
        st.streak = 0
        st.clean_streak = 0
    end
    return {
        streak = st.streak or 0,
        clean_streak = st.clean_streak or 0,
        level = st.level or 0,
        updated_at_ms = st.updated_at_ms or now_ms,
        last_prediction_seq = st.last_prediction_seq,
        model_version = st.model_version,
    }
end

local function save_state(dict, group_key, state, ttl_sec)
    if not dict or type(group_key) ~= "string" or group_key == "" then
        return
    end
    local encoded = cjson.encode(state)
    if encoded then
        return dict:safe_set("mla:" .. group_key, encoded, ttl_sec)
    end
end

local function advance(dict, group_key, verdict, now_ms, opts)
    opts = opts or {}
    local h_throttle = opts.hysteresis_throttle or M.DEFAULT_HYSTERESIS_THROTTLE
    local h_block = opts.hysteresis_block or M.DEFAULT_HYSTERESIS_BLOCK
    local cooldown_clean = opts.cooldown_clean or M.DEFAULT_COOLDOWN_CLEAN
    local cooldown_ms = opts.cooldown_ms or M.DEFAULT_COOLDOWN_MS
    local ttl_sec = opts.ttl_sec or M.DEFAULT_STATE_TTL_SEC

    local st = load_state(dict, group_key, now_ms, cooldown_ms)
    if type(verdict) ~= "table" or verdict.status ~= "ok" or type(verdict.anomaly) ~= "boolean"
        or not order.valid(verdict.prediction_seq) then
        return st, false, "ml_unavailable_or_abstention"
    end
    if type(verdict.cached_at_ms) ~= "number" or verdict.cached_at_ms < 0
        or now_ms - verdict.cached_at_ms >= order.TTL_SEC * 1000 or verdict.cached_at_ms > now_ms then
        return st, false, "stale_verdict"
    end
    if st.last_prediction_seq and verdict.prediction_seq <= st.last_prediction_seq then
        return st, true, "already_processed"
    end
    if opts.require_cached then
        -- Recheck after locking. Mark the verdict before committing state so
        -- losing the state key cannot cause a replay of this prediction.
        local key = "mlv:" .. group_key
        local raw = dict:get(key)
        local cached = raw and cjson.decode(raw)
        if type(cached) ~= "table" or cached.prediction_seq ~= verdict.prediction_seq
            or cached.consumed then return st, false, "cache_changed" end
        cached.consumed = true
        local remaining = order.TTL_SEC - (now_ms - verdict.cached_at_ms) / 1000
        if not dict:safe_set(key, cjson.encode(cached), remaining) then return st, false, "cache_write" end
    end
    local prior_level = st.level
    if st.model_version ~= verdict.model_version then
        st.level, st.streak, st.clean_streak = 0, 0, 0
    end
    st.last_prediction_seq = verdict.prediction_seq
    st.model_version = verdict.model_version

    if verdict.anomaly == true then
        st.streak = st.streak + 1
        st.clean_streak = 0
        if st.streak >= h_block then
            st.level = 2
        elseif st.streak >= h_throttle then
            st.level = math.max(st.level, 1)
        end
    else
        st.streak = 0
        st.clean_streak = st.clean_streak + 1
        if st.level > 0 and st.clean_streak >= cooldown_clean then
            st.level = st.level - 1
            st.clean_streak = 0
        end
    end

    st.updated_at_ms = now_ms
    if not save_state(dict, group_key, st, ttl_sec) then return st, false, "state_write" end
    -- Transient metadata only, never persist a transition for replay.
    if prior_level ~= st.level then st.transition_from = prior_level end
    return st, true, "ok"
end

function M.update_state(dict, group_key, verdict, now_ms, opts)
    if not dict or type(group_key) ~= "string" or group_key == "" then
        return nil, false, "invalid_group"
    end
    local ok, st, applied, reason = order.locked(dict, group_key, advance, verdict, now_ms, opts)
    if ok then return st, applied, reason end
    if st == "state_busy" then
        return load_state(dict, group_key, now_ms, (opts or {}).cooldown_ms or M.DEFAULT_COOLDOWN_MS), true, st
    end
    return nil, false, st
end

-- Namespace the entire simulated pipeline, including the consumed marker.
function M.cache_group(group, simulation)
    if simulation and type(group) == "string" and group ~= "" then
        return "shadow:v2:" .. group
    end
    return group
end

function M.decide(rule_decision, verdict, opts)
    opts = opts or {}
    local mode = M.normalize_mode(opts.mode or os.getenv("ML_MODE"))
    local now_ms = opts.now_ms or (ngx and ngx.now and math.floor(ngx.now() * 1000)) or 0
    local dict = opts.dict
    local simulate = mode == "shadow" and opts.shadow_simulation == true
    local group_key = M.cache_group(opts.group_key, simulate)

    local meta = {
        mode = mode,
        policy_version = M.POLICY_VERSION,
        model_version = (type(verdict) == "table" and verdict.model_version) or "none",
        if_score = type(verdict) == "table" and verdict.if_score or nil,
        rate_score = type(verdict) == "table" and verdict.rate_score or nil,
        ml_anomaly = type(verdict) == "table" and verdict.anomaly == true or false,
        latency_ms = type(verdict) == "table" and verdict.latency_ms or nil,
        fallback = false,
        fallback_reason = nil,
        adaptive_level = 0,
        rule_action = rule_decision and rule_decision.action or "UNKNOWN",
    }

    if mode == "off" or type(rule_decision) ~= "table" then
        return rule_decision, meta
    end

    -- Mandatory controls (WAF, JWT, geo, blacklist, rate-limit) always take precedence
    if not PASSTHROUGH_ACTIONS[rule_decision.action] then
        return rule_decision, meta
    end

    if simulate then meta.simulated_action = "fallback" end
    local ml_err = dict and group_key and dict:get("mlerr:" .. group_key) or nil
    if type(verdict) ~= "table" or verdict.status ~= "ok" then
        meta.fallback = true
        meta.fallback_reason = ml_err or (type(verdict) == "table" and verdict.reason) or "ml_cache_miss_or_outage"
        return rule_decision, meta
    end

    if mode == "shadow" and not simulate then
        -- Shadow mode: observe & log only, never alter HTTP decision
        return rule_decision, meta
    end

    -- Both paths evaluate the same policy. Only enforce can return a denial.
    local st, ok, reason = M.update_state(dict, group_key, verdict, now_ms, opts)
    meta.state_result = reason
    if not ok then
        meta.fallback = true
        meta.fallback_reason = reason
        return rule_decision, meta
    end

    if simulate then
        meta.simulated_level = st.level
        meta.transition_from = st.transition_from
        meta.simulated_action = st.level == 2 and "block" or st.level == 1 and "throttle" or "allow"
        return rule_decision, meta
    end
    meta.adaptive_level = st.level
    if st.level == 2 then
        return {
            action = "BLOCK_REQUEST",
            http_status = 403,
            scope = "request",
            reason = "ml_adaptive_temp_block",
            create_ip_ban = false,
        }, meta
    elseif st.level == 1 then
        return {
            action = "THROTTLE",
            http_status = 429,
            scope = "request",
            reason = "ml_adaptive_throttle",
            create_ip_ban = false,
        }, meta
    end

    return rule_decision, meta
end

return M
