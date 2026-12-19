-- =============================================================================
-- P4 Gateway Access Hook: connects real-time 10s/60s window tracker, non-blocking
-- ML inference cache, and Adaptive Decision Engine into nginx.conf.
-- =============================================================================

local tracker = require "ml_window_tracker"
local client = require "ml_inference_client"
local adaptive = require "adaptive_policy"

local M = {}

local ALLOW_RULE = {
    action = "ALLOW",
    http_status = nil,
    scope = "request",
    reason = "no_security_signal",
    create_ip_ban = false,
}

local function log_adaptive(meta)
    pcall(
        ngx.log,
        ngx.WARN,
        string.format(
            "[ML_ADAPTIVE] mode=%s policy=%s model=%s rule=%s level=%d anomaly=%s fallback=%s reason=%s if_score=%s rate_score=%s latency_ms=%s",
            tostring(meta.mode),
            tostring(meta.policy_version),
            tostring(meta.model_version),
            tostring(meta.rule_action),
            tonumber(meta.adaptive_level) or 0,
            tostring(meta.ml_anomaly),
            tostring(meta.fallback),
            tostring(meta.fallback_reason or "ok"),
            tostring(meta.if_score or "nil"),
            tostring(meta.rate_score or "nil"),
            tostring(meta.latency_ms or "nil")
        )
    )
end

function M.evaluate_main(ctx)
    local mode = adaptive.normalize_mode(os.getenv("ML_MODE"))
    if mode == "off" then
        return nil
    end

    local win_dict = ngx.shared.ml_window_cache
    local verdict_dict = ngx.shared.ml_verdict_cache
    if not win_dict or not verdict_dict then
        return nil
    end

    local remote = (ngx.var and ngx.var.remote_addr) or "unknown"
    local group_key = ngx.md5(remote)
    local now_ms = math.floor(ngx.now() * 1000)

    local features = tracker.record_and_features(win_dict, group_key, now_ms)
    local verdict = client.get_cached_verdict(verdict_dict, group_key)

    local refresh_ms = tonumber(os.getenv("ASG_ML_REFRESH_MS")) or 1000
    if features and tracker.should_refresh(win_dict, group_key, now_ms, refresh_ms) then
        client.schedule_async_predict(verdict_dict, group_key, features, {
            now_ms = now_ms,
        })
    end

    local decision, meta = adaptive.decide(ALLOW_RULE, verdict, {
        mode = mode,
        dict = verdict_dict,
        group_key = group_key,
        now_ms = now_ms,
        hysteresis_throttle = tonumber(os.getenv("ASG_ML_HYSTERESIS_THROTTLE")),
        hysteresis_block = tonumber(os.getenv("ASG_ML_HYSTERESIS_BLOCK")),
    })

    if ctx and ctx.security then
        ctx.security.ml_mode = meta.mode
        ctx.security.ml_model_version = meta.model_version
        ctx.security.ml_policy_version = meta.policy_version
        ctx.security.ml_adaptive_level = meta.adaptive_level
        ctx.security.ml_fallback = meta.fallback
    end

    log_adaptive(meta)

    if mode == "enforce" and decision and (decision.http_status == 403 or decision.http_status == 429) then
        if decision.http_status == 403 then
            security_alert(ctx, "block")
        else
            security_alert(ctx, "limit")
        end
        return decision.http_status
    end

    return nil
end

return M
