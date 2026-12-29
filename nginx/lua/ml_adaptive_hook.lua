-- =============================================================================
-- P4 Gateway Access Hook: connects real-time 10s/60s window tracker, non-blocking
-- ML inference cache, and Adaptive Decision Engine into nginx.conf.
-- =============================================================================

local tracker = require "ml_window_tracker"
local client = require "ml_inference_client"
local adaptive = require "adaptive_policy"

local M = {}
local metrics
local telemetry

function M.init(prometheus)
    if not prometheus then
        return false
    end
    local ok, result = pcall(function()
        return {
            decisions = prometheus:counter(
                "nginx_ml_decisions_total",
                "Total ML adaptive evaluations by mode, outcome, and fallback",
                { "mode", "outcome", "fallback" }
            ),
            if_score = prometheus:histogram(
                "nginx_ml_if_score",
                "Distribution of Model v3 Isolation Forest anomaly scores",
                {},
                { 0.3, 0.4, 0.5, 0.6, 0.7, 0.73, 0.8, 0.9, 1.0 }
            ),
            latency = prometheus:histogram(
                "nginx_ml_inference_latency_seconds",
                "ML inference latency in seconds",
                {},
                { 0.001, 0.002, 0.005, 0.01, 0.025, 0.05, 0.08 }
            ),
        }
    end)
    if not ok then
        pcall(ngx.log, ngx.ERR, "[ML_ADAPTIVE] prometheus_init_failed")
        return false
    end
    metrics = result
    -- Optional instrumentation must not disable the existing metrics or policy.
    local ready, observer = pcall(function()
        return require("ml_telemetry").init(prometheus, metrics.decisions,
            adaptive.normalize_mode(os.getenv("ML_MODE")))
    end)
    if ready then
        telemetry = observer
    else
        ngx.log(ngx.ERR, "[ML_ADAPTIVE] telemetry_init_failed")
    end
    return true
end

local function record_metrics(decision, meta)
    if not metrics then
        return
    end
    pcall(function()
        local outcome = "benign"
        if meta.fallback then
            outcome = "fallback"
        elseif decision and decision.http_status == 403 then
            outcome = "block"
        elseif decision and decision.http_status == 429 then
            outcome = "throttle"
        elseif meta.ml_anomaly then
            outcome = "anomaly"
        end
        metrics.decisions:inc(1, { tostring(meta.mode), outcome, meta.fallback and "true" or "false" })
        if type(meta.if_score) == "number" then
            metrics.if_score:observe(meta.if_score)
        end
        if type(meta.latency_ms) == "number" then
            metrics.latency:observe(meta.latency_ms / 1000.0)
        end
    end)
end

local ALLOW_RULE = {
    action = "ALLOW",
    http_status = nil,
    scope = "request",
    reason = "no_security_signal",
    create_ip_ban = false,
}

local log_reasons = {
    insufficient_history=true, window_error=true, ml_cache_miss_or_outage=true,
    ml_unavailable_or_abstention=true, stale_verdict=true, invalid_group=true,
    cache_changed=true, cache_write=true, state_write=true, state_error=true,
    state_busy=true, invalid_response_json=true, timeout=true,
}

local function log_adaptive(meta)
    -- Transport errors and abstention reasons can include arbitrary upstream text.
    local reason = meta.fallback_reason
    if reason and not log_reasons[reason] then reason = "other" end
    pcall(
        ngx.log,
        ngx.WARN,
        string.format(
            "[ML_ADAPTIVE] mode=%s policy=%s model=%s rule=%s level=%d anomaly=%s fallback=%s reason=%s if_score=%s rate_score=%s latency_ms=%s%s",
            tostring(meta.mode),
            tostring(meta.policy_version),
            tostring(meta.model_version),
            tostring(meta.rule_action),
            tonumber(meta.adaptive_level) or 0,
            tostring(meta.ml_anomaly),
            tostring(meta.fallback),
            reason or "ok",
            tostring(meta.if_score or "nil"),
            tostring(meta.rate_score or "nil"),
            tostring(meta.latency_ms or "nil"),
            meta.simulated_action and (" simulated=" .. meta.simulated_action) or ""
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
    local simulate = mode == "shadow" and os.getenv("ASG_ML_SHADOW_SIMULATION_ENABLED") == "true"
    local identity = ngx.md5(remote)
    local group_key = adaptive.cache_group(identity, simulate)
    local now_ms = math.floor(ngx.now() * 1000)

    local features, window_error = tracker.record_and_features(win_dict, group_key, now_ms,
        {prior_only = true})
    local verdict, lookup
    if features then
        verdict, lookup = client.lookup_cached_verdict(verdict_dict, group_key)
        if verdict and type(verdict.cached_at_ms) == "number"
                and (verdict.cached_at_ms > now_ms or now_ms - verdict.cached_at_ms >= 60000) then
            -- The storage TTL is longer than the input horizon.
            verdict, lookup = nil, "invalid"
        end
    else
        -- Do not apply a verdict from an earlier populated window after idle.
        lookup = window_error == "insufficient_history" and "insufficient_history" or "window_error"
    end

    local refresh_ms = tonumber(os.getenv("ASG_ML_REFRESH_MS")) or 1000
    local refresh = features and "skipped" or lookup
    if features and tracker.should_refresh(win_dict, group_key, now_ms, refresh_ms) then
        local scheduled = client.schedule_async_predict(verdict_dict, group_key, features, {
            now_ms = now_ms,
            telemetry = telemetry,
        })
        refresh = scheduled and "scheduled" or "schedule_error"
    end

    local decision, meta = adaptive.decide(ALLOW_RULE, verdict, {
        require_cached = true,
        mode = mode,
        dict = verdict_dict,
        group_key = identity,
        shadow_simulation = simulate,
        now_ms = math.floor(ngx.now() * 1000),
        hysteresis_throttle = tonumber(os.getenv("ASG_ML_HYSTERESIS_THROTTLE")),
        hysteresis_block = tonumber(os.getenv("ASG_ML_HYSTERESIS_BLOCK")),
    })

    if not features then meta.fallback_reason = lookup end
    if ctx and ctx.security then
        ctx.security.ml_mode = meta.mode
        ctx.security.ml_model_version = meta.model_version
        ctx.security.ml_policy_version = meta.policy_version
        ctx.security.ml_adaptive_level = meta.adaptive_level
        ctx.security.ml_simulated_action = meta.simulated_action
        ctx.security.ml_fallback = meta.fallback
    end

    log_adaptive(meta)
    record_metrics(decision, meta)
    if telemetry then
        if meta.simulated_action then
            pcall(telemetry.simulation, meta, verdict, math.floor(ngx.now()*1000))
        end
        telemetry.count("lookup", lookup)
        telemetry.count("refresh", refresh)
        if meta.fallback then
            pcall(telemetry.fallback, meta, lookup, verdict)
        end
    end

    if mode == "enforce" and decision and (decision.http_status == 403 or decision.http_status == 429) then
        if decision.http_status == 403 then
            security_alert(ctx, "block", "adaptive")
        else
            security_alert(ctx, "limit", "adaptive")
        end
        return decision.http_status
    end

    return nil
end

return M
