-- =============================================================================
-- P0.9.1.4: Request-scoped compatibility refactor.
-- Remove IP reputation state; retain legacy scoring until P0.9.1.6.
-- No Redis, IP identity, persistent score, ban writes, or external calls.
-- =============================================================================

local M = {}
local ngx = ngx
local MAX_RISK = 100
local DEFAULT_LIMIT = 50
local DEFAULT_BLOCK = 80
local warned_thresholds = false

-- Legacy weights retained for controlled comparison only.
-- Do not use these as the calibrated P0.9.1.3 registry.
local SIGNAL_BONUS = {
    xff_private_client = 5,
    xff_private_chain = 25,
    xff_chain_abuse = 15,
    xff_spoof = 25,
    xff_malformed = 10,
    bad_bot_scanner = 10,
    bad_bot_headless = 10,
    dev_tool = 5,
    empty_ua = 5,
    ua_unknown = 5,
    waf_sqli = 25,
    waf_xss = 20,
    jwt_replay = 15,
    jwt_alg_attack = 20,
    rate_limit_hard = 15,
    geo_block = 5,
}

local function finite(value)
    return type(value) == "number"
        and value == value
        and value ~= math.huge
        and value ~= -math.huge
end

local function thresholds()
    local raw_limit = os.getenv("RISK_LIMIT_THRESHOLD")
    local raw_block = os.getenv("RISK_BLOCK_THRESHOLD")
    local limit = DEFAULT_LIMIT
    local block = DEFAULT_BLOCK

    if raw_limit ~= nil then limit = tonumber(raw_limit) end
    if raw_block ~= nil then block = tonumber(raw_block) end

    if not finite(limit) or not finite(block)
        or limit <= 0 or limit >= block or block > MAX_RISK then
        if not warned_thresholds then
            ngx.log(ngx.WARN, "[RISK][CONFIG] Invalid thresholds; using defaults")
            warned_thresholds = true
        end

        return DEFAULT_LIMIT, DEFAULT_BLOCK
    end

    return limit, block
end

local function legacy_score(security)
    local base = security.risk
    if base == nil then base = 0 end

    -- Detectors may add raw points before request-level normalization.
    assert(finite(base) and base >= 0, "invalid detector score")
    base = math.min(base, MAX_RISK)
    local signals = security.signals
    if signals == nil then signals = {} end

    assert(type(signals) == "table", "invalid security signals")
    local present = {}
    for _, signal in ipairs(signals) do
        assert(type(signal) == "string", "invalid security signal")
        local prefix = signal:match("^([^:]+)") or signal
        present[prefix] = true
    end

    local bonus = 0
    for signal, points in pairs(SIGNAL_BONUS) do
        if present[signal] then bonus = bonus + points end
    end

    -- Legacy combinations retained; replacement requires calibrated evidence.
    if present.waf_sqli and present.bad_bot_scanner then bonus = bonus + 15 end
    if present.rate_limit_hard and present.geo_block then bonus = bonus + 10 end
    if present.jwt_invalid and present.rate_limit_hard then bonus = bonus + 10 end
    if present.waf_xss and present.jwt_missing then bonus = bonus + 15 end
    if present.bad_bot_headless and present.waf_sqli then bonus = bonus + 20 end
    if present.xff_private_client and present.jwt_invalid then bonus = bonus + 15 end

    return math.min(base + bonus, MAX_RISK)
end

local function publish(security, score, action)
    security.risk_final = score
    security.risk_action = action
    ngx.var.log_risk_score = string.format("%.1f", score)
    ngx.var.log_security_block = action
end

local function deny(security, score)
    security.block = true
    security.rate_only_limited = false
    publish(security, score, "block")
end

function M.run(ctx)
    assert(type(ctx) == "table" and type(ctx.security) == "table", "invalid risk context")
    local security = ctx.security
    local score = legacy_score(security)
    local limit, block = thresholds()

    -- Preserve explicit prior denial and WAF request-scoped enforcement.
    if security.risk_action == "block" or security.waf_sqli == true
        or security.waf_xss == true then
        deny(security, score)
        return
    end

    -- Retain the baseline mixed-control contract for this migration step.
    -- P0.9.1.6 will unify mandatory-control precedence and score semantics.
    local independent_abuse = security.waf_sqli or security.waf_xss
        or security.rate_limit_hard or security.redis_rate_exceeded
        or security.bad_bot_scanner or security.xff_chain_abuse

    if security.jwt_missing and not independent_abuse then
        deny(security, score)
        return
    end

    local rate_violation = security.rate_limit_hard or security.rate_limit_burst
        or security.redis_rate_exceeded
    local attack_evidence = security.waf_sqli or security.waf_xss
        or security.bad_bot_scanner or security.xff_chain_abuse
        or security.jwt_replay or security.jwt_alg_attack or security.jwt_invalid
        or security.geo_blocked or security.ip_blacklisted

    if rate_violation and not attack_evidence then
        security.block = true
        security.rate_only_limited = true
        publish(security, score, "limit")
        return
    end

    -- Scanner verdicts are already request-local. Never consult historical state.
    -- Preserve thresholds for legacy synthetic scanner contexts with no denial.
    if security.bad_bot_scanner == true then
        if security.block == true or score >= block then
            deny(security, score)
        elseif score >= limit then
            publish(security, score, "limit")
        else
            publish(security, score, "pass")
        end

        return
    end

    -- Headless-only behavior is unchanged in the compatibility phase.
    if security.bad_bot_headless and security.block ~= true then
        publish(security, score, "limit")
        return
    end

    -- Retain pre-existing context policy until calibrated score enforcement.
    local action = security.risk_action
    if action == nil then action = security.block and "block" or "pass" end

    publish(security, score, action)
end

return M
