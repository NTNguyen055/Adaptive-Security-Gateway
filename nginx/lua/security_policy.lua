-- P0.2.4-A: Unified Security Decision Policy (pure Lua; not wired into nginx.conf).
-- IMPORTANT: This module makes REQUEST decisions only. It NEVER creates Redis IP bans.
-- Signals and ban verdicts MUST come from trusted server-side modules, never headers.
-- Compatible with LuaJIT / Lua 5.1; no ngx, Redis, network, or mutable global state.

local M = {}

-- Canonical signal IDs and their trusted in-process producers.
-- A new detector must be registered and contract-tested before enforcement.
local SOURCE = {
    waf_sqli = "waf_sqli_xss",
    waf_xss = "waf_sqli_xss",

    bad_bot_scanner = "bad_bot",
    bad_bot_headless = "bad_bot",

    empty_ua = "bad_bot",
    ua_unknown = "bad_bot",
    dev_tool = "bad_bot",

    xff_chain_abuse = "xff_guard",
    xff_spoof = "xff_guard",
    xff_malformed = "xff_guard",
    xff_private_chain = "xff_guard",
    xff_private_client = "xff_guard",

    geo_block = "geo_block",
    geo_unknown = "geo_block",
    geo_private = "geo_block",

    jwt_missing = "jwt_auth",
    jwt_malformed = "jwt_auth",
    jwt_invalid = "jwt_auth",
    jwt_blocked_cache = "jwt_auth",
    jwt_alg_attack = "jwt_auth",
    jwt_payload_invalid = "jwt_auth",
    jwt_no_exp = "jwt_auth",
    jwt_expired = "jwt_auth",
    jwt_nbf = "jwt_auth",
    jwt_iat_future = "jwt_auth",
    jwt_replay = "jwt_auth",       -- Existing code uses IP mismatch as this signal.
    jwt_ip_changed = "jwt_auth",   -- Future explicit, less accusatory signal.

    rate_limit_hard = "rate_limit",
    rate_limit_burst = "rate_limit",

    redis_rate_exceeded = "rate_limit_redis",
    redis_rate_warn = "rate_limit_redis",

    brute_force_attack = "brute_force_login", -- Legacy signal, to migrate.
    auth_account_backoff = "login_accounting", -- Future V3 signal.

    ml_anomaly = "ml_detector",    -- Observe-only until calibrated and verified.

    ip_blacklist_manual = "ip_blacklist",
    ip_blacklist_auto = "ip_blacklist",
    ip_blacklist_cached = "ip_blacklist",
}

local function decision(action, status, scope, reason)
    return {
        action = action,
        http_status = status, -- nil means forward normally.
        scope = scope,
        reason = reason,
        create_ip_ban = false, -- An IP-ban writer is a separate, audited component.
    }
end

local function first_present(present, candidates)
    -- Deterministic order: do not use pairs() for selecting the reason code.
    for _, name in ipairs(candidates) do
        if present[name] then return name end
    end
    return nil
end

local AUTH_ORDER = {
    "jwt_alg_attack", "jwt_invalid", "jwt_blocked_cache", "jwt_malformed",
    "jwt_payload_invalid", "jwt_no_exp", "jwt_expired", "jwt_nbf",
    "jwt_iat_future", "jwt_missing",
}
local BLOCK_ORDER = {
    "waf_sqli", "waf_xss", "xff_chain_abuse", "geo_block",
    "bad_bot_scanner", "brute_force_attack", "ip_blacklist_manual",
    "ip_blacklist_auto", "ip_blacklist_cached",
}
local LIMIT_ORDER = {
    "rate_limit_hard", "rate_limit_burst", "redis_rate_exceeded",
    "bad_bot_headless",
}

-- Input is produced by a trusted in-process adapter; source strings are NOT
-- cryptographic attestations. Never pass HTTP headers or client JSON into it.
-- The caller MUST handle (nil, error) as UNAVAILABLE, never as ALLOW.
local MAX_SIGNALS = 64
local MAX_NAME_LENGTH = 64
local function valid_name(value)
    return type(value) == "string" and #value > 0
        and #value <= MAX_NAME_LENGTH
        and value:match("^[a-z][a-z0-9_]*$") ~= nil
end

local function valid_bool(value)
    return value == nil or type(value) == "boolean"
end

local function validate_signals(signals)
    if type(signals) ~= "table" then return nil, "invalid_signals" end

    local count = 0
    local highest = 0
    -- pairs() catches sparse, mixed-key or map-style tables that ipairs()
    -- would silently skip. Bound before parsing to limit per-request CPU.
    for key in pairs(signals) do
        if type(key) ~= "number" or key < 1 or key % 1 ~= 0 then
            return nil, "invalid_signal_array"
        end
        count = count + 1
        if count > MAX_SIGNALS then return nil, "too_many_signals" end
        if key > highest then highest = key end
    end
    if highest ~= count then return nil, "invalid_signal_array" end

    local present = {}
    for i = 1, count do
        local event = signals[i]
        if type(event) ~= "table" or not valid_name(event.id)
            or not valid_name(event.source) then
            return nil, "invalid_signal_at_" .. tostring(i)
        end
        local expected = SOURCE[event.id]
        if expected and event.source ~= expected then
            return nil, "invalid_signal_source:" .. event.id
        end
        -- Unknown signals may be logged, but cannot activate enforcement.
        present[event.id] = true
    end
    return present, count
end

function M.evaluate(input)
    if type(input) ~= "table" then return nil, "invalid_input" end
    if not valid_bool(input.required_control_failed)
        or not valid_bool(input.jwt_required)
        or not valid_bool(input.account_restricted)
        or not valid_bool(input.legacy_blocked)
        or not valid_bool(input.legacy_rate_only) then
        return nil, "invalid_boolean_field"
    end
    if input.jwt_status ~= nil
        and input.jwt_status ~= "verified"
        and input.jwt_status ~= "missing"
        and input.jwt_status ~= "invalid"
        and input.jwt_status ~= "ip_changed"
        and input.jwt_status ~= "error" then
        return nil, "invalid_jwt_status"
    end
    if input.risk_score ~= nil then
        local score = input.risk_score
        if type(score) ~= "number" or score ~= score or score < 0
            or score > 100 then
            return nil, "invalid_risk_score"
        end
    end

    local present, count_or_error = validate_signals(input.signals or {})
    if not present then return nil, count_or_error end
    local has_any_signal = count_or_error > 0

    if input.required_control_failed == true then
        return decision("UNAVAILABLE", 503, "request", "required_security_control_failed")
    end

    local ban = input.ip_ban
    if ban ~= nil then
        if type(ban) ~= "table" or type(ban.active) ~= "boolean" then
            return nil, "invalid_ip_ban_verdict"
        end
        if ban.active then
            if ban.verified ~= true or (ban.origin ~= "manual" and ban.origin ~= "automatic") then
                return nil, "unverified_ip_ban"
            end
            return decision("DENY_IP", 403, "ip", "ip_blacklist_" .. ban.origin)
        end
    end

    -- No protected request may pass merely because the JWT module emitted no signal.
    -- The gateway adapter must supply jwt_status from successful server-side verification.
    if input.jwt_required == true then
        local status = input.jwt_status
        if status == nil or status == "error" then
            return decision("UNAVAILABLE", 503, "request", "jwt_verification_unavailable")
        end
        local jwt_reason = first_present(present, AUTH_ORDER)
        if jwt_reason or status == "missing" or status == "invalid" then
            return decision("BLOCK_REQUEST", 403, "request", jwt_reason or "jwt_denied")
        end
        if present.jwt_replay or present.jwt_ip_changed or status == "ip_changed" then
            -- An IP change is not proof that the source IP is malicious.
            return decision("REAUTH_SESSION", 401, "session", "jwt_ip_binding_changed")
        end
    end

    -- Auth denial is mandatory whenever the trusted JWT detector reported it,
    -- even if the route configuration says JWT is not normally required.
    local auth_reason = first_present(present, AUTH_ORDER)
    if auth_reason then
        return decision("BLOCK_REQUEST", 403, "request", auth_reason)
    end
    if present.jwt_replay or present.jwt_ip_changed then
        return decision("REAUTH_SESSION", 401, "session", "jwt_ip_binding_changed")
    end

    local attack_reason = first_present(present, BLOCK_ORDER)
    if attack_reason then
        return decision("BLOCK_REQUEST", 403, "request", attack_reason)
    end

    -- Adapter only marks legacy_blocked for NON-rate detector denials.
    -- It is never safe to downgrade an otherwise-unmapped security block.
    local limit_reason = first_present(present, LIMIT_ORDER)
    if input.legacy_blocked == true then
        return decision("BLOCK_REQUEST", 403, "request", "unmapped_detector_block")
    end

    if input.account_restricted == true or present.auth_account_backoff then
        return decision("ACCOUNT_RESTRICT", 429, "account", "auth_account_backoff")
    end

    if limit_reason then
        return decision("THROTTLE", 429, "request", limit_reason)
    end

    if has_any_signal or (input.risk_score or 0) > 0 then
        return decision("OBSERVE", nil, "request", "context_or_unconfirmed_signal")
    end
    return decision("ALLOW", nil, "request", "no_security_signal")
end

-- P0.9.1: Classify canonical observations for research, not enforcement.
-- A family is a conservative grouping, not proof of independence.
local FAMILY = {
    waf_sqli_xss = "content",
    bad_bot = "client_agent",
    xff_guard = "network_context",
    geo_block = "geography",
    jwt_auth = "authentication",
    rate_limit = "request_rate",
    rate_limit_redis = "request_rate",
    brute_force_login = "login_history",
    login_accounting = "login_history",
    ml_detector = "model_observation",
    ip_blacklist = "ban_policy",
}

local function evidence_group(id)
    if id == "brute_force_attack" or id == "ml_anomaly"
        or id == "redis_rate_warn" then
        return "observation"
    end
    if id == "auth_account_backoff" or first_present({ [id] = true }, LIMIT_ORDER) then
        return "mitigation"
    end
    if first_present({ [id] = true }, AUTH_ORDER)
        or first_present({ [id] = true }, BLOCK_ORDER)
        or id == "jwt_replay" or id == "jwt_ip_changed" then
        return "policy"
    end
    return "observation"
end

function M.summarize_evidence(signals)
    local present, err = validate_signals(signals)
    if not present then return nil, err end

    local summary = {
        known = 0,
        unknown = 0,
        family_count = 0,
        groups = { policy = 0, mitigation = 0, observation = 0 },
    }
    local families = {}
    for id in pairs(present) do
        local producer = SOURCE[id]
        if producer then
            local family = FAMILY[producer]
            if not family then return nil, "unclassified_producer" end
            local group = evidence_group(id)
            summary.known = summary.known + 1
            summary.groups[group] = summary.groups[group] + 1
            if not families[family] then
                families[family] = true
                summary.family_count = summary.family_count + 1
            end
        else
            summary.unknown = summary.unknown + 1
        end
    end
    return summary
end

-- =============================================================================
-- P0.9.1.6: Candidate score decision contract (observation only).
-- Validated in-process input only; does not authorize live enforcement.
-- Existing M.evaluate policy API remains unchanged.
-- =============================================================================

local function finite(value)
    return type(value) == "number"
        and value == value
        and value ~= math.huge
        and value ~= -math.huge
end

local function valid_thresholds(config)
    return type(config) == "table"
        and finite(config.limit)
        and finite(config.block)
        and config.limit > 0
        and config.limit < config.block
        and config.block <= 100
end

local function valid_score(value)
    return finite(value) and value >= 0 and value <= 100
end

-- Research-only current-request context score. No default weight profile.
-- Inputs must be from a trusted offline evaluation, not client data.
-- A complete control state is an assertion by that evaluator, not proof here.
-- Policy/mitigation outcomes, history and ML are not additive context weights.
local function score_context_eligible(id)
    return SOURCE[id] ~= nil and evidence_group(id) == "observation"
        and id ~= "brute_force_attack" and id ~= "ml_anomaly"
end

local function context_result(state, reason, score, version)
    return {
        state = state,
        reason = reason,
        observation_score = score,
        profile_version = version,
        history_enabled = false,
        correlation_enabled = false,
        score_eligible = false,
        enforcement_authorized = false,
    }
end

function M.score_context_candidate(input, profile)
    if type(input) ~= "table" then
        return context_result("unavailable", "invalid_input")
    end
    if input.controls_state == "unavailable" then
        return context_result("unavailable", "control_state")
    end
    if input.controls_state == "not_evaluated" then
        return context_result("not_evaluated", "control_state")
    end
    if input.controls_state ~= "complete" then
        return context_result("unavailable", "invalid_control_state")
    end

    local present = validate_signals(input.signals)
    if not present then
        return context_result("unavailable", "invalid_evidence")
    end

    if profile == nil then
        return context_result("not_evaluated", "profile_absent")
    end
    if not valid_thresholds(profile) or type(profile.weights) ~= "table"
        or type(profile.version) ~= "string" or #profile.version == 0
        or #profile.version > 64 or not profile.version:match("^[%w_.%-]+$") then
        return context_result("unavailable", "invalid_profile")
    end

    -- Validate the whole profile, not only weights seen in this request.
    -- Integer points make aggregation order-independent. The maximum possible
    -- contextual sum must stay below the profile's comparison limit.
    local maxima = {}
    local count = 0
    for id, weight in pairs(profile.weights) do
        count = count + 1
        if count > MAX_SIGNALS or type(id) ~= "string"
            or not score_context_eligible(id) or not valid_score(weight)
            or weight % 1 ~= 0 then
            return context_result("unavailable", "invalid_weight")
        end
        local family = FAMILY[SOURCE[id]]
        if not family then
            return context_result("unavailable", "invalid_family")
        end
        maxima[family] = math.max(maxima[family] or 0, weight)
    end
    if count == 0 then
        return context_result("unavailable", "empty_profile")
    end
    local budget = 0
    for _, value in pairs(maxima) do
        budget = budget + value
    end
    if budget >= profile.limit then
        return context_result("unavailable", "context_budget_exceeded")
    end

    -- Resolve mixed evidence with deterministic state precedence.
    local has_non_context = false
    for id in pairs(present) do
        if not SOURCE[id] then
            return context_result("unavailable", "unknown_evidence")
        end
        if not score_context_eligible(id) then
            has_non_context = true
        end
    end
    if has_non_context then
        return context_result("not_evaluated", "non_context_evidence")
    end

    local contributions = {}
    for id in pairs(present) do
        local weight = profile.weights[id]
        if weight == nil then
            return context_result("unavailable", "missing_weight")
        end
        local family = FAMILY[SOURCE[id]]
        contributions[family] = math.max(contributions[family] or 0, weight)
    end
    local score = 0
    for _, value in pairs(contributions) do
        score = score + value
    end
    return context_result("available", "research_profile", score, profile.version)
end

local function result(action, basis, score, state)
    return {
        action = action,
        basis = basis,
        score = score,
        score_state = state,
        enforcement_authorized = false,
    }
end

function M.evaluate_candidate(input, config)
    if type(input) ~= "table" then
        return result("unavailable", "invalid_input", nil, "unavailable")
    end

    -- Prior decisions are authoritative inputs, not inferred attack labels.
    -- Keep them intact even if scoring input/configuration is unusable.
    local prior = input.prior_action
    if prior == "block" or prior == "limit" or prior == "reject" then
        return result(prior, "prior_policy", nil, "not_evaluated")
    end

    if prior == "unavailable" then
        return result("unavailable", "prior_policy", nil, "unavailable")
    end

    if prior ~= "none" or not valid_thresholds(config) then
        return result("unavailable", "invalid_input", nil, "unavailable")
    end

    -- Complete means all applicable required controls have been verified by
    -- the caller. It cannot be inferred from an empty signal array.
    local controls = input.controls_state
    if controls == "unavailable" then
        return result("unavailable", "control_state", nil, "unavailable")
    end

    if controls == "not_evaluated" then
        return result("not_evaluated", "control_state", nil, "not_evaluated")
    end

    if controls ~= "complete" or type(input.score_eligible) ~= "boolean" then
        return result("unavailable", "invalid_input", nil, "unavailable")
    end

    local state = input.score_state
    if state == "partial" or state == "unavailable" then
        return result("unavailable", "score_state", nil, state)
    end

    if state == "not_evaluated" then
        return result("not_evaluated", "score_state", nil, state)
    end

    if state ~= "final" or not valid_score(input.score) then
        return result("unavailable", "invalid_input", nil, "unavailable")
    end

    if not input.score_eligible then
        return result("not_evaluated", "observation_only", nil, "not_evaluated")
    end

    local action = "pass"
    if input.score >= config.block then
        action = "block"
    elseif input.score >= config.limit then
        action = "limit"
    end

    return result(action, "candidate_score", input.score, "final")
end

-- P4 integration hook: evaluate Rule-Based first, then apply Adaptive Policy
-- (off / shadow / enforce) without altering P0.9 M.evaluate() contract.
function M.evaluate_with_adaptive(input, verdict, adaptive_opts)
    local rule_decision, err = M.evaluate(input)
    if not rule_decision then
        return nil, err
    end
    local ok, adaptive = pcall(require, "adaptive_policy")
    if not ok or type(adaptive) ~= "table" or type(adaptive.decide) ~= "function" then
        return rule_decision, { mode = "off", fallback = true, fallback_reason = "adaptive_module_unavailable" }
    end
    return adaptive.decide(rule_decision, verdict, adaptive_opts)
end

return M
