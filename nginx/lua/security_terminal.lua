-- =============================================================================
-- Terminal decision telemetry. No enforcement or persistent state mutation.
-- HTTP outcome, Gateway decision and score validity are independent.
-- =============================================================================

local M = {}
local labels = require("metrics_labels")

local STATUS_ACTION = { [403] = "block", [429] = "limit", [503] = "unavailable" }
local INSPECTION_REASONS = {
    [400] = "inspection_invalid",
    [413] = "inspection_limit",
    [415] = "inspection_unsupported",
    [431] = "inspection_limit",
    [503] = "inspection_unavailable",
}
local DEGRADED = {
    "gateway_degraded", "local_rl_error", "redis_rl_fail", "redis_rl_error",
    "redis_bl_fail", "redis_bl_error", "geo_lookup_fail", "jwt_config_error",
    "redis_risk_fail", "redis_risk_error", "redis_risk_contention",
}

local function valid_score(value)
    return type(value) == "number" and value == value and value >= 0 and value <= 100
end

local function risk(s)
    local faults = s.gateway_faults
    if type(faults) == "table" and faults.risk_engine == true then
        return nil, "unavailable"
    end

    if s.waf_inspection_status ~= nil then
        return nil, "not_evaluated"
    end

    if s.risk_evaluation_started ~= true or s.risk_evaluation_completed ~= true then
        if s.risk_evaluation_started == true or s.risk_evaluation_completed == true then
            return nil, "unavailable"
        end
        return nil, "not_evaluated"
    end

    if not valid_score(s.risk_final) then
        return nil, "unavailable"
    end

    if type(faults) == "table" and next(faults) ~= nil then
        return s.risk_final, "partial"
    end

    for _, flag in ipairs(DEGRADED) do
        if s[flag] == true then
            return s.risk_final, "partial"
        end
    end

    -- Final describes evaluation completeness, not score calibration.
    -- The heuristic score is independent of the enforced decision.
    return s.risk_final, "final"
end

-- Only explicit access-phase provenance authorizes a Gateway decision.
-- A status mismatch is incomplete evidence, not a guessed replacement decision.
function M.resolve(security, status)
    local s = type(security) == "table" and security or {}
    local result = {
        action = "not_evaluated",
        reason = "no_gateway_decision",
        source = "none",
        risk_state = "not_evaluated",
    }
    status = tonumber(status)
    result.score, result.risk_state = risk(s)

    if s.waf_inspection_status ~= nil then
        local reason = INSPECTION_REASONS[s.waf_inspection_status]
        if reason and s.waf_inspection_status == status then
            result.action = status == 503 and "unavailable" or "reject"
            result.reason = reason
            result.source = "waf_inspection"
        else
            result.reason = "decision_mismatch"
        end

    elseif s.gateway_terminal_status ~= nil then
        local action = STATUS_ACTION[s.gateway_terminal_status]
        if action and s.gateway_terminal_status == status and s.gateway_terminal_action == action then
            result.action = action
            result.source = s.gateway_terminal_source == "login_accounting"
                and "login_accounting" or "fault_guard"
            if action == "unavailable" then
                result.reason = result.source == "login_accounting"
                    and "login_accounting_unavailable" or "gateway_unavailable"
            else
                result.reason = labels.reason(s.signals, action)
            end
        else
            result.reason = "decision_mismatch"
        end

    elseif s.gateway_event_action ~= nil then
        local action = s.gateway_event_action
        if (action == "block" and status == 403) or (action == "limit" and status == 429) then
            result.action = action
            result.reason = labels.reason(s.signals, action)
            result.source = "security_policy"
        else
            result.reason = "decision_mismatch"
        end

    elseif s.gateway_access_passed == true then
        result.action = "pass"
        result.reason = "none"
        result.source = "security_policy"
    end

    return result
end

function M.score_text(score)
    if not valid_score(score) then
        return "null"
    end
    return string.format("%.1f", score)
end

-- A final score is not necessarily an independent attack label.
-- Missing/partial scores must not pollute the existing final-score histogram.
function M.histogram_eligible(result)
    return result.risk_state == "final" and valid_score(result.score)
        and (result.action == "pass" or result.action == "block" or result.action == "limit")
end

function M.publish(result, vars)
    vars.log_security_block = result.action
    vars.log_security_reason = result.reason
    vars.log_decision_source = result.source
    vars.log_risk_state = result.risk_state
    vars.log_risk_score = M.score_text(result.score)
end

return M
