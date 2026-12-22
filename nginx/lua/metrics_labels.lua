-- Bounded-cardinality labels for Prometheus security metrics.
-- Keep high-cardinality client identifiers in logs, never in metric labels.
local _M = {}

local REASON_PRIORITY = {
    "ip_blacklist_manual", "ip_blacklist_auto", "ip_blacklist_cached", "ip_blacklist",
    "waf_sqli", "waf_xss", "brute_force_attack",
    "jwt_alg_attack", "jwt_replay", "jwt_missing", "jwt_invalid",
    "jwt_malformed", "jwt_blocked_cache", "jwt_payload_invalid",
    "jwt_no_exp", "jwt_expired", "jwt_nbf", "jwt_iat_future",
    "rate_limit_hard", "rate_limit_burst", "redis_rate_exceeded",
    "bad_bot_scanner", "bad_bot_headless", "xff_spoof", "xff_chain_abuse",
    "xff_malformed", "xff_private_chain", "geo_block",
}

-- Add zero, never reset: the shared dict can survive a worker reload.
-- Only initialize combinations that can be emitted by security_terminal.
function _M.seed_decisions(counter)
    for _, reason in ipairs(REASON_PRIORITY) do
        counter:inc(0, {"block", reason})
        counter:inc(0, {"limit", reason})
    end
    counter:inc(0, {"block", "risk_block"})
    counter:inc(0, {"limit", "risk_limit"})
    for _, reason in ipairs({"inspection_invalid", "inspection_limit", "inspection_unsupported"}) do
        counter:inc(0, {"reject", reason})
    end
    for _, reason in ipairs({"inspection_unavailable", "gateway_unavailable", "login_accounting_unavailable"}) do
        counter:inc(0, {"unavailable", reason})
    end
end

function _M.action(value)
    if value == "pass" or value == "block" or value == "limit"
        or value == "reject" or value == "unavailable"
    then
        return value
    end
    return "not_evaluated"
end

function _M.reason(signals, action)
    local present = {}
    if type(signals) == "table" then
        for _, raw in ipairs(signals) do
            if type(raw) == "string" then
                local prefix = raw:match("^([^:]+)")
                if prefix then present[prefix] = true end
            end
        end
    end
    for _, key in ipairs(REASON_PRIORITY) do
        if present[key] then return key end
    end
    if action == "limit" then return "risk_limit" end
    if action == "block" then return "risk_block" end
    return "other"
end

return _M
