-- =============================================================================
-- Central request security events. No enforcement or persistent state writes.
-- Restricted audit is independent of Telegram admission and delivery.
-- =============================================================================

local M = {}
local telegram = require("telegram_alert")
local ngx = ngx

-- One primary event per request; order is intentional, not severity scoring.
local DETECTORS = {
    { flag = "waf_sqli", module = "waf_sqli_xss" },
    { flag = "waf_xss", module = "waf_sqli_xss" },
    { flag = "jwt_replay", module = "jwt_auth" },
    { flag = "jwt_alg_attack", module = "jwt_auth" },
    { flag = "bad_bot_scanner", module = "bad_bot" },
    { flag = "xff_chain_abuse", module = "xff_guard" },
}

local function primary_event(security, faults)
    for _, detector in ipairs(DETECTORS) do
        local inspection_rejected = detector.module == "waf_sqli_xss"
            and security.waf_inspection_status ~= nil

        if security[detector.flag] == true
            and not faults[detector.module]
            and not inspection_rejected
        then
            return detector.flag
        end
    end

    if security.login_alert_event == "login_account_guessing"
        or security.login_alert_event == "login_password_spraying"
    then
        return security.login_alert_event
    end
end

local function final_action(terminal, event)
    if terminal.action == "unavailable" then
        return "unavailable"
    elseif terminal.action == "block" then
        return "request_blocked"
    elseif terminal.action == "limit" then
        return "request_limited"
    end

    if event == "login_account_guessing" or event == "login_password_spraying" then
        return "account_lockout"
    end

    return "observed"
end

function M.record(terminal)
    local security = ngx.ctx.security
    if type(security) ~= "table" or security.security_event_recorded then
        return
    end

    if type(terminal) ~= "table" then
        return
    end

    local faults = security.gateway_faults or {}
    if type(faults) ~= "table" then
        return
    end

    local event = primary_event(security, faults)
    if not event then
        return
    end

    -- Direct-client deployment: never use client-supplied forwarding headers.
    local ip = ngx.var.remote_addr
    local request_id = ngx.var.request_id
    local status = tonumber(ngx.var.status)

    if not telegram.valid_source_ip(ip)
        or telegram.format_request_id(request_id) == "n/a"
        or not telegram.valid_status(status)
    then
        ngx.log(ngx.ERR, "[SECURITY_EVENT] Invalid audit metadata")
        return
    end

    local action = final_action(terminal, event)

    -- Audit and notification do not export score quality metadata.
    -- Only publish a completed heuristic score in these channels.
    local score = terminal.risk_state == "final" and terminal.score or nil

    local route = telegram.route_class(ngx.var.log_route_class)
    local method = telegram.method(ngx.var.log_method)

    -- Set the enable flag last; only complete records enter the audit stream.
    ngx.var.log_event_category = event
    ngx.var.log_event_source = ip
    ngx.var.log_event_action = action
    ngx.var.log_event_risk = score and telegram.format_score(score) or "null"
    ngx.var.log_event_route = route
    ngx.var.log_event_method = method
    ngx.var.log_event_enabled = "1"
    security.security_event_recorded = true

    -- No raw payload, headers, signals or free-form metadata are passed.
    -- Even a thrown notification error cannot undo the prepared audit record.
    local ok, result = pcall(telegram.send, {
        ip = ip,
        event = event,
        request_id = request_id,
        route = route,
        method = method,
        score = score,
        action = action,
        status = status,
    })

    if not ok or result == false then
        ngx.log(ngx.ERR, "[SECURITY_EVENT] Notification failed")
    end
end

return M
