-- =============================================================================
-- Telegram notifications: bounded event metadata and validated source IP.
-- Notification failures must never change security enforcement.
-- =============================================================================

local M = {}
local ngx = ngx
local cjson = require("cjson.safe")

local DEDUP_TTL = 600
local BUDGET_WINDOW = 60
local BUDGET_LIMIT = 20
local BUDGET_TTL = 120

local EVENTS = {
    risk_block_decision = "Risk Engine selected a request block decision.",
    waf_sqli = "SQL injection pattern detected by WAF.",
    waf_xss = "Cross-site scripting pattern detected by WAF.",
    bad_bot_scanner = "Security scanner signature detected.",
    jwt_replay = "JWT source binding mismatch detected; possible replay.",
    jwt_alg_attack = "Disallowed JWT algorithm detected.",
    xff_chain_abuse = "Excessive forwarded-address chain detected.",
    authorized_ip_ban = "Authorized temporary IP ban committed to Redis.",
    legacy_login_threshold = "Shared-IP login failure threshold observed (observe-only).",
    login_account_guessing = "Login Accounting V3 reported an account-guessing lockout.",
    login_password_spraying = "Login Accounting V3 reported a password-spraying lockout.",
}


-- =============================================================================
-- INPUT VALIDATION
-- =============================================================================

local function valid_ipv4(ip)
    if #ip > 15 then
        return false
    end

    local a, b, c, d = ip:match("^([0-9]+)%.([0-9]+)%.([0-9]+)%.([0-9]+)$")
    if not a then
        return false
    end

    for _, part in ipairs({ a, b, c, d }) do
        if #part > 3 or tonumber(part) > 255
            or (#part > 1 and part:sub(1, 1) == "0")
        then
            return false
        end
    end

    return true
end

local function count_hextets(side)
    if side == "" then
        return 0
    end

    if side:sub(1, 1) == ":" or side:sub(-1) == ":" then
        return nil
    end

    local count = 0
    for part in side:gmatch("[^:]+") do
        if #part > 4 or not part:match("^[0-9a-fA-F]+$") then
            return nil
        end
        count = count + 1
    end

    return count
end

local function valid_source_ip(ip)
    if type(ip) ~= "string" or #ip == 0 or #ip > 45 then
        return false
    end

    if not ip:find(":", 1, true) then
        return valid_ipv4(ip)
    end

    -- An IPv4 tail occupies exactly two IPv6 hextets.
    if ip:find(".", 1, true) then
        local prefix, tail = ip:match("^(.*:)([0-9.]+)$")
        if not prefix or not valid_ipv4(tail) then
            return false
        end
        ip = prefix .. "0:0"
    end

    if ip:find(":::", 1, true) or ip:find("[^0-9a-fA-F:]") then
        return false
    end

    local compressed = ip:find("::", 1, true)
    if not compressed then
        return count_hextets(ip) == 8
    end

    if ip:find("::", compressed + 2, true) then
        return false
    end

    local left = count_hextets(ip:sub(1, compressed - 1))
    local right = count_hextets(ip:sub(compressed + 2))

    return left ~= nil and right ~= nil and left + right < 8
end

local function format_score(score)
    if type(score) ~= "number" or score ~= score or score < 0 or score > 100 then
        return "n/a"
    end

    return string.format("%.1f", score)
end

local function format_request_id(value)
    if type(value) == "string" and #value == 32 and value:match("^[0-9a-fA-F]+$") then
        return value
    end

    return "n/a"
end

local ROUTES = {
    main = true, login = true, dologin = true, logout = true,
    password = true, doctor_signup = true, profile_update = true,
    profile = true, admin = true, django_admin = true, api = true,
    static = true, media = true, health = true, metrics = true, acme = true,
}

local METHODS = {
    GET = true, HEAD = true, POST = true, PUT = true, PATCH = true,
    DELETE = true, OPTIONS = true, CONNECT = true, TRACE = true,
}

local ACTIONS = {
    request_blocked = "REQUEST BLOCKED",
    request_limited = "REQUEST LIMITED",
    account_lockout = "ACCOUNT LOCKOUT REPORTED",
    unavailable = "GATEWAY UNAVAILABLE",
    observed = "DETECTION OBSERVED",
}

local TITLES = {
    waf_sqli = "SQL INJECTION DETECTED",
    waf_xss = "XSS DETECTED",
    bad_bot_scanner = "SECURITY SCANNER DETECTED",
    jwt_replay = "POSSIBLE JWT REPLAY",
    jwt_alg_attack = "JWT ALGORITHM VIOLATION",
    xff_chain_abuse = "XFF CHAIN ABUSE DETECTED",
    authorized_ip_ban = "AUTHORIZED IP BAN ISSUED",
    login_account_guessing = "ACCOUNT-GUESSING LOCKOUT",
    login_password_spraying = "PASSWORD-SPRAYING LOCKOUT",
    legacy_login_threshold = "LOGIN FAILURE OBSERVATION",
    risk_block_decision = "RISK BLOCK DECISION",
}

local DETECTIONS = {
    waf_sqli = true, waf_xss = true, bad_bot_scanner = true,
    jwt_replay = true, jwt_alg_attack = true, xff_chain_abuse = true,
}

local function bounded(value, allowed)
    if type(value) == "string" and allowed[value] then
        return value
    end
    return "other"
end

local function valid_status(status)
    return type(status) == "number" and status >= 100
        and status <= 599 and status % 1 == 0
end

-- Shared validators for the restricted request audit and notification boundary.
M.valid_source_ip = valid_source_ip
M.format_request_id = format_request_id
M.format_score = format_score
M.valid_status = valid_status

function M.route_class(value)
    return bounded(value, ROUTES)
end

function M.method(value)
    return bounded(value, METHODS)
end

local function format_alert(opts)
    local timestamp = os.date("!%d/%m/%Y %H:%M:%S", ngx.time() + 7 * 3600)
    local lines = {
        "🛡 ADAPTIVE SECURITY GATEWAY",
        "────────────────────────",
        "⚠ " .. TITLES[opts.event],
        "Timestamp: " .. timestamp .. " (UTC+07:00)",
        "Source IP: " .. opts.ip,
        "Event: " .. opts.event,
    }

    if opts.route ~= nil then
        lines[#lines + 1] = "Route: " .. M.route_class(opts.route)
    end
    if opts.method ~= nil then
        lines[#lines + 1] = "Method: " .. M.method(opts.method)
    end
    if DETECTIONS[opts.event] or opts.event == "risk_block_decision" then
        local score = format_score(opts.score)
        lines[#lines + 1] = "Risk score: " .. (score == "n/a" and score or score .. "/100")
    end
    if type(opts.action) == "string" and ACTIONS[opts.action] then
        lines[#lines + 1] = "Action: " .. ACTIONS[opts.action]
    end
    if valid_status(opts.status) then
        lines[#lines + 1] = "HTTP status: " .. tostring(opts.status)
    end
    if opts.event == "authorized_ip_ban" then
        lines[#lines + 1] = "IP ban: issued."
        if type(opts.ttl) == "number" and opts.ttl >= 1
            and opts.ttl <= 300 and opts.ttl % 1 == 0
        then
            lines[#lines + 1] = "Ban TTL: " .. tostring(opts.ttl) .. "s"
        end
    else
        lines[#lines + 1] = "IP ban: not issued by this event."
    end
    lines[#lines + 1] = "Request ID: " .. format_request_id(opts.request_id)
    lines[#lines + 1] = "────────────────────────"
    lines[#lines + 1] = EVENTS[opts.event]

    return table.concat(lines, "\n")
end


-- =============================================================================
-- ASYNCHRONOUS DELIVERY
-- =============================================================================

local function deliver(token, chat_id, message)
    local payload = cjson.encode({
        chat_id = chat_id,
        text = message,
        disable_web_page_preview = true,
    })

    if not payload then
        ngx.log(ngx.ERR, "[TELEGRAM] Payload encoding failed")
        return
    end

    local http = require("resty.http")
    local httpc = http.new()
    httpc:set_timeout(3000)

    local res = httpc:request_uri("https://api.telegram.org", {
        method = "POST",
        path = "/bot" .. token .. "/sendMessage",
        body = payload,
        headers = {
            ["Content-Type"] = "application/json",
            ["Host"] = "api.telegram.org",
        },
        ssl_verify = true,
    })

    if type(res) ~= "table" then
        ngx.log(ngx.ERR, "[TELEGRAM] Request failed")
        return
    end

    local status = res.status
    if type(status) ~= "number" or status ~= status
        or status < 100 or status > 599 or status % 1 ~= 0
    then
        ngx.log(ngx.ERR, "[TELEGRAM] Invalid HTTP status")
        return
    end

    if status ~= 200 then
        ngx.log(ngx.ERR, "[TELEGRAM] Unexpected HTTP status=", status)
        return
    end

    ngx.log(ngx.INFO, "[TELEGRAM] HTTP response accepted status=200")
end

local function release_claim(dict, key, claimed_at)
    -- Do not remove a potentially renewed marker after its original TTL.
    if ngx.time() < claimed_at + DEDUP_TTL - 1 then
        dict:delete(key)
    end
end

local function notify_timer(premature, token, chat_id, message, key, claimed_at)
    if premature then
        local dict = ngx.shared.telegram_alert_cache
        if dict then
            release_claim(dict, key, claimed_at)
        end
        ngx.log(ngx.WARN, "[TELEGRAM] Timer aborted before delivery")
        return
    end

    local ok = pcall(deliver, token, chat_id, message)
    if not ok then
        ngx.log(ngx.ERR, "[TELEGRAM] Delivery callback failed")
    end
end


-- =============================================================================
-- ADMISSION CONTROL AND PUBLIC API
-- =============================================================================

local function schedule(opts)
    if type(opts) ~= "table" or type(opts.event) ~= "string"
        or not EVENTS[opts.event] or not valid_source_ip(opts.ip)
    then
        ngx.log(ngx.WARN, "[TELEGRAM] Invalid notification metadata")
        return nil
    end

    local token = os.getenv("TELEGRAM_BOT_TOKEN")
    local chat_id = os.getenv("TELEGRAM_CHAT_ID")
    if not token or token == "" or not chat_id or chat_id == "" then
        return nil
    end

    local dict = ngx.shared.telegram_alert_cache
    if not dict then
        ngx.log(ngx.ERR, "[TELEGRAM] Admission cache unavailable")
        return false
    end

    local now = ngx.time()
    local key = "dedup:" .. opts.event .. ":" .. opts.ip
    local claimed, claim_err = dict:safe_add(key, true, DEDUP_TTL)
    if not claimed then
        if claim_err == "exists" then
            return nil
        end
        ngx.log(ngx.ERR, "[TELEGRAM] Dedup admission failed")
        return false
    end

    local budget_key = "budget:" .. math.floor(now / BUDGET_WINDOW)
    local initialized, init_err = dict:safe_add(budget_key, 0, BUDGET_TTL)
    if not initialized and init_err ~= "exists" then
        release_claim(dict, key, now)
        ngx.log(ngx.ERR, "[TELEGRAM] Budget initialization failed")
        return false
    end

    local count = dict:incr(budget_key, 1)
    if not count then
        release_claim(dict, key, now)
        ngx.log(ngx.ERR, "[TELEGRAM] Budget counter failed")
        return false
    end

    if count > BUDGET_LIMIT then
        release_claim(dict, key, now)
        return nil
    end

    -- A failed schedule still consumes budget; never refund a shared counter.
    local ok = ngx.timer.at(0, notify_timer, token, chat_id, format_alert(opts), key, now)
    if not ok then
        release_claim(dict, key, now)
        ngx.log(ngx.ERR, "[TELEGRAM] Timer scheduling failed")
        return false
    end

    return true
end

function M.send(opts)
    local ok, result = pcall(schedule, opts)
    if not ok then
        ngx.log(ngx.ERR, "[TELEGRAM] Notification scheduling failed")
        return false
    end

    return result
end

return M
