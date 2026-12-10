-- =============================================================================
-- Telegram notification privacy and admission tests; no real network or secrets.
-- =============================================================================

local source = assert(arg and arg[1], "Production module path required")
local unpack_args = table.unpack or unpack
local MARKER = "SYNTHETIC_PRIVATE_MARKER"
local IP = "192.0.2.10"
local RID = string.rep("a", 32)
local state
local dict = {}
local passed, failed = 0, 0

local function check(value, message)
    if not value then
        error(message or "Assertion failed", 2)
    end
end

local function active(key)
    local entry = state.cache[key]
    if entry and entry.expires <= state.now then
        state.cache[key] = nil
        return nil
    end
    return entry
end

function dict:safe_add(key, value, ttl)
    if state.cache_failure or (state.budget_failure and key:match("^budget:")) then
        return nil, MARKER
    end
    if active(key) then
        return nil, "exists"
    end
    state.cache[key] = { value = value, expires = state.now + ttl }
    return true
end

function dict:incr(key, delta)
    local entry = active(key)
    if state.incr_failure or not entry then
        return nil, MARKER
    end
    entry.value = entry.value + delta
    return entry.value
end

function dict:delete(key)
    state.cache[key] = nil
end

_G.ngx = {
    ERR = 1,
    WARN = 2,
    INFO = 3,
    shared = { telegram_alert_cache = dict },
    time = function()
        return state.now
    end,
    log = function(_, ...)
        local parts = {}
        for index = 1, select("#", ...) do
            parts[index] = tostring(select(index, ...))
        end
        state.logs[#state.logs + 1] = table.concat(parts)
    end,
    timer = {
        at = function(_, fn, ...)
            if state.schedule_failure then
                return nil, MARKER
            end
            state.timers[#state.timers + 1] = { fn = fn, args = { ... } }
            return true
        end,
    },
}

-- Override only these environment reads with synthetic values.
local getenv = os.getenv
os.getenv = function(name)
    if name == "TELEGRAM_BOT_TOKEN" then
        return state.disabled and "" or "synthetic-token"
    elseif name == "TELEGRAM_CHAT_ID" then
        return "0"
    end
    return getenv(name)
end

package.loaded["cjson.safe"] = {
    encode = function(value)
        state.payload = value
        if state.encode_failure then
            return nil, MARKER
        end
        return "synthetic-json"
    end,
}

package.loaded["resty.http"] = {
    new = function()
        if state.http_crash then
            error(MARKER)
        end
        return {
            set_timeout = function(_, timeout)
                state.timeout = timeout
            end,
            request_uri = function(_, url, options)
                state.requests = state.requests + 1
                state.url = url
                state.options = options
                if state.http_failure then
                    return nil, MARKER
                end
                return { status = state.status, body = MARKER }
            end,
        }
    end,
}

local module = assert(loadfile(source))()
package.loaded.telegram_alert = module
local directory = source:match("^(.*[/\\])") or "./"
package.path = directory .. "?.lua;" .. package.path
local terminal = require("security_terminal")
local central = assert(loadfile(directory .. "security_event.lua"))()
local send = module.send

local function reset()
    state = {
        now = 1200,
        cache = {},
        timers = {},
        logs = {},
        requests = 0,
        status = 200,
    }
    ngx.shared.telegram_alert_cache = dict
    ngx.ctx = { security = {} }
    ngx.var = {
        remote_addr = IP,
        request_id = RID,
        status = "403",
        log_route_class = "api",
        log_method = "POST",
        log_event_enabled = "0",
        http_x_forwarded_for = "198.51.100.99",
    }
    module.send = send
end

local function fire(overrides)
    local opts = {
        ip = IP,
        event = "risk_block_decision",
        score = 85,
        request_id = RID,
        details = MARKER,
        attack_type = MARKER,
        reason = MARKER,
    }
    for key, value in pairs(overrides or {}) do
        opts[key] = value
    end
    return module.send(opts)
end

local function run_timer(index, premature)
    local timer = state.timers[index or 1]
    check(timer, "Expected scheduled callback")
    timer.fn(premature == true, unpack_args(timer.args))
end

local function contains(text, value)
    return text:find(value, 1, true) ~= nil
end

local function verify_message()
    local text = state.payload.text
    check(contains(text, "Source IP: " .. IP), "Source IP missing")
    check(contains(text, "Request ID: " .. RID), "Request ID missing")
    check(not contains(text, MARKER), "Free-form metadata leaked")
    check(not contains(text, "synthetic-token"), "Token in message")
    return text
end

local function case(name, fn)
    reset()
    local ok, err = pcall(function()
        fn()
        local logs = table.concat(state.logs, "\n")
        check(not contains(logs, MARKER), "Raw exception or response leaked")
        check(not contains(logs, IP), "Source IP in explicit diagnostic log")
        check(not contains(logs, "synthetic-token"), "Token leaked")
        check(not contains(logs, RID), "Request ID in diagnostic log")
    end)
    if ok then
        passed = passed + 1
        print("PASS " .. name)
    else
        failed = failed + 1
        print("FAIL " .. name .. ": " .. tostring(err))
    end
end

case("Allowlisted risk message includes IP and bounded score", function()
    check(fire() == true)
    run_timer()
    local text = verify_message()
    check(contains(text, "Timestamp: 01/01/1970 07:20:00 (UTC+07:00)"))
    check(contains(text, "Event: risk_block_decision"))
    check(contains(text, "Risk score: 85.0"))
    check(contains(text, "IP ban: not issued by this event."))
    check(not contains(text, "HTTP status:"))
end)

case("HTTPS transport retains timeout and certificate verification", function()
    fire()
    run_timer()
    check(state.requests == 1 and state.timeout == 3000)
    check(state.url == "https://api.telegram.org")
    check(state.options.path == "/botsynthetic-token/sendMessage")
    check(state.options.method == "POST" and state.options.ssl_verify == true)
    check(state.options.body == "synthetic-json")
    check(state.options.headers["Content-Type"] == "application/json")
    check(state.payload.chat_id == "0" and state.payload.disable_web_page_preview == true)
end)

case("Deduplication is per source and bounded event with TTL 600", function()
    check(fire() == true)
    check(fire({ attack_type = "changed raw signal" }) == nil)
    check(#state.timers == 1)
    check(state.cache["dedup:risk_block_decision:" .. IP].expires == 1800)
    check(fire({ event = "legacy_login_threshold" }) == true)
    check(fire({ ip = "192.0.2.11" }) == true)
    check(#state.timers == 3)
    state.now = 1800
    check(fire() == true)
end)

case("Global budget bounds distinct sources and resets next window", function()
    for index = 1, 20 do
        check(fire({ ip = "198.51.100." .. index }) == true)
    end
    check(fire({ ip = "198.51.100.21" }) == nil)
    check(#state.timers == 20)
    check(not state.cache["dedup:risk_block_decision:198.51.100.21"])
    state.now = state.now + 60
    check(fire({ ip = "198.51.100.21" }) == true)
end)

case("Missing admission cache suppresses notification", function()
    ngx.shared.telegram_alert_cache = nil
    check(fire() == false and #state.timers == 0)
end)

case("Dedup cache failure suppresses notification", function()
    state.cache_failure = true
    check(fire() == false and #state.timers == 0)
end)

case("Budget initialization failure releases claim", function()
    state.budget_failure = true
    check(fire() == false and #state.timers == 0)
    check(not state.cache["dedup:risk_block_decision:" .. IP])
end)

case("Budget counter failure releases claim", function()
    state.incr_failure = true
    check(fire() == false and #state.timers == 0)
    check(not state.cache["dedup:risk_block_decision:" .. IP])
end)

case("Scheduling failure releases claim but consumes budget", function()
    state.schedule_failure = true
    check(fire() == false and #state.timers == 0)
    check(not state.cache["dedup:risk_block_decision:" .. IP])
    check(state.cache["budget:20"].value == 1)
    state.schedule_failure = false
    check(fire() == true)
end)

case("Premature callback releases a fresh claim without delivery", function()
    fire()
    run_timer(1, true)
    check(state.requests == 0)
    check(not state.cache["dedup:risk_block_decision:" .. IP])
    check(fire() == true)
end)

case("Expired callback does not delete a renewed claim", function()
    fire()
    state.now = 1800
    check(fire() == true)
    run_timer(1, true)
    check(state.cache["dedup:risk_block_decision:" .. IP])
end)

case("Disabled Telegram does not consume admission budget", function()
    state.disabled = true
    check(fire() == nil and #state.timers == 0 and next(state.cache) == nil)
end)

case("Invalid or unknown event rejected without notification", function()
    check(fire({ event = MARKER }) == nil)
    check(fire({ event = {} }) == nil)
    check(module.send({ ip = IP }) == nil)
    check(#state.timers == 0)
end)

case("Malformed addresses and multiline IP injection rejected", function()
    local invalid = {
        "", "256.1.1.1", "01.2.3.4", "1.2.3.4:80", IP .. "\n" .. MARKER,
        "1::2::3", ":::1", "12345::", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9",
        "1:2:3:4:5:6:7:8::", "fe80::1%eth0", "[::1]", "::ffff:999.0.0.1",
        "::ffff:192.0.2.1:1", {}, 123,
    }
    for _, ip in ipairs(invalid) do
        check(fire({ ip = ip }) == nil, "Malformed address accepted")
    end
    check(#state.timers == 0)
end)

case("Valid IPv4 and IPv6 source addresses retained", function()
    local valid = {
        "0.0.0.0", "255.255.255.255", "::", "::1", "2001:db8::1",
        "2001:db8:0:1:2:3:4:5", "::ffff:192.0.2.10", "1:2:3:4:5:6:192.0.2.1",
    }
    for index, ip in ipairs(valid) do
        check(fire({ ip = ip }) == true)
        run_timer(index)
        check(contains(state.payload.text, "Source IP: " .. ip))
    end
end)

case("Invalid request ID is omitted rather than reflected", function()
    fire({ request_id = MARKER })
    run_timer()
    check(contains(state.payload.text, "Request ID: n/a"))
    check(not contains(state.payload.text, MARKER))
end)

case("Invalid scores are represented as unavailable", function()
    local scores = { -1, 101, 0 / 0, math.huge, -math.huge, MARKER, {} }
    for index, score in ipairs(scores) do
        fire({ ip = "198.51.100." .. index, score = score })
        run_timer(index)
        check(contains(state.payload.text, "Risk score: n/a"))
        check(not contains(state.payload.text, MARKER))
    end
end)

case("Risk score boundaries remain valid", function()
    fire({ score = 0 })
    run_timer()
    check(contains(state.payload.text, "Risk score: 0.0"))
    fire({ ip = "192.0.2.11", score = 100 })
    run_timer(2)
    check(contains(state.payload.text, "Risk score: 100.0"))
end)

case("Login alerts distinguish observation and lockout categories", function()
    local events = {
        legacy_login_threshold = "observe-only",
        login_account_guessing = "account-guessing lockout",
        login_password_spraying = "password-spraying lockout",
    }
    for event, expected in pairs(events) do
        check(fire({ event = event }) == true)
        run_timer(#state.timers)
        local text = verify_message()
        check(contains(text, expected))
        check(not contains(text, "Risk score:"))
        check(contains(text, "IP ban: not issued by this event."))
    end
end)

case("JSON failure logs fixed message and skips transport", function()
    state.encode_failure = true
    fire()
    run_timer()
    check(state.requests == 0)
    check(contains(table.concat(state.logs), "Payload encoding failed"))
end)

case("HTTP failure logs fixed message", function()
    state.http_failure = true
    fire()
    run_timer()
    check(contains(table.concat(state.logs), "Request failed"))
end)

case("HTTP error body is never logged", function()
    state.status = 429
    fire()
    run_timer()
    check(contains(table.concat(state.logs), "Unexpected HTTP status=429"))
end)

case("Malformed HTTP status does not enter logs", function()
    state.status = MARKER
    fire()
    run_timer()
    check(contains(table.concat(state.logs), "Invalid HTTP status"))
end)

case("Delivery exception is contained and sanitized", function()
    state.http_crash = true
    fire()
    run_timer()
    check(contains(table.concat(state.logs), "Delivery callback failed"))
end)

-- Central log-phase integration: use the real formatter and admission module.
local function record(security, status)
    ngx.ctx.security = security
    ngx.var.status = tostring(status or 403)
    if security.risk_final ~= nil and security.gateway_terminal_status ~= 503 then
        security.risk_evaluation_started = true
        security.risk_evaluation_completed = true
    end
    central.record(terminal.resolve(security, ngx.var.status))
end

case("Central WAF SQLi correlates audit and notification", function()
    record({ waf_sqli = true, gateway_event_action = "block", risk_final = 100 })
    check(ngx.var.log_event_enabled == "1")
    check(ngx.var.log_event_category == "waf_sqli")
    check(ngx.var.log_event_source == IP)
    check(ngx.var.log_event_action == "request_blocked")
    check(ngx.var.log_event_risk == "100.0")
    check(ngx.var.log_event_route == "api" and ngx.var.log_event_method == "POST")
    run_timer()
    local text = verify_message()
    check(contains(text, "SQL INJECTION DETECTED"))
    check(contains(text, "Route: api") and contains(text, "Method: POST"))
    check(contains(text, "HTTP status: 403"))
    check(contains(text, "Action: REQUEST BLOCKED"))
    check(not contains(text, ngx.var.http_x_forwarded_for))
end)

case("Central XSS has priority over scanner and no duplicate alert", function()
    record({ waf_xss = true, bad_bot_scanner = true, gateway_event_action = "block" })
    check(ngx.var.log_event_category == "waf_xss")
    check(ngx.var.log_event_risk == "null")
    central.record()
    check(#state.timers == 1)
    run_timer()
    check(contains(state.payload.text, "Risk score: n/a"))
end)

case("Central scanner, JWT and XFF categories are eligible", function()
    for index, event in ipairs({
        "bad_bot_scanner", "jwt_replay", "jwt_alg_attack", "xff_chain_abuse",
    }) do
        record({ [event] = true, gateway_event_action = "block" })
        check(ngx.var.log_event_category == event)
        run_timer(index)
        check(contains(state.payload.text, "Event: " .. event))
    end
end)

case("Central ordinary denials and raw signals are not attack evidence", function()
    for _, security in ipairs({
        {}, { jwt_missing = true }, { jwt_invalid = true }, { rate_limit_hard = true },
        { ip_blacklisted = true }, { signals = { "waf_sqli" } },
        { gateway_terminal_status = 503, gateway_terminal_action = "unavailable" },
    }) do
        record(security)
        check(ngx.var.log_event_enabled == "0")
    end
    check(#state.timers == 0)
end)

case("Central faulty detector and inspection rejection are excluded", function()
    record({ waf_sqli = true, gateway_faults = { waf_sqli_xss = true } })
    check(ngx.var.log_event_enabled == "0")
    record({ waf_xss = true, waf_inspection_status = 400 }, 400)
    check(ngx.var.log_event_enabled == "0" and #state.timers == 0)
end)

case("Central preserved denial after risk fault does not invent a score", function()
    record({
        waf_sqli = true, risk_final = 100, gateway_faults = { risk_engine = true },
        gateway_terminal_status = 403, gateway_terminal_action = "block",
    })
    check(ngx.var.log_event_action == "request_blocked")
    check(ngx.var.log_event_risk == "null")
end)

case("Central partial score is omitted without losing security event", function()
    record({
        waf_sqli = true,
        gateway_event_action = "block",
        gateway_degraded = true,
        risk_final = 80,
    })

    check(ngx.var.log_event_enabled == "1")
    check(ngx.var.log_event_action == "request_blocked")
    check(ngx.var.log_event_risk == "null")

    run_timer()

    check(contains(state.payload.text, "Risk score: n/a"))
    check(contains(state.payload.text, "Action: REQUEST BLOCKED"))
end)

case("Central completed zero score is preserved", function()
    record({
        waf_sqli = true,
        gateway_event_action = "block",
        risk_final = 0,
    })

    check(ngx.var.log_event_enabled == "1")
    check(ngx.var.log_event_risk == "0.0")

    run_timer()

    check(contains(state.payload.text, "Risk score: 0.0/100"))
end)

case("Central upstream 403 is not attributed to Gateway enforcement", function()
    record({ bad_bot_scanner = true, risk_action = "block" })
    check(ngx.var.log_event_action == "observed")
    run_timer()
    check(contains(state.payload.text, "Action: DETECTION OBSERVED"))
end)

case("Central independent detection on unavailable response stays distinct", function()
    record({
        jwt_replay = true, risk_final = 100,
        gateway_terminal_status = 503, gateway_terminal_action = "unavailable",
    }, 503)
    check(ngx.var.log_event_action == "unavailable")
    check(ngx.var.log_event_risk == "null")
end)

case("Central Login V3 uses actual HTTP status, not a fabricated 403", function()
    record({ login_alert_event = "login_password_spraying" }, 302)
    check(ngx.var.log_event_action == "account_lockout")
    run_timer()
    check(contains(state.payload.text, "HTTP status: 302"))
    check(contains(state.payload.text, "ACCOUNT LOCKOUT REPORTED"))
end)

case("Central audit persists through disabled and duplicate notifications", function()
    state.disabled = true
    record({ waf_sqli = true })
    check(ngx.var.log_event_enabled == "1" and #state.timers == 0)
    state.disabled = false
    record({ waf_sqli = true })
    check(#state.timers == 1)
    ngx.var.log_event_enabled = "0"
    record({ waf_sqli = true })
    check(ngx.var.log_event_enabled == "1" and #state.timers == 1)
end)

case("Central audit persists through exhausted notification budget", function()
    for index = 1, 20 do
        check(fire({ ip = "198.51.100." .. index }) == true)
    end
    record({ waf_sqli = true })
    check(ngx.var.log_event_enabled == "1" and #state.timers == 20)
end)

case("Central audit persists through notification exception", function()
    module.send = function()
        error(MARKER)
    end
    record({ waf_sqli = true })
    check(ngx.var.log_event_enabled == "1")
    check(contains(table.concat(state.logs), "Notification failed"))
end)

case("Central invalid peer or request ID cannot enter audit", function()
    ngx.var.remote_addr = MARKER
    record({ waf_sqli = true })
    check(ngx.var.log_event_enabled == "0")
    ngx.var.remote_addr = IP
    ngx.var.request_id = MARKER
    record({ waf_sqli = true })
    check(ngx.var.log_event_enabled == "0" and #state.timers == 0)
end)

case("Central route and method categories reject free-form metadata", function()
    ngx.var.log_route_class = MARKER
    ngx.var.log_method = MARKER
    record({ waf_sqli = true })
    check(ngx.var.log_event_route == "other" and ngx.var.log_event_method == "other")
    run_timer()
    verify_message()
end)

case("Authorized ban notification distinguishes actual issuance", function()
    fire({ event = "authorized_ip_ban", ttl = 300 })
    run_timer()
    local text = verify_message()
    check(contains(text, "IP ban: issued."))
    check(contains(text, "Ban TTL: 300s"))
    check(not contains(text, "HTTP status:"))
end)

os.getenv = getenv
print(string.format("Telegram alert tests: %d passed, %d failed, %d total", passed, failed, passed + failed))
if failed > 0 then
    os.exit(1)
end
