-- =============================================================================
-- Bounded behavioral observation, independent of access-log sampling.
-- No enforcement, Redis calls, raw identity or per-client persistent state.
-- =============================================================================

local M = {}
local metrics
local capture

local ROUTES = {
    main = true,
    admin = true,
    login = true,
    dologin = true,
    static = true,
    media = true,
}

local function finite(value)
    return type(value) == "number" and value == value
        and value > -math.huge and value < math.huge
end

local function report_failure(stage)
    if metrics then
        pcall(function()
            metrics.errors:inc(1, { stage })
        end)
    end
    -- Never emit exception text or request metadata.
    pcall(ngx.log, ngx.ERR, "[BEHAVIOR] observation_failed stage=", stage)
end

-- Trusted lab code may attach one worker-local capture before observation starts.
-- No configuration or request can enable it here.
function M.attach_capture(sink)
    if capture or type(sink) ~= "table" or type(sink.arrival) ~= "function"
        or type(sink.completion) ~= "function" or type(sink.report_loss) ~= "function" then
        return false
    end
    capture = sink
    return true
end

local function capture_loss()
    if capture then
        pcall(function()
            capture:report_loss()
        end)
    end
end

local function capture_safe(callback)
    if capture and not pcall(callback) then
        capture_loss()
    end
end

local function now_ms()
    return math.floor(ngx.now() * 1000)
end

local function increment(metric, amount, labels, stage)
    local ok = pcall(function()
        metric:inc(amount, labels)
    end)
    if not ok then
        report_failure(stage)
    end
    return ok
end

function M.init(registry)
    metrics = nil
    local ok, result = pcall(function()
        local registered = {
            arrivals = registry:counter("nginx_behavior_arrivals_total",
                "Requests entering an observed security pipeline", { "route" }),
            completions = registry:counter("nginx_behavior_completions_total",
                "Observed requests reaching log phase", { "route", "status_class" }),
            bytes = registry:counter("nginx_behavior_request_bytes_total",
                "Observed Nginx request length in bytes", { "route" }),
            size_samples = registry:counter("nginx_behavior_size_samples_total",
                "Valid observed request length samples", { "route" }),
            login = registry:counter("nginx_behavior_login_outcomes_total",
                "Observed POST login outcomes from trusted accounting signals", { "outcome" }),
            errors = registry:counter("nginx_behavior_observation_errors_total",
                "Behavior observation failures", { "stage" }),
        }
        for _, name in ipairs({ "arrivals", "completions", "bytes", "size_samples", "login", "errors" }) do
            local metric = registered[name]
            assert(type(metric) == "table" and type(metric.inc) == "function")
        end
        return registered
    end)
    if not ok then
        report_failure("init")
        return false
    end
    metrics = result
    return true
end

-- Arrival is counted when the main request enters an access pipeline, not
-- on TCP acceptance. The start timestamp is request-local only.
local function start(route)
    if ngx.is_subrequest or ngx.ctx.asg_behavior then
        return
    end
    if not ROUTES[route] then
        report_failure("arrival")
        capture_loss()
        return
    end
    local started_at = ngx.req.start_time()
    if not finite(started_at) or started_at <= 0 then
        report_failure("arrival")
        capture_loss()
        return
    end
    local observation = {
        route = route,
        started_at = started_at,
        login_post = route == "dologin" and ngx.req.get_method() == "POST",
    }
    ngx.ctx.asg_behavior = observation
    if capture then
        capture_safe(function()
            observation.capture_group, observation.capture_sequence = capture:arrival(
                now_ms(), ngx.var.remote_addr, ngx.var.uri, ngx.var.http_user_agent
            )
        end)
    end
    increment(metrics.arrivals, 1, { route }, "arrival")
end

-- Called after internal response headers are removed from the client response.
-- Only an explicit sync-v3 outcome from an admitted upstream POST is accepted.
local function login(login_status, accounting_mode)
    local observation = ngx.ctx.asg_behavior
    local security = ngx.ctx.security
    if ngx.is_subrequest or not observation or not observation.login_post or observation.finished
        or type(security) ~= "table" or security.gateway_access_passed ~= true then
        return
    end
    local upstream = ngx.var.upstream_status
    local status = tonumber(ngx.status)
    if type(upstream) ~= "string" or not upstream:match("^[1-5]%d%d$")
        or tonumber(upstream) ~= status or accounting_mode ~= "sync-v3" then
        return
    end
    if login_status == "failed" then
        observation.login_outcome = "sync_v3_failure"
    elseif login_status == "success" then
        observation.login_outcome = "sync_v3_success"
    end
end

local function status_class(status)
    local n = tonumber(status)
    if finite(n) and n == math.floor(n) and n >= 100 and n <= 599 then
        return tostring(math.floor(n / 100)) .. "xx"
    end
    return "unknown"
end

local function finish()
    if ngx.is_subrequest then
        return
    end
    local observation = ngx.ctx.asg_behavior
    if not observation or observation.finished then
        return
    end
    -- Do not retry a partially published observation; count the failure.
    observation.finished = true
    local route = observation.route
    local class = status_class(ngx.var.status)
    if class == "unknown" then
        report_failure("status")
    end
    increment(metrics.completions, 1, { route, class }, "completion")

    local size = tonumber(ngx.var.request_length)
    if finite(size) and size == math.floor(size) and size > 0 and size <= 9007199254740991 then
        if increment(metrics.bytes, size, { route }, "size_bytes") then
            increment(metrics.size_samples, 1, { route }, "size_samples")
        end
    else
        report_failure("size_invalid")
    end

    local outcome = "not_applicable"
    if observation.login_post then
        outcome = observation.login_outcome
        if not outcome then
            local security = ngx.ctx.security
            outcome = "unknown"
            if type(security) == "table" and security.gateway_access_passed ~= true then
                outcome = "not_admitted"
            end
        end
        increment(metrics.login, 1, { outcome }, "login")
    end
    if capture then
        capture_safe(function()
            if observation.capture_group then
                capture:completion(now_ms(), observation.capture_group, observation.capture_sequence,
                    tonumber(ngx.var.status), size, outcome)
            else
                capture_loss()
            end
        end)
    end
end

-- All public observation hooks are best effort and cannot change enforcement.
local function safe(stage, callback, ...)
    if not metrics then
        capture_loss()
        return
    end
    local ok = pcall(callback, ...)
    if not ok then
        report_failure(stage)
        capture_loss()
    end
end

function M.start(route)
    safe("arrival", start, route)
end

function M.record_login(login_status, accounting_mode)
    safe("login_header", login, login_status, accounting_mode)
end

function M.finish()
    safe("completion", finish)
end

return M
