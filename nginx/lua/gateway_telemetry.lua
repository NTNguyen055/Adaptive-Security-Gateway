-- Extra log-phase observations. Never run a policy, issue I/O or mutate a verdict.
local M = {}
local actions = {
    rule = {"block", "limit"},
    adaptive = {"block", "limit"},
    inspection = {"reject", "unavailable"},
    fault = {"block", "limit", "unavailable"},
    unknown = {"block", "limit", "reject", "unavailable"},
}
local cache_served = { HIT=true, STALE=true, UPDATING=true, REVALIDATED=true }
local excluded = {"cache", "retry", "no_upstream", "missing", "invalid", "no_header"}

function M.init(prometheus)
    local metrics = {
        decisions = assert(prometheus:counter("asg_final_decisions_total",
            "Final gateway interventions and unavailability by terminating source and action",
            {"source", "action"})),
        latency = assert(prometheus:histogram("asg_proxied_request_duration_seconds",
            "Paired application request and upstream durations for single upstream responses",
            {"phase"}, {0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10})),
        skips = assert(prometheus:counter("asg_proxy_timing_exclusions_total",
            "Application requests excluded from paired upstream timing", {"reason"})),
    }
    for source, list in pairs(actions) do
        for _, action in ipairs(list) do metrics.decisions:inc(0, {source, action}) end
    end
    for _, reason in ipairs(excluded) do metrics.skips:inc(0, {reason}) end
    return setmetatable(metrics, {__index=M})
end

-- security_terminal.resolve already checked the final HTTP status and action.
-- Its existing source field and the JSON log contract remain unchanged.
function M.record_decision(metrics, terminal, security, event_source)
    local action = terminal and terminal.action
    if action ~= "block" and action ~= "limit" and action ~= "reject" and action ~= "unavailable" then
        return
    end
    local source = "unknown"
    if terminal.source == "waf_inspection" then
        source = "inspection"
    elseif terminal.source == "fault_guard" or terminal.source == "login_accounting" then
        if security.gateway_terminal_source == terminal.source then
            source = "fault"
        end
    elseif terminal.source == "security_policy" then
        if event_source == "adaptive" and security.ml_mode == "enforce" and security.ml_fallback == false then
            source = "adaptive"
        elseif event_source == "rule" then
            source = "rule"
        end
    end
    metrics.decisions:inc(1, {source, action})
end

local function seconds(raw)
    if type(raw) ~= "string" or not (raw:match("^%d+%.%d+$") or raw:match("^%d+$")) then return end
    local n = tonumber(raw)
    if n and n < math.huge then return n end
end

local function pair(vars, total)
    if cache_served[vars.upstream_cache_status] then return nil, "cache" end
    local raw = vars.upstream_response_time
    if not raw or raw == "" or raw == "-" then
        return nil, vars.upstream_addr and "missing" or "no_upstream"
    end
    -- Lists of attempts and internal redirect groups use commas and colons.
    if raw:find("[,:]") then return nil, "retry" end
    local upstream = seconds(raw)
    if not upstream or not total or total < 0 or total >= math.huge or total ~= total then
        return nil, "invalid"
    end
    -- A connection failure can still have a numeric duration without a response.
    if not seconds(vars.upstream_header_time) then return nil, "no_header" end
    return upstream
end

function M.record_timing(metrics, vars, total)
    local upstream, reason = pair(vars, total)
    if not upstream then
        metrics.skips:inc(1, {reason})
        return
    end
    metrics.latency:observe(total, {"total"})
    metrics.latency:observe(upstream, {"upstream"})
end

return M
