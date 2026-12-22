-- Lab-only bounded producer. No I/O, enforcement, automatic certification or raw export.
-- Trusted caller supplies a per-generation token provider and approved group roster.

local M = {}
local Capture = {}
Capture.__index = Capture

local MAX_INTEGER = 9007199254740991
local OUTCOMES = {
    not_applicable = true,
    not_admitted = true,
    sync_v3_success = true,
    sync_v3_failure = true,
    unknown = true,
}

local function integer(value, minimum, maximum)
    return type(value) == "number" and value >= minimum and value <= maximum
        and value == math.floor(value)
end

local function opaque(value)
    return type(value) == "string" and #value == 32 and value:match("^[0-9a-f]+$") ~= nil
end

local function bounded_string(value, maximum)
    return type(value) == "string" and #value > 0 and #value <= maximum
end

function M.new(options)
    assert(type(options) == "table", "invalid capture options")
    assert(opaque(options.generation), "invalid generation")
    assert(type(options.tokenize) == "function", "missing trusted token provider")
    assert(integer(options.start_ms, 0, MAX_INTEGER), "invalid start")
    assert(integer(options.duration_ms, 1, 300000), "invalid duration")
    assert(options.start_ms <= MAX_INTEGER - options.duration_ms, "invalid end")
    assert(integer(options.max_events, 1, 4096), "invalid event bound")
    assert(integer(options.max_per_group, 1, options.max_events), "invalid group bound")
    assert(type(options.groups) == "table" and #options.groups >= 1 and #options.groups <= 32,
        "invalid group roster")

    local groups = {}
    for _, group in ipairs(options.groups) do
        assert(opaque(group) and groups[group] == nil, "invalid group token")
        groups[group] = 0
    end

    return setmetatable({
        generation = options.generation,
        tokenize = options.tokenize,
        start_ms = options.start_ms,
        end_ms = options.start_ms + options.duration_ms,
        max_events = options.max_events,
        max_per_group = options.max_per_group,
        groups = groups,
        events = {},
        pending = {},
        pending_count = 0,
        last_ms = options.start_ms,
        failure = nil,
        closed = false,
    }, Capture)
end

function Capture:report_loss()
    if not self.failure then
        self.failure = "observation_loss"
    end
    return false
end

function Capture:fail(reason)
    if not self.failure then
        self.failure = reason
    end
    return false
end

function Capture:time_ok(at_ms)
    if self.failure then
        return false
    end
    if self.closed then
        return self:fail("after_close")
    end
    if not integer(at_ms, self.last_ms, self.end_ms) then
        return self:fail("capture_time")
    end
    self.last_ms = at_ms
    return true
end

function Capture:token(domain, value, maximum)
    if not bounded_string(value, maximum) then
        return nil
    end
    local ok, result = pcall(self.tokenize, domain, value)
    if not ok or not opaque(result) then
        self:fail("token_provider")
        return nil
    end
    return result
end

function Capture:append(group, event)
    if self.closed or self.failure then
        return false
    end
    if self.groups[group] == nil then
        return self:fail("unverified_group")
    end
    if #self.events >= self.max_events or self.groups[group] >= self.max_per_group then
        return self:fail("capacity")
    end
    event.sequence = #self.events + 1
    event.group = group
    self.events[event.sequence] = event
    self.groups[group] = self.groups[group] + 1
    return true
end

-- The URI argument is the normalized path at access entry, never the request URI/query.
-- Unavailable or overlong path/UA is missing, not truncated to a different identity.
function Capture:arrival(at_ms, peer, path, ua)
    if not self:time_ok(at_ms) then
        return nil
    end
    local group = self:token("group", peer, 64)
    if not group or self.groups[group] == nil then
        self:fail("unverified_group")
        return nil
    end
    local uri_token = self:token("path", path, 4096)
    local ua_token = self:token("ua", ua, 1024)
    if self:append(group, {
        kind = "arrival",
        at_ms = at_ms,
        uri_token = uri_token,
        ua_token = ua_token,
    }) then
        local sequence = #self.events
        self.pending[sequence] = group
        self.pending_count = self.pending_count + 1
        return group, sequence
    end
    return nil
end

function Capture:completion(at_ms, group, arrival_sequence, status, size, outcome)
    if not self:time_ok(at_ms) then
        return false
    end
    if not opaque(group) or self.groups[group] == nil then
        return self:fail("unverified_group")
    end
    if not integer(arrival_sequence, 1, #self.events)
        or self.pending[arrival_sequence] ~= group then
        return self:fail("invalid_correlation")
    end
    if type(outcome) ~= "string" or not OUTCOMES[outcome] then
        return self:fail("invalid_outcome")
    end
    local accepted = self:append(group, {
        kind = "completion",
        arrival_sequence = arrival_sequence,
        at_ms = at_ms,
        status = integer(status, 100, 599) and status or nil,
        request_bytes = integer(size, 1, MAX_INTEGER) and size or nil,
        login_outcome = outcome,
    })
    if accepted then
        self.pending[arrival_sequence] = nil
        self.pending_count = self.pending_count - 1
    end
    return accepted
end

-- Call only after trusted lab coordination has stopped and drained observations.
-- Closure does not certify completeness, global ordering or availability.
function Capture:close()
    self.closed = true
    if self.pending_count ~= 0 then
        self:fail("unreconciled_arrivals")
    end
    return self.failure == nil
end

return M
