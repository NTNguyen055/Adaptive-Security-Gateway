-- Lab only: select a cadence from the shared level before consuming this verdict.
-- The regular per-group tracker still owns the atomic refresh claim.
local json = require "cjson.safe"
local M = {}

function M.select(f, dict, group, now, baseline)
    if not f then return baseline end
    local span = (f.requests_per_60s - 1) * f.avg_interarrival_ms
    if span < 100 and f.requests_per_10s <= 9 then return nil end
    if f.avg_interarrival_ms > 200 then return baseline end
    local raw = dict:get("mla:" .. group)
    if raw then
        local state = json.decode(raw)
        if type(state) ~= "table" or type(state.updated_at_ms) ~= "number"
                or state.updated_at_ms > now then return baseline end
        if state.level ~= 0 and now - state.updated_at_ms < 60000 then return baseline end
    end
    return math.min(baseline, 500)
end

return M
