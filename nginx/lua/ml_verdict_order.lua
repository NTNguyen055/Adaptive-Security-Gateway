-- Only short, non-yielding shared-dict operations belong inside this guard.
local M = { TTL_SEC = 120 }

function M.valid(seq)
    return type(seq) == "number" and seq > 0 and seq < 1e14 and seq == math.floor(seq)
end

function M.locked(dict, group, fn, ...)
    local key = "ml:lock:" .. group
    if not dict:safe_add(key, true, 1) then return false, "state_busy" end
    local ok, a, b, c = pcall(fn, dict, group, ...)
    dict:delete(key)
    if not ok then return false, "state_error" end
    return true, a, b, c
end

return M
