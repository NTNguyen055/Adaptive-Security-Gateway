-- Lab only. No request header, cookie or caller-provided identifier is trusted.
local M = {}
local waits = {}

function M.group(ctx, remote)
    local uid = ctx.identity and ctx.identity.user_id
    if ctx.security.jwt_valid == true and type(uid) == "number" and uid > 0
        and uid <= 9007199254740991 and uid == math.floor(uid) then
        return ngx.md5("verified:" .. remote .. ":" .. string.format("%.0f",uid))
    end
    return ngx.md5(remote)
end

-- Limit work per worker, not just per IP. Aborted sleeps expire without timers.
function M.wait(delay)
    if delay <= 0 or delay > 0.040 then return false end
    local now = ngx.now()
    for i=1,8 do
        if not waits[i] or waits[i].expires <= now then
            local lease = {expires=now+1}
            waits[i] = lease
            local ok = pcall(ngx.sleep, delay)
            if waits[i] == lease then waits[i] = nil end
            return ok
        end
    end
    return false
end

-- Called under the existing publication lock after checking the latest ticket.
function M.failed(dict, group, now)
    local key = "p64c:fail:" .. group
    local count = math.min((dict:get(key) or 0)+1, 3)
    local ms = 1000 * 2^(count-1)
    dict:safe_set(key, count, 30)
    dict:safe_set("p64c:until:" .. group, now+ms, 5)
end

function M.ready(dict, group, now)
    return now >= (dict:get("p64c:until:" .. group) or 0)
end

function M.recovered(dict, group)
    dict:delete("p64c:fail:" .. group)
    dict:delete("p64c:until:" .. group)
end
return M
