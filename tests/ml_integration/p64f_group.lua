-- Lab identity lookup. Only the disposable server-side table can establish a group.
local M = {}
function M.group(ctx, remote, original, lookup)
    if ctx.security.jwt_valid or not ctx.security.jwt_public_path then
        return original(ctx, remote)
    end
    local cookie = ngx.var.http_cookie
    local sid = cookie and cookie:match("^sessionid=([a-z0-9]+)$")
    if not sid or #sid ~= 32 then return original(ctx, remote) end
    local ok, principal = pcall(lookup, sid)
    if ok and type(principal) == "string" then
        if principal:match("^verified:[1-9]%d*$") then
            return ngx.md5("verified:" .. remote .. ":" .. principal:sub(10))
        end
        if principal:match("^guest:[1-9]%d*$") then
            return ngx.md5("guest:" .. remote .. ":" .. principal:sub(7))
        end
    end
    return original(ctx, remote)
end
return M
