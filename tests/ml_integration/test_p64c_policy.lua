-- Offline fixtures, not loaded by the Gateway image.
package.path="/lua/?.lua;/usr/local/openresty/lualib/?.lua;"..package.path
local clock = 0
local store = {}
local d = {
    get=function(_,k) return store[k] end,
    set=function(_,k,v) store[k]=v return true end,
    safe_set=function(_,k,v) store[k]=v return true end,
    delete=function(_,k) store[k]=nil end,
}
_G.ngx={now=function() return clock end,md5=function(v) return v end,
        shared={limit_req_store=d},log=function() end,
        var={remote_addr="ip"},req={get_headers=function() error("untrusted header read") end}}
local policy=require "p64c_policy"
local ctx={security={},identity={user_id=1}}
assert(policy.group(ctx,"ip")=="ip")
ctx.security.jwt_valid=true
local first=policy.group(ctx,"ip")
assert(first~="ip" and first~=policy.group(ctx,"other"))
ctx.security.jwt_from_cache=true
assert(policy.group(ctx,"ip")==first)
ctx.identity.user_id=2
assert(policy.group(ctx,"ip")~=first)
for _,bad in ipairs({"1",0,-12,1.5,math.huge,9007199254740992}) do
    ctx.identity.user_id=bad
    assert(policy.group(ctx,"ip")=="ip")
end
print("PASS verified account, cache, untrusted and invalid identity")
ngx.sleep=function() coroutine.yield() end
local tasks={}
for i=1,8 do
    tasks[i]=coroutine.create(function() assert(policy.wait(.040)) end)
    assert(coroutine.resume(tasks[i]) and coroutine.status(tasks[i])=="suspended")
end
assert(not policy.wait(.001))
assert(coroutine.resume(tasks[1]))
ngx.sleep=function() end
assert(policy.wait(.040) and not policy.wait(.04001))
clock=2
assert(policy.wait(.001))
for i=2,8 do assert(coroutine.resume(tasks[i])) end
ngx.sleep=function() error("failed wait") end
assert(not policy.wait(.001))
print("PASS 8 slots, delay cap, cleanup and sleep failure")
local cfg={RATE_LIMIT_RPS=30,RATE_LIMIT_BURST=2}
os.getenv=function(k) return cfg[k] end
local limiter=require "rate_limit"
local sleeps=0
ngx.sleep=function(delay) assert(delay<=.04) sleeps=sleeps+1 end
for _,expected in ipairs({"allow","allow","burst","hard"}) do
    local c={security={}}
    limiter.run(c)
    local actual=c.security.rate_limit_hard and "hard" or c.security.rate_limit_burst and "burst" or "allow"
    assert(expected==actual,actual)
end
assert(sleeps==1)
print("PASS L1 real library preserves both overflow paths")
for i,ms in ipairs({1000,2000,4000,4000}) do
    local t=10000*i
    policy.failed(d,"ip",t)
    assert(not policy.ready(d,"ip",t+ms-1) and policy.ready(d,"ip",t+ms))
    assert(policy.ready(d,"other",t))
end
policy.recovered(d,"ip")
assert(policy.ready(d,"ip",40001))
policy.failed(d,"ip",40001)
assert(policy.ready(d,"ip",41001))
print("PASS retry ceilings, group isolation and recovery reset")
