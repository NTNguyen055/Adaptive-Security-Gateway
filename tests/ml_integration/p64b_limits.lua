-- Run in the lab Gateway image with LuaJIT. Keep the real resty.limit.req math.
package.path="/src/?.lua;/usr/local/openresty/lualib/?.lua;"..package.path
local now,store,cfg = 0,{},{}
local shared = {
    get=function(_,k) return store[k] end,
    set=function(_,k,v) store[k]=v return true end,
}
_G.ngx = {shared={limit_req_store=shared}, var={uri="/",remote_addr="lab"},
          log=function() end, now=function() return now/1000 end}
os.getenv=function(k) return cfg[k] end
local function check(rate,burst,ms,expected)
    cfg.RATE_LIMIT_RPS=rate
    cfg.RATE_LIMIT_BURST=burst
    store={}
    package.loaded.rate_limit=nil
    local limiter=require "rate_limit"
    local result={}
    for _,at in ipairs(ms) do
        now=at
        local ctx={security={}}
        limiter.run(ctx)
        assert(not ctx.security.local_rl_error)
        table.insert(result,ctx.security.rate_limit_hard and "H"
            or ctx.security.rate_limit_burst and "B" or "A")
    end
    assert(table.concat(result)==expected,table.concat(result))
end
check(200,400,{0,0,5,10,20},"ABBBA")
check(200,400,{0,5,10,15,20},"AAAAA")
check(200,800,{0,0,5,10,20},"ABBBA")
check(200,1,{0,0,0},"ABH")
check(30,60,{0,33},"AB")
check(30,60,{0,34},"AA")
print("L1: 6 cases PASS")
-- Test decision boundaries after the Redis pipeline (mock replies, no Redis mutations).
local counts
local redis={init_pipeline=function() end,eval=function() end,
             commit_pipeline=function() return counts end}
package.loaded.redis_helper={get_redis=function() return redis end,close=function() end}
local l2=require "rate_limit_redis"
for _,limit in ipairs({150,1000}) do
    cfg.REDIS_RATE_LIMIT=limit
    local uri=math.floor(limit*.7)
    for _,row in ipairs({{12,12,false},{limit,uri,false},{limit,uri+1,true},{limit+1,1,true}}) do
        counts={row[1],row[2]}
        local ctx={security={}}
        l2.run(ctx)
        assert(not ctx.security.redis_rl_error and (ctx.security.redis_rate_exceeded==true)==row[3])
        assert((ctx.security.block==true)==row[3])
    end
end
print("L2: 8 cases PASS")
