"""Check each generated policy with real resty.limit.req and a deterministic clock."""
import subprocess
import tempfile
from pathlib import Path

from run_p64d import lab, variant

FIXTURE = """package.path="/lua/?.lua;/usr/local/openresty/lualib/?.lua;"..package.path
local wait,cap=tonumber(arg[1]),tonumber(arg[2])
local store={}
local d={
    get=function(_,k) return store[k] end,
    set=function(_,k,v) store[k]=v return true end,
    safe_set=function(_,k,v) store[k]=v return true end,
    delete=function(_,k) store[k]=nil end
}
_G.ngx={now=function() return 0 end,shared={limit_req_store=d},
        log=function() end,var={remote_addr="ip"},sleep=function() coroutine.yield() end}
local p=require "p64c_policy"
local tasks={}
for i=1,8 do
    tasks[i]=coroutine.create(function() assert(p.wait(wait)) end)
    assert(coroutine.resume(tasks[i]) and coroutine.status(tasks[i])=="suspended")
end
assert(not p.wait(.001))
for _,t in ipairs(tasks) do assert(coroutine.resume(t)) end
ngx.sleep=function() end
assert(p.wait(wait) and not p.wait(wait+.00001))
local cfg={RATE_LIMIT_RPS=30,RATE_LIMIT_BURST=6}
os.getenv=function(k) return cfg[k] end
local limiter=require "rate_limit"
for i=0,7 do
    local ctx={security={}}
    limiter.run(ctx)
    local result=ctx.security.rate_limit_hard and "hard" or ctx.security.rate_limit_burst and "burst" or "allow"
    assert(result==(i>6 and "hard" or i/30>wait and "burst" or "allow"),i)
end
for i=1,4 do
    local ms=math.min(2^(i-1),cap)*1000
    local t=i*10000
    p.failed(d,"ip",t)
    assert(not p.ready(d,"ip",t+ms-1) and p.ready(d,"ip",t+ms))
    assert(p.ready(d,"other",t))
end
p.recovered(d,"ip")
assert(p.ready(d,"ip",40001))
"""


def main():
    with tempfile.TemporaryDirectory(dir=lab.REPO) as tmp:
        root = Path(tmp)
        for name,wait,cap in [("base",40,4),("mid",100,4),("fast",180,4),
                              ("cap2",180,2),("early",100,4)]:
            path = variant(root,name)
            (path/"check.lua").write_text(FIXTURE,encoding="utf-8")
            subprocess.run(["docker","run","--rm","--network","none","--pull","never",
                            "-v",f"{path}:/lua:ro","--entrypoint",
                            "/usr/local/openresty/luajit/bin/luajit","adaptive-security-gateway:local",
                            "/lua/check.lua",str(wait/1000),str(cap)],check=True)
            print("PASS",name)


if __name__ == "__main__":
    main()
