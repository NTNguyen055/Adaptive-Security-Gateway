"""Exercise the gap rule at exact boundaries with the real policy state machine."""
from pathlib import Path
import subprocess
import tempfile

from run_p64e import build, lab

TEST = """package.path="/lua/?.lua;/usr/local/openresty/lualib/?.lua;"..package.path
local policy=require "adaptive_policy"
local store={}
local d={
    get=function(_,k) return store[k] end,
    safe_add=function(_,k,v) if store[k] then return false end store[k]=v return true end,
    safe_set=function(_,k,v) store[k]=v return true end,
    delete=function(_,k) store[k]=nil end
}
local function step(k,t,compact,level,streak)
    local v={status="ok",anomaly=true,model_version="v3",prediction_seq=t,
             cached_at_ms=t,compact=compact}
    local s,ok,reason=policy.update_state(d,k,v,t,{})
    assert(ok,reason)
    assert(s.level==level and s.streak==streak,k)
end
step("compact",1000,true,0,1)
step("compact",1000,true,0,1)
step("compact",2000,false,0,1)
step("compact",2500,false,1,2)
step("active",1000,true,0,1)
step("active",1999,true,1,2)
step("active",3500,false,1,3)
step("active",4000,false,2,4)
step("other",1000,false,0,1)
step("other",2000,false,1,2)
print("PASS gap boundary, duplicate, active level, escalation, noncompact")
"""


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=lab.REPO) as tmp:
        path = build(Path(tmp),"gap")
        (path/"check.lua").write_text(TEST)
        subprocess.run(["docker","run","--rm","--network","none","--pull","never",
                        "-v",f"{path}:/lua:ro","--entrypoint",
                        "/usr/local/openresty/luajit/bin/luajit","adaptive-security-gateway:local",
                        "/lua/check.lua"],check=True)
