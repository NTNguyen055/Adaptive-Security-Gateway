"""Deterministic LuaJIT checks for the guarded lab build."""
import subprocess
from pathlib import Path
import tempfile
from run_p64g import build, lab
from test_p64e import TEST


CHECK = """
local now,queue=10000,{}
ngx={now=function() return now/1000 end,log=function() end,md5=function(s) return s end,
     var={remote_addr="test"},shared={ml_window_cache=d,ml_verdict_cache=d},
     timer={at=function(_,fn) table.insert(queue,fn) return true end}}
local client=require "ml_inference_client"
local f={requests_per_10s=5,requests_per_60s=5,avg_interarrival_ms=900}
client.call_predict_sync=function() return nil,"timeout" end
local function start(t)
    now=t
    return client.schedule_async_predict(d,"a",f,{now_ms=t})
end
assert(start(10000))
assert(not start(11999))
assert(start(12000))
queue[1](false)
assert(store["p64g:flight:a"]==14000 and not store["p64c:until:a"])
now=12600
queue[2](false)
assert(not store["p64g:flight:a"] and store["p64c:until:a"]==13600)
assert(start(14000))
queue[3](false)
assert(store["p64c:until:a"]==16000)
client.call_predict_sync=function() return {status="ok",anomaly=false,model_version="v3"} end
assert(start(16000))
queue[4](false)
assert(not store["p64c:until:a"] and not store["mlerr:a"])
assert(client.get_cached_verdict(d,"a").cached_at_ms==16000)
print("PASS lease, superseded completion, backoff start at completion, reset")
for i,level in ipairs({0,1,1,2,1,0}) do
    local t=i*1000
    local v={status="ok",anomaly=i<=4,model_version="v3",prediction_seq=t,cached_at_ms=t}
    for repeat_read=1,2 do
        local s,ok=policy.update_state(d,"recovery",v,t,{})
        assert(ok and s.level==level)
    end
end
local json=require "cjson"
os.getenv=function(k) if k=="ML_MODE" then return "enforce" end return nil end
local tracker=require "ml_window_tracker"
tracker.record_and_features=function() return f end
tracker.should_refresh=function() return false end
local hook=require "ml_adaptive_hook"
now=100000
for _,age in ipairs({59999,60000,60001,-1}) do
    local t=now-age
    store["mlv:test"]=json.encode({status="ok",anomaly=false,model_version="v3",
                                  prediction_seq=t,cached_at_ms=t})
    local ctx={security={}}
    hook.evaluate_main(ctx)
    assert(ctx.security.ml_fallback==(age~=59999),age)
end
print("PASS duplicate clean, BLOCK to ALLOW, 60s freshness, future rejection")
"""


if __name__=="__main__":
    with tempfile.TemporaryDirectory(dir=lab.REPO) as tmp:
        path = build(Path(tmp),"guarded")
        (path/"check.lua").write_text(TEST+CHECK)
        subprocess.run(["docker","run","--rm","--network","none","--pull","never",
                        "-v",f"{path}:/lua:ro","--entrypoint",
                        "/usr/local/openresty/luajit/bin/luajit","adaptive-security-gateway:local",
                        "/lua/check.lua"],check=True)
