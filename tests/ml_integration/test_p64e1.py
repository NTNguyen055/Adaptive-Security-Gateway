"""Run the P6.4E gap regression plus state transitions for marginal rate evidence."""
from pathlib import Path
import subprocess
import tempfile

from run_p64e1 import candidate, lab
from run_p64_replay import ML, docker
from test_p64e import TEST


CHECK = """
local function event(key,i,marginal,anomaly,level)
    local t=i*1000
    local v={status="ok",model_version="v3",prediction_seq=t,cached_at_ms=t,
             marginal=marginal,anomaly=anomaly}
    local s,ok,reason=policy.update_state(d,key,v,t,{})
    assert(ok,reason)
    assert(s.level==level,key..i)
end
for i,level in ipairs({0,0,0,1,2}) do
    event("sustained",i,true,true,level)
    event("sustained",i,true,true,level)
end
for i,level in ipairs({2,1,1,0}) do
    event("sustained",5+i,false,false,level)
end
event("reset",1,true,true,0)
event("reset",2,true,true,0)
event("reset",3,false,false,0)
event("reset",4,true,true,0)
event("reset",5,true,true,0)
event("strong",1,true,true,0)
event("strong",2,false,true,1)
event("strong",3,true,true,1)
event("strong",4,true,true,2)
event("reverse",1,false,true,0)
event("reverse",2,true,true,1)
print("PASS marginal, duplicate, stronger evidence, clean reset and cooldown")
"""


if __name__ == "__main__":
    boundaries = """
from ml.inference.predictor import FrozenModelV3Predictor
p = FrozenModelV3Predictor("/app/ml/inference/models/p3-benign-run-v3",
    "a6447c7e6ddd45c8153d689962cae760bc148c550cec7c9c0ed43cf9520ad349")
for a,b in [(8,62),(9,63),(10,63),(9,64),(10,64),(11,60)]:
    r = p.predict({"arrival":[a,b,950,100]})
    assert r["status"]=="ok",r
    assert r["rate_score"]==max(a/9,b/63)
    assert r["rate_alert"]==(a>9 or b>63)
    assert r["anomaly"]==(r["if_alert"] or r["rate_alert"])
print("PASS frozen v3 rate boundaries and hybrid OR")
"""
    print(docker(["-v",f"{lab.REPO}/ml:/app/ml:ro"],
                 [ML,"python","-B","-c",boundaries],{}).decode())
    with tempfile.TemporaryDirectory(dir=lab.REPO) as tmp:
        path = candidate(Path(tmp),"confirm_rate")
        (path/"check.lua").write_text(TEST+CHECK)
        subprocess.run(["docker","run","--rm","--network","none","--pull","never",
                        "-v",f"{path}:/lua:ro","--entrypoint",
                        "/usr/local/openresty/luajit/bin/luajit","adaptive-security-gateway:local",
                        "/lua/check.lua"],check=True)
