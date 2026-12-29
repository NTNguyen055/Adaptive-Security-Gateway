"""Local P6.4G variants. Reuse the disposable P6.4E compose harness."""
import json
from pathlib import Path
import re
import tempfile

from run_p64c_lab import recovery
from run_p64e import inject, lab, live
from run_p64f import candidate

VERSIONS = ("gap","guarded")


def tune(path, version, trace=False):
    client = path/"ml_inference_client.lua"
    hook = path/"ml_adaptive_hook.lua"
    if version in ("guarded","retry"):
        inject(client,"    if dict:safe_set(key, now_ms, order.TTL_SEC) then return now_ms end",
               """    local inflight = "p64g:flight:" .. group
    if (dict:get(inflight) or 0) > now_ms then return nil end
    if dict:safe_set(key, now_ms, order.TTL_SEC) then
        dict:safe_set(inflight, now_ms + 2000, 2)
        return now_ms
    end""")
        inject(client,'    local current = M.get_cached_verdict(dict, group_key)',
               '''    dict:delete("p64g:flight:" .. group_key)
    local current = M.get_cached_verdict(dict, group_key)''')
        inject(client,'.failed(dict, group_key, now_ms)',
               '.failed(dict, group_key, math.floor(ngx.now()*1000))')
        inject(path/"p64c_policy.lua","+1, 3)","+1, 2)")
        inject(hook,"    if features and not require",'''    if features and (verdict_dict:get("p64g:flight:" .. group_key) or 0)>now_ms then
        refresh = "skipped"
    elseif features and not require''')
    if version in ("guarded","cool"):
        inject(path/"adaptive_policy.lua","        if st.level > 0 and st.clean_streak >= cooldown_clean then",
               """        if st.level == 2 and st.clean_streak == 1 then
            st.level = 1
        elseif st.level > 0 and st.clean_streak >= cooldown_clean then""")
    if trace:
        inject(client,"        if ok then return result, reason end",
               '''        if ok then
            ngx.log(ngx.WARN,"P64G=",seq,",",math.floor(ngx.now()*1000),",",
                result and "ok" or (reason=="superseded" and "superseded" or "error"),"|")
            return result, reason
        end''')
    return path


def build(root,v,trace=False):
    return tune(candidate(root/v,"gap",trace),v,trace)


def trial(v,scenario,seed,key):
    samples = {}

    def sample(phase):
        data = lab.run_compose(["exec","-T","gateway","sh","-c",
            "cat /sys/fs/cgroup/memory.current; grep '^usage_usec ' /sys/fs/cgroup/cpu.stat"]).stdout
        mem,_,cpu = data.split()
        samples[phase] = [int(mem),int(cpu)]

    r = recovery(v,sample)
    logs = lab.gateway_logs()
    callbacks = [(int(x),int(y),z) for x,y,z in re.findall(
        r"P64G=(\d+),(\d+),(\w+)\|",logs)]
    hooks = logs.count("[ML_ADAPTIVE] mode=enforce")
    assert callbacks and hooks==len(r["rows"])
    return dict(r,scenario=scenario,seed=seed,samples=samples,callbacks=callbacks,
                burst=0,adaptive=sum(t[2]!=200 for t in r["rows"]),hooks=hooks)


if __name__=="__main__":
    with tempfile.TemporaryDirectory(dir=lab.REPO) as tmp, open("recovery.jsonl","x") as out:
        live(Path(tmp),out,VERSIONS,builder=build,runner=trial,
             scenarios=("outage",),seeds=range(99500,99503))
