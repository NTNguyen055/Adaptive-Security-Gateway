"""Post-rule replay of session grouping and E1/E2 regressions."""
import csv
import json
import tempfile
from hashlib import sha256
from pathlib import Path

from run_p64f import candidate, inject, lab
from run_p64c_replay import fixtures, harness, docker, ML, SCORE
from run_p64e1 import schedules

NAT = ("verified","session","guest","same","anonymous","invalid","mixed_auth","same_account")


def cases():
    for case in fixtures():
        if case["scenario"]=="verified":
            for name in NAT:
                yield dict(case,scenario=name)
            yield dict(case,scenario="e1_nat",times=[i*500 for i in range(30)])
    yield from schedules()


def prepare_replay(root):
    dispatch = harness(root)
    fixture = root/"fixture.lua"
    inject(fixture,"local hook = require",'''package.path=package.path..";/usr/local/openresty/lualib/?.lua"
local hook = require''')
    inject(fixture,"        current.code=hook.evaluate_main(ctx)","""        local name=case.scenario
        if name=="e1_nat" then slow=i%2==0 current.slow=slow end
        local sid
        if name=="session" or name=="e1_nat" then sid=slow and "b" or "a"
        elseif name=="same" then sid=slow and "c" or "a"
        elseif name=="guest" then sid=slow and "d" or "e"
        elseif name=="invalid" then sid=slow and "x" or "y"
        elseif name=="mixed_auth" and not slow then
            ctx.security.jwt_valid=true
            ctx.identity={user_id=1}
        end
        ngx.var={http_cookie=sid and ("sessionid="..string.rep(sid,32))}
        ctx.security.jwt_public_path=not ctx.security.jwt_valid
        current.code=hook.evaluate_main(ctx)""")
    table = {sha256((ch*32).encode()).hexdigest():p for ch,p in zip("abcde",
             ("verified:1","verified:2","verified:1","guest:2","guest:1"))}
    paths = {v:candidate(root,v,table=table) for v in ("gap","session_groups","combined")}
    # Standalone LuaJIT lacks nginx's crypto symbols. Only substitute the digest
    # operation on this finite synthetic fixture. Keep the real table lookup.
    digests = "".join(f'["{ch*32}"]="{sha256((ch*32).encode()).hexdigest()}",'
                      for ch in "abcdexy")
    for version in ("session_groups","combined"):
        inject(paths[version]/"p64c_policy.lua",'''    local digest = require("resty.sha256"):new()
    digest:update(sid)
    return records[require("resty.string").to_hex(digest:final())]''',
           '    local hashes = {'+digests+'}\n    return records[hashes[sid]]')
    return dispatch,paths


def run(root, transform=None, output="nat.csv"):
    dispatch,paths = prepare_replay(root)
    if transform:
        for path in paths.values():
            transform(path)
    tests = list(cases())
    full = [dict(c,refresh=1,delay=0) for c in tests
            if c["scenario"] in ("verified","anonymous","e1_nat","E1","third","dense","rapid","long")
            and c["delay"]!=70]
    keys = set()
    for path in paths.values():
        keys.update(json.loads(dispatch(path,full)))
    scores = json.loads(docker(["-v",f"{lab.REPO}/ml:/app/ml:ro"],
                               [ML,"python","-B","-c",SCORE],sorted(keys)))
    with open(output,"x",newline="") as out:
        w = csv.writer(out,lineterminator="\n")
        w.writerow(["version","scenario","seed","delay","n","hits","slow","slow_hits",
                    "other_hits","prior","calls"])
        for v,path in paths.items():
            lines = dispatch(path,tests,scores).splitlines()
            for c,line in zip(tests,lines,strict=True):
                rows = json.loads(line)
                assert [r["ms"] for r in rows]==c["times"]
                assert all("pred" in r for r in rows if "vector" in r)
                hits = [i for i,r in enumerate(rows) if r["code"]!=200]
                slow = [i for i,r in enumerate(rows) if r["slow"] and c["scenario"] in (*NAT,"e1_nat")]
                denied = len(set(hits)&set(slow))
                w.writerow([v,c["scenario"],c["seed"],c["delay"],len(rows),len(hits),len(slow),
                            denied,len(hits)-denied,hits[0] if hits else "",sum("pred" in r for r in rows)])
            print(v,len(lines))


if __name__=="__main__":
    with tempfile.TemporaryDirectory(dir=lab.REPO) as tmp:
        run(Path(tmp))
