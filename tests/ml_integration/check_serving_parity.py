"""Replay synthetic arrival sequences through the real Lua tracker and Python."""
import json
import math
from pathlib import Path
import random
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ml.behavioral.serving_reference import replay
from ml.behavioral.feature_reference import Arrival, Coverage, features_at

LUA = """
package.path="/lua/?.lua;"..package.path
local tracker = require "ml_window_tracker"
local json = require "cjson"
for _,times in ipairs(json.decode(io.read("*a"))) do
    local store = {}
    local dict = {
        get=function(_,k) return store[k] end,
        safe_add=function(_,k,v) if store[k] then return false end store[k]=v return true end,
        safe_set=function(_,k,v) store[k]=v return true end,
        delete=function(_,k) store[k]=nil end,
    }
    for _,now in ipairs(times) do
        local f,err=tracker.record_and_features(dict,"test",now,{prior_only=true})
        assert(f or err=="insufficient_history",err)
        print(json.encode(f or json.null))
    end
end
"""


def main():
    cases = [[60000, 110000, 115000, 120000], [61000, 119000, 120100, 121000],
             [119999, 120000], list(range(119743, 120001)),
             [1, 1, 1, 1, 2, 60001, 60002, 120005],
             [1, 3, 2, 4, 4, 3, 5], [1, 2, 3, 10004, 60001, 60002]]
    rng = random.Random(63)
    cases.append(sorted(rng.randrange(1700000000000, 1700000180000) for _ in range(500)))
    # At common epoch cutoffs without truncation, also compare the archived
    # reference independently. Supply only prior observations to both paths.
    for n in (0, 1, 2, 3, 4, 8, 50, 255, 256):
        history = sorted(rng.randrange(60000, 120000) for _ in range(n))
        times = history + [120000]
        cases.append(times)
        old = features_at(120000, [Arrival(t, "a"*32, "b"*32) for t in history],
                          [], Coverage(True, True, False))
        new = list(replay(times))[-1]
        if n < 3:
            if new is not None or old["interarrival_std_ms"] is not None:
                raise AssertionError("sparse window was scored")
        elif not new or any(not math.isclose(old[k], new[k]) for k in new):
            raise AssertionError("completed-window parity failed")
    output = subprocess.check_output([
        "docker", "run", "--rm", "-i", "--network", "none",
        "-v", str(ROOT / "nginx/lua") + ":/lua:ro",
        "--entrypoint", "/usr/local/openresty/luajit/bin/luajit",
        "adaptive-security-gateway:local", "-e", LUA], input=json.dumps(cases).encode())
    expected = [f for times in cases for f in replay(times)]
    for i, (ref, line) in enumerate(zip(expected, output.splitlines(), strict=True)):
        actual = json.loads(line)
        if ref is None and actual is None:
            continue
        if not ref or not actual or ref.keys() != actual.keys() or any(
            not math.isclose(actual[k], ref[k], abs_tol=1e-8) for k in ref
        ):
            raise AssertionError((i, ref, actual))
    print("PASS", len(expected), "snapshots including", expected.count(None), "abstentions")


if __name__ == "__main__":
    main()
