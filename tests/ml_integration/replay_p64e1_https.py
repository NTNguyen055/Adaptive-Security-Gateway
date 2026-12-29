"""Replay actual E1 hook times under both policies, assuming healthy inference."""
import json
from pathlib import Path
import tempfile

from run_p64e1 import candidate, lab, run, SEEDS


def schedules():
    records = [json.loads(line) for line in Path("live.jsonl").read_text().splitlines()]
    e1 = [r for r in records if r["scenario"]=="E1"]
    assert len(e1)==6
    for r in e1:
        times = sorted(t["ms"] for t in r["trace"])
        assert len(times)==15 and r["seed"] in SEEDS
        assert all(b-a>70 for a,b in zip(times,times[1:]))
        for delay in (22,70):
            yield dict(seed=r["seed"],scenario="from_"+r["version"],delay=delay,
                       times=[t-times[0] for t in times],start=0,stop=0,refresh=1000)


if __name__=="__main__":
    with tempfile.TemporaryDirectory(dir=lab.REPO) as tmp:
        run(Path(tmp),schedules=schedules,builder=candidate,versions=("gap","confirm_rate"))
