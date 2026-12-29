"""Independent synthetic holdout for the two lab mounts. No network requests."""
from collections import defaultdict
import csv
import json
from pathlib import Path
import random
from statistics import median
import tempfile

from run_p64b_lab import prepare
from run_p64_replay import ROOT, ML, SCORE, docker, lua


def schedules(seed):
    rng = random.Random(seed)

    def stream(n, low, high, start=0):
        times = [start]
        for _ in range(n - 1):
            times.append(times[-1] + rng.randint(low, high))
        return times

    normal = stream(15, 750, 1250)
    yield "E1", normal, []
    gap = rng.randint(1250, 1750)
    batch = [t + rng.randrange(15) for t in (0, rng.randint(25, 95), gap, gap+rng.randint(25, 95))
             for _ in range(3)]
    yield "E2", sorted(batch), []
    yield "below", stream(30, 1140, 1600), []
    yield "shared", sorted(normal + stream(15, 750, 1250, rng.randint(10, 400))), []
    fast = stream(65, 115, 195)
    yield "fast", fast, []
    yield "outage", fast, []
    tagged = sorted([(t, False) for t in fast] + [(t, True) for t in stream(10, 780, 1110, 75)])
    yield "mixed", [t for t, _ in tagged], [i for i, (_, slow) in enumerate(tagged) if slow]


def run():
    cases = [dict(seed=seed, scenario=name, times=times, slow=slow, refresh=1000,
                  delay=delay, outage=name=="outage")
             for seed in range(91500, 91550) for name, times, slow in schedules(seed)
             for delay in (18, 55, 78)]
    groups = defaultdict(list)
    with tempfile.TemporaryDirectory(dir=ROOT) as folder:
        paths = [prepare(Path(folder), enabled) for enabled in (False, True)]
        # One common universe of all eligible snapshots before policy feedback.
        exhaustive = [dict(c, refresh=1, delay=0, outage=False) for c in cases if c["delay"] == 18]
        keys = sorted(json.loads(lua(paths[0], exhaustive)))
        scores = json.loads(docker(["-v", f"{ROOT}/ml:/app/ml:ro"],
                                   [ML, "python", "-B", "-c", SCORE], keys))
        print(len(scores), "vectors")
        with open("p64b-replay.jsonl", "x", encoding="utf-8") as out:
            for path in paths:
                lines = lua(path, cases, scores).splitlines()
                for case, line in zip(cases, lines, strict=True):
                    rows = json.loads(line)
                    assert [r["ms"] for r in rows] == case["times"]
                    assert all(r["code"] in (200,429,403) for r in rows)
                    if case["outage"]:
                        assert all(r["code"]==200 for r in rows if r["ms"] <= 4000)
                        assert any(r["code"]==429 for r in rows if r["ms"] > 4000)
                    if case["scenario"] == "below":
                        assert all(r["pred"]["rate_score"]<=1 for r in rows if "pred" in r)
                    print(json.dumps(dict(case, version=path.name, rows=rows)), file=out)
                    groups[case["scenario"], case["delay"], path.name].append((case, rows))
    assert len(groups)==42
    table = []
    for (scenario, delay, name), runs in sorted(groups.items()):
        assert len(runs)==50 and len({c["seed"] for c, _ in runs})==50
        all_rows = [r for _,rows in runs for r in rows]
        first, blocks = [], []
        for _, rows in runs:
            throttle = next(((i, r["ms"]) for i, r in enumerate(rows) if r["code"] == 429), None)
            block = next((r["ms"] for r in rows if r["code"] == 403), None)
            if throttle is not None:
                first.append(throttle)
            if block is not None:
                blocks.append(block)
        table.append(dict(scenario=scenario, delay_ms=delay, version=name, requests=len(all_rows),
                          interventions=sum(r["code"]!=200 for r in all_rows),
                          calls=sum("vector" in r for r in all_rows),
                          fallback=sum(r["fallback"] for r in all_rows),
                          with429=len(first), with403=len(blocks),
                          prior=median(i for i,_ in first) if first else "",
                          first429_ms=median(t for _,t in first) if first else "",
                          first403_ms=median(blocks) if blocks else "",
                          slow_hits=sum(rows[i]["code"]!=200 for c,rows in runs for i in c["slow"]),
                          slow_total=sum(len(c["slow"]) for c,_ in runs)))
    with open("validation.csv","x",newline="",encoding="utf-8") as out:
        writer = csv.DictWriter(out,fieldnames=table[0])
        writer.writeheader()
        writer.writerows(table)
    print("PASS",len(cases)*2,"paired trace executions")


if __name__ == "__main__":
    run()
