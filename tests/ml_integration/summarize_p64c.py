"""Run from a completed, isolated P6.4C output directory."""
import csv
import json
from collections import Counter
from pathlib import Path
from statistics import median


def read(name):
    return list(map(json.loads, Path(name).read_text(encoding="utf-8").splitlines()))


def save(name, rows):
    with open(name, "w", newline="", encoding="utf-8") as out:
        writer = csv.DictWriter(out, fieldnames=rows[0], lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def pairs(data, scenarios, seeds):
    expected = Counter((v, case, seed) for v in ("confirm", "p64c")
                       for case in scenarios for seed in seeds)
    assert Counter((r["version"], r["scenario"], int(r["seed"])) for r in data) == expected


def main():
    data = read("p64c.jsonl")
    pairs(data, ["E2", "mixed"], range(96400, 96403))
    for r in data:
        rows = r.pop("rows")
        waits = r.pop("waited")
        assert len(rows) == (12 if r["scenario"] == "E2" else 50)
        assert sum(t[2] != 200 for t in rows) == r["rule"] + r["adaptive"]
        assert r["rule"] == r["burst"] + r["hard"] + r["l2"]
        assert all(0 < w <= 40 for w in waits)
        r.update(waits=len(waits), max_wait_ms=max(waits, default=0),
                 latency_median_ms=round(median(t[3] for t in rows), 2))
        for actor in ("guest", "slow", "dense"):
            subset = [t for t in rows if t[1] == actor]
            r[actor] = len(subset)
            r[actor+"_hits"] = sum(t[2] != 200 for t in subset)
    save("https.csv", data)

    recovery = read("p64c-recovery.jsonl")
    assert sorted(r["version"] for r in recovery) == ["confirm", "p64c"]
    for r in recovery:
        rows = r.pop("rows")
        assert [t[2] for t in rows if t[1] == "cold"] == [200]*48
        assert rows[-1][1:3] == ["recovery", 403]
        r.update(first_403_ms=rows[-1][0],
                 errors=r.pop("cold")['asg_ml_predict_total{result="transport_error"}'],
                 success=r.pop("after")['asg_ml_predict_total{result="success"}'])
    save("recovery.csv", recovery)

    with open("replay.csv", encoding="utf-8") as f:
        replay = list(csv.DictReader(f))
    scenarios = ["verified", "anonymous", "same_account", "cold", "extended", "warm"]
    pairs(replay, scenarios, range(99000, 99030))
    totals = []
    for case in scenarios:
        for version in ("confirm", "p64c"):
            group = [r for r in replay if r["version"] == version and r["scenario"] == case]
            result = dict(scenario=case, version=version)
            for key in ("attempts", "failed", "during_hits", "slow", "slow_hits", "dense_hits"):
                result[key] = sum(int(r[key]) for r in group)
            result["median_prior"] = median(int(r["prior"]) for r in group)
            result["median_snapshot_ms"] = (median(int(r["recovery_snapshot_ms"]) for r in group)
                                            if case in scenarios[3:] else "")
            totals.append(result)
    save("comparison.csv", totals)


if __name__ == "__main__":
    main()
