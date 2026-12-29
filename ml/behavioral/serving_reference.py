"""Offline replay of one group's admitted Gateway arrivals, in processing order.

Unlike archived completed windows, cutoffs are request times. No wall-clock
rounding, look-ahead, or imputation. None means abstain before inference.
"""
from bisect import bisect_left, insort
from statistics import fmean, pstdev

CAP = 256


def replay(arrivals_ms):
    history = []
    for now in arrivals_ms:
        if type(now) is not int or now <= 0:
            raise ValueError("positive integer epoch milliseconds required")
        del history[:bisect_left(history, now - 60000)]
        prior = history[:bisect_left(history, now)]
        insort(history, now)
        del history[:-CAP]
        if len(prior) < 3:
            yield None
            continue
        intervals = [b - a for a, b in zip(prior, prior[1:])]
        yield {
            "requests_per_10s": len(prior) - bisect_left(prior, now - 10000),
            "requests_per_60s": len(prior),
            "avg_interarrival_ms": fmean(intervals),
            "interarrival_std_ms": pstdev(intervals),
        }
