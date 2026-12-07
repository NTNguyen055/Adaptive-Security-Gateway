"""Pure rotation and retention policy for the two ASG log streams."""

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone


TAG = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}\Z")
INODE = re.compile(r"[0-9]+:[0-9]+\Z")
POLICIES = {
    "t": (20 * 1024 * 1024, 7, 7),
    "a": (10 * 1024 * 1024, 30, 30),
}


class PolicyError(ValueError):
    """Invalid or inconsistent storage metadata."""


@dataclass(frozen=True)
class LogFile:
    stream: str
    inode: str
    size: int
    tag: str | None = None

    @property
    def rotated_at(self):
        if self.tag is None or not TAG.fullmatch(self.tag):
            raise PolicyError("invalid archive identifier")
        try:
            return datetime.strptime(self.tag[:16], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
        except ValueError:
            raise PolicyError("invalid archive timestamp") from None


def parse_inventory(output):
    active = {}
    archives = []
    seen = set()
    names = set()
    for line in output.splitlines():
        fields = line.split()
        if len(fields) == 4 and fields[0] == "active":
            _, stream, inode, size = fields
            tag = None
        elif len(fields) == 5 and fields[0] == "archive":
            _, stream, tag, inode, size = fields
        else:
            raise PolicyError("invalid lifecycle inventory")
        if (stream not in POLICIES or not INODE.fullmatch(inode)
                or not re.fullmatch(r"[0-9]{1,20}", size)
                or inode in seen or (stream, tag) in names):
            raise PolicyError("invalid or duplicate lifecycle metadata")
        seen.add(inode)
        names.add((stream, tag))
        item = LogFile(stream, inode, int(size), tag)
        if tag is None:
            active[stream] = item
        else:
            item.rotated_at
            archives.append(item)
    if set(active) != set(POLICIES):
        raise PolicyError("missing active stream")
    return active, archives


def evaluate(active, archives, now):
    """Rotate both streams if either is due; count and age limits are per stream.

    The newest archive timestamp records the most recent completed rotation.
    With no archive, bootstrap by rotating once when a stream is nonempty.
    An empty stream never triggers rotation by itself.
    """
    reasons = []
    expired = []
    for stream, (threshold, count, days) in POLICIES.items():
        items = sorted(
            (item for item in archives if item.stream == stream),
            key=lambda item: (item.rotated_at, item.tag), reverse=True,
        )
        if any(item.rotated_at > now for item in items):
            raise PolicyError("future archive timestamp; verify clock")
        if active[stream].size >= threshold:
            reasons.append(f"{stream}:size")
        elif active[stream].size:
            if not items:
                reasons.append(f"{stream}:bootstrap")
            elif now - items[0].rotated_at >= timedelta(days=1):
                reasons.append(f"{stream}:age")
        for index, item in enumerate(items):
            if index >= count or now - item.rotated_at >= timedelta(days=days):
                expired.append(item)
    return reasons, expired
