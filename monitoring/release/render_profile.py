"""Render a per-commit Grafana profile outside Git. No network or credential access."""
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "grafana"))
import generate

EVENTS = ROOT / "monitoring/events"
STATE = ROOT / "logs/asg-events-state"


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate source")
    return dict(pairs)


def production(enabled):
    return {"health", "website", "events"} <= set(enabled)


def dashboards(enabled):
    for path, spec in generate.dashboards(enabled):
        if production(enabled) and spec["uid"] == "asg-security-overview":
            panel = next(p for p in spec["panels"] if p["id"] == 8)
            panel.update(type="alertlist", options=generate.events.alert_options(),
                         description="Live ASG alerts. Check Alerting for rule health and notification history.")
        yield path, spec


def render(config):
    if type(config) is not dict or set(config) - {"health", "website", "events"}:
        raise ValueError("unexpected source")
    if type(config.get("events", False)) is not bool:
        raise ValueError("events must be boolean")
    sources = []
    enabled = []
    for key in ("health", "website"):
        if key not in config:
            continue
        url = config[key]
        if not isinstance(url, str) or not re.fullmatch(
                r"https://[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::[1-9][0-9]{0,4})?", url):
            raise ValueError("expected a private HTTPS origin without credentials or path")
        origin = urlsplit(url)
        if origin.hostname == "localhost" or origin.port == 0 or re.fullmatch(r"[0-9.]+", origin.hostname):
            raise ValueError("expected a DNS hostname with valid HTTPS port")
        if any(origin.hostname == urlsplit(s["url"]).hostname for s in sources):
            raise ValueError("use independent host and website sources")
        enabled.append(key)
        sources.append(dict(name="ASG "+key.title(), uid="asg-"+key, url=url, type="prometheus",
                            access="proxy", editable=False, isDefault=False,
                            jsonData=dict(httpMethod="POST", timeInterval="15s")))
    result = {}
    for name in ("prometheus.yml", "cloudwatch.yml"):
        result["datasources/"+name] = (ROOT / "grafana/provisioning/datasources" / name).read_bytes()
    if sources:
        result["datasources/health.yml"] = json.dumps(dict(apiVersion=1, datasources=sources)).encode()
    if config.get("events"):
        enabled.append("events")
        result["datasources/events.yml"] = (EVENTS / "datasource.yaml").read_bytes()
    for path, spec in dashboards(enabled):
        result["dashboards/"+path.name] = (json.dumps(spec, ensure_ascii=False, indent=2)+"\n").encode()
    return result


def check_state(path):
    meta = path.lstat()
    if (not stat.S_ISDIR(meta.st_mode) or path.resolve() != path.absolute()
            or (meta.st_uid, meta.st_gid, stat.S_IMODE(meta.st_mode)) != (65532, 101, 0o700)):
        raise ValueError("expected dedicated reader state directory 65532:101 mode 0700")


def publish(folder, files):
    if folder.is_symlink():
        raise ValueError("profile must not be a link")
    if folder.exists():
        expected = set(files) | {"dashboards", "datasources"}
        actual = list(folder.rglob("*"))
        if (any(p.is_symlink() for p in actual)
                or {p.relative_to(folder).as_posix() for p in actual} != expected
                or any(not (folder/k).is_file() or (folder/k).read_bytes() != v for k, v in files.items())):
            raise ValueError("existing release profile differs")
        return
    with tempfile.TemporaryDirectory(dir=folder.parent) as tmp:
        stage = Path(tmp) / "profile"
        for key, data in files.items():
            dest = stage / key
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.parent.chmod(0o755)
            dest.write_bytes(data)
            dest.chmod(0o644)
        stage.chmod(0o755)
        stage.rename(folder)


def read_manifest(path):
    if (not re.fullmatch("[0-9a-f]{40}[.]json", path.name) or not path.is_file()
            or path.resolve() != path.absolute() or path.stat().st_size > 2048
            or path.stat().st_mode & 0o022 or path.parent.stat().st_mode & 0o022):
        raise ValueError("invalid or writable release manifest")
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)


def inherit(previous, target):
    """Carry a validated active profile forward. Explicit per-SHA overrides win."""
    if (previous.parent != target.parent or not re.fullmatch("[0-9a-f]{40}[.]json", target.name)
            or target.is_symlink() or (target.exists() and not target.is_file())):
        raise ValueError("invalid release destination")
    if target.exists():
        return
    if not previous.exists():
        if previous.is_symlink() or previous.with_suffix("").exists():
            raise ValueError("previous manifest missing")
        return
    config = read_manifest(previous)
    render(config)
    with tempfile.NamedTemporaryFile(dir=target.parent, mode="w") as tmp:
        json.dump(config, tmp)
        tmp.flush()
        os.link(tmp.name, target)


def main(path):
    config = read_manifest(path)
    files = render(config)
    if config.get("events"):
        check_state(STATE)
    publish(path.with_suffix(""), files)
    print("events" if config.get("events") else "metrics")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--inherit":
        inherit(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        main(Path(sys.argv[1]))
