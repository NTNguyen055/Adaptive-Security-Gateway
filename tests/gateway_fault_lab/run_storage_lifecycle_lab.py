#!/usr/bin/env python3
"""Exercise real auto rotation and retention on a disposable LOCAL gateway.

No Compose environment, published ports, existing log volumes or real secrets.
A lab-only identity adapter targets the unique disposable container.
Synthetic audit rows exercise the actual 10 MiB threshold; never train on them.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from run_lab import CONF, ROOT, Lab, docker, image_id, normalize, out, read_image, require
from run_security_event_lab import AUDIT, TELEMETRY, read_records, request, verify_records

sys.path.insert(0, str(ROOT / "scripts" / "log_rotation"))
import rotate_gateway_logs as rotation


LEGACY = "/usr/local/openresty/nginx/logs/security.json.log"
REDIS = "redis@sha256:7b1753b4c5ad8458906c272a8132b8c15f5557b000379eb115fb239706a384b7"
ENV = {
    "JWT_SECRET_KEY": "asg-storage-lab-synthetic-only",
    "RATE_LIMIT_RPS": "1000", "RATE_LIMIT_BURST": "1000",
    "REDIS_RATE_LIMIT": "1000", "REDIS_RL_WINDOW": "3600",
    "RISK_LIMIT_THRESHOLD": "50", "RISK_BLOCK_THRESHOLD": "80",
    "RISK_DECAY_ENABLED": "true", "RISK_DECAY_FACTOR": "0.1",
    "SECURITY_SHADOW_ENABLED": "true", "SECURITY_SHADOW_LOG_ALL": "true",
    "SECURITY_CORRELATOR_SHADOW_ENABLED": "false",
    "TELEGRAM_BOT_TOKEN": "", "TELEGRAM_CHAT_ID": "",
}


def tag_at(instant):
    return instant.strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:12]


def archive_tags(now):
    recent = [tag_at(now - timedelta(hours=h)) for h in range(25, 33)]
    expired_t = tag_at(now - timedelta(days=8))
    recent_a = tag_at(now - timedelta(hours=25))
    expired_a = tag_at(now - timedelta(days=31))
    seed = {("t", t) for t in recent + [expired_t]}
    seed.update({("a", recent_a), ("a", expired_a)})
    # One new paired archive is added; keep it and the six newest telemetry fixtures.
    removed = {("t", t) for t in recent[6:] + [expired_t]}
    removed.add(("a", expired_a))
    return seed, removed


def path_for(stream, tag):
    return {"t": TELEMETRY, "a": AUDIT}[stream] + ".rotated." + tag


def pin_local_docker():
    # Reject environment-selected daemons rather than silently changing targets.
    require(not any(os.environ.get(k) for k in ("DOCKER_HOST", "DOCKER_CONTEXT")),
            "Clear DOCKER_HOST/DOCKER_CONTEXT before this LOCAL lab")
    context = out("context", "show")
    endpoint = out("context", "inspect", context, "--format", "{{.Endpoints.docker.Host}}")
    require(endpoint in rotation.LOCAL_DOCKER_HOSTS, "Expected LOCAL Windows Docker pipe")
    executable = shutil.which("docker")
    require(executable is not None, "Docker executable unavailable")
    rotation.Docker.executable = str(Path(executable).resolve())
    rotation.Docker.host = endpoint
    for key in ("DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "DOCKER_TLS"):
        os.environ.pop(key, None)
    os.environ["DOCKER_HOST"] = endpoint
    print("PASS LOCAL Docker endpoint pinned", flush=True)



class LabDocker(rotation.Docker):
    """Reuse lifecycle operations; replace only identity lookup for a disposable lab."""

    def __init__(self, lab):
        self.name = lab.gateway
        self.label = lab.prefix
        require(self.name == self.label + "-gateway", "Unsafe lab identity")
        self.identity = self.inspect(self.name)
        self.cid = self.identity.split()[0]

    def inspect(self, target):
        require(target in (self.name, getattr(self, "cid", None)), "Non-lab target rejected")
        value = self.call(
            ["inspect", "--format",
             '{{.Id}} {{.State.StartedAt}} {{.State.Running}} '
             '{{index .Config.Labels "asg.gateway_fault_lab"}} {{.Name}} {{len .Mounts}}', target],
            "lab container identity",
        )
        fields = value.split()
        require(len(fields) == 6 and re.fullmatch(r"[0-9a-f]{64}", fields[0])
                and fields[2:] == ["true", self.label, "/" + self.name, "0"],
                "Expected running disposable Gateway without mounts")
        return value


def hash_file(lab, path):
    value = out("exec", lab.gateway, "sha256sum", path).split()[0]
    require(len(value) == 64 and all(c in "0123456789abcdef" for c in value), "Invalid file digest")
    return value


def probes(lab, peer, stage):
    cases = (
        ("clean", "/", 200, "main", None),
        ("xss", "/login/?probe=alert%281%29", 403, "login", "waf_xss"),
    )
    results = []
    for name, route, expected, route_class, event in cases:
        status, reached, rid = request(lab, route, False)
        require(status == expected and reached == (expected == 200), stage + ": HTTP/upstream mismatch")
        results.append((stage + "_" + name, status, route_class, event, rid))
    ids = {r[4] for r in results}
    require(len(ids) == 2, "Duplicate probe IDs")
    lab.wait(lambda: ids.issubset({r.get("request_id") for r in read_records(lab, TELEMETRY)})
             and any(r.get("request_id") == results[1][4] for r in read_records(lab, AUDIT)),
             stage + " buffered log evidence")
    telemetry = read_records(lab, TELEMETRY)
    audit = read_records(lab, AUDIT)
    verify_records(results, telemetry, audit, peer)
    return results


def write_size_fixture(path):
    timestamp = datetime.now(timezone(timedelta(hours=7))).isoformat(timespec="seconds")
    size = 0
    index = 0
    with path.open("wb") as handle:
        while size < 10 * 1024 * 1024:
            # Syntactically valid schema-v1 records, explicitly synthetic and lab-only.
            row = {
                "schema_version": 1, "timestamp": timestamp,
                "request_id": "feedface" + f"{index:024x}", "source_ip": "192.0.2.55",
                "event": "waf_xss", "route_class": "login", "method": "GET",
                "action": "request_blocked", "status": 403, "risk_score": 100,
                "ban_issued_by_event": False,
            }
            raw = json.dumps(row, separators=(",", ":")).encode("ascii") + b"\n"
            handle.write(raw)
            size += len(raw)
            index += 1
    return size


def seed_files(lab, seed):
    # Destination paths constructed only from fixed streams and generated UTC tags.
    for stream, tag in sorted(seed):
        out("exec", lab.gateway, "sh", "-ec", 'umask 077; (set -C; printf "synthetic archive\\n" > "$1")',
            "asg", path_for(stream, tag))
    out("exec", lab.gateway, "sh", "-ec", 'umask 077; (set -C; printf "synthetic legacy\\n" > "$1")',
        "asg", LEGACY)
    with tempfile.TemporaryDirectory(prefix="asg-storage-fixture-") as temp:
        fixture = Path(temp) / "audit-size.jsonl"
        size = write_size_fixture(fixture)
        lab.copy(fixture, lab.gateway + ":/tmp/asg-audit-size.jsonl")
        out("exec", lab.gateway, "sh", "-ec", 'cat /tmp/asg-audit-size.jsonl >> "$1"; rm /tmp/asg-audit-size.jsonl',
            "asg", AUDIT)
    print(f"PASS synthetic audit size fixture: {size} bytes", flush=True)


def run_lab(lab, gateway, app, redis):
    lab.setup(gateway, app, redis)
    env_args = [x for k, v in ENV.items() for x in ("-e", f"{k}={v}")]
    lab.create(lab.gateway, "--network-alias", "gateway",
               *env_args, "--entrypoint", "openresty", gateway, "-c", CONF, "-g", "daemon off;")
    docker("start", lab.gateway)
    require(out("inspect", "--format", '{{index .Config.Labels "asg.gateway_fault_lab"}}', lab.gateway)
            == lab.prefix, "Unexpected lab identity")
    require(out("inspect", "--format", "{{len .Mounts}}", lab.gateway) == "0",
            "Gateway lab must not mount any volume")
    lab.wait(lambda: lab.curl("/health/", ready=True), "storage HTTPS health")
    peer = out("inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", lab.client)
    # Do not spoof Compose labels or alter the production controller target.
    controller = LabDocker(lab)
    active, archives = rotation.inventory(controller, "dry-run")
    require(not archives and all(f.size == 0 for f in active.values()), "Lab must start with empty logs")
    print("PASS fresh active files and permission contract", flush=True)
    before = probes(lab, peer, "before_rotation")
    seed, removed = archive_tags(datetime.now(timezone.utc))
    seed_files(lab, seed)
    active, archives = rotation.inventory(controller, "dry-run")
    require({(x.stream, x.tag) for x in archives} == seed, "Unexpected archive seed inventory")
    old = {stream: file.inode for stream, file in active.items()}
    old_hashes = {"t": hash_file(lab, TELEMETRY), "a": hash_file(lab, AUDIT)}
    legacy_hash = hash_file(lab, LEGACY)
    retained_hashes = {key: hash_file(lab, path_for(*key)) for key in seed - removed}
    reasons, _ = rotation.evaluate(active, archives, datetime.now(timezone.utc))
    require(set(reasons) == {"t:age", "a:size"}, "Expected real age and size policy triggers")
    print("PASS automatic triggers: t:age, a:size", flush=True)
    tag = tag_at(datetime.now(timezone.utc))
    rotation.lifecycle(controller, tag)
    after_active, after_archives = rotation.inventory(controller, "dry-run")
    found = {(x.stream, x.tag): x for x in after_archives}
    expected = (seed - removed) | {("t", tag), ("a", tag)}
    require(set(found) == expected, "Retention set mismatch")
    for stream in ("t", "a"):
        require(after_active[stream].inode != old[stream], "Active inode unchanged")
        require(found[stream, tag].inode == old[stream], "Rotated inode mismatch")
        require(hash_file(lab, path_for(stream, tag)) == old_hashes[stream], "Rotated content mismatch")
    for key, digest in retained_hashes.items():
        require(hash_file(lab, path_for(*key)) == digest, "Retained archive content changed")
    require(hash_file(lab, LEGACY) == legacy_hash, "Historical log content changed")
    controller.stable()
    print("PASS exact pruning: 4 synthetic archives; retained files and old active SHA-256 match", flush=True)
    require(sum(x.stream == "t" for x in after_archives) == 7, "Telemetry count limit mismatch")
    require(sum(x.stream == "a" for x in after_archives) == 2, "Audit retention mismatch")
    after = probes(lab, peer, "after_rotation")
    require(not {x[4] for x in before} & {x[4] for x in after}, "Request ID collision")
    require(hash_file(lab, path_for("t", tag)) == old_hashes["t"], "Telemetry archive grew after reopen")
    require(hash_file(lab, path_for("a", tag)) == old_hashes["a"], "Audit archive grew after reopen")
    require(hash_file(lab, LEGACY) == legacy_hash, "Historical log changed after reopen")
    controller.stable()
    return {
        "transaction": tag, "triggers": reasons, "pruned": 4,
        "retained_telemetry": 7, "retained_audit": 2,
        "old_inodes": old, "new_inodes": {k: v.inode for k, v in after_active.items()},
        "archive_sha256": old_hashes, "legacy_sha256": legacy_hash,
        "before_request_ids": [x[4] for x in before], "after_request_ids": [x[4] for x in after],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        pin_local_docker()
    except (RuntimeError, OSError) as exc:
        print(f"FAIL LOCAL Docker preflight: {exc}", file=sys.stderr)
        return 1
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    lab = Lab(output)
    result = None
    error = None
    try:
        gateway = image_id("adaptive-security-gateway:local")
        app = image_id("adaptive-security-app:local")
        redis = image_id(REDIS)
        source = ROOT / "nginx" / "nginx.conf"
        require(normalize(read_image(gateway, CONF)) == normalize(source.read_bytes()), "Image/source mismatch")
        result = run_lab(lab, gateway, app, redis)
        result.update({"gateway_image": gateway, "config_sha256": hashlib.sha256(source.read_bytes()).hexdigest()})
    except Exception as exc:
        error = exc
        print(f"FAIL storage lab: {type(exc).__name__}: {exc}", file=sys.stderr)
    finally:
        failures = lab.cleanup()
    if error is not None or failures:
        if failures:
            print("FAIL lab cleanup; inspect unique lab resources", file=sys.stderr)
        return 1
    (output / "storage-lifecycle.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("PASS storage lifecycle lab; cleanup complete", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
