"""Validate runtime identity before migration, before deploy and after Compose activation."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

P0 = "c7fd80b76c9ddef5ec228b3438cef12b4d7f1837"
INCIDENT = "5a37317abc8590f8d5135f1e616d91fe25ae9cd0"
NAMES = ("docapp_django", "openresty_gateway", "asg_ml_inference")
# Main #15 predates the ML revision label. Only this exact triple is grandfathered.
LEGACY = (
    "sha256:26c9619c2f3adfd75ac8494e190643e63b11cef480d84a20cfb8931f8cca2dc6",
    "sha256:8ba635119c1162d832703cbbbf3df916438461616f6584d021f6bb1eceda07ee",
    "sha256:d49f064ce5909eb8c4ceefe902e67546269251406a9523aebbf3bc85b55199f1",
)


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def run(*cmd):
    return subprocess.check_output(cmd, stdin=subprocess.DEVNULL, text=True).strip()


def resolve(head, ids, revisions, recovery):
    if ids == LEGACY and revisions == (P0, P0, None):
        if head == INCIDENT and recovery:
            print("Main #17 mixed state confirmed. Rollback target is main #15.", file=sys.stderr)
            return P0
        require(head == P0, "Legacy images with unexpected checkout")
    else:
        require(revisions == (head,) * 3, "Checkout and running image revisions differ")
    return head


def snapshot(recovery=True):
    head = run("git", "rev-parse", "HEAD")
    require(not run("git", "status", "--porcelain", "--untracked-files=no"),
            "Tracked production files modified")
    names = set(run("docker", "ps", "-a", "--format", "{{.Names}}").splitlines())
    if not names.intersection((*NAMES, "grafana", "prometheus", "docapp_redis")):
        require(recovery, "No running release")
        return dict(head=head, rollback=head, ids=[])
    rows = run("docker", "inspect", "--type=container", "--format",
               "{{.State.Status}} {{.Image}}", *NAMES).splitlines()
    require(len(rows) == 3 and all(r.startswith("running sha256:") for r in rows),
            "Incomplete production containers")
    ids = tuple(r.split()[1] for r in rows)
    revisions = tuple((json.loads(line).get("Labels") or {}).get("org.opencontainers.image.revision")
                      for line in run("docker", "image", "inspect", "--format",
                                      "{{json .Config}}", *ids).splitlines())
    rollback = resolve(head, ids, revisions, recovery)
    require(run("git", "rev-parse", "--verify", rollback+"^{commit}") == rollback,
            "Rollback commit unavailable")
    return dict(head=head, rollback=rollback, ids=list(ids))


def check_mounts():
    root = Path("/usr/local/openresty/nginx")
    expected = {root/"conf/nginx.conf": Path("nginx/nginx.conf"), root/"lua": Path("nginx/lua")}
    mounts = json.loads(run("docker", "inspect", "--format", "{{json .Mounts}}", NAMES[1]))
    for dest, src in expected.items():
        require(any(m["Destination"] == str(dest) and m["Source"] == str(src.absolute())
                    and m["Type"] == "bind" and not m["RW"] for m in mounts),
                "Unexpected Gateway bind mount: "+str(dest))
    files = run("git", "ls-files", "nginx/lua").splitlines()
    require(files and set(files) == {str(p) for p in Path("nginx/lua").rglob("*") if not p.is_dir()},
            "Unexpected Gateway Lua files")
    paths = {"nginx/nginx.conf": root/"conf/nginx.conf"}
    paths.update({p: root/Path(p).relative_to("nginx") for p in files})
    sums = run("docker", "exec", NAMES[1], "sha256sum", *map(str, paths.values())).splitlines()
    for path, line in zip(paths, sums, strict=True):
        require(line.split()[0] == hashlib.sha256(Path(path).read_bytes()).hexdigest(),
                "Gateway content mismatch: "+path)


def main(mode, value):
    state = snapshot(mode != "active")
    if mode == "active":
        require(state["head"] == value, "Unexpected activated commit")
        check_mounts()
    elif mode == "capture":
        path = Path(value)
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as out:
            json.dump(state, out)
    elif mode == "compare":
        require(json.loads(Path(value).read_text()) == state, "Release changed during migration")
        print(state["rollback"])
    else:
        raise SystemExit("Unsupported baseline operation")


if __name__ == "__main__":
    main(*sys.argv[1:])
