"""Optional offline Grafana upgrade lab with a disposable, isolated Compose project."""
import os
from pathlib import Path
import subprocess
import tempfile
import uuid

from baseline import P0

ROOT = Path(__file__).resolve().parents[2]
PROBE = """
import json, sys, time, urllib.request
def get(endpoint):
    with urllib.request.urlopen('http://127.0.0.1:3000/api/'+endpoint, timeout=3) as response:
        return json.load(response)
for _ in range(60):
    try:
        sources = {r['uid'] for r in get('datasources')}
        dashboards = get('search?type=dash-db')
        if len(dashboards)==int(sys.argv[1]) and 'asg-prometheus' in sources:
            if int(sys.argv[1]) == 5:
                assert 'asg-cloudwatch' in sources
            print('dashboards:',len(dashboards),'sources:',sorted(sources))
            break
    except OSError:
        pass
    time.sleep(1)
else:
    raise SystemExit('Grafana provisioning timeout')
"""


def lab(folder):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=ROOT)

    spec = (ROOT/"docker-compose.yml").read_text(encoding="utf8").split("  grafana:\n", 1)[1]
    image = next(line.strip() for line in spec.splitlines() if "image: grafana/grafana@" in line)
    label = next(line.strip() for line in spec.splitlines() if "org.asg.grafana.provisioning:" in line)
    (folder/"compose.yml").write_text(f"""services:
  grafana:
    {image}
    labels:
      {label}
    network_mode: none
    environment:
      GF_AUTH_ANONYMOUS_ENABLED: "true"
      GF_AUTH_ANONYMOUS_ORG_ROLE: Viewer
      GF_PLUGINS_PREINSTALL_DISABLED: "true"
      AWS_EC2_METADATA_DISABLED: "true"
    volumes:
      - data:/var/lib/grafana
      - ./grafana/provisioning:/etc/grafana/provisioning:ro
      - ./grafana/dashboards:/var/lib/grafana/dashboards:ro
volumes:
  data:
""")
    project = "asgupgrade"+uuid.uuid4().hex[:12]
    env = os.environ.copy()

    def compose(*args):
        return subprocess.check_output(["docker", "compose", "-p", project, "-f", "compose.yml", *args],
                                       cwd=folder, env=env, text=True, timeout=90).strip()

    try:
        previous = None
        for ref, count in ((P0, 3), ("HEAD", 5), ("HEAD", 5), (P0, 3)):
            revision = git("rev-parse", ref+":grafana/provisioning").decode().strip()
            for sub in ("grafana/provisioning", "grafana/dashboards"):
                for path in (folder/sub).rglob("*"):
                    if path.is_file():
                        path.unlink()
                for name in git("ls-tree", "-r", "--name-only", ref, sub).decode().splitlines():
                    target = folder/name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(git("show", ref+":"+name))
            env["ASG_PROVISIONING_REV"] = revision
            compose("up", "-d", "--pull", "never")
            cid = compose("ps", "-q", "grafana")
            if previous:
                assert (cid == previous[0]) == (revision == previous[1])
            previous = cid, revision
            subprocess.run(["docker", "run", "--rm", "--pull", "never", "--network", "container:"+cid,
                            "python:3.12-slim", "python", "-c", PROBE, str(count)], check=True, timeout=100)
    finally:
        compose("down", "-v")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp:
        lab(Path(tmp))
