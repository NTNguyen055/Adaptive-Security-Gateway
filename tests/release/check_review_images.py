"""Verify unmounted review images, then run adaptive E2E on loopback only."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"tests/ml_integration"))
import run_adaptive_e2e as lab


def image(role):
    return "asg-p64i-"+role+":review"


def inspect(role, folders):
    files = subprocess.check_output(["docker","run","--rm","--network","none","--pull","never",
        "--entrypoint","sh",image(role),"-c",'find "$@" -type f',"_",*folders],text=True).splitlines()
    for f in files:
        p = Path(f)
        if (set(p.parts)&{"tests","fixtures","evidence",".git"} or
                p.name.startswith((".env","test_","p64","confirm_lab.")) or
                p.name in ("settings_test.py","tests.py") or p.suffix in (".pem",".key",".sqlite3")):
            raise RuntimeError("Unexpected runtime file: "+f)
    if not files:
        raise RuntimeError("Empty runtime")
    print(role,len(files),"files checked")


def main():
    inspect("app",["/app"])
    inspect("gw",["/usr/local/openresty/nginx/lua"])
    inspect("ml",["/app","/models"])
    spec = yaml.safe_load(lab.COMPOSE_FILE.read_text(encoding="utf-8"))
    for service,role in [("gateway","gw"),("ml-inference","ml")]:
        cfg = spec["services"][service]
        cfg.pop("build",None)
        cfg.pop("volumes",None)
        cfg["image"] = image(role)
        cfg["pull_policy"] = "never"
    os.environ["COMPOSE_PROJECT_NAME"]="asg-review-"+uuid.uuid4().hex[:12]
    lab.REFRESH_MS=1000
    with tempfile.TemporaryDirectory() as tmp:
        lab.COMPOSE_FILE=Path(tmp)/"compose.yml"
        lab.COMPOSE_FILE.write_text(yaml.safe_dump(spec),encoding="utf-8")
        lab.main()


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("Assertions required")
    main()
