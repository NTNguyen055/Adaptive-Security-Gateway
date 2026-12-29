"""Reconstruct the two historical Lua sources exclusively in a temporary directory."""
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
LOCK = ROOT/"docs/evidence/p64h/lock.json"
EXPECTED = "fb73f758833a7add76fb553e90d95b3ef8b5c95745c8c8dba48f5c0938d33843"


def main():
    if sha256(LOCK.read_bytes()).hexdigest()!=EXPECTED:
        raise ValueError("Unexpected P6.4H manifest")
    files=json.loads(LOCK.read_bytes())["files"]
    with tempfile.TemporaryDirectory() as tmp:
        dest=Path(tmp)
        for name in files:
            path=dest/name
            path.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(ROOT/name,path)
        subprocess.run(["git","apply",str(HERE/"restore_p64h.patch")],cwd=dest,check=True)
        for name,digest in files.items():
            if sha256((dest/name).read_bytes()).hexdigest()!=digest:
                raise ValueError(name)
    print("P6.4H locked inputs reconstructed:",len(files))


if __name__=="__main__":
    main()
