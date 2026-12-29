"""Exercise the disposable lab policy without network access."""
import subprocess
import tempfile
from pathlib import Path

from run_p64c_lab import candidate, HERE, lab

if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=lab.REPO) as tmp:
        path = candidate(Path(tmp))
        subprocess.run([
            "docker", "run", "--rm", "--pull", "never", "--network", "none",
            "-v", f"{path}:/lua:ro", "-v", f"{HERE}:/lab:ro",
            "--entrypoint", "/usr/local/openresty/luajit/bin/luajit",
            "adaptive-security-gateway:local", "/lab/test_p64c_policy.lua",
        ], check=True)
