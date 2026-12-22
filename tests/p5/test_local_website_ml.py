"""Live verification of ML v3 integration on the local website (docker-compose.dev.yml)."""
import os
from pathlib import Path
import ssl
import subprocess
import time
import urllib.error
import urllib.request

REPO = Path(__file__).resolve().parents[2]
COMPOSE_FILE = REPO / "docker-compose.dev.yml"
ENV_FILE = REPO / ".env.local"
BASE_URL = "https://127.0.0.1"

SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE


def run_dev(args, env_overrides=None):
    env = os.environ.copy()
    if env_overrides:
        env.update(env_overrides)
    return subprocess.run(
        ["docker", "compose", "--env-file", str(ENV_FILE), "-f", str(COMPOSE_FILE), *args],
        cwd=str(REPO),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=True,
    )


def wait_gateway(timeout_s=45):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            req = urllib.request.Request(BASE_URL + "/health/", headers={"Host": "localhost"})
            with urllib.request.urlopen(req, context=SSL_CTX, timeout=3) as resp:
                if resp.status == 200:
                    return
        except Exception:
            time.sleep(0.5)
    raise RuntimeError("Local gateway did not become ready")


def req_path(path, headers=None):
    hdrs = {"Host": "localhost"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(BASE_URL + path, headers=hdrs)
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, context=SSL_CTX, timeout=5) as resp:
            code = resp.status
    except urllib.error.HTTPError as exc:
        code = exc.code
    return code, round((time.perf_counter() - t0) * 1000.0, 2)


def gateway_error_log():
    res = subprocess.run(
        ["docker", "logs", "--tail=120", "openresty_gateway"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout + "\n" + res.stderr


def main():
    wait_gateway()
    print("=== [1/3] SHADOW mode: Real Website Flows (https://localhost) ===")
    routes = ["/health/", "/", "/login/", "/admin/", "/"]
    shadow_results = []
    for r in routes:
        code, lat = req_path(r)
        shadow_results.append((r, code, lat))
        assert code in (200, 301, 302), f"Unexpected status {code} on {r}"
    # Trigger a few more normal requests so async timer populates shadow log
    for _ in range(3):
        code, lat = req_path("/")
        shadow_results.append(("/", code, lat))
        time.sleep(1.1)
    logs = gateway_error_log()
    assert "[ML_ADAPTIVE] mode=shadow" in logs, "Missing [ML_ADAPTIVE] mode=shadow in error.log"
    assert "model=p3-benign-run-v3" in logs, "Missing model=p3-benign-run-v3 in error.log"
    print("PASS SHADOW website flows:", shadow_results)

    try:
        print("\n=== [2/3] ENFORCE mode: Sub-Rate-Limit Bot Escalation ===")
        run_dev(["up", "-d", "--no-deps", "--force-recreate", "gateway"], {"ML_MODE": "enforce", "ASG_ML_REFRESH_MS": "200"})
        wait_gateway()
        ua = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
        enf_statuses = []
        for _ in range(25):
            code, _ = req_path("/", headers=ua)
            enf_statuses.append(code)
            time.sleep(0.45)
        counts = {c: enf_statuses.count(c) for c in sorted(set(enf_statuses))}
        assert 429 in counts or 403 in counts, f"ENFORCE did not escalate on local website: {enf_statuses}"
        print("PASS ENFORCE escalation:", counts)

        print("\n=== [3/3] OUTAGE FALLBACK on Local Website ===")
        run_dev(["stop", "ml-inference"])
        run_dev(["up", "-d", "--no-deps", "--force-recreate", "gateway"], {"ML_MODE": "enforce", "ASG_ML_REFRESH_MS": "200"})
        wait_gateway()
        fb_statuses = []
        for _ in range(8):
            code, _ = req_path("/")
            fb_statuses.append(code)
            time.sleep(0.25)
        assert all(c == 200 for c in fb_statuses), f"Outage fallback failed: {fb_statuses}"
        logs_fb = gateway_error_log()
        assert "fallback=true" in logs_fb, "Missing fallback=true during ml-inference outage"
        print("PASS OUTAGE FALLBACK:", fb_statuses)
    finally:
        print("\n=== Restoring local website stack to healthy SHADOW mode ===")
        run_dev(["start", "ml-inference"])
        run_dev(["up", "-d", "--force-recreate", "gateway"])
        wait_gateway()
        print("Restored local website stack cleanly.")


if __name__ == "__main__":
    main()
