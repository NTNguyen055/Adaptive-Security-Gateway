"""End-to-End P4 Docker Compose integration test: off, shadow, enforce, outage fallback, latency."""
import os
import re
from pathlib import Path
import ssl
import statistics
import subprocess
import time
import urllib.error
import urllib.request

REPO = Path(__file__).resolve().parents[2]
COMPOSE_FILE = Path(__file__).resolve().with_name("compose.lab.yml")
GATEWAY_URL = "https://127.0.0.1:18443/"
REFRESH_MS = int(os.environ.get("ASG_ML_REFRESH_MS", "100"))

SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE


def run_compose(args, env_overrides=None):
    env = os.environ.copy()
    env["ASG_ML_SHADOW_SIMULATION_ENABLED"] = "false"
    if env_overrides:
        env.update(env_overrides)
    env["ASG_ML_REFRESH_MS"] = str(REFRESH_MS)
    return subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE_FILE), *args],
        cwd=str(REPO),
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )


def wait_gateway_ready(timeout_s=30):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            req = urllib.request.Request(GATEWAY_URL, headers={"Host": "localhost"})
            with urllib.request.urlopen(req, context=SSL_CTX, timeout=2) as resp:
                if resp.status == 200:
                    return
        except Exception:
            time.sleep(0.5)
    raise RuntimeError("Gateway did not become ready in time")


def send_request(timeout=3):
    t0 = time.perf_counter()
    req = urllib.request.Request(GATEWAY_URL, headers={"Host": "localhost"})
    try:
        with urllib.request.urlopen(req, context=SSL_CTX, timeout=timeout) as resp:
            status = resp.status
    except urllib.error.HTTPError as exc:
        status = exc.code
    return status, (time.perf_counter() - t0) * 1000.0


def gateway_logs():
    res = run_compose(["logs", "--tail=300", "gateway"])
    return res.stdout + "\n" + res.stderr


def verify_shadow_simulation():
    run_compose(["up", "-d", "--no-deps", "--force-recreate", "gateway"],
                {"ML_MODE": "shadow", "ASG_ML_SHADOW_SIMULATION_ENABLED": "true"})
    wait_gateway_ready()
    count = 65 if REFRESH_MS == 1000 else 30
    for _ in range(count):
        status, _ = send_request()
        assert status == 200, status
        time.sleep(0.12)
    logs = gateway_logs()
    for action in ("allow", "throttle", "block"):
        assert "simulated=" + action in logs, action
    time.sleep(2)
    metrics = run_compose(["exec", "-T", "gateway", "curl", "-fsS",
                           "http://127.0.0.1:9145/metrics"]).stdout
    def total(name, label, value):
        pattern = rf'^{name}\{{[^}}]*{label}="{value}"[^}}]*\}}\s+([0-9.eE+-]+)'
        return sum(float(x) for x in re.findall(pattern, metrics, re.M))
    actions = {a: total("asg_ml_shadow_decisions_total", "action", a)
               for a in ("allow", "throttle", "block", "fallback")}
    assert all(actions[a] > 0 for a in ("allow", "throttle", "block")), actions
    assert total("asg_ml_shadow_state_total", "result", "processed") >= 4
    assert total("asg_ml_shadow_transitions_total", "to_level", "2") >= 1
    assert "asg_ml_shadow_verdict_age_seconds_count" in metrics
    assert "asg_final_decisions_total{" in metrics
    assert total("asg_final_decisions_total", "source", "adaptive") == 0
    print("PASS SHADOW simulation:", count, "HTTP 200, metrics including readiness:", actions)


def summarize_latencies(latencies):
    s = sorted(latencies)
    p95 = s[min(len(s) - 1, int(0.95 * (len(s) - 1)))]
    return {"count": len(s), "mean_ms": round(statistics.mean(s), 2), "p95_ms": round(p95, 2)}


def main():
    results = {}
    try:
        # 1. OFF mode
        run_compose(["up", "-d", "--force-recreate"], {"ML_MODE": "off"})
        wait_gateway_ready()
        off_statuses, off_lat = [], []
        for _ in range(15):
            st, lat = send_request()
            off_statuses.append(st)
            off_lat.append(lat)
        assert all(s == 200 for s in off_statuses), f"OFF mode unexpected statuses: {off_statuses}"
        assert "[ML_ADAPTIVE]" not in gateway_logs(), "OFF mode should not emit ML_ADAPTIVE logs"
        results["off"] = {"statuses": {200: len(off_statuses)}, **summarize_latencies(off_lat)}
        print("PASS [1/4] OFF mode:", results["off"])

        # 2. SHADOW mode
        run_compose(["up", "-d", "--force-recreate", "gateway"], {"ML_MODE": "shadow"})
        wait_gateway_ready()
        sh_statuses, sh_lat = [], []
        for _ in range(25):
            st, lat = send_request()
            sh_statuses.append(st)
            sh_lat.append(lat)
            time.sleep(0.06)
        time.sleep(0.3)
        assert all(s == 200 for s in sh_statuses), f"SHADOW mode altered HTTP status: {sh_statuses}"
        logs = gateway_logs()
        assert "[ML_ADAPTIVE] mode=shadow" in logs, "Missing shadow adaptive logs"
        assert "model=p3-benign-run-v3" in logs, "Missing model version in shadow logs"
        assert " simulated=" not in logs
        results["shadow"] = {"statuses": {200: len(sh_statuses)}, **summarize_latencies(sh_lat)}
        print("PASS [2/4] SHADOW mode:", results["shadow"])

        verify_shadow_simulation()
        # 3. ENFORCE mode (Hysteresis escalation: 200 -> 429 -> 403)
        run_compose(["up", "-d", "--force-recreate", "gateway"], {"ML_MODE": "enforce"})
        wait_gateway_ready()
        enf_statuses, enf_lat = [], []
        for _ in range(30 if REFRESH_MS == 100 else 65):
            st, lat = send_request()
            enf_statuses.append(st)
            enf_lat.append(lat)
            time.sleep(0.12)
        counts = {code: enf_statuses.count(code) for code in sorted(set(enf_statuses))}
        assert list(dict.fromkeys(enf_statuses)) == [200, 429, 403], enf_statuses
        logs = gateway_logs()
        assert "[ML_ADAPTIVE] mode=enforce" in logs, "Missing enforce logs"
        results["enforce"] = {"statuses": counts, **summarize_latencies(enf_lat)}
        print("PASS [3/4] ENFORCE mode:", results["enforce"])

        # 4. OUTAGE FALLBACK (stop ml-inference while gateway is in ENFORCE mode)
        run_compose(["stop", "ml-inference"])
        run_compose(["up", "-d", "--no-deps", "--force-recreate", "gateway"], {"ML_MODE": "enforce"})
        wait_gateway_ready()
        fb_statuses = []
        for _ in range(10):
            st, _ = send_request()
            fb_statuses.append(st)
            time.sleep(0.05)
        time.sleep(0.3)
        # Send one more after async timer failure updates mlerr cache
        st_after, _ = send_request()
        fb_statuses.append(st_after)
        assert all(s == 200 for s in fb_statuses), f"Outage fallback failed (non-200): {fb_statuses}"
        logs = gateway_logs()
        assert "fallback=true" in logs, "Missing fallback=true in logs during ML outage"
        results["outage_fallback"] = {"statuses": {200: len(fb_statuses)}, "fallback_logged": True}
        print("PASS [4/4] OUTAGE FALLBACK:", results["outage_fallback"])
        run_compose(["start", "ml-inference"])
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            time.sleep(0.3)
            st, _ = send_request()
            assert st in (200, 429, 403)
            if st == 403 and "model=p3-benign-run-v3" in gateway_logs():
                print("PASS recovery: ML v3 resumed enforcement without restarting gateway")
                break
        else:
            raise AssertionError("ML did not recover")
    finally:
        run_compose(["down", "--remove-orphans"])


if __name__ == "__main__":
    main()
