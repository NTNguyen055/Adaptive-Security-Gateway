"""Comprehensive synchronized system verification on the local website stack (docker-compose.dev.yml)."""
from http.cookiejar import CookieJar
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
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


def ensure_test_user():
    py = (
        "from django.contrib.auth import get_user_model; "
        "U = get_user_model(); "
        "u, _ = U.objects.get_or_create(username='p5_local_tester', defaults={'email': 'p5@local.test'}); "
        "u.set_password('P5LocalTest#2026'); "
        "u.is_active = True; "
        "u.save(); "
        "print('USER_READY')"
    )
    res = run_dev(["exec", "-T", "app", "python", "manage.py", "shell", "-c", py])
    assert "USER_READY" in res.stdout, f"Failed to create test user: {res.stdout} {res.stderr}"


def make_opener():
    jar = CookieJar()
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=SSL_CTX),
        urllib.request.HTTPCookieProcessor(jar),
    ), jar


def req(opener, path, method="GET", data=None, headers=None):
    hdrs = {"Host": "localhost"}
    if headers:
        hdrs.update(headers)
    r = urllib.request.Request(BASE_URL + path, data=data, headers=hdrs, method=method)
    try:
        with opener.open(r, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace"), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace"), dict(exc.headers)


def verify_authenticated_flow(mode_label):
    opener, jar = make_opener()
    st, html, _ = req(opener, "/login/")
    assert st == 200, f"[{mode_label}] GET /login/ returned {st}"
    m = re.search(r'name=["\']csrfmiddlewaretoken["\'] value=["\']([^"\']+)["\']', html)
    assert m, f"[{mode_label}] Missing CSRF token on /login/"
    csrf_token = m.group(1)
    time.sleep(0.5)

    form = urllib.parse.urlencode({
        "csrfmiddlewaretoken": csrf_token,
        "username": "p5_local_tester",
        "password": "P5LocalTest#2026",
    }).encode("utf-8")
    st_post, body_post, _ = req(
        opener,
        "/doLogin/",
        method="POST",
        data=form,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Referer": "https://localhost/login/",
            "Origin": "https://localhost",
        },
    )
    assert st_post in (200, 302), f"[{mode_label}] POST /doLogin/ failed with {st_post}: {body_post[:300]}"
    cookie_names = {c.name for c in jar}
    assert "sessionid" in cookie_names or "csrftoken" in cookie_names, f"[{mode_label}] Missing auth cookies: {cookie_names}"

    # Verify CSRF fails closed when token is missing
    opener_bad, _ = make_opener()
    st_csrf_fail, _, _ = req(
        opener_bad,
        "/doLogin/",
        method="POST",
        data=b"username=p5_local_tester&password=bad",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert st_csrf_fail == 403, f"[{mode_label}] Expected 403 on missing CSRF, got {st_csrf_fail}"
    return {"login_get": st, "dologin_post": st_post, "csrf_fail_closed": st_csrf_fail, "cookies": sorted(cookie_names)}


def verify_mandatory_controls(mode_label):
    opener, _ = make_opener()
    # WAF SQLi
    st_sqli, _, _ = req(opener, "/?q=%27%20OR%201=1--")
    assert st_sqli == 403, f"[{mode_label}] WAF SQLi expected 403, got {st_sqli}"
    # BadBot
    st_bot, _, _ = req(opener, "/", headers={"User-Agent": "sqlmap/1.7"})
    assert st_bot == 403, f"[{mode_label}] BadBot expected 403, got {st_bot}"
    # Static asset
    st_static, _, _ = req(opener, "/static/admin/css/base.css")
    assert st_static in (200, 304), f"[{mode_label}] Static CSS expected 200/304, got {st_static}"
    return {"waf_sqli": st_sqli, "bad_bot": st_bot, "static_css": st_static}


def verify_prometheus():
    with urllib.request.urlopen("http://127.0.0.1:9090/api/v1/targets", timeout=5) as resp:
        data = json.loads(resp.read())
    targets = [(t["labels"].get("job"), t["health"]) for t in data["data"]["activeTargets"]]
    assert any(job == "adaptive_security_gateway" and health == "up" for job, health in targets), f"Prometheus target down: {targets}"
    return targets


def main():
    ensure_test_user()
    results = {}

    # 1. Verify full website under SHADOW mode
    run_dev(["exec", "-T", "redis", "redis-cli", "FLUSHALL"])
    run_dev(["up", "-d", "--no-deps", "--force-recreate", "gateway"], {"ML_MODE": "shadow", "ASG_ML_REFRESH_MS": "500"})
    wait_gateway()
    results["shadow_auth"] = verify_authenticated_flow("SHADOW")
    time.sleep(1.5)
    results["shadow_controls"] = verify_mandatory_controls("SHADOW")
    results["prometheus"] = verify_prometheus()
    print("PASS SHADOW full website check:", json.dumps(results, indent=2))

    try:
        # 2. Verify full website under ENFORCE mode (flush Redis to isolate rate/brute-force state from SHADOW run)
        run_dev(["exec", "-T", "redis", "redis-cli", "FLUSHALL"])
        run_dev(["up", "-d", "--no-deps", "--force-recreate", "gateway"], {"ML_MODE": "enforce", "ASG_ML_REFRESH_MS": "200"})
        wait_gateway()
        time.sleep(1.5)
        enf_auth = verify_authenticated_flow("ENFORCE")
        time.sleep(1.5)
        enf_controls = verify_mandatory_controls("ENFORCE")
        print("PASS ENFORCE auth & mandatory controls:", json.dumps({"auth": enf_auth, "controls": enf_controls}, indent=2))
    finally:
        # Restore default SHADOW mode
        run_dev(["up", "-d", "--no-deps", "--force-recreate", "gateway"])
        wait_gateway()
        print("Restored local website to default SHADOW mode.")


if __name__ == "__main__":
    main()
