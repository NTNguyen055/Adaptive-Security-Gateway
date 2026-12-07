#!/usr/bin/env python3
"""Isolated central-event HTTPS lab; uses the existing Gateway Fault Lab helpers.

No Compose environment, published ports, production data or genuine Telegram calls.
Only the disposable mock-delivery config gets a test-only worker hook.
"""
import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import math
import re
import sys
from pathlib import Path

from run_lab import (
    CONF, LUA, ROOT, UA, Lab, docker, image_id, normalize, out,
    parse_http, read_image, require,
)

AUDIT = "/var/log/asg-audit/security.events.json.log"
TELEMETRY = "/usr/local/openresty/nginx/logs/security.v2.json.log"
AUDIT_FIELDS = {
    "schema_version", "timestamp", "request_id", "source_ip", "event",
    "route_class", "method", "action", "status", "risk_score", "ban_issued_by_event",
}
TELEMETRY_FIELDS = {
    "schema_version", "timestamp", "request_id", "method", "route_class", "status",
    "action", "reason", "risk_score", "request_time_seconds", "upstream_time_seconds",
    "ua_class", "risk_state", "decision_source",
}
MOCK_HOOK = '''
        -- Disposable lab only: replace Telegram HTTP transport, not admission.
        package.loaded["resty.http"] = {
            new = function()
                local timeout
                return {
                    set_timeout = function(_, value) timeout = value end,
                    request_uri = function(_, uri, opts)
                        assert(timeout == 3000 and opts.ssl_verify == true)
                        assert(uri == "https://api.telegram.org" and opts.method == "POST")
                        assert(opts.path == "/botasg-runtime-synthetic-token/sendMessage")
                        local cjson = require("cjson.safe")
                        local payload = assert(cjson.decode(opts.body))
                        assert(payload.chat_id == "0" and type(payload.text) == "string")
                        assert(payload.disable_web_page_preview == true)
                        ngx.log(ngx.WARN, "[ASG_EVENT_LAB] ", assert(cjson.encode({
                            text = payload.text
                        })))
                        if payload.text:find("Event: waf_xss", 1, true) then
                            return nil, "asg-synthetic-transport-error"
                        end
                        return { status = 200, body = "asg-synthetic-response" }
                    end,
                }
            end,
        }
'''

# ID, route, expected status, route class, expected event, scanner UA.
CASES = (
    ("clean", "/", 200, "main", None, False),
    ("ordinary_jwt", "/api/asg-event-probe/", 403, "api", None, False),
    ("sqli", "/profile/?probe=%27%20OR%202%3D2", 403, "profile", "waf_sqli", False),
    ("xss", "/login/?probe=alert%281%29", 403, "login", "waf_xss", False),
    ("xss_repeat", "/login/?probe=alert%281%29", 403, "login", "waf_xss", False),
    ("static_scanner", "/static/asg-event.css", 403, "static", "bad_bot_scanner", True),
    ("media_scanner", "/media/asg-event.png", 403, "media", "bad_bot_scanner", True),
)


def read_records(lab, path):
    result = docker("exec", lab.gateway, "cat", path)
    records = []
    for line in result.stdout.decode("utf-8", errors="strict").splitlines():
        if line.strip():
            records.append(json.loads(line, object_pairs_hook=unique_object))
    return records


def unique_object(pairs):
    record = {}
    for key, value in pairs:
        require(key not in record, "Duplicate JSON field")
        record[key] = value
    return record


def request(lab, route, scanner):
    response = out(
        "exec", lab.client, "curl", "-ksS", "--noproxy", "*",
        "--connect-timeout", "2", "--max-time", "8", "-D", "-", "-o", "/dev/null",
        "-H", "Host: localhost", "-H", "Accept: text/html",
        "-H", "Accept-Language: en-US,en;q=0.9",
        "-H", "Accept-Encoding: gzip, deflate, br",
        "-H", "X-Real-IP: 192.0.2.99",
        "-A", "sqlmap" if scanner else UA, "https://gateway" + route,
    )
    status, reached = parse_http(response)
    ids = re.findall(r"(?im)^X-Request-ID:\s*([0-9a-f]{32})\s*$", response)
    require(len(ids) == 1, "Missing or duplicate response request ID")
    return status, reached, ids[0]


def check_permissions(lab):
    directory = out("exec", lab.gateway, "stat", "-c", "%a %u %g", "/var/log/asg-audit")
    file = out("exec", lab.gateway, "stat", "-c", "%a %u %g", AUDIT)
    require(directory == "750 0 101", "Audit directory mode/owner mismatch")
    require(file == "640 101 101", "Audit file mode/owner mismatch")
    print("PASS isolated audit directory/file permissions", flush=True)


def verify_records(results, telemetry, audit, peer):
    for name, status, route, event, request_id in results:
        rows = [r for r in telemetry if r.get("request_id") == request_id]
        events = [r for r in audit if r.get("request_id") == request_id]
        require(len(rows) == 1, f"{name}: expected exactly one telemetry record")
        row = rows[0]
        require(set(row) == TELEMETRY_FIELDS and row["schema_version"] == 3,
                f"{name}: unexpected privacy telemetry schema")
        require(row["status"] == status and row["route_class"] == route,
                f"{name}: telemetry correlation mismatch")
        require(row["method"] == "GET", f"{name}: method mismatch")
        require(row["risk_state"] == "final" and row["decision_source"] == "security_policy",
                f"{name}: unexpected terminal risk/source")
        expected_action = "pass" if status == 200 else "block"
        require(row["action"] == expected_action, f"{name}: unexpected Gateway decision")
        require(peer not in json.dumps(row) and "192.0.2.99" not in json.dumps(row),
                f"{name}: source IP leaked into privacy telemetry")
        require((row["upstream_time_seconds"] == "") == (status == 403),
                f"{name}: unexpected upstream timing")
        if event is None:
            require(not events, f"{name}: unexpected attack attribution")
            print(f"PASS {name}: HTTP={status} no attack audit request_id={request_id}",
                  flush=True)
            continue
        require(len(events) == 1, f"{name}: expected exactly one audit record")
        record = events[0]
        require(set(record) == AUDIT_FIELDS and record["schema_version"] == 1,
                f"{name}: audit schema mismatch")
        expected = {
            "source_ip": peer, "event": event, "route_class": route,
            "method": "GET", "action": "request_blocked", "status": status,
            "ban_issued_by_event": False,
        }
        require(all(record[k] == v for k, v in expected.items()),
                f"{name}: audit attribution mismatch")
        stamp = dt.datetime.fromisoformat(record["timestamp"])
        require(stamp.utcoffset() == dt.timedelta(hours=7), f"{name}: audit timezone mismatch")
        # Static/media skip WAF and JWT, not Risk Engine.
        score = record["risk_score"]
        require(type(score) in (int, float) and 0 <= score <= 100,
                f"{name}: invalid evaluated score")
        require(score == row["risk_score"], f"{name}: inconsistent score")
        if event == "bad_bot_scanner":
            require(score == 100, f"{name}: unexpected scanner risk score")
        print(f"PASS {name}: HTTP={status} event={event} request_id={request_id}", flush=True)
    require(len(audit) == sum(r[3] is not None for r in results), "Unexpected audit records")


def verify_mock_messages(logs, audit, results):
    messages = []
    for line in logs.splitlines():
        if "[ASG_EVENT_LAB] " in line:
            payload, _ = json.JSONDecoder().raw_decode(line.split("[ASG_EVENT_LAB] ", 1)[1])
            messages.append(payload["text"])
    # Distinct categories for the same source, with repeat XSS/scanner suppressed.
    require(len(messages) == 3, "Expected three mock transport calls")
    rows = {r["request_id"]: r for r in audit}
    expected_ids = {r[4] for r in results if r[0] in {"sqli", "xss", "static_scanner"}}
    actual_ids = set()
    for message in messages:
        fields = dict(line.split(": ", 1) for line in message.splitlines() if ": " in line)
        request_id = fields.get("Request ID")
        require(request_id in expected_ids and request_id not in actual_ids,
                "Mock message request correlation failed")
        actual_ids.add(request_id)
        record = rows[request_id]
        require(fields.get("Source IP") == record["source_ip"], "Notification peer mismatch")
        require(fields.get("Event") == record["event"], "Notification event mismatch")
        require(fields.get("Route") == record["route_class"], "Notification route mismatch")
        require(fields.get("Method") == "GET", "Notification method mismatch")
        require(fields.get("Action") == "REQUEST BLOCKED", "Notification action mismatch")
        require(fields.get("HTTP status") == "403", "Notification HTTP status mismatch")
        require(fields.get("IP ban") == "not issued by this event.", "Incorrect ban claim")
        score = record["risk_score"]
        require(fields.get("Risk score") == ("n/a" if score is None else f"{score:.1f}/100"),
                "Notification risk score mismatch")
        timestamp = dt.datetime.strptime(fields["Timestamp"], "%d/%m/%Y %H:%M:%S (UTC+07:00)")
        timestamp = timestamp.replace(tzinfo=dt.timezone(dt.timedelta(hours=7)))
        delta = abs((timestamp - dt.datetime.fromisoformat(record["timestamp"])).total_seconds())
        require(delta <= 5, "Notification and audit timestamp mismatch")
        require(not any(x in message for x in ("192.0.2.99", "alert(1)", "OR 2=2", "sqlmap",
                                               "asg-runtime-synthetic-token")), "Raw metadata leaked")
    require(actual_ids == expected_ids, "Missing expected notification")
    require("[TELEGRAM] Request failed" in logs, "Missing simulated transport-failure evidence")
    require("asg-synthetic-transport-error" not in logs, "Raw transport error leaked")
    print("PASS real timers, shared-dict dedup, mock HTTP, VN timestamp and failure isolation",
          flush=True)


# Read-only Redis snapshot, one command per observation. Never mutate lab state.
# Both modes share the same isolated Redis and client; compare with prior state.
REPUTATION_SNAPSHOT = """
return cjson.encode({
    score = redis.call('GET', KEYS[1]),
    score_ttl = redis.call('TTL', KEYS[1]),
    last_seen = redis.call('GET', KEYS[2]),
    last_seen_ttl = redis.call('TTL', KEYS[2]),
    bans = redis.call('EXISTS', KEYS[3], KEYS[4]),
    manual_ban = redis.call('SISMEMBER', KEYS[5], ARGV[1])
})
"""


def reputation_snapshot(lab, peer):
    return json.loads(lab.redis_cmd(
        "EVAL", REPUTATION_SNAPSHOT, "5",
        "risk:v1:" + peer, "risk:v1:last_seen:" + peer,
        "blacklist:" + peer, "ban:v2:ip:" + peer, "blacklist_ips", peer,
    ))


def verify_no_ban(state, name):
    require(state["bans"] == 0 and state["manual_ban"] == 0,
            f"{name}: unexpected IP ban state")


def parse_reputation_timestamp(value, name):
    require(
        isinstance(value, str)
        and re.fullmatch(r"[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?", value) is not None,
        f"{name}: invalid reputation timestamp"
    )
    timestamp = float(value)
    require(
        math.isfinite(timestamp) and timestamp > 0,
        f"{name}: invalid reputation timestamp"
    )
    return timestamp


def verify_reputation(before, after, scanner, name):
    verify_no_ban(after, name)
    if scanner:
        require(isinstance(after["score"], str) and float(after["score"]) == 100,
                f"{name}: scanner reputation missing or invalid")
        current_seen = parse_reputation_timestamp(after["last_seen"], name)
        if before["last_seen"] is not False:
            previous_seen = parse_reputation_timestamp(before["last_seen"], name)
            require(
                current_seen >= previous_seen,
                f"{name}: reputation timestamp moved backwards"
            )
        for key in ("score_ttl", "last_seen_ttl"):
            require(0 < after[key] <= 7200, f"{name}: unbounded scanner reputation TTL")
    else:
        for value, ttl in (("score", "score_ttl"), ("last_seen", "last_seen_ttl")):
            require(after[value] == before[value], f"{name}: reputation changed: {value}")
            if before[value] is False:
                require(after[ttl] == -2, f"{name}: unexpected reputation key: {value}")
            else:
                require(0 <= after[ttl] <= before[ttl],
                        f"{name}: reputation TTL refreshed: {value}")


def run_mode(lab, image, base, peer, mode, output):
    folder = output / mode
    folder.mkdir()
    env = {
        "JWT_SECRET_KEY": "asg-runtime-test-only-secret",
        "RATE_LIMIT_RPS": "1000", "RATE_LIMIT_BURST": "1000", "REDIS_RATE_LIMIT": "1000",
        "REDIS_RL_WINDOW": "3600", "RISK_LIMIT_THRESHOLD": "50", "RISK_BLOCK_THRESHOLD": "80",
        "RISK_DECAY_ENABLED": "true", "RISK_DECAY_FACTOR": "0.1",
        "SECURITY_SHADOW_ENABLED": "true", "SECURITY_SHADOW_LOG_ALL": "true",
        "SECURITY_CORRELATOR_SHADOW_ENABLED": "false",
        "TELEGRAM_BOT_TOKEN": "asg-runtime-synthetic-token" if mode == "mock" else "",
        "TELEGRAM_CHAT_ID": "0" if mode == "mock" else "",
    }
    args = [x for k, v in env.items() for x in ("-e", f"{k}={v}")]
    config = CONF
    if mode == "mock":
        marker = "init_worker_by_lua_block {"
        require(base.count(marker) == 1, "Ambiguous test hook position")
        config = "/usr/local/openresty/nginx/conf/security-event-lab.conf"
        fixture = folder / "security-event-lab.conf"
        fixture.write_text(base.replace(marker, marker + MOCK_HOOK, 1), encoding="utf-8", newline="\n")
    lab.create(lab.gateway, "--network-alias", "gateway", *args, "--entrypoint", "openresty",
               image, "-c", config, "-g", "daemon off;")
    try:
        if mode == "mock":
            lab.copy(fixture, lab.gateway + ":" + config)
        docker("start", lab.gateway)
        lab.wait(lambda: lab.curl("/health/", ready=True), mode + " HTTPS health")
        check_permissions(lab)
        results = []
        before = reputation_snapshot(lab, peer)
        verify_no_ban(before, mode + " baseline")
        if mode == "disabled":
            require(before["score"] is False and before["last_seen"] is False,
                    "First mode requires a fresh reputation baseline")
        snapshots = [{"case": "baseline", "state": before}]
        for name, path, expected, route, event, scanner in CASES:
            status, reached, request_id = request(lab, path, scanner)
            after = reputation_snapshot(lab, peer)
            snapshots.append({"case": name, "request_id": request_id, "state": after})
            (folder / "reputation.json").write_text(
                json.dumps(snapshots, indent=2), encoding="utf-8"
            )
            require(status == expected and reached == (expected == 200),
                    f"{name}: HTTP/upstream mismatch")
            verify_reputation(before, after, scanner, name)
            before = after
            results.append((name, status, route, event, request_id))
        print("PASS per-request reputation isolation, bounded scanner reputation, no IP ban",
              flush=True)
        ids = {r[4] for r in results}
        require(len(ids) == len(results), "Duplicate request IDs")
        lab.wait(lambda: ids.issubset({r.get("request_id") for r in read_records(lab, TELEMETRY)})
                 and sum(r.get("request_id") in ids for r in read_records(lab, AUDIT)) >= 5,
                 mode + " buffered log evidence")
        telemetry = read_records(lab, TELEMETRY)
        audit = read_records(lab, AUDIT)
        # Preserve buffered evidence before assertions, including on failure.
        for name, records in (("telemetry", telemetry), ("audit", audit)):
            (folder / (name + ".json")).write_text(
                json.dumps(records, indent=2), encoding="utf-8"
            )
        verify_records(results, telemetry, audit, peer)
        logs = lab.logs(lab.gateway)
        if mode == "mock":
            # HTTP timers may finish after the response; bounded polling avoids a race.
            lab.wait(lambda: lab.logs(lab.gateway).count("[ASG_EVENT_LAB] ") >= 3
                     and "[TELEGRAM] Request failed" in lab.logs(lab.gateway), "mock delivery")
            logs = lab.logs(lab.gateway)
            verify_mock_messages(logs, audit, results)
        else:
            require("[ASG_EVENT_LAB] " not in logs, "Unexpected lab transport marker")
            print("PASS disabled notification leaves audit and enforcement intact", flush=True)
        print(f"PASS {mode}: {len(results)} requests, {len(audit)} audit events; "
              "scanner-only bounded reputation, no IP ban", flush=True)
    finally:
        try:
            (folder / "gateway.log").write_text(lab.logs(lab.gateway), encoding="utf-8")
        finally:
            lab.remove(lab.gateway)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    lab = Lab(output)
    error = None
    try:
        gateway = image_id("adaptive-security-gateway:local")
        app = image_id("adaptive-security-app:local")
        redis = image_id("redis@sha256:7b1753b4c5ad8458906c272a8132b8c15f5557b000379eb115fb239706a384b7")
        sources = {CONF: ROOT / "nginx/nginx.conf"}
        sources.update({LUA + name: ROOT / "nginx/lua" / name for name in (
            "security_event.lua", "telegram_alert.lua", "risk_engine.lua", "brute_force_login.lua",
            "ip_ban_issuer.lua", "waf_sqli_xss.lua", "bad_bot.lua", "jwt_auth.lua",
            "xff_guard.lua", "gateway_fault_guard.lua", "security_terminal.lua",
            "metrics_labels.lua", "security_shadow.lua",
        )})
        hashes = {}
        for remote, source in sources.items():
            data = read_image(gateway, remote)
            require(normalize(data) == normalize(source.read_bytes()), f"Image/source mismatch: {source.name}")
            hashes[source.name] = hashlib.sha256(data).hexdigest()
            if remote == CONF:
                base = normalize(data).decode("utf-8")
        (output / "manifest.json").write_text(json.dumps({"gateway": gateway, "sha256": hashes}, indent=2),
                                               encoding="utf-8")
        print("PASS image/source match for configuration and selected modules", flush=True)
        lab.setup(gateway, app, redis)
        peer = out("inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", lab.client)
        addr = ipaddress.IPv4Address(peer)
        require(any(addr in ipaddress.IPv4Network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")),
                "Lab client must use private IPv4")
        for mode in ("disabled", "mock"):
            run_mode(lab, gateway, base, peer, mode, output)
    except (Exception, KeyboardInterrupt) as exc:
        error = str(exc) or type(exc).__name__
        print("FAIL: " + error, file=sys.stderr, flush=True)
    finally:
        cleanup_errors = lab.cleanup()
        for failure in cleanup_errors:
            print("CLEANUP FAIL: " + failure, file=sys.stderr)
    if error or cleanup_errors:
        return 1
    print("Central event lab: PASS; 14 HTTPS requests; 10 correlated audit events; cleanup PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
