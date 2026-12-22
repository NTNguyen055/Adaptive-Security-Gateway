-- Unit tests for Adaptive Security Gateway Risk Engine.
-- All Redis, ngx, metrics and Telegram dependencies are mocked.
-- Does not make HTTP requests or touch real Redis.
-- Run: luajit test_risk_engine.lua /usr/local/openresty/nginx/lua/risk_engine.lua

local module_path = arg[1] or "/usr/local/openresty/nginx/lua/risk_engine.lua"

_G.ngx = {
    var = {
        remote_addr = "172.20.0.1",
        realip_remote_addr = "172.20.0.1",
    },
    null = {},
    WARN = 4,
    INFO = 6,
    ERR = 3,
    log = function(...) end,
}

local kv, sets, writes, alerts
local conflicts_left, eval_calls
local redis_calls = 0
local red = {}

function red:get(key)
    return kv[key] or ngx.null
end

function red:set(key, value, ...)
    kv[key] = value
    writes[#writes + 1] = { method = "set", key = key, value = value }
    return "OK"
end

function red:sadd(key, value)
    sets[key] = sets[key] or {}
    sets[key][value] = true
    writes[#writes + 1] = { method = "sadd", key = key, value = value }
    return 1
end

-- Simulate the atomic EVAL contract; commit none when it fails.
function red:eval(
    script,
    nkeys,
    score_key,
    stamp_key,
    ban_key,
    bf_key,
    score,
    ttl,
    stamp,
    has_stamp,
    has_ban,
    ban_ttl,
    old_score,
    old_stamp,
    old_bf
)
    assert(type(script) == "string" and nkeys == 4 and score_key:match("^risk:v1:"), "bad EVAL contract")
    eval_calls = eval_calls + 1
    if conflicts_left > 0 then
        conflicts_left = conflicts_left - 1
        kv[score_key] = "30.00" -- another confirmed request committed first
        return 0
    end
    assert(old_score == (kv[score_key] or "__ASG_MISSING__"), "stale snapshot was not reloaded")
    if tonumber(has_stamp) == 1 then
        self:set(stamp_key, stamp, "EX", ttl)
    end
    self:set(score_key, score, "EX", ttl)
    if tonumber(has_ban) == 1 then
        self:set(ban_key, "1", "EX", ban_ttl)
    end
    return 1
end

package.loaded["redis_helper"] = {
    get_redis = function(db)
        redis_calls = redis_calls + 1
        assert(db == 0, "Risk Engine should use Redis DB 0")
        return red
    end,
    close = function(_) end,
}

package.loaded["telegram_alert"] = {
    send = function(payload)
        alerts[#alerts + 1] = payload
    end,
}

-- Keep metric mock nil: the module must handle an absent metrics collector.
_G.metric_blocked = nil
local chunk, load_err = loadfile(module_path)
assert(chunk, load_err)
local risk_engine = chunk()
assert(type(risk_engine.run) == "function", "Risk Engine run() is missing")
assert(redis_calls == 0, "Risk Engine accessed Redis during module load")

local ip = "172.20.0.1"
local passed, failed = 0, 0

local function reset()
    kv, sets, writes, alerts = {}, {}, {}, {}
    conflicts_left, eval_calls, redis_calls = 0, 0, 0
    ngx.var = {
        remote_addr = ip,
        realip_remote_addr = ip,
        log_risk_score = "",
        log_security_block = "",
    }
end

local function check(condition, message)
    if not condition then
        error(message, 2)
    end
end

local function no_reputation_or_blacklist()
    check(kv["risk:v1:" .. ip] == nil, "context-only request wrote reputation")
    check(kv["blacklist:" .. ip] == nil, "context-only request wrote blacklist key")
    check(not (sets.blacklist_ips and sets.blacklist_ips[ip]), "IP was blacklisted")
    check(#writes == 0, "unexpected Redis writes: " .. #writes)
end

local function run_case(name, fn)
    reset()
    local ok, err = pcall(function()
        fn()
        check(redis_calls == 0, "Risk Engine unexpectedly accessed Redis")
        check(#writes == 0, "Risk Engine unexpectedly wrote Redis state")
        check(#alerts == 0, "Risk Engine unexpectedly sent an alert")
    end)
    if ok then
        passed = passed + 1
        print("PASS  " .. name)
    else
        failed = failed + 1
        print("FAIL  " .. name .. ": " .. tostring(err))
    end
end

local function context_request()
    return {
        security = {
            client_ip = ip,
            risk = 45, -- would reach limit threshold after contextual bonuses
            signals = { "xff_private_client", "geo_private", "dev_tool:curl/" },
        },
    }
end

run_case("context-only signals do not rate-limit or write reputation", function()
    local ctx = context_request()
    risk_engine.run(ctx)
    check(ctx.security.risk_action == "pass", "expected pass, got " .. tostring(ctx.security.risk_action))
    check(ngx.var.log_security_block == "pass", "expected pass in nginx logging variable")
    no_reputation_or_blacklist()
end)

run_case("repeated context-only requests never accumulate into a ban", function()
    for _ = 1, 10 do
        local ctx = context_request()
        risk_engine.run(ctx)
        check(ctx.security.risk_action == "pass", "unexpected limit or block")
    end
    no_reputation_or_blacklist()
end)

run_case("missing JWT denies this request without an IP ban", function()
    local ctx = {
        security = {
            client_ip = ip,
            risk = 80,
            jwt_missing = true,
            signals = { "jwt_missing" },
        },
    }
    risk_engine.run(ctx)
    check(ctx.security.block == true, "missing JWT should block")
    check(ctx.security.risk_action == "block", "missing JWT action should be block")
    no_reputation_or_blacklist()
end)

run_case("pre-existing hard block remains in force", function()
    local ctx = {
        security = {
            client_ip = ip,
            risk = 20,
            block = true,
            signals = { "geo_private" },
        },
    }
    risk_engine.run(ctx)
    check(ctx.security.block == true, "prior block was cleared")
    check(ctx.security.risk_action == "block", "prior block action was lost")
    no_reputation_or_blacklist()
end)

run_case("WAF SQLi blocks without updating IP reputation", function()
    local ctx = {
        security = {
            client_ip = ip,
            risk = 80,
            block = true,
            waf_sqli = true,
            signals = { "waf_sqli" },
        },
    }

    risk_engine.run(ctx)
    check(ctx.security.risk_action == "block", "SQLi should be blocked")

    no_reputation_or_blacklist()

    check(eval_calls == 0, "WAF unexpectedly executed reputation CAS")
    check(#alerts == 0, "WAF unexpectedly generated a reputation alert")

    check(kv["blacklist:" .. ip] == nil, "Risk Engine must not create an IP ban from WAF score")

    check(
        not (sets.blacklist_ips and sets.blacklist_ips[ip]),
        "auto-block must not enter permanent manual set"
    )

end)

run_case("shared NAT login history cannot amplify IP risk", function()
    kv["brute_force:history:" .. ip] = "100:5,90:6,80:7"

    local ctx = {
        security = {
            client_ip = ip,
            risk = 10,
            bad_bot_scanner = true,
            signals = { "bad_bot_scanner" },
        },
    }

    risk_engine.run(ctx)

    check(ctx.security.risk_final == 20, "Login failure history increased shared-IP risk")

    check(kv["blacklist:" .. ip] == nil, "Login history caused an automatic IP ban")
end)

run_case("brute-force signal alone cannot punish IP", function()
    local ctx = {
        security = {
            client_ip = ip,
            risk = 25,
            brute_force_attack = true,
            signals = { "brute_force_attack" },
        },
    }

    risk_engine.run(ctx)

    check(ctx.security.risk_action == "pass", "Login-failure signal unexpectedly punished the IP")

    no_reputation_or_blacklist()
end)

run_case("P05 XFF spoof alone must not persist IP reputation", function()
    for attempt = 1, 2 do
        local ctx = {
            security = {
                client_ip = ip,
                risk = 20,
                xff_spoof = true,
                signals = { "xff_spoof" },
            },
        }

        risk_engine.run(ctx)

        check(ctx.security.risk_action == "pass", "XFF spoof alone escalated on request " .. attempt)

        no_reputation_or_blacklist()
    end
end)

run_case("P05 private XFF chain alone must remain contextual", function()
    for attempt = 1, 2 do
        local ctx = {
            security = {
                client_ip = ip,
                risk = 15,
                xff_private_chain = true,
                signals = { "xff_private_chain" },
            },
        }

        risk_engine.run(ctx)

        check(ctx.security.risk_action == "pass", "Private XFF chain alone escalated on request " .. attempt)

        no_reputation_or_blacklist()
    end
end)

run_case("P05 headless alone must remain request-scoped limit", function()
    for attempt = 1, 2 do
        local ctx = {
            security = {
                client_ip = ip,
                risk = 60,
                bad_bot_headless = true,
                signals = { "bad_bot_headless" },
            },
        }

        risk_engine.run(ctx)

        check(ctx.security.risk_action == "limit", "Headless signal escalated beyond request-only limit")

        no_reputation_or_blacklist()
    end
end)

run_case("P05 rate-only plus XFF spoof must not poison reputation", function()
    local ctx = {
        security = {
            client_ip = ip,
            risk = 20,
            block = true,
            rate_limit_hard = true,
            xff_spoof = true,
            signals = { "rate_limit_hard", "xff_spoof" },
        },
    }

    risk_engine.run(ctx)

    check(ctx.security.rate_only_limited == true, "Rate-only mitigation marker missing")
    check(ctx.security.risk_action == "limit", "Rate-only request was promoted to stronger punishment")

    no_reputation_or_blacklist()
end)

run_case("P05 JWT missing with XFF spoof remains denied", function()
    local ctx = {
        security = {
            client_ip = ip,
            risk = 20,
            jwt_missing = true,
            xff_spoof = true,
            signals = { "jwt_missing", "xff_spoof" },
        },
    }

    risk_engine.run(ctx)

    check(ctx.security.block == true, "JWT missing was not denied")

    check(ctx.security.risk_action == "block", "XFF spoof caused authentication denial to be lost")

    no_reputation_or_blacklist()
end)

run_case("P05 headless never downgrades an existing hard block", function()
    local ctx = {
        security = {
            client_ip = ip,
            risk = 60,
            block = true,
            bad_bot_headless = true,
            signals = { "bad_bot_headless" },
        },
    }

    risk_engine.run(ctx)

    check(ctx.security.block == true, "Existing security block was cleared")

    check(ctx.security.risk_action == "block", "Headless-only policy downgraded an existing block")

    no_reputation_or_blacklist()
end)

run_case("P05 XFF chain abuse blocks request without IP reputation", function()
    local ctx = {
        security = {
            client_ip = ip,
            risk = 100,
            block = true,
            xff_chain_abuse = true,
            signals = { "xff_chain_abuse" },
        },
    }

    risk_engine.run(ctx)

    check(ctx.security.block == true, "XFF chain abuse block was lost")

    check(ctx.security.risk_action == "block", "XFF chain abuse must still deny the request")

    no_reputation_or_blacklist()
end)

run_case("WAF SQLi with XFF chain remains request-scoped", function()
    local ctx = {
        security = {
            client_ip = ip,
            risk = 100,
            block = true,
            waf_sqli = true,
            xff_chain_abuse = true,
            signals = { "waf_sqli", "xff_chain_abuse" },
        },
    }

    risk_engine.run(ctx)

    check(ctx.security.risk_action == "block", "WAF SQLi block was lost")

    no_reputation_or_blacklist()

    check(eval_calls == 0, "Mixed WAF request unexpectedly executed reputation CAS")
    check(#alerts == 0, "Mixed WAF request unexpectedly generated a reputation alert")

    check(kv["blacklist:" .. ip] == nil, "Risk Engine issued an unauthorized IP ban")
end)

-- ============================================================
-- Risk configuration negative contract tests
-- Request-scoped compatibility phase (P0.9.1.4).
-- ============================================================

local function with_risk_env(overrides, fixed_now, fn)
    local original_getenv = os.getenv
    local original_now = ngx.now

    os.getenv = function(name)
        if overrides[name] ~= nil then
            return overrides[name]
        end
        return original_getenv(name)
    end

    if fixed_now ~= nil then
        ngx.now = function()
            return fixed_now
        end
    end

    local ok, err = pcall(fn)

    os.getenv = original_getenv
    ngx.now = original_now

    if not ok then
        error(err, 0)
    end
end

run_case("Invalid high thresholds cannot disable scanner risk block", function()
    with_risk_env({
        RISK_LIMIT_THRESHOLD = "110",
        RISK_BLOCK_THRESHOLD = "150",
    }, nil, function()
        local ctx = {
            security = {
                client_ip = ip,
                risk = 80,
                bad_bot_scanner = true,
                signals = { "bad_bot_scanner" },
            },
        }

        risk_engine.run(ctx)

        check(
            ctx.security.risk_action == "block",
            "Invalid thresholds disabled scanner risk block"
        )

        no_reputation_or_blacklist()

        check(
            kv["blacklist:" .. ip] == nil,
            "Invalid configuration issued an IP ban"
        )
    end)
end)

run_case("Invalid negative thresholds cannot disable scanner risk block", function()
    with_risk_env({
        RISK_LIMIT_THRESHOLD = "-5",
        RISK_BLOCK_THRESHOLD = "200",
    }, nil, function()
        local ctx = {
            security = {
                client_ip = ip,
                risk = 80,
                bad_bot_scanner = true,
                signals = { "bad_bot_scanner" },
            },
        }

        risk_engine.run(ctx)

        check(
            ctx.security.risk_action == "block",
            "Invalid thresholds disabled scanner risk block"
        )

        no_reputation_or_blacklist()

        check(
            kv["blacklist:" .. ip] == nil,
            "Invalid configuration issued an IP ban"
        )
    end)
end)

run_case("P05 inverted thresholds cannot force low-score risk block", function()
    with_risk_env(
        {
            RISK_LIMIT_THRESHOLD = "95",
            RISK_BLOCK_THRESHOLD = "20",
        },
        nil,
        function()
            -- Isolate Risk Engine scoring: upstream block intentionally absent.
            local ctx = {
                security = {
                    client_ip = ip,
                    risk = 10,
                    bad_bot_scanner = true,
                    signals = { "bad_bot_scanner" },
                },
            }

            risk_engine.run(ctx)

            check(
                ctx.security.risk_action ~= "block" and ctx.security.risk_action ~= "limit",
                "Inverted thresholds caused incorrect risk mitigation"
            )

            check(kv["blacklist:" .. ip] == nil, "Invalid threshold issued an IP ban")
        end
    )
end)

-- ============================================================
-- Custom threshold contract tests
-- ============================================================

run_case("P05 valid custom thresholds are preserved", function()
    with_risk_env(
        {
            RISK_LIMIT_THRESHOLD = "40",
            RISK_BLOCK_THRESHOLD = "75",
        },
        nil,
        function()
            -- 35 base + 10 scanner bonus = 45.
            -- Custom threshold=40 must produce LIMIT.
            local limited = {
                security = {
                    client_ip = ip,
                    risk = 35,
                    bad_bot_scanner = true,
                    signals = { "bad_bot_scanner" },
                },
            }

            risk_engine.run(limited)

            check(limited.security.risk_final == 45, "Unexpected score for custom threshold test")

            check(limited.security.risk_action == "limit", "Valid custom limit threshold was ignored")

            -- Separate synthetic client context.
            -- 65 base + 10 scanner bonus = 75.
            local second_ip = "198.51.100.230"

            local blocked = {
                security = {
                    client_ip = second_ip,
                    risk = 65,
                    bad_bot_scanner = true,
                    signals = { "bad_bot_scanner" },
                },
            }

            risk_engine.run(blocked)

            check(blocked.security.risk_action == "block", "Valid custom block threshold was ignored")

            check(kv["blacklist:" .. second_ip] == nil, "Risk Engine created an unauthorized IP ban")
        end
    )
end)

print(
    string.format("Risk Engine mock tests: %d passed, %d failed, %d total", passed, failed, passed + failed)
)
if failed > 0 then
    os.exit(1)
end
