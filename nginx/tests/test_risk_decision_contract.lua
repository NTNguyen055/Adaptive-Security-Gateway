-- Offline research contract tests; no request generation or network access.
local path = assert(arg[1], "security_policy.lua path required")
local contract = assert(loadfile(path))()
local passed, failed = 0, 0

-- Synthetic thresholds only, not the deployed Gateway configuration.
local config = { limit = 30, block = 70 }

local function input(score)
    return {
        prior_action = "none",
        controls_state = "complete",
        score_state = "final",
        score_eligible = true,
        score = score,
    }
end

local function check(data, expected, basis, score, state, cfg)
    local result = contract.evaluate_candidate(data, cfg or config)
    assert(result.action == expected, "unexpected action")
    assert(result.basis == basis, "unexpected basis")
    assert(result.score == score, "unexpected score")
    assert(result.score_state == state, "unexpected score state")
    assert(result.enforcement_authorized == false, "candidate authorized enforcement")
end

local function case(id, name, fn)
    local ok, err = pcall(fn)
    if ok then
        passed = passed + 1
        print("PASS " .. id .. " " .. name)
    else
        failed = failed + 1
        print("FAIL " .. id .. " " .. name .. ": " .. tostring(err))
    end
end

case("DEC-01", "valid zero remains numeric", function()
    check(input(0), "pass", "candidate_score", 0, "final")
end)

case("DEC-02", "synthetic boundary consistency", function()
    for n = 0, 100 do
        local action = n >= config.block and "block"
            or (n >= config.limit and "limit" or "pass")
        check(input(n), action, "candidate_score", n, "final")
    end
end)

case("DEC-03", "maximum score cannot yield candidate pass", function()
    check(input(100), "block", "candidate_score", 100, "final")
end)

case("DEC-04", "preserve established block without fabricated score", function()
    local data = input(0)
    data.prior_action = "block"
    check(data, "block", "prior_policy", nil, "not_evaluated")
end)

case("DEC-05", "preserve established limit without fabricated score", function()
    local data = input(100)
    data.prior_action = "limit"
    check(data, "limit", "prior_policy", nil, "not_evaluated")
end)

case("DEC-06", "preserve inspection rejection", function()
    local data = input(100)
    data.prior_action = "reject"
    check(data, "reject", "prior_policy", nil, "not_evaluated")
end)

case("DEC-07", "preserve unavailable verdict", function()
    local data = input(0)
    data.prior_action = "unavailable"
    check(data, "unavailable", "prior_policy", nil, "unavailable")
end)

case("DEC-08", "prior denial survives invalid scoring configuration", function()
    local data = input(0 / 0)
    data.prior_action = "block"
    check(data, "block", "prior_policy", nil, "not_evaluated", {})
end)

case("DEC-09", "unavailable required controls cannot produce pass", function()
    local data = input(0)
    data.controls_state = "unavailable"
    check(data, "unavailable", "control_state", nil, "unavailable")
end)

case("DEC-10", "skipped controls cannot produce pass", function()
    local data = input(0)
    data.controls_state = "not_evaluated"
    check(data, "not_evaluated", "control_state", nil, "not_evaluated")
end)

case("DEC-11", "observation-only score not promoted to candidate decision", function()
    local data = input(100)
    data.score_eligible = false
    check(data, "not_evaluated", "observation_only", nil, "not_evaluated")
end)

case("DEC-12", "partial score not treated as final", function()
    local data = input(0)
    data.score_state = "partial"
    check(data, "unavailable", "score_state", nil, "partial")
end)

case("DEC-13", "missing or unavailable score remains absent", function()
    local data = input(nil)
    data.score_state = "unavailable"
    check(data, "unavailable", "score_state", nil, "unavailable")
    data.score_state = "not_evaluated"
    check(data, "not_evaluated", "score_state", nil, "not_evaluated")
end)

case("DEC-14", "invalid numeric scores cannot produce a decision", function()
    for _, score in ipairs({ -1, 101, 0 / 0, math.huge, -math.huge, "0" }) do
        check(input(score), "unavailable", "invalid_input", nil, "unavailable")
    end
    check(input(nil), "unavailable", "invalid_input", nil, "unavailable")
end)

case("DEC-15", "invalid threshold pairs are rejected", function()
    for _, cfg in ipairs({ {}, { limit = 0, block = 70 },
        { limit = 70, block = 30 }, { limit = 30, block = 101 },
        { limit = 0 / 0, block = 70 } }) do
        check(input(0), "unavailable", "invalid_input", nil, "unavailable", cfg)
    end
end)

case("DEC-16", "invalid control and eligibility states are rejected", function()
    local data = input(0)
    data.controls_state = nil
    check(data, "unavailable", "invalid_input", nil, "unavailable")
    data = input(0)
    data.score_eligible = "true"
    check(data, "unavailable", "invalid_input", nil, "unavailable")
    data = input(0)
    data.prior_action = "pass"
    check(data, "unavailable", "invalid_input", nil, "unavailable")
end)

case("DEC-17", "independent calls do not mutate or inherit state", function()
    local data = input(100)
    check(data, "block", "candidate_score", 100, "final")
    check(input(0), "pass", "candidate_score", 0, "final")
    assert(data.score == 100 and data.prior_action == "none")
    assert(config.limit == 30 and config.block == 70)
end)

-- Canonical evidence summaries count observations, not risk points.
local function event(id, source)
    return { id = id, source = source }
end

case("EVID-01", "empty evidence is a count, not a safety verdict", function()
    local s = assert(contract.summarize_evidence({}))
    assert(s.known == 0 and s.unknown == 0 and s.family_count == 0)
    assert(s.action == nil and s.score == nil)
end)

case("EVID-02", "duplicates do not inflate evidence counts", function()
    local a = event("ua_unknown", "bad_bot")
    local s = assert(contract.summarize_evidence({ a, a }))
    assert(s.known == 1 and s.family_count == 1 and s.groups.observation == 1)
end)

case("EVID-03", "related producers share a conservative evidence family", function()
    local s = assert(contract.summarize_evidence({
        event("rate_limit_hard", "rate_limit"),
        event("redis_rate_exceeded", "rate_limit_redis"),
    }))
    assert(s.known == 2 and s.family_count == 1 and s.groups.mitigation == 2)
end)

case("EVID-04", "unknown observations are not assigned a known family", function()
    local s = assert(contract.summarize_evidence({ event("future_signal", "future_detector") }))
    assert(s.unknown == 1 and s.known == 0 and s.family_count == 0)
end)

case("EVID-05", "wrong producer and malformed arrays rejected", function()
    assert(contract.summarize_evidence({ event("waf_sqli", "bad_bot") }) == nil)
    assert(contract.summarize_evidence({ [2] = event("ua_unknown", "bad_bot") }) == nil)
end)

case("EVID-06", "reordered observations retain counts", function()
    local a = event("ua_unknown", "bad_bot")
    local b = event("geo_unknown", "geo_block")
    local x = assert(contract.summarize_evidence({ a, b }))
    local y = assert(contract.summarize_evidence({ b, a }))
    assert(x.known == y.known and x.family_count == y.family_count)
    assert(x.groups.observation == y.groups.observation)
    assert(x.family_count == 2)
end)

case("EVID-07", "legacy login observation remains non-authoritative", function()
    local s = assert(contract.summarize_evidence({
        event("brute_force_attack", "brute_force_login"),
        event("auth_account_backoff", "login_accounting"),
    }))
    assert(s.family_count == 1 and s.groups.observation == 1)
    assert(s.groups.mitigation == 1 and s.groups.policy == 0)
end)

case("EVID-08", "no mutation or inherited evidence", function()
    local a = event("waf_xss", "waf_sqli_xss")
    local input = { a }
    local s = assert(contract.summarize_evidence(input))
    assert(s.groups.policy == 1 and s.family_count == 1)
    assert(#input == 1 and input[1] == a and a.id == "waf_xss")
    s.groups.policy = 99
    local clean = assert(contract.summarize_evidence({}))
    assert(clean.groups.policy == 0 and clean.known == 0)
end)

-- Synthetic arithmetic fixture only; not a calibrated or deployed profile.
local function research_profile()
    return {
        version = "synthetic-test-v1",
        limit = 30,
        block = 70,
        weights = { ua_unknown = 1, empty_ua = 2, geo_private = 3 },
    }
end

local function research_input(signals)
    return { controls_state = "complete", signals = signals }
end

local function assert_observation(result, state, score)
    assert(result.state == state and result.observation_score == score)
    assert(result.score == nil and result.action == nil)
    assert(result.score_eligible == false and result.enforcement_authorized == false)
    assert(result.history_enabled == false and result.correlation_enabled == false)
end

case("SCORE-01", "no implicit weight profile", function()
    local result = contract.score_context_candidate(research_input({}), nil)
    assert_observation(result, "not_evaluated", nil)
end)

case("SCORE-02", "family maximum and duplicate/order invariance", function()
    local a = event("ua_unknown", "bad_bot")
    local b = event("empty_ua", "bad_bot")
    local c = event("geo_private", "geo_block")
    local profile = research_profile()
    local first = contract.score_context_candidate(research_input({ a, b, c, a }), profile)
    local second = contract.score_context_candidate(research_input({ c, b, a }), profile)
    assert_observation(first, "available", 5)
    assert_observation(second, "available", 5)
    assert(first.profile_version == profile.version)
end)

case("SCORE-03", "whole profile context budget below comparison limit", function()
    local profile = research_profile()
    profile.limit = 5
    local result = contract.score_context_candidate(research_input({}), profile)
    assert_observation(result, "unavailable", nil)
    assert(result.reason == "context_budget_exceeded")
end)

case("SCORE-04", "missing and unknown evidence do not invent scores", function()
    local profile = research_profile()
    local unknown = event("future_signal", "future_detector")
    local unweighted = event("geo_unknown", "geo_block")
    assert_observation(contract.score_context_candidate(research_input({ unknown }), profile),
        "unavailable", nil)
    assert_observation(contract.score_context_candidate(research_input({ unweighted }), profile),
        "unavailable", nil)
end)

case("SCORE-05", "incomplete controls and malformed evidence remain unscored", function()
    local profile = research_profile()
    local data = research_input({})
    data.controls_state = "not_evaluated"
    assert_observation(contract.score_context_candidate(data, profile), "not_evaluated", nil)
    data.controls_state = "unavailable"
    assert_observation(contract.score_context_candidate(data, profile), "unavailable", nil)
    data.controls_state = "complete"
    data.signals = { event("geo_private", "bad_bot") }
    assert_observation(contract.score_context_candidate(data, profile), "unavailable", nil)
end)

case("SCORE-06", "policy and unqualified history remain outside context score", function()
    local profile = research_profile()
    local data = research_input({ event("brute_force_attack", "brute_force_login") })
    assert_observation(contract.score_context_candidate(data, profile), "not_evaluated", nil)
    data.signals = { event("waf_sqli", "waf_sqli_xss") }
    assert_observation(contract.score_context_candidate(data, profile), "not_evaluated", nil)
end)

case("SCORE-07", "invalid weights are rejected even when not observed", function()
    for _, value in ipairs({ -1, 101, 0 / 0, math.huge, 0.5, "1" }) do
        local profile = research_profile()
        profile.weights.ua_unknown = value
        assert_observation(contract.score_context_candidate(research_input({}), profile),
            "unavailable", nil)
    end
end)

case("SCORE-08", "zero is explicit and calls do not inherit state", function()
    local profile = research_profile()
    local data = research_input({ event("ua_unknown", "bad_bot") })
    assert_observation(contract.score_context_candidate(data, profile), "available", 1)
    assert_observation(contract.score_context_candidate(research_input({}), profile), "available", 0)
    assert(profile.weights.ua_unknown == 1 and #data.signals == 1)
    profile.weights.ua_unknown = 0
    assert_observation(contract.score_context_candidate(data, profile), "available", 0)
end)

case("SCORE-09", "mixed evidence availability is deterministic", function()
    local profile = research_profile()
    local a = event("future_signal", "future_detector")
    local b = event("brute_force_attack", "brute_force_login")
    for _, signals in ipairs({ { a, b }, { b, a } }) do
        local result = contract.score_context_candidate(research_input(signals), profile)
        assert_observation(result, "unavailable", nil)
        assert(result.reason == "unknown_evidence")
    end
end)

print(string.format("P0916_DECISION_EVIDENCE_SCORE %d passed, %d failed", passed, failed))
if failed > 0 then
    os.exit(1)
end
