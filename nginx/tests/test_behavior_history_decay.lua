-- Offline tests for the temporal weighting primitive. No real client data.
-- Durations below are synthetic test fixtures, not deployment settings.
local source = assert(arg[1], "behavior_history_decay.lua path required")
local engine = assert(loadfile(source))()
local policy = { half_life = 10, max_age = 80 }
local passed, failed = 0, 0

local function case(name, fn)
    local ok, err = pcall(fn)

    if ok then
        passed = passed + 1
        print("PASS " .. name)
    else
        failed = failed + 1
        print("FAIL " .. name .. ": " .. tostring(err))
    end
end

local function evaluate(age)
    return engine.evaluate({ state = "available", observed_at = 100 }, 100 + age, policy)
end

local function expect_state(value, state)
    assert(value.state == state, "unexpected state: " .. tostring(value.state))
    assert(value.factor == nil, "non-available observation produced a numeric factor")
end

local function approx(value, expected)
    assert(type(value) == "number" and math.abs(value - expected) < 1e-12,
        "unexpected factor: " .. tostring(value))
end

case("TIME-01 fresh observation", function()
    local value = evaluate(0)
    assert(value.state == "available")
    approx(value.factor, 1)
end)

case("TIME-02 half-life definition", function()
    approx(evaluate(10).factor, 0.5)
    approx(evaluate(20).factor, 0.25)
end)

case("TIME-03 monotonic and bounded", function()
    local previous = 1

    for age = 0, 79 do
        local value = evaluate(age)
        assert(value.state == "available")
        assert(value.factor >= 0 and value.factor <= previous)
        previous = value.factor
    end
end)

case("TIME-04 expiry boundary", function()
    assert(evaluate(79).state == "available")
    expect_state(evaluate(80), "expired")
    expect_state(evaluate(81), "expired")
end)

case("TIME-05 clock inconsistency", function()
    expect_state(evaluate(-1), "clock_inconsistent")
end)

case("TIME-06 empty history", function()
    expect_state(engine.evaluate({ state = "empty" }, 100, policy), "empty")
end)

case("TIME-07 unavailable history", function()
    expect_state(engine.evaluate({ state = "unavailable" }, 100, policy), "unavailable")
end)

case("TIME-08 not applicable", function()
    expect_state(engine.evaluate({ state = "not_applicable" }, 100, policy), "not_applicable")
end)

case("TIME-09 malformed observations", function()
    local invalid = {
        {},
        { state = "unknown" },
        { state = "available" },
        { state = "available", observed_at = "100" },
        { state = "available", observed_at = -1 },
        { state = "available", observed_at = 0 / 0 },
        { state = "available", observed_at = math.huge },
        { state = "empty", observed_at = 100 },
    }

    for _, item in ipairs(invalid) do
        expect_state(engine.evaluate(item, 100, policy), "invalid_input")
    end

    expect_state(engine.evaluate(nil, 100, policy), "invalid_input")
end)

case("TIME-10 invalid clock", function()
    local item = { state = "available", observed_at = 100 }

    for _, now in ipairs({ -1, "100", math.huge, 0 / 0 }) do
        expect_state(engine.evaluate(item, now, policy), "invalid_input")
    end
end)

case("TIME-11 invalid temporal policy", function()
    local item = { state = "available", observed_at = 100 }
    local invalid = {
        {},
        { half_life = 0, max_age = 80 },
        { half_life = -1, max_age = 80 },
        { half_life = math.huge, max_age = 80 },
        { half_life = 10, max_age = 0 },
        { half_life = 10, max_age = 0 / 0 },
        { half_life = 10, max_age = "80" },
    }

    for _, item_policy in ipairs(invalid) do
        expect_state(engine.evaluate(item, 100, item_policy), "invalid_input")
    end
end)

case("TIME-12 no input mutation or timestamp refresh", function()
    local item = { state = "available", observed_at = 100 }
    local first = engine.evaluate(item, 110, policy)
    local second = engine.evaluate(item, 120, policy)
    approx(first.factor, 0.5)
    approx(second.factor, 0.25)
    assert(item.observed_at == 100 and item.state == "available")
    assert(policy.half_life == 10 and policy.max_age == 80)
end)

case("TIME-13 no prior-call state inheritance", function()
    evaluate(79)
    approx(evaluate(0).factor, 1)
    expect_state(engine.evaluate({ state = "empty" }, 100, policy), "empty")
    approx(evaluate(20).factor, 0.25)
end)

print(string.format("P0915_TEMPORAL %d passed, %d failed", passed, failed))

if failed > 0 then
    os.exit(1)
end
