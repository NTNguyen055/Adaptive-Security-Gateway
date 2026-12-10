-- P0.9.1.5: Pure temporal weighting of a validated behavioral observation.
-- Candidate only: no storage, identity attribution, scoring or enforcement.
-- Times and policy durations are expressed in seconds on the same clock.
local M = {}

local function finite(value)
    return type(value) == "number"
        and value == value
        and value ~= math.huge
        and value ~= -math.huge
end

local function result(state, factor)
    return { state = state, factor = factor }
end

function M.evaluate(observation, now, policy)
    if not finite(now) or now < 0 or type(policy) ~= "table" then
        return result("invalid_input")
    end

    local half_life = policy.half_life
    local max_age = policy.max_age

    if not finite(half_life) or half_life <= 0
        or not finite(max_age) or max_age <= 0 then
        return result("invalid_input")
    end

    if type(observation) ~= "table" then
        return result("invalid_input")
    end

    local state = observation.state
    local observed_at = observation.observed_at

    if state == "empty" or state == "unavailable" or state == "not_applicable" then
        if observed_at ~= nil then
            return result("invalid_input")
        end

        return result(state)
    end

    if state ~= "available" or not finite(observed_at) or observed_at < 0 then
        return result("invalid_input")
    end

    -- A future timestamp can indicate clock rollback or inconsistent input.
    -- Never silently promote it to a fresh observation.
    if observed_at > now then
        return result("clock_inconsistent")
    end

    local age = now - observed_at

    if age >= max_age then
        return result("expired")
    end

    -- This dimensionless factor is not a request score or a probability.
    return result("available", 2 ^ (-age / half_life))
end

return M
