-- Synthetic known-answer checks; execute inside the candidate OpenResty runtime.

local provider = assert(loadfile(arg[1] or "nginx/lua/behavior_token.lua"))()
local key, generation = string.rep("k", 32), string.rep("a", 32)
local tokenize = provider.new(key, generation)
local rotated = provider.new(key, string.rep("b", 32))

assert(tokenize("group", "fixture-peer") == "67f1d854cd3c75ef3daffcd199e40fb2")
assert(tokenize("path", "fixture-peer") == "5e8e56d981202d9af7710f038eb63fbf")
assert(tokenize("ua", "a\0b") == "4ddcae957d1a30a45be75465322d042b")
assert(rotated("group", "fixture-peer") == "2cbefdb6352b5fe714785c6c555853f1")
assert(tokenize("group", "fixture-peer") == tokenize("group", "fixture-peer"))
assert(not pcall(provider.new, "short", generation))
assert(not pcall(tokenize, "unknown", "fixture"))
assert(not pcall(tokenize, "group", string.rep("x", 65)))
assert(not pcall(tokenize, "path", ""))
local capture = assert(loadfile("nginx/lua/behavior_capture.lua"))()
local function new_capture(tokenizer)
    return capture.new({
        generation = generation,
        tokenize = tokenizer,
        start_ms = 0,
        duration_ms = 300000,
        max_events = 8,
        max_per_group = 8,
        groups = { tokenize("group", "fixture-peer") },
    })
end

local first = new_capture(tokenize)
local second = new_capture(provider.new(key, generation))
for _, instance in ipairs({ first, second }) do
    local group, sequence = instance:arrival(1000, "fixture-peer", "/synthetic", "fixture-ua")
    assert(group == "67f1d854cd3c75ef3daffcd199e40fb2" and sequence == 1)
    assert(instance.events[1].uri_token == tokenize("path", "/synthetic"))
    assert(instance.events[1].ua_token == tokenize("ua", "fixture-ua"))
    assert(instance:completion(1100, group, sequence, 200, 256, "not_applicable"))
    assert(instance:close())
end
print("Behavior token: known-answer, invalid-input and producer integration assertions PASS")
