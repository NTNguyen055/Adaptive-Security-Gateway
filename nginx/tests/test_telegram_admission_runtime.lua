-- Real OpenResty shared dictionary, timers and JSON; no genuine HTTP transport.
-- Run only in a disposable resty CLI container with --network none.
local token = "asg-runtime-synthetic-token"
assert(ngx.config.is_console == true, "Disposable resty CLI required")
assert(os.getenv("TELEGRAM_BOT_TOKEN") == token, "Synthetic token required")
assert(os.getenv("TELEGRAM_CHAT_ID") == "0", "Synthetic chat required")

local dict = assert(ngx.shared.telegram_alert_cache)
local cjson = require("cjson.safe")
local deliveries = 0
local sources = {}

package.loaded["resty.http"] = {
    new = function()
        local timeout
        return {
            set_timeout = function(_, value)
                timeout = value
            end,
            request_uri = function(_, uri, opts)
                assert(timeout == 3000 and opts.ssl_verify == true)
                assert(uri == "https://api.telegram.org")
                assert(opts.method == "POST" and opts.path == "/bot" .. token .. "/sendMessage")
                local body = assert(cjson.decode(opts.body))
                assert(body.chat_id == "0" and body.disable_web_page_preview == true)
                local ip = assert(body.text:match("Source IP: (192%.0%.2%.%d+)"))
                assert(not sources[ip], "Duplicate delivery")
                sources[ip] = true
                deliveries = deliveries + 1
                return { status = 200, body = "synthetic" }
            end,
        }
    end,
}

local telegram = assert(loadfile(assert(arg[1])))()

-- Do not let a minute rollover invalidate a fixed-window test.
local seconds_left = 60 - ngx.time() % 60
if seconds_left < 8 then
    ngx.sleep(seconds_left + 0.2)
end

local window = math.floor(ngx.time() / 60)
local budget_key = "budget:" .. window
assert(dict:get(budget_key) == nil, "Fresh dictionary required")

local function send(index)
    return telegram.send({
        ip = "192.0.2." .. index,
        event = "waf_sqli",
        score = 100,
    })
end

assert(send(1) == true)
assert(send(1) == nil, "Duplicate must not schedule")
assert(dict:get(budget_key) == 1, "Duplicate consumed budget")
print("PASS real shared dictionary deduplication")

for index = 2, 20 do
    assert(send(index) == true, "Within-budget event suppressed")
end

assert(send(21) == nil, "Over-budget event scheduled")
assert(dict:get(budget_key) == 21, "Unexpected admission counter")
assert(dict:get("dedup:waf_sqli:192.0.2.21") == nil, "Suppressed claim retained")
assert(math.floor(ngx.time() / 60) == window, "Budget window changed during admission")
print("PASS real shared dictionary global admission budget 20/60s")

for _ = 1, 100 do
    if deliveries == 20 then
        break
    end
    ngx.sleep(0.05)
end

assert(deliveries == 20 and not sources["192.0.2.21"], "Unexpected timer deliveries")
assert(dict:get("dedup:waf_sqli:192.0.2.1") == true, "Accepted claim missing")
local ttl = assert(dict:ttl("dedup:waf_sqli:192.0.2.1"))
assert(ttl > 580 and ttl <= 600, "Unexpected real dedup TTL")
print("PASS actual timers, JSON encoding and bounded TTL with mocked HTTP")
print("Telegram runtime admission: 3 passed, 0 failed, 3 total")
