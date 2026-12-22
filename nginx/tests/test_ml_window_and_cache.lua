-- =============================================================================
-- Unit tests for ml_window_tracker.lua and ml_inference_client.lua (Step 2 P4)
-- =============================================================================

local tracker_path = arg[1] or "nginx/lua/ml_window_tracker.lua"
local client_path = arg[2] or "nginx/lua/ml_inference_client.lua"

local tracker = assert(loadfile(tracker_path))()
local client = assert(loadfile(client_path))()

local passed, failed = 0, 0

local function make_dict()
    local store = {}
    return {
        get = function(_, k) return store[k] end,
        set = function(_, k, v) store[k] = v; return true, nil end,
        delete = function(_, k) store[k] = nil end,
    }
end

local function approx(a, b, eps)
    return math.abs(a - b) <= (eps or 1e-6)
end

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

case("single arrival produces zero interarrival stats", function()
    local dict = make_dict()
    local f, err = tracker.record_and_features(dict, "grp-1", 100000)
    assert(err == nil)
    assert(f.requests_per_10s == 1)
    assert(f.requests_per_60s == 1)
    assert(f.avg_interarrival_ms == 0.0)
    assert(f.interarrival_std_ms == 0.0)
end)

case("sliding 10s/60s counts and exact interarrival mean/std", function()
    local dict = make_dict()
    local times = { 100000, 101000, 102000, 145000, 146000 }
    local f
    for _, ts in ipairs(times) do
        f = assert(tracker.record_and_features(dict, "grp-2", ts))
    end
    -- At now=146000: 10s cutoff is 136000 -> 2 requests (145000, 146000); 60s -> all 5
    assert(f.requests_per_10s == 2, "expected 2 in 10s, got " .. tostring(f.requests_per_10s))
    assert(f.requests_per_60s == 5, "expected 5 in 60s, got " .. tostring(f.requests_per_60s))
    -- Intervals: 1000, 1000, 43000, 1000 -> mean = 46000/4 = 11500
    assert(approx(f.avg_interarrival_ms, 11500.0))
    -- pstdev([1000, 1000, 43000, 1000]) = sqrt((3*10500^2 + 31500^2)/4) = 18186.533479...
    assert(approx(f.interarrival_std_ms, 18186.53347947, 1e-4))
end)

case("expired timestamps older than 60s are evicted", function()
    local dict = make_dict()
    assert(tracker.record_and_features(dict, "grp-3", 100000))
    local f = assert(tracker.record_and_features(dict, "grp-3", 170000))
    assert(f.requests_per_60s == 1)
    assert(f.requests_per_10s == 1)
end)

case("bounded history caps stored samples at max_samples", function()
    local dict = make_dict()
    local f
    for i = 1, 300 do
        f = assert(tracker.record_and_features(dict, "grp-4", 100000 + i * 10, { max_samples = 256 }))
    end
    assert(f.requests_per_60s == 256, "expected cap 256, got " .. tostring(f.requests_per_60s))
end)

case("refresh debounce respects min_interval_ms", function()
    local dict = make_dict()
    assert(tracker.should_refresh(dict, "grp-5", 100000, 1000) == true)
    assert(tracker.should_refresh(dict, "grp-5", 100500, 1000) == false)
    assert(tracker.should_refresh(dict, "grp-5", 101000, 1000) == true)
end)

case("cached verdict miss returns nil and refresh stores valid JSON", function()
    local dict = make_dict()
    assert(client.get_cached_verdict(dict, "grp-6") == nil)

    local mock_http = function()
        return {
            set_timeout = function() end,
            request_uri = function(_, url, params)
                assert(url:match("/predict$"))
                assert(params.method == "POST")
                return {
                    status = 200,
                    body = '{"status":"ok","anomaly":true,"if_score":0.78,"rate_score":1.5,"model_version":"p3-benign-run-v3","latency_ms":1.2}',
                }, nil
            end,
        }
    end

    local f = { requests_per_10s = 20, requests_per_60s = 100, avg_interarrival_ms = 500, interarrival_std_ms = 10 }
    local verdict, err = client.refresh_and_cache(dict, "grp-6", f, { http_factory = mock_http, now_ms = 200000 })
    assert(err == nil)
    assert(verdict.anomaly == true)

    local cached = client.get_cached_verdict(dict, "grp-6")
    assert(cached ~= nil and cached.anomaly == true and cached.model_version == "p3-benign-run-v3")
end)

case("outage or HTTP 500 records error safely without crashing", function()
    local dict = make_dict()
    local failing_http = function()
        return {
            set_timeout = function() end,
            request_uri = function() return nil, "timeout" end,
        }
    end
    local f = { requests_per_10s = 1, requests_per_60s = 1, avg_interarrival_ms = 0, interarrival_std_ms = 0 }
    local verdict, err = client.refresh_and_cache(dict, "grp-7", f, { http_factory = failing_http, now_ms = 200000 })
    assert(verdict == nil and err == "timeout")
    assert(dict:get("mlerr:grp-7") == "timeout")
end)

case("schedule_async_predict dispatches via ngx.timer.at", function()
    local dict = make_dict()
    local scheduled = {}
    _G.ngx = {
        now = function() return 300 end,
        timer = {
            at = function(delay, fn)
                assert(delay == 0)
                scheduled[#scheduled + 1] = fn
                return true
            end,
        },
    }
    local mock_http = function()
        return {
            set_timeout = function() end,
            request_uri = function()
                return { status = 200, body = '{"status":"ok","anomaly":false,"if_score":0.45,"rate_score":0.1,"model_version":"p3-benign-run-v3"}' }, nil
            end,
        }
    end
    local f = { requests_per_10s = 1, requests_per_60s = 2, avg_interarrival_ms = 1000, interarrival_std_ms = 0 }
    local ok, err = client.schedule_async_predict(dict, "grp-8", f, { http_factory = mock_http })
    assert(ok == true and err == nil and #scheduled == 1)
    scheduled[1](false)
    local cached = client.get_cached_verdict(dict, "grp-8")
    assert(cached ~= nil and cached.anomaly == false)
end)

print(string.format("ML window & cache tests: %d passed, %d failed, %d total", passed, failed, passed + failed))
if failed > 0 then os.exit(1) end
