-- Offline, one simulated client group per trace; real hook, scheduler and policy.
package.path = "/lua/?.lua;" .. package.path
local json = require "cjson"
local hook = require "ml_adaptive_hook"
local data = json.decode(io.read("*a"))
-- Experimental interventions are confined to this process, never loaded by nginx.
local tracker = require "ml_window_tracker"
local record, claim = tracker.record_and_features, tracker.should_refresh
local experiment, interval, previous_level
tracker.record_and_features = function(...)
    local f,err = record(...)
    interval = nil
    if experiment and f then
        local span = (f.requests_per_60s-1)*f.avg_interarrival_ms
        if experiment~="selective" and span<100 and f.requests_per_10s<=9 then
            return nil,"insufficient_history"
        end
        if f.avg_interarrival_ms<=200 and (experiment~="confirm" or previous_level==0) then
            interval=500
        end
    end
    return f,err
end
tracker.should_refresh = function(d,key,t,ms)
    return claim(d,key,t,interval or ms)
end
local vectors = {}
local function dict()
    local store = {}
    return {
        get=function(_,k) return store[k] end,
        safe_add=function(_,k,v) if store[k] then return false end store[k]=v return true end,
        safe_set=function(_,k,v) store[k]=v return true end,
        delete=function(_,k) store[k]=nil end,
    }
end
local function run(case)
    experiment=case.experiment
    previous_level=0
    local now, pending, output = 0, nil, {}
    local current
    os.getenv = function(k)
        if k=="ML_MODE" then return "enforce" end
        if k=="ASG_ML_REFRESH_MS" then return tostring(case.refresh) end
        return nil
    end
    _G.security_alert = function() end
    _G.ngx = {
        now=function() return (1700000000000+now)/1000 end,
        md5=function() return "client" end, log=function() end,
        shared={ml_window_cache=dict(),ml_verdict_cache=dict()},
        timer={at=function(_,callback)
            assert(not pending)
            pending={due=now+case.delay, fn=callback, row=current}
            return true
        end}
    }
    package.loaded["resty.http"] = {new=function()
        return {request_uri=function(_,url,request)
            local f=json.decode(request.body)
            local key=json.encode({f.requests_per_10s,f.requests_per_60s,
                                   f.avg_interarrival_ms,f.interarrival_std_ms})
            vectors[key]=true
            local prediction=data.scores and data.scores[key]
            if data.scores then assert(prediction, "missing score") end
            pending.row.vector=key
            if case.outage and pending.row.ms < 4000 then
                pending.row.outage=true
                return nil,"timeout"
            end
            pending.row.pred=prediction
            return {status=200,body=json.encode(prediction or {status="ok",anomaly=false})}
        end}
    end}
    local function finish()
        now=pending.due
        pending.fn(false)
        assert(pending.row.vector)
        pending=nil
    end
    for _,t in ipairs(case.times) do
        if pending and pending.due <= t then finish() end
        now=t
        local ctx={security={}}
        current={ms=t}
        current.code=hook.evaluate_main(ctx) or 200
        previous_level=ctx.security.ml_adaptive_level
        current.fallback=ctx.security.ml_fallback
        output[#output+1]=current
    end
    if pending then finish() end
    if data.scores then print(json.encode(output)) end
end
for _,case in ipairs(data.cases) do run(case) end
if not data.scores then print(json.encode(vectors)) end
