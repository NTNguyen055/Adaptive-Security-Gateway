-- No network. Each round releases four workers against one shared verdict.
local d = ngx.shared.results
local policy = require "adaptive_policy"
local tracker = require "ml_window_tracker"
local json = require "cjson"
local function barrier(key)
    d:incr(key, 1, 0)
    while d:get(key) < 4 do ngx.sleep(0.001) end
end

local function verdict(i, anomaly)
    return {status="ok", prediction_seq=i, cached_at_ms=i, anomaly=anomaly, model_version="lab"}
end

local function measure(p, name, repeated, n)
    local opts = {mode="enforce", group_key=name, dict=d, require_cached=true}
    local rule = {action="ALLOW"}
    d:delete("mla:"..name)
    local cpu, v
    for i=1,n do
        if i==1 or not repeated then
            v = verdict(i, false)
            assert(d:set("mlv:"..name, json.encode(v), 120))
        end
        opts.now_ms=i
        local start = os.clock()
        local _, meta=p.decide(rule,v,opts)
        cpu=(cpu or 0)+(os.clock()-start)
        assert(not meta.fallback and meta.adaptive_level==0)
    end
    return cpu*1e6/n
end

local function measure_window(module,name)
    d:delete("mlw:"..name)
    d:delete("mlr:"..name)
    local start=os.clock()
    for i=1,2000 do
        local result, reason = module.record_and_features(d,name,i*1000,{prior_only=true})
        assert(result or (i<=3 and reason=="insufficient_history"))
        assert(module.should_refresh(d,name,i*1000,1000))
    end
    return (os.clock()-start)*1e6/2000
end

local function run()
    if d:get("reload") then
        local s,ok=policy.update_state(d,"g",verdict(80,false),81,{require_cached=true})
        assert(ok and s.last_prediction_seq==80 and s.updated_at_ms==80)
        barrier("reload_checked")
        if ngx.worker.id()==0 then assert(io.open("/tmp/reloaded","w")):close() end
        return
    end
    local leader = ngx.worker.id()==0
    local expected={0,1,1,2,2,1,1,0}
    for i=1,80 do
        local step=(i-1)%8+1
        local v=verdict(i,step<=4)
        if leader then assert(d:set("mlv:g",json.encode(v),120)) end
        barrier("start"..i)
        assert(tracker.record_and_features(d,"window"..i,100000+i))
        barrier("recorded"..i)
        local _,commas=d:get("mlw:window"..i):gsub(",","")
        assert(commas==3)
        if tracker.should_refresh(d,"g",i*1000,1000) then d:incr("claims",1,0) end
        for j=1,25 do
            local _,ok,why=policy.update_state(d,"g",v,i,{require_cached=true})
            assert(ok,why)
            d:incr(why,1,0)
        end
        barrier("done"..i)
        local s=json.decode(d:get("mla:g"))
        assert(s.last_prediction_seq==i and s.level==expected[step])
        assert(s.streak==(step<=4 and step or 0))
        barrier("checked"..i)
    end
    if not leader then return end
    assert(d:get("claims")==80 and d:get("ok")==80)
    local out={workers=4,updates=d:get("ok"),busy=d:get("state_busy") or 0,
               duplicates=d:get("already_processed"),claims=d:get("claims")}
    assert(out.updates+out.busy+out.duplicates==8000)
    local pressure=ngx.shared.pressure
    assert(pressure:safe_set("control",1))
    for i=1,10000 do
        if not pressure:safe_set("item"..i,string.rep("x",128)) then
            out.full=true
            break
        end
    end
    assert(out.full and pressure:get("control")==1)
    local v=verdict(1,true)
    assert(d:set("mlv:ttl",json.encode(v),120))
    local opts={require_cached=true,ttl_sec=0.05}
    local _,ok=policy.update_state(d,"ttl",v,1,opts)
    assert(ok)
    ngx.sleep(0.1)
    assert(not d:get("mla:ttl"))
    local _,again=policy.update_state(d,"ttl",v,101,opts)
    assert(not again and not d:get("mla:ttl"))
    out.expiry=true
    local old=assert(loadfile("/tmp/before.lua"))()
    local old_window=assert(loadfile("/tmp/window.lua"))()
    for _,name in ipairs({"fresh","repeat","window"}) do
        local rows={}
        for r=0,10 do
            local pair={}
            for _,k in ipairs(r%2==0 and {1,2} or {2,1}) do
                if name=="window" then
                    pair[k]=measure_window(k==1 and old_window or tracker,"bench"..k)
                else
                    pair[k]=measure(k==1 and old or policy,"bench"..k,name=="repeat",10000)
                end
            end
            if r>0 then rows[r]=pair end
        end
        out[name]=rows
    end
    assert(d:set("reload",true))
    local f=assert(io.open("/tmp/result.tmp","w"))
    f:write(json.encode(out))
    f:close()
    assert(os.rename("/tmp/result.tmp","/tmp/result.json"))
end

assert(ngx.timer.at(0,run))
