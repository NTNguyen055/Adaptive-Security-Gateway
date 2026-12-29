local d=ngx.shared.results
local tracker=require "ml_window_tracker"
local json=require "cjson"
local confirm=require "confirm_lab"
local function barrier(key)
    d:incr(key,1,0)
    while d:get(key)<4 do ngx.sleep(.001) end
end
local dense={requests_per_10s=5, requests_per_60s=5, avg_interarrival_ms=150}
local function run()
    if d:get("reload") then
        assert(confirm.select(dense,d,"g",50000,1000)==1000)
        assert(not tracker.should_refresh(d,"g",50000,1000))
        barrier("reloaded")
        if ngx.worker.id()==0 then assert(io.open("/tmp/reloaded","w")):close() end
        return
    end
    local leader=ngx.worker.id()==0
    local function save(level,t)
        assert(d:set("mla:g",json.encode({level=level,updated_at_ms=t}),120))
    end
    for i=1,100 do
        local t=i*500
        local level=math.floor((i-1)/10)%2
        if leader then save(level,t) end
        barrier("start"..i)
        local interval=confirm.select(dense,d,"g",t,1000)
        assert(interval==(level==0 and 500 or 1000))
        if tracker.should_refresh(d,"g",t,interval) then d:incr("claims",1,0) end
        barrier("done"..i)
        local offset=(i-1)%20+1
        local expected=math.floor((i-1)/20)*15 + math.min(offset,10)
            + math.floor(math.max(0,offset-10)/2)
        assert(d:get("claims")==expected)
        barrier("verified"..i)
    end
    if not leader then return end
    assert(d:get("claims")==75)
    assert(confirm.select(dense,d,"other",50000,1000)==500)
    assert(confirm.select(dense,d,"g",109999,1000)==1000)
    assert(confirm.select(dense,d,"g",110000,1000)==500)
    assert(confirm.select(dense,d,"other",50000,250)==250)
    assert(d:set("mla:broken","{"))
    assert(confirm.select(dense,d,"broken",50000,1000)==1000)
    assert(d:set("mla:future",json.encode({level=0,updated_at_ms=50001})))
    assert(confirm.select(dense,d,"future",50000,1000)==1000)
    assert(confirm.select(dense,d,"shadow:v2:g",50000,1000)==500)
    local f={requests_per_10s=3,requests_per_60s=3,avg_interarrival_ms=49}
    assert(not confirm.select(f,d,"g",50000,1000))
    f.avg_interarrival_ms=50
    assert(confirm.select(f,d,"other",50000,1000)==500)
    f.avg_interarrival_ms=201
    assert(confirm.select(f,d,"other",50000,1000)==1000)
    assert(d:set("mla:ttl",d:get("mla:g"),.05))
    assert(confirm.select(dense,d,"ttl",50000,1000)==1000)
    ngx.sleep(.1)
    assert(confirm.select(dense,d,"ttl",50000,1000)==500)
    local samples={}
    for r=0,10 do
        local pair={}
        for _,idx in ipairs(r%2==0 and {1,2} or {2,1}) do
            local key="cpu"..idx
            assert(d:set("mla:"..key,json.encode({level=0,updated_at_ms=1})))
            local start=os.clock()
            for i=1,10000 do
                local interval=idx==1 and 1000 or confirm.select(dense,d,key,i,1000)
                tracker.should_refresh(d,key,i,interval)
            end
            pair[idx]=(os.clock()-start)*100
        end
        if r>0 then samples[r]=pair end
    end
    assert(d:set("reload",true))
    local out=assert(io.open("/tmp/result.tmp","w"))
    out:write(json.encode({claims=d:get("claims"),cpu=samples}))
    out:close()
    assert(os.rename("/tmp/result.tmp","/tmp/result.json"))
end
assert(ngx.timer.at(0,run))
