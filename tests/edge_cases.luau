-- Compare both compiler and interpreter optimizations against a plain VM.
local function relay(...) return ... end
local function none() end
local function trailing(a,b,...) return a,b,select("#",...),... end
local function make(n)
    local t=table.create(n, 13)
    t[1],t[7],t[250],t[n]=false,"left",nil,nil
    return table.unpack(t,1,n)
end
local function wrappers(...)
    local obj={}
    function obj:record(label,...)
        assert(label=="point" and self==obj)
        return table.pack(...)
    end
    local result=obj:record("point",relay(...))
    assert(result.n==513 and result[1]==false and result[7]=="left" and result[250]==nil)
    assert(result[512]==13 and result[513]==nil)
    local seq={19, relay(...)}
    assert(seq[1]==19 and seq[2]==false and seq[8]=="left" and seq[513]==13)
    local packed=table.pack(trailing("id",nil,relay(...)))
    assert(packed.n==516 and packed[3]==513 and packed[4]==false and packed[516]==nil)
    assert(select("#",relay(none()))==0)
    return relay(tostring(select("#",...)),nil,relay(false,nil))
end
local a,b,c,d=wrappers(make(513))
assert(a=="513" and b==nil and c==false and d==nil)
local function factorial(n)
    return if n==0 then 1 else n*factorial(n-1)
end
local function numeric(start,stop,step)
    local sum, count = 0,0
    for i=start,stop,step do
        count+=1
        assert(count<100)
        sum+=i
    end
    return sum,count
end
assert(numeric(10,-10,-2)==0 and numeric(1,0,1)==0)
assert(numeric(0,1,0.25)==2.5 and numeric("2","4","1")==9)
local x,y=numeric(2,1,0/0)
assert(x==2 and y==1)
local function numbers(v)
    local big=9007199254740992
    local nan=0/0
    assert(v+1==big and v-1~=big and nan~=nan)
    assert(1/(-1/v*0)==-math.huge and math.huge>big)
    return string.pack("<d",v)..string.pack("<d",1/10)
end
local bytes=numbers(9007199254740992)
local function build()
    local callbacks={}
    local sum=0
    for i=1,16 do
        local state=i
        callbacks[i]=function(delta)
            local function inc()
                state+=delta
                sum+=state
                return state,sum
            end
            return inc
        end
    end
    return callbacks
end
local cb=build()
local totals=0
for j=1,32 do
    for i=1,16 do
        local v,s=cb[i](2)()
        totals+=i+2*j
        assert(v==i+2*j and s==totals)
    end
end
local function unwind()
    local n=10
    local function step(v) n+=v return n end
    return relay(step, nil, step)
end
local s,_,t=unwind()
assert(s(5)==15 and t(-2)==13)
local co=coroutine.create(function()
    local n=12
    local function update(delta) n+=delta return n end
    local delta=coroutine.yield(update,nil,false)
    return update(delta),nil
end)
local ok,update,hole,flag=coroutine.resume(co)
assert(ok and update(4)==16 and hole==nil and flag==false)
local last=table.pack(coroutine.resume(co,7))
assert(last.n==3 and last[1] and last[2]==23 and update(1)==24)
local sum=0
local iter=setmetatable({}, {__iter=function()
    return function(_,index)
        if index==nil then return false,4,nil,7 end
        if index==false then return 1,13,nil,9 end
    end
end})
for key,num,missing,add in iter do
    assert(missing==nil)
    if key==false then sum+=add continue end
    sum+=num
end
assert(sum==20)
local mt={
    __newindex=function(self,k,v) rawset(self,k,v+2) end,
    __index=function(self,k) return k.."!" end,
    __call=function(self,v) return v*3 end,
    __lt=function(a,b) return a.n<b.n end,
    __concat=function(a,b) return a.n..b end,
}
local one,two=setmetatable({},mt),setmetatable({},mt)
one.n=2 two.n=3
assert(one<two and one.no=="no!" and one(4)==12 and one.."."=="4.")
local success,why=pcall(function() error("expected",0) end)
assert(not success and why=="expected")
local counter=0
for i=1,35 do
    if i%4==0 then continue end
    if i>25 then break end
    counter+=i
end
local binary=string.rep("\0\255\128a",10000)
assert(#binary==40000 and binary:sub(-4)=="\0\255\128a")
return factorial(8),counter,sum,totals,bytes,one.n,update(1),a,b,c,d,select("#",none())
