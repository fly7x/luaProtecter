-- Run unchanged under the official VM, then under each generated VM.
local function relay(prefix, ...)
    return prefix, select("#", ...), ...
end
local values = table.pack(relay("prefix", nil, false, "end", nil))
assert(values.n == 6 and values[1] == "prefix" and values[2] == 4, "vararg count")
assert(values[3] == nil and values[4] == false and values[5] == "end" and values[6] == nil, "nil holes")
local args = table.create(73, "arg")
args[53] = false
local many = table.pack(relay(1, table.unpack(args, 1, 74)))
assert(many.n == 76 and many[2] == 74 and many[55] == false and many[76] == nil, "open arguments")
local function none() end
assert(select("#", none()) == 0 and select("#", relay(none())) == 2, "empty returns")
local function pair(a,b,c,d) return d,b end
local x,y,z = pair(1,false,3,4)
assert(x == 4 and y == false and z == nil, "fixed returns")
local function list(...) return { "first", ... } end
local items = list(2, nil, 4)
assert(items[1] == "first" and items[2] == 2 and items[3] == nil and items[4] == 4, "open setlist")

local function operators(n)
    assert(n+7 == 12 and n-3 == 2 and n*4 == 20 and n/2 == 2.5, "arithmetic")
    assert(n%2 == 1 and n^2 == 25 and n//2 == 2 and 10-n == 5 and 30/n == 6, "K operands")
    return -32768, 32767, -n
end
local status,lo,hi,minus = pcall(operators,5)
assert(status and lo == -32768 and hi == 32767 and minus == -5, "signed immediate")
local function classify(a)
    if a == nil then return 1 end
    if a == false then return 2 end
    if a == true then return 3 end
    if a ~= 7 and a == "hello" then return 4 end
    if a == 7 then return 5 end
    return 6
end
local samples = {false, true, "hello", 7, 0}
assert(classify(nil) == 1)
for i,v in ipairs(samples) do assert(classify(v) == i+1, "constant comparison") end
local n = 0
for i = 9, 1, -2 do n += i end
for i = 1, -1 do error("empty range") end
for i = 1, 9000 do
    if i%2 == 0 then continue end
    n += 1
end
assert(n == 4525, "loop and periodic check")

local readers = {}
for i = 1, 12 do
    local count = i
    readers[i] = function() count += 1 return count end
end
assert(readers[1]() == 2 and readers[12]() == 13 and readers[1]() == 3, "closed references")
local function make()
    local a = false
    local function set(v) a = v end
    local function nested() return function() return a end end
    set(2)
    assert(a == 2, "live reference")
    a = nil
    return set,nested()
end
local set,get = make()
assert(get() == nil)
set(false)
assert(get() == false, "upvalue false")
local fake = {__box=true, value=42}
local function readFake() return fake.value end
assert(readFake() == 42)
local function factorial(v)
    if v <= 1 then return 1 end
    return v * factorial(v-1)
end
assert(factorial(6) == 720, "recursion")
local co = coroutine.create(function(a)
    local b = coroutine.yield(a+1)
    return b*3
end)
local ok,first = coroutine.resume(co, 5)
assert(ok and first == 6)
local resumed,last = coroutine.resume(co, 7)
assert(resumed and last == 21, "yield")

local sum = 0
local custom = setmetatable({1,2,3}, {__iter=function() return ipairs({4,5,6}) end})
for _,v in custom do sum += v end
assert(sum == 15, "custom iteration")
local function iter(_,idx)
    if idx == nil then return false, 2, nil, 4, 5 end
end
local count = 0
for a,b,c,d,e in iter do
    assert(a == false and b == 2 and c == nil and d == 4 and e == 5)
    count += 1
end
assert(count == 1, "generic loop result count")
local function badIter() error("failure") end
assert(not pcall(function() for _ in badIter do end end), "iterator error")

local obj = {value=1}
function obj:read(key) return self[key] end
for i = 1, 50 do
    obj.value = i
    assert(obj:read("value") == i, "method receiver")
end
-- Match a LocalScript call where the method receiver and its string key
-- are followed by an open argument list with an object and a trailing nil.
local receiver = {}
local other = {}
function receiver:record(key, ...)
    assert(self == receiver and type(key) == "string" and key == "Name", "method key")
    assert(select("#", ...) == 2 and (...) == other and select(2, ...) == nil, "open method args")
    return self, key
end
local function arguments() return "Name", other, nil end
for i=1,30 do
    local ok, item, key = pcall(function() return receiver:record(arguments()) end)
    assert(ok and item == receiver and key == "Name", "method results")
end

local meta = setmetatable({}, {
    __add=function(_,rhs) return rhs + 4 end,
    __len=function() return 9 end,
    __call=function(_,v) return v*2 end,
    __concat=function(_,rhs) return "left"..rhs end,
})
assert(meta+3 == 7 and #meta == 9 and meta(7) == 14 and meta.."x" == "leftx", "metamethods")
assert(not pcall(function() return false + 1 end), "type errors")
local v = vector.create(2, 3, 4)
assert(v.X == 2 and v.Y == 3 and v.Z == 4, "vector constants")
local floor = math.floor
assert(floor(math.clamp(3.5, 1, 5)) == 3 and string.sub("abcdef", 2, 4) == "bcd", "builtins")
local text = "a\0b"
assert(#text == 3 and string.byte(text, 2) == 0 and `ok:{n}` == "ok:4525", "strings")

-- Exercise hot and cold invocations of a shared prototype. Separate closures
-- must never share arguments, registers or upvalues through cached operands.
local function makeReader(base)
    local delta = 0
    return function(row, n)
        delta += 1
        local amount = row.x * 3 + row.y
        if amount > 8 and n % 2 == 0 then amount += delta else amount -= delta end
        return base + amount
    end
end
local callbacks = {makeReader(100), makeReader(200)}
for j=1,60 do
    local row = {x=j, y=j+1}
    local expected = j*4+1
    if j > 1 and j%2 == 0 then expected += j else expected -= j end
    assert(callbacks[1](row,j) == 100+expected and callbacks[2](row,j) == 200+expected, "callback state")
end

local function batch(start)
    local total = 0
    for i=start, 12000 do
        if i%3 ~= 0 then total += i end
    end
    return total
end
assert(batch(1) == 48000000 and batch(2) == 47999999, "jumps into loop tail")

-- A metamethod may observe a live destination during concatenation.
local message = "before"
local function read() return message end
local observed = setmetatable({}, {__concat=function(_,suffix) return read() .. suffix end})
for i=1,12 do
    message = observed .. "!"
end
assert(message == "before" .. string.rep("!",12), "concatenation overwrote a live capture")

local nanCount = 0
for _ = 2, 1, 0/0 do nanCount += 1 end
assert(nanCount == 1, "numeric loop with NaN step")
return "vm-test-marker-8d9c21", nil, false
