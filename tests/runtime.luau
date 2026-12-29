-- Run as a LocalScript or with the Luau CLI, before and after Mode 2.
local function add(x, y)
    return x + y
end

local function counter()
    local value = 0
    return function()
        value += 1
        return value, nil, false
    end
end

local nextValue = counter()
for i = 1, 10 do
    local a, b, c = nextValue()
    assert(a == i and b == nil and c == false)
end

for trial = 1, 7 do
    local start = os.clock()
    local sum = 0
    for i = 1, 30000 do
        if i % 2 == 0 then sum += i end
    end
    local split = os.clock()
    assert(sum == 225015000)
    sum = 0
    for i = 1, 5000 do
        sum = add(sum, i)
    end
    local finish = os.clock()
    assert(sum == 12502500)
    print(trial, (split - start) * 1000, (finish - split) * 1000)
end

local function factorial(n)
    if n <= 1 then return 1 end
    return n * factorial(n - 1)
end
assert(factorial(6) == 720)
local total = 0
for _, value in ipairs({3, 5, 7}) do
    total += value
end
assert(total == 15)
local function check(x, y, z)
    assert(x == 5 and y == nil and z == false)
end
check(5, nil, false)
local function noResults() end
assert(select("#", noResults()) == 0)
local ok = pcall(function() error("expected") end)
assert(not ok)
print("runtime checks passed")
