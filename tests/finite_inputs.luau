-- Live selectors must still be evaluated exactly once. The two calls to
-- quote deliberately choose their inputs at different times.
local count = 0
local function choose(flag)
    count += 1
    return flag
end

local function quote(n)
    local amount = 41321
    for i = 1, n do
        amount = (amount + i * 7393) % 47111
    end
    return amount
end

local function material(tier, qty)
    local amount = 24191
    for i = 1, tier do
        amount += i * 1237
    end
    return qty * amount
end

local function run(flag)
    local tier = if choose(flag == 0) then 2 elseif choose(flag == 1) then 3 else 4
    local a = quote(tier)
    local b = quote(if choose(flag > 0) then 1 else 5)
    local total = material(6, choose(flag + 2))
    print(a, b, total, count)
    return total
end

local getters = {}
for i = 1, 6 do
    getters[i] = function() return quote(i) end
end
local sum = 0
for i = 1, 6 do sum += getters[i]() end
local x = run(0)
local y = run(1)
local z = run(2)
assert(count == 11)
return x, y, z, count, sum
