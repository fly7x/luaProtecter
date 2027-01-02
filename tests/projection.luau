-- A private label, a shared label, and an attempted rewrite with a late
-- unknown argument. Preserve both the original value and the order of reads.
local function cost(n)
    return n * 5 + 37
end
local function quote(n)
    return n * 7
end
local function fee(n)
    return n * 11
end
local function fixed(tier, count)
    local rate = 27589
    for i = 1, tier do
        rate = (rate * 17 + i * 73) % 31379
    end
    return (rate % 31 + 4) * count
end
local function report(flag)
    local private = if flag == 1 then 6511 elseif flag == 2 then 7521 else 8421
    local shared = if flag == 1 then 87 else 93
    local attempted = if flag == 1 then 9 else 14
    local count = 0
    for i = 1, 4 do count += flag * i end
    flag += 1
    print(cost(private), quote(shared), shared, fee(attempted), fee(flag), fixed(4, count))
end
for i = 1, 3 do report(i) end

-- If the first operand runs a metamethod, a repeated read of a mutable
-- local must still see the original argument.
local operand
local mt = {__mul = function()
    operand = 101
    return 3
end, __add = function() return 71 end}
operand = setmetatable({}, mt)
local function twice(x)
    return x * 3 + x
end
local result = twice(operand)
assert(result == 71 and operand == 101)
return result
