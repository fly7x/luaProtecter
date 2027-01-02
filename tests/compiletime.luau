--!strict
--!compiletime prices
--!compiletime fee
--!compiletime discount
local function prices(base)
    local result = {}
    local function append(i)
        base = (base * 17 + i * 233) % 29123
        table.insert(result, {Price = base % 113, Stars = 1 + i % 4})
    end
    append(1)
    for i = 2, 8 do append(i) end
    return result
end

local function discount(a)
    return a % 2
end
local function fee(tier)
    return 100 + discount(tier)
end

local observed = 0
local function check(n)
    observed += 1
    return n == 2
end
local label = if check(1) then 8391 elseif check(2) then 8393 else 8395
assert(observed == 2)
local function readFee()
    return fee(label)
end
assert(readFee() == 101 and readFee() == 101 and observed == 2)

-- Mutating a row must never affect the next call, even at the same site.
local previous
local total = 0
for attempt = 1, 3 do
    local rows = prices(17333)
    assert(#rows == 8 and rows ~= previous)
    if previous then assert(rows[1] ~= previous[1] and rows[1].Price ~= -1) end
    for i, row in ipairs(rows) do
        total += row.Price * i + row.Stars
    end
    rows[1].Price = -1
    previous = rows
end
print(total, observed)
return total, observed
