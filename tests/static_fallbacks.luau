-- Unknown data, mutations and aliasing must preserve the original behavior.
local sequence = {2, 4, 6}
local function first()
    local result = sequence[1]
    return result + #sequence
end
local a = first()
sequence[1] = 9
local b = first()
assert(a == 5 and b == 12)

local function mutate()
    local count = #sequence
    table.insert(sequence, count + 1)
    return #sequence
end
assert(mutate() == 4 and mutate() == 5)

local reads = 0
local function read(n)
    reads += 1
    return n + reads
end
local function weigh(a, b)
    local amount = 5
    for i = 1, 3 do amount += 8 end
    return amount * a + b
end
local result = weigh(read(1), read(3))
assert(result == 63 and reads == 2)

local function heavy(n)
    local sum = 0
    for i = 1, n do sum += i end
    return sum
end
local function count(n) return heavy(n) end
assert(count(300) == 45150 and count(2) == 3)
local function exact(value)
    local result = value * value
    return result % 99
end
assert(exact(1.5) == 2.25 and exact(100000) == 1)

local function constant(n) return n * 41 end
local factor = 9
local function set(n) factor = n end
set(4)
assert(constant(factor) == 164)
local function shared(n)
    local function items()
        local a = {n}
        return a, a
    end
    local x, y = items()
    print(x == y)
    y[1] += 1
    return x[1]
end
assert(shared(41) == 42)
local function cycle()
    local function create()
        local t = {}
        table.insert(t,t)
        return t
    end
    local items = create()
    print(items[1] == items)
    return items[1] == items
end
assert(cycle())

local function pair(n)
    if n == 1 then return n end
    return n, nil, n + 2
end
local p, q, r = pair(2)
assert(pair(1) == 1 and p == 2 and q == nil and r == 4)
local function apply(a) return a + a end
local mt = {__add = function(left, right) return left.V + right.V end}
assert(apply(setmetatable({V = 3}, mt)) == 6)

local function make(n)
    local function change() n += 2 return n end
    return change
end
local change = make(7)
assert(change() == 9 and change() == 11)
-- The RHS may update the live register that is also the LHS.
local function changeDuringAdd(n)
    local function step()
        n = 12
        return 5
    end
    n += step()
    return n
end
assert(changeDuringAdd(1) == 17)
return a, b, result, reads, r, #sequence
