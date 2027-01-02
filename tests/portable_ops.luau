-- Use the reference operator in the INPUT. Generated code has a narrower
-- syntax contract, but must agree about signs, coercion and metamethods.
local function quotient(x, y)
    return x // y
end

for _, pair in ipairs({{7, 2}, {-7, 2}, {7, -2}, {-7, -2}, {"-7", 2}, {7, "2"}, {0, -2}}) do
    local q = quotient(pair[1], pair[2])
    assert(q == math.floor(pair[1] / pair[2]))
    print("q", q, 1 / q)
end
local zero = quotient(0, 0)
assert(zero ~= zero and quotient(-1, 0) == -math.huge)
local function constant(x) return x // 2 end
assert(constant(-3) == -2)
local v = vector.create(7, -7, 10)
assert(quotient(v, 2) == vector.create(3, -4, 5))
assert(quotient(5, v) == vector.create(0, -1, 0))
assert(quotient(v, vector.create(-2, 3, 3)) == vector.create(-4, -3, 3))

local calls = 0
local function badDiv() error("called regular division") end
local mt = {__div = badDiv}
local t = setmetatable({}, mt)
mt.__idiv = function(a, b)
    calls += 1
    return if a == t then b + 4 else a - 3
end
assert(quotient(t, 7) == 11 and quotient(6, t) == 3)
mt.__metatable = "private"
assert(getmetatable(t) == "private" and quotient(t, 2) == 6)
local right = setmetatable({}, {__idiv = function() return 48 end})
local left = setmetatable({}, {__idiv = function() return 13 end})
assert(quotient(left, right) == 13)
setmetatable(left, nil)
assert(quotient(left, right) == 48)
local ok, reason = pcall(quotient, setmetatable({}, {__div = badDiv}), 2)
assert(not ok and string.find(reason, "arithmetic (idiv)", 1, true))
assert(calls == 3)
print("metamethod", calls)
return calls, constant(-9)
