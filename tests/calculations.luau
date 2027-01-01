-- Moving a calculation into its caller must preserve argument evaluation,
-- lexical binding, lifetime, and the value of a captured result.
local settings = {Rounds=4}
local sequence = 0
local function advance()
    sequence += 1
    return sequence
end
local function sum(a,b)
    local result = a*10+b
    for i = 1, settings.Rounds do
        result += a*i
    end
    return result
end
local function worker(a)
    local result = sum(advance(), advance())
    return function() return a, result end
end
local first = worker(19)
local second = worker(27)
local a,b = first()
local c,d = second()
assert(sequence == 4 and a == 19 and b == 22 and c == 27 and d == 64)
-- Multiple returns and captured mutable values must remain separate.
local function report(x)
    local v = x + sequence
    return v, x
end
local function call(x)
    local val = report(x)
    return val
end
assert(call(10)==14)
local function branch(x)
    if x < 0 then return 6 end
    return x + 1
end
local function choose(x)
    local answer = branch(x)
    return answer
end
assert(choose(-1)==6 and choose(4)==5)
return a,b,c,d,report(8)
